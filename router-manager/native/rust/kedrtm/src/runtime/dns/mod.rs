mod answers;
mod fakeip;
mod reverse;
mod upstream;
pub(crate) use answers::records as dns_addresses;
pub(crate) use upstream::{client_config, independent_ipv4};
use upstream::{read_frame, write_frame};

use super::{accept_retry, snapshot::RuntimePlan};
use crate::{
    routing::{Flow, Plan},
    transport::profiles::invalid,
};
use answers::ipv4;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, Record, RecordType, rdata::A},
};
use reverse::ReverseMap;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use upstream::{Protocol, Resolver, Transport};

const MAX_WIRE: usize = 65535;
const MAX_CACHE: usize = 2048;
const LIMIT: usize = 256;
const RESERVED_PER_PROTOCOL: usize = 32;
const REQUEST_WAIT: Duration = Duration::from_secs(8);

pub(crate) fn packet(message: &Message) -> io::Result<Vec<u8>> {
    let bytes = message.to_vec().map_err(io::Error::other)?;
    if bytes.len() > MAX_WIRE {
        return Err(invalid("Oversized DNS message"));
    }
    Ok(bytes)
}

fn parse(bytes: &[u8]) -> io::Result<Message> {
    if !(12..=MAX_WIRE).contains(&bytes.len()) {
        return Err(invalid("Invalid DNS message length"));
    }
    Message::from_vec(bytes).map_err(io::Error::other)
}

pub(crate) fn decode_reply(request: &Message, bytes: &[u8]) -> io::Result<Message> {
    let response = parse(bytes)?;
    if response.message_type() != MessageType::Response
        || response.op_code() != request.op_code()
        || response.id() != request.id()
        || response.queries() != request.queries()
    {
        return Err(invalid("DNS response does not match the question"));
    }
    let mut response = response;
    response.set_id(request.id());
    Ok(response)
}

pub(super) fn query(host: &str, record_type: RecordType) -> io::Result<Message> {
    let name =
        Name::from_ascii(format!("{}.", host.trim_end_matches('.'))).map_err(io::Error::other)?;
    let mut id = [0; 2];
    getrandom::fill(&mut id)
        .map_err(|_| io::Error::other("Could not generate a DNS question ID"))?;
    let mut message = Message::new();
    message
        .set_id(u16::from_be_bytes(id))
        .set_recursion_desired(true)
        .add_query(Query::query(name, record_type));
    Ok(message)
}

pub(crate) fn reply(request: &Message, rcode: ResponseCode) -> Message {
    let mut response = Message::error_msg(request.id(), request.op_code(), rcode);
    response
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(rcode != ResponseCode::Refused);
    if let Some(question) = request.queries().first() {
        response.add_query(question.clone());
    }
    response
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct CacheKey {
    question: Query,
    scope: Option<(String, Resolver)>,
}

struct Cached {
    inserted: Instant,
    ttl: u32,
    response: Message,
}

impl Cached {
    fn new(reply: &Message, inserted: Instant) -> Option<Self> {
        if reply.truncated()
            || !matches!(
                reply.response_code(),
                ResponseCode::NoError | ResponseCode::NXDomain
            )
        {
            return None;
        }
        let ttl = if reply.answers().is_empty() {
            reply
                .name_servers()
                .iter()
                .filter_map(|record| match record.data() {
                    RData::SOA(soa) => Some(soa.minimum().min(record.ttl())),
                    _ => None,
                })
                .min()?
        } else {
            reply.answers().iter().map(|row| row.ttl()).min()?
        }
        .min(86400);
        (ttl > 0).then(|| Self {
            inserted,
            ttl,
            response: reply.clone(),
        })
    }

    fn current(&self, request: &Message) -> Option<(Message, Instant)> {
        let elapsed = self.inserted.elapsed().as_secs();
        if elapsed >= u64::from(self.ttl) {
            return None;
        }
        let mut response = self.response.clone();
        response
            .set_id(request.id())
            .set_recursion_desired(request.recursion_desired());
        *response.queries_mut() = request.queries().to_vec();
        // Age all emitted records so a cache in front of KedrTM does not extend their lifetime.
        for records in [
            Message::answers_mut,
            Message::name_servers_mut,
            Message::additionals_mut,
        ] {
            for row in records(&mut response) {
                row.set_ttl(row.ttl().saturating_sub(elapsed as u32));
            }
        }
        Some((response, self.inserted + Duration::from_secs(elapsed)))
    }
}

pub(super) struct Dns {
    upstream: Resolver,
    transport: Transport,
    methods: BTreeMap<String, Resolver>,
    reject_https: bool,
    block_application_dns: bool,
    independent: bool,
    cache: Mutex<HashMap<CacheKey, Cached>>,
    reverse: Arc<ReverseMap>,
    fakeip: Option<Arc<fakeip::Store>>,
    fakeip_ttl: u32,
}

impl Dns {
    pub fn for_policy(
        policy: &Value,
        fakeip_cache: Option<&Path>,
        previous: Option<(&Value, &Arc<Self>)>,
    ) -> io::Result<Arc<Self>> {
        let settings = &policy["network"]["dns"];
        let upstream = settings
            .get("upstream")
            .map_or(Ok(Resolver::fallback(false)), Resolver::parse)?;
        let bootstrap = settings
            .get("bootstrap")
            .map_or(Ok(Resolver::fallback(true)), Resolver::parse)?;
        let mut methods = BTreeMap::new();
        for method in policy["methods"].as_array().unwrap() {
            if method["enabled"] == false {
                continue;
            }
            if let Some(resolver) = method.get("dns") {
                let resolver = Resolver::parse(resolver)?;
                if resolver.protocol == Protocol::Udp
                    && matches!(method["kind"].as_str(), Some("http" | "ssh" | "shadowtls"))
                {
                    return Err(invalid(
                        "This proxy requires a TCP, TLS or HTTPS DNS server",
                    ));
                }
                methods.insert(method["id"].as_str().unwrap().to_owned(), resolver);
            }
        }
        let overrides = policy["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule.get("dns").is_some());
        let independent = settings["independent_cache"]
            .as_bool()
            .unwrap_or(!methods.is_empty() || overrides);
        if let Some((settings_before, dns)) = previous
            && settings_before == settings
            && dns.independent == independent
        {
            return Ok(dns.clone());
        }
        let fakeip = match previous {
            Some((_, dns)) => dns.fakeip.clone(),
            None => fakeip_cache
                .map(fakeip::Store::open)
                .transpose()?
                .map(Arc::new),
        };
        Ok(Arc::new(Self {
            upstream,
            transport: Transport::new(bootstrap),
            methods,
            reject_https: settings["reject_https"] == true,
            block_application_dns: settings["block_application_dns"] == true,
            independent,
            cache: Mutex::new(HashMap::new()),
            reverse: previous.map_or_else(Arc::default, |(_, dns)| dns.reverse.clone()),
            fakeip,
            fakeip_ttl: settings["fakeip_ttl"].as_u64().unwrap_or(600) as u32,
        }))
    }

    fn cache_key(&self, request: &Message, method: &str, resolver: &Resolver) -> Option<CacheKey> {
        if request.queries().len() != 1
            || request.extensions().is_some()
            || request.checking_disabled()
            || !request.additionals().is_empty()
            || !request.name_servers().is_empty()
            || !request.answers().is_empty()
            || !request.signature().is_empty()
        {
            return None;
        }
        let scope = self
            .independent
            .then(|| (method.to_owned(), resolver.clone()));
        Some(CacheKey {
            question: request.queries()[0].clone(),
            scope,
        })
    }

    async fn exchange(
        &self,
        state: &RuntimePlan,
        method: &str,
        resolver: &Resolver,
        request: &Message,
    ) -> io::Result<(Message, Instant)> {
        let key = self.cache_key(request, method, resolver);
        if let Some(reply) = key.as_ref().and_then(|key| {
            self.cache
                .lock()
                .unwrap()
                .get(key)
                .and_then(|cached| cached.current(request))
        }) {
            return Ok(reply);
        }
        let mut reply = self
            .transport
            .resolve(state, method, resolver, request)
            .await?;
        reply.set_id(request.id());
        let received = Instant::now();
        if let Some((key, entry)) = key.zip(Cached::new(&reply, received)) {
            let mut cache = self.cache.lock().unwrap();
            if cache.len() >= MAX_CACHE {
                cache.retain(|_, cached| {
                    cached.inserted.elapsed().as_secs() < u64::from(cached.ttl)
                });
                if cache.len() >= MAX_CACHE
                    && let Some(oldest) = cache
                        .iter()
                        .min_by_key(|(_, cached)| cached.inserted)
                        .map(|(key, _)| key.clone())
                {
                    cache.remove(&oldest);
                }
            }
            cache.insert(key, entry);
        }
        Ok((reply, received))
    }

    pub fn domain(&self, address: IpAddr) -> Option<Arc<str>> {
        self.reverse.domain(address)
    }

    pub async fn fake_domain(&self, address: IpAddr) -> io::Result<Option<String>> {
        if !fakeip::contains(address) {
            return Ok(None);
        }
        let store = self
            .fakeip
            .as_ref()
            .ok_or_else(|| invalid("FakeIP cache is disabled"))?
            .clone();
        tokio::task::spawn_blocking(move || store.resolve(address))
            .await
            .map_err(io::Error::other)?
            .map(Some)
    }

    pub fn overrides(&self, method: &str, assigned: Option<&Value>) -> bool {
        assigned.is_some()
            || self
                .methods
                .contains_key(crate::transport::profiles::subscription::parent(method))
    }

    pub fn https(&self) -> &tokio_rustls::TlsConnector {
        self.transport.https()
    }

    pub fn tls(&self) -> &tokio_rustls::TlsConnector {
        self.transport.tls()
    }

    pub async fn lookup(
        &self,
        state: &RuntimePlan,
        method: &str,
        override_resolver: Option<&Value>,
        name: &str,
    ) -> io::Result<Vec<Ipv4Addr>> {
        let response = self
            .lookup_records(state, method, override_resolver, name, RecordType::A)
            .await?;
        ipv4(&response)
    }

    pub async fn lookup_geoip(
        &self,
        state: &RuntimePlan,
        method: &str,
        override_resolver: Option<&Value>,
        name: &str,
        record_type: RecordType,
    ) -> io::Result<Vec<IpAddr>> {
        let response = self
            .lookup_records(state, method, override_resolver, name, record_type)
            .await?;
        Ok(dns_addresses(&response)
            .into_iter()
            .map(|(address, _)| address)
            .collect())
    }

    async fn lookup_records(
        &self,
        state: &RuntimePlan,
        method: &str,
        override_resolver: Option<&Value>,
        name: &str,
        record_type: RecordType,
    ) -> io::Result<Message> {
        let requested = override_resolver.map(Resolver::parse).transpose()?;
        let selected = requested.as_ref().or_else(|| {
            self.methods
                .get(crate::transport::profiles::subscription::parent(method))
        });
        let (using_route, resolver) =
            selected.map_or(("direct", &self.upstream), |resolver| (method, resolver));
        let request = query(name, record_type)?;
        let (response, _) = self
            .exchange(state, using_route, resolver, &request)
            .await?;
        Ok(response)
    }

    pub async fn verify_resolvers(&self, state: &RuntimePlan, before: &Self) -> io::Result<()> {
        let bootstrap_changed = self.transport.bootstrap() != before.transport.bootstrap();
        let check = async |resolver: &Resolver| {
            let request = query(health_name(state), RecordType::A)?;
            let response = self
                .transport
                .resolve(state, "direct", resolver, &request)
                .await?;
            ipv4(&response).map(drop)
        };
        tokio::try_join!(
            async {
                if bootstrap_changed {
                    check(self.transport.bootstrap()).await?;
                }
                Ok::<(), io::Error>(())
            },
            async {
                if bootstrap_changed || self.upstream != before.upstream {
                    check(&self.upstream).await?;
                }
                Ok(())
            },
        )?;
        Ok(())
    }

    async fn response(
        &self,
        state: &RuntimePlan,
        plan: &Plan,
        request: &Message,
        peer: SocketAddr,
        protocol: &str,
    ) -> Message {
        if request.message_type() != MessageType::Query || request.op_code() != OpCode::Query {
            return reply(request, ResponseCode::NotImp);
        }
        let [question] = request.queries() else {
            return reply(request, ResponseCode::FormErr);
        };
        let name = question.name().to_ascii();
        let name = name.trim_end_matches('.');
        let domain = name.to_ascii_lowercase();
        if self.reject_https && question.query_type() == RecordType::HTTPS
            || self.block_application_dns
                && (domain == "use-application-dns.net"
                    || domain.ends_with(".use-application-dns.net"))
        {
            return reply(request, ResponseCode::Refused);
        }
        if question.query_type() == RecordType::AAAA {
            return reply(request, ResponseCode::NoError);
        }
        let flow = Flow {
            network: protocol.into(),
            domain,
            destination: None,
            resolved_destinations: vec![],
            source: Some(peer.ip()),
            destination_port: None,
            source_port: Some(peer.port()),
            vpn_proxy: None,
            query_type: Some(u16::from(question.query_type())),
            protocol: "dns".into(),
        };
        let requested_fake_ip = question.query_type() == RecordType::A
            && question.query_class() == DNSClass::IN
            && plan.dns_owner(&flow).is_some_and(|(_, fake)| fake);
        if requested_fake_ip {
            let Some(store) = self.fakeip.clone() else {
                return reply(request, ResponseCode::ServFail);
            };
            let name = name.to_owned();
            return match tokio::task::spawn_blocking(move || store.assign(&name)).await {
                Ok(Ok(address)) => {
                    let mut response = reply(request, ResponseCode::NoError);
                    response.add_answer(Record::from_rdata(
                        question.name().clone(),
                        self.fakeip_ttl,
                        RData::A(A(address)),
                    ));
                    response
                }
                _ => reply(request, ResponseCode::ServFail),
            };
        }
        match self
            .exchange(state, "direct", &self.upstream, request)
            .await
        {
            Ok((response, epoch)) => {
                self.reverse.remember(&response, epoch);
                response
            }
            Err(_) => reply(request, ResponseCode::ServFail),
        }
    }

    async fn handle(
        &self,
        state: &RuntimePlan,
        plan: &Plan,
        bytes: &[u8],
        peer: SocketAddr,
        protocol: &str,
    ) -> io::Result<Vec<u8>> {
        let request = match parse(bytes) {
            Ok(request) => request,
            Err(_) if bytes.len() >= 2 => {
                let id = u16::from_be_bytes([bytes[0], bytes[1]]);
                return packet(&Message::error_msg(
                    id,
                    OpCode::Query,
                    ResponseCode::FormErr,
                ));
            }
            Err(error) => return Err(error),
        };
        let mut response = self.response(state, plan, &request, peer, protocol).await;
        let bytes = packet(&response)?;
        let limit = match protocol {
            "udp" => usize::from(
                request
                    .extensions()
                    .as_ref()
                    .map_or(512, |edns| edns.max_payload()),
            )
            .clamp(512, 4096),
            _ => MAX_WIRE,
        };
        if bytes.len() <= limit {
            return Ok(bytes);
        }
        response.take_answers();
        response.take_name_servers();
        response.take_additionals();
        response.take_signature();
        response.set_truncated(true);
        packet(&response)
    }

    async fn tcp(state: &RuntimePlan, mut stream: TcpStream, peer: SocketAddr) -> io::Result<()> {
        loop {
            let input = tokio::time::timeout(REQUEST_WAIT, read_frame(&mut stream)).await??;
            let snapshot = state.current();
            let output = snapshot
                .dns
                .handle(state, &snapshot.plan, &input, peer, "tcp")
                .await?;
            tokio::time::timeout(REQUEST_WAIT, write_frame(&mut stream, &output)).await??;
        }
    }
}

pub(super) struct Service {
    tcp: TcpListener,
    udp: Arc<UdpSocket>,
}

impl Service {
    pub async fn bind(address: SocketAddrV4) -> io::Result<Self> {
        let tcp = TcpListener::bind(address).await?;
        let udp = Arc::new(UdpSocket::bind(tcp.local_addr()?).await?);
        Ok(Self { tcp, udp })
    }

    pub fn address(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }

    pub async fn serve(self, state: Arc<RuntimePlan>) -> io::Result<()> {
        let mut tcp = JoinSet::new();
        let mut udp = JoinSet::new();
        let mut tcp_retry = tokio::time::Instant::now();
        let mut datagram = vec![0; MAX_WIRE];
        loop {
            let has_capacity = tcp.len() + udp.len() < LIMIT;
            tokio::select! {
                incoming = accept_retry(&mut tcp_retry, || self.tcp.accept()), if has_capacity && tcp.len() < LIMIT - RESERVED_PER_PROTOCOL => {
                    let (stream,peer) = incoming?;
                    let state = state.clone();
                    tcp.spawn(async move { let _ = Dns::tcp(&state, stream, peer).await; });
                }
                incoming = self.udp.recv_from(&mut datagram), if has_capacity && udp.len() < LIMIT - RESERVED_PER_PROTOCOL => {
                    let (length,peer) = incoming?;
                    let data = datagram[..length].to_vec();
                    let state = state.clone();
                    let socket = self.udp.clone();
                    udp.spawn(async move {
                        let snapshot = state.current();
                        if let Ok(reply) = snapshot.dns.handle(&state, &snapshot.plan, &data, peer, "udp").await {
                            let _ = socket.send_to(&reply, peer).await;
                        }
                    });
                }
                _ = tcp.join_next(), if !tcp.is_empty() => (),
                _ = udp.join_next(), if !udp.is_empty() => (),
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Check {
    pub own: SocketAddr,
    pub lan: Option<SocketAddrV4>,
}

fn health_name(state: &RuntimePlan) -> &str {
    state
        .config
        .dns_check_name
        .as_deref()
        .unwrap_or("www.cloudflare.com")
}

pub(super) async fn probe_udp(
    state: &RuntimePlan,
    method: &str,
    target: SocketAddr,
) -> io::Result<()> {
    let request = query(health_name(state), RecordType::A)?;
    Transport::probe_udp(state, method, target, &request).await
}

impl Check {
    pub async fn verify(self, state: &RuntimePlan) -> io::Result<u64> {
        let mut addresses = vec![self.own];
        if let Some(lan) = self.lan {
            addresses.push(lan.into());
        }
        let host = health_name(state);
        let mut tasks = JoinSet::new();
        for address in addresses {
            for tcp in [false, true] {
                let message = query(host, RecordType::A)?;
                tasks.spawn(async move {
                    tokio::time::timeout(REQUEST_WAIT, health_probe(address, tcp, &message)).await?
                });
            }
        }
        let mut total = 0;
        while let Some(probe) = tasks.join_next().await {
            probe.map_err(io::Error::other)??;
            total += 1;
        }
        Ok(total)
    }
}

async fn health_probe(target: SocketAddr, tcp: bool, message: &Message) -> io::Result<()> {
    let wire = packet(message)?;
    let response = if tcp {
        let mut stream = TcpStream::connect(target).await?;
        write_frame(&mut stream, &wire).await?;
        read_frame(&mut stream).await?
    } else {
        let socket = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await?;
        socket.connect(target).await?;
        socket.send(&wire).await?;
        let mut buffer = vec![0; 4097];
        let size = socket.recv(&mut buffer).await?;
        buffer.truncate(size);
        buffer
    };
    let response = decode_reply(message, &response)?;
    if response.response_code() != ResponseCode::NoError || response.truncated() {
        return Err(invalid("Local DNS health check failed"));
    }
    ipv4(&response).map(drop)
}
