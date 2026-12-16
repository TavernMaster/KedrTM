use super::{answers::ipv4, decode_reply, packet, query};
use crate::policy::network::dns_name;
use crate::runtime::{
    snapshot::RuntimePlan,
    socks::{self, Target},
};
use crate::transport::egress::Egress;
use crate::transport::profiles::invalid;
use bytes::Bytes;
use hickory_proto::{op::Message, rr::RecordType};
use http::{Method, Request, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use serde_json::Value;
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::{TlsConnector, client::TlsStream};

const DNS_CONTENT: &str = "application/dns-message";
const MAX_WIRE: usize = 65535;
pub(super) const TIMEOUT: Duration = Duration::from_secs(7);

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub(super) enum Protocol {
    Udp,
    Tcp,
    Tls,
    Https,
}

#[derive(Clone, Hash, PartialEq, Eq)]
pub(super) struct Resolver {
    pub protocol: Protocol,
    host: String,
    port: u16,
    name: String,
    path: String,
}

impl Resolver {
    pub fn parse(value: &Value) -> io::Result<Self> {
        let kind = value["type"].as_str().unwrap_or("");
        let (protocol, default_port) = match kind {
            "udp" => (Protocol::Udp, 53),
            "tcp" => (Protocol::Tcp, 53),
            "tls" => (Protocol::Tls, 853),
            "https" => (Protocol::Https, 443),
            _ => return Err(invalid("Unknown DNS resolver type")),
        };
        let host = dns_name(value["server"].as_str().unwrap_or("")).map_err(invalid)?;
        let port = value["server_port"]
            .as_u64()
            .map(u16::try_from)
            .transpose()
            .map_err(|_| invalid("Invalid DNS resolver port"))?
            .unwrap_or(default_port);
        let name = value["tls"]["server_name"]
            .as_str()
            .map_or(Ok(host.clone()), dns_name)
            .map_err(invalid)?;
        let path = value["path"].as_str().unwrap_or("/dns-query").to_owned();
        Ok(Self {
            protocol,
            host,
            port,
            name,
            path,
        })
    }

    pub fn fallback(bootstrap: bool) -> Self {
        Self {
            protocol: if bootstrap {
                Protocol::Udp
            } else {
                Protocol::Https
            },
            host: "1.1.1.1".into(),
            port: if bootstrap { 53 } else { 443 },
            name: "1.1.1.1".into(),
            path: "/dns-query".into(),
        }
    }

    fn target(&self, address: Ipv4Addr) -> SocketAddr {
        SocketAddr::from((address, self.port))
    }
}

pub(super) struct Transport {
    bootstrap: Resolver,
    tls: TlsConnector,
    https: TlsConnector,
}

impl Transport {
    pub fn new(bootstrap: Resolver) -> Self {
        let dns = client_config();
        let mut https = dns.clone();
        https.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Self {
            bootstrap,
            tls: TlsConnector::from(Arc::new(dns)),
            https: TlsConnector::from(Arc::new(https)),
        }
    }

    pub(super) fn https(&self) -> &TlsConnector {
        &self.https
    }

    pub(super) fn tls(&self) -> &TlsConnector {
        &self.tls
    }

    pub(super) fn bootstrap(&self) -> &Resolver {
        &self.bootstrap
    }

    pub(super) async fn probe_udp(
        state: &RuntimePlan,
        method: &str,
        target: SocketAddr,
        request: &Message,
    ) -> io::Result<()> {
        let wire = packet(request)?;
        let bytes = Self::udp(state, method, target, &wire).await?;
        decode_reply(request, &bytes).map(drop)
    }

    pub async fn resolve(
        &self,
        state: &RuntimePlan,
        method: &str,
        resolver: &Resolver,
        request: &Message,
    ) -> io::Result<Message> {
        let invoke = async {
            let targets = self.addresses(state, resolver).await?;
            let mut last = io::Error::new(
                io::ErrorKind::NotFound,
                "DNS server resolved to no IPv4 addresses",
            );
            for address in targets.into_iter().take(6) {
                let result = tokio::time::timeout(
                    Duration::from_secs(3),
                    self.exchange_at(state, method, resolver, resolver.target(address), request),
                )
                .await;
                match result {
                    Ok(Ok(reply)) => return Ok(reply),
                    Ok(Err(error)) => last = error,
                    Err(error) => last = error.into(),
                }
            }
            Err(last)
        };
        tokio::time::timeout(TIMEOUT, invoke).await?
    }

    async fn addresses(
        &self,
        state: &RuntimePlan,
        resolver: &Resolver,
    ) -> io::Result<Vec<Ipv4Addr>> {
        if let Ok(address) = resolver.host.parse() {
            return Ok(vec![address]);
        }
        let address = self
            .bootstrap
            .host
            .parse()
            .map_err(|_| invalid("Bootstrap DNS requires an IPv4 address"))?;
        let message = query(&resolver.host, RecordType::A)?;
        let answer = self
            .exchange_at(
                state,
                "direct",
                &self.bootstrap,
                self.bootstrap.target(address),
                &message,
            )
            .await?;
        ipv4(&answer)
    }

    async fn exchange_at(
        &self,
        state: &RuntimePlan,
        method: &str,
        resolver: &Resolver,
        target: SocketAddr,
        message: &Message,
    ) -> io::Result<Message> {
        let mut request = message.clone();
        if resolver.protocol == Protocol::Https {
            request.set_id(0);
        }
        let wire = packet(&request)?;
        let response = match resolver.protocol {
            Protocol::Udp => {
                let bytes = Self::udp(state, method, target, &wire).await?;
                let response = decode_reply(&request, &bytes)?;
                if !response.truncated() {
                    return Ok(response);
                }
                let stream = Self::tcp(state, method, target).await?;
                exchange_stream(stream, &wire).await?
            }
            Protocol::Tcp => {
                exchange_stream(Self::tcp(state, method, target).await?, &wire).await?
            }
            Protocol::Tls => {
                exchange_stream(
                    self.secure(state, method, target, resolver, false).await?,
                    &wire,
                )
                .await?
            }
            Protocol::Https => {
                let stream = self.secure(state, method, target, resolver, true).await?;
                let uri = doh_uri(resolver)?;
                if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                    doh_h2(stream, uri, wire).await?
                } else {
                    doh_h1(stream, uri, wire).await?
                }
            }
        };
        decode_reply(&request, &response)
    }

    async fn udp(
        state: &RuntimePlan,
        method: &str,
        target: SocketAddr,
        wire: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut received = vec![0; MAX_WIRE];
        let length = if let Some(&port) = state.listeners.get(method) {
            let mut socket = socks::Association::open(port).await?;
            socket.send(&Target::Address(target), wire).await?;
            let payload = socket
                .receive(&mut received, &state.udp_limits.malformed_upstream_drops)
                .await?;
            let length = payload.len();
            received.copy_within(payload, 0);
            length
        } else {
            let socket = Self::egress(state, method, target)?.udp_async(target)?;
            socket.send(wire).await?;
            socket.recv(&mut received).await?
        };
        received.truncate(length);
        Ok(received)
    }

    async fn tcp(
        state: &RuntimePlan,
        method: &str,
        target: SocketAddr,
    ) -> io::Result<tokio::net::TcpStream> {
        if let Some(&port) = state.listeners.get(method) {
            socks::connect(port, &Target::Address(target), socks::LOCAL_CONNECT_WAIT).await
        } else {
            Self::egress(state, method, target)?.tcp_async(target).await
        }
    }

    fn egress<'a>(
        state: &'a RuntimePlan,
        method: &str,
        target: SocketAddr,
    ) -> io::Result<Egress<'a>> {
        if method == "direct" && target.ip().is_loopback() {
            if [state.config.dns, state.config.lan_dns]
                .into_iter()
                .flatten()
                .any(|listener| SocketAddr::V4(listener) == target)
            {
                return Err(invalid("DNS resolver points to a KedrTM listener"));
            }
            return Ok(Egress::direct("lo"));
        }
        Egress::from_policy(state.policy(), method)
    }

    async fn secure(
        &self,
        state: &RuntimePlan,
        method: &str,
        target: SocketAddr,
        resolver: &Resolver,
        http: bool,
    ) -> io::Result<TlsStream<tokio::net::TcpStream>> {
        let name = ServerName::try_from(resolver.name.clone())
            .map_err(|_| invalid("Invalid DNS TLS server name"))?;
        let tls = if http { &self.https } else { &self.tls };
        tls.connect(name, Self::tcp(state, method, target).await?)
            .await
    }
}

pub(crate) fn client_config() -> ClientConfig {
    let mut roots: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

pub(crate) async fn independent_ipv4(
    wan: &str,
    host: &str,
    tls: &TlsConnector,
) -> io::Result<Vec<Ipv4Addr>> {
    let mut request = query(host, RecordType::A)?;
    request.set_id(0);
    let name = ServerName::try_from("cloudflare-dns.com").map_err(io::Error::other)?;
    let endpoint = SocketAddr::from(([1, 1, 1, 1], 443));
    let direct = Egress::direct(wan);
    let connection = direct.tcp_async(endpoint).await?;
    let stream = tls.connect(name, connection).await?;
    let uri = "https://cloudflare-dns.com/dns-query"
        .parse::<Uri>()
        .map_err(io::Error::other)?;
    let response = doh_h1(stream, uri, packet(&request)?).await?;
    ipv4(&decode_reply(&request, &response)?)
}

async fn exchange_stream(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    bytes: &[u8],
) -> io::Result<Vec<u8>> {
    write_frame(&mut stream, bytes).await?;
    read_frame(&mut stream).await
}

pub(crate) async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let length = usize::from(stream.read_u16().await?);
    if length < 12 {
        return Err(invalid("Invalid TCP DNS frame length"));
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

pub(crate) async fn write_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    data: &[u8],
) -> io::Result<()> {
    let length = u16::try_from(data.len()).map_err(|_| invalid("Oversized TCP DNS frame"))?;
    stream.write_u16(length).await?;
    stream.write_all(data).await
}

struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn check_http<T>(response: &http::Response<T>) -> io::Result<()> {
    let accepted = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(DNS_CONTENT));
    if !response.status().is_success() || !accepted {
        Err(invalid("Invalid DNS-over-HTTPS response"))
    } else {
        Ok(())
    }
}

fn doh_uri(resolver: &Resolver) -> io::Result<Uri> {
    let url = reqwest::Url::parse(&format!(
        "https://{}:{}{}",
        resolver.name, resolver.port, resolver.path
    ))
    .map_err(|_| invalid("Invalid DNS-over-HTTPS address"))?;
    url.as_str()
        .parse()
        .map_err(|_| invalid("Invalid DNS-over-HTTPS address"))
}

async fn doh_h1(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    uri: Uri,
    bytes: Vec<u8>,
) -> io::Result<Vec<u8>> {
    let (mut remote, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    let _driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let path = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(
            header::HOST,
            uri.authority()
                .ok_or_else(|| invalid("Missing DNS-over-HTTPS host"))?
                .as_str(),
        )
        .header(header::ACCEPT, DNS_CONTENT)
        .header(header::CONTENT_TYPE, DNS_CONTENT)
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::from(bytes)))
        .map_err(io::Error::other)?;
    let response = remote
        .send_request(request)
        .await
        .map_err(io::Error::other)?;
    check_http(&response)?;
    let response = Limited::new(response.into_body(), MAX_WIRE)
        .collect()
        .await
        .map_err(io::Error::other)?;
    Ok(response.to_bytes().to_vec())
}

async fn doh_h2(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    uri: Uri,
    bytes: Vec<u8>,
) -> io::Result<Vec<u8>> {
    let (remote, connection) = h2::client::handshake(stream)
        .await
        .map_err(io::Error::other)?;
    let _driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::ACCEPT, DNS_CONTENT)
        .header(header::CONTENT_TYPE, DNS_CONTENT)
        .header(header::CONTENT_LENGTH, bytes.len())
        .body(())
        .map_err(io::Error::other)?;
    let (reply, mut sender) = remote
        .ready()
        .await
        .map_err(io::Error::other)?
        .send_request(request, false)
        .map_err(io::Error::other)?;
    sender
        .send_data(Bytes::from(bytes), true)
        .map_err(io::Error::other)?;
    let response = reply.await.map_err(io::Error::other)?;
    check_http(&response)?;
    let mut stream = response.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = stream.data().await {
        let chunk = chunk.map_err(io::Error::other)?;
        if chunk.len() > MAX_WIRE - body.len() {
            return Err(invalid("Oversized DNS-over-HTTPS reply"));
        }
        stream
            .flow_control()
            .release_capacity(chunk.len())
            .map_err(io::Error::other)?;
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
