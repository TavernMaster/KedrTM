mod control;
mod dns;
pub(crate) use dns::{client_config, dns_addresses, independent_ipv4};
mod probe;
mod snapshot;
mod socks;
mod stability;
mod tls_retry;
mod udp;
mod vpn_egress;

use crate::capture::{BYPASS_MARK, TcpCapture, UdpCapture};
use crate::journal::{Recorded, TcpCounter};
use crate::process;
use crate::routing::{Action, Decision, Flow};
use crate::transport::egress::Egress;
use crate::transport::profiles::invalid;
use futures_util::{FutureExt, future::FusedFuture};
use serde_json::json;
use snapshot::{Config, RuntimePlan, Snapshot};
use socket2::SockRef;
use socks::Target;
use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};
use std::{fmt, io};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::JoinSet;

const MAX_STREAMS: usize = 2048;
const MAX_TCP_RESERVE_DIALS: usize = 16;
const MAX_CONTROL: usize = 16;
const HANDSHAKE: Duration = Duration::from_secs(8);
// Give the managed proxy more time before opening the permitted direct path.
const DIRECT_RESERVE_WAIT: Duration = Duration::from_secs(1);
const TCP_RESERVE_ATTEMPT: Duration = Duration::from_millis(700);
const ACCEPT_RETRY: Duration = Duration::from_millis(50);

pub(crate) fn validate_config(config: serde_json::Value) -> io::Result<()> {
    serde_json::from_value::<Config>(config)
        .map_err(|_| invalid("Invalid prepared KedrTM core configuration"))?
        .validate()
        .map(drop)
}

pub fn run(path: &Path) -> io::Result<()> {
    let config = Config::load(path)?;
    let state = Arc::new(RuntimePlan::start(config)?);
    process::install_stop_handlers()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(serve(state))
}

async fn bind(address: Option<SocketAddrV4>, transparent: bool) -> io::Result<Option<TcpListener>> {
    match (address, transparent) {
        (Some(address), true) => TcpCapture::bind(address)?.into_async().map(Some),
        (Some(address), false) => TcpListener::bind(address).await.map(Some),
        (None, _) => Ok(None),
    }
}

async fn accept(listener: Option<&TcpListener>) -> io::Result<(TcpStream, SocketAddr)> {
    if let Some(listener) = listener {
        listener.accept().await
    } else {
        std::future::pending().await
    }
}

async fn accept_retry<T, F: Future<Output = io::Result<T>>>(
    retry_at: &mut tokio::time::Instant,
    accept: impl Fn() -> F,
) -> io::Result<T> {
    loop {
        if *retry_at > tokio::time::Instant::now() {
            tokio::time::sleep_until(*retry_at).await;
        }
        match accept().await {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                ) || matches!(
                    error.raw_os_error(),
                    Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
                ) =>
            {
                *retry_at = tokio::time::Instant::now() + ACCEPT_RETRY;
            }
            result => return result,
        }
    }
}

async fn serve(state: Arc<RuntimePlan>) -> io::Result<()> {
    let transparent = bind(state.config.transparent, true).await?;
    let transparent_udp = if let Some(tcp) = &transparent {
        let address = tcp.local_addr()?;
        let SocketAddr::V4(address) = address else {
            return Err(invalid("KedrTM transparent capture requires IPv4"));
        };
        Some(UdpCapture::bind(address)?)
    } else {
        None
    };
    let socks = bind(state.config.socks, false).await?;
    let control = TcpListener::bind(state.config.control).await?;
    let vpn = vpn_egress::listen().unwrap_or_else(|error| {
        eprintln!("Unable to open the local VPN egress listener: {error}");
        None
    });
    let dns = if let Some(address) = state.config.dns {
        Some(dns::Service::bind(address).await?)
    } else {
        None
    };
    let dns_address = dns.as_ref().map(dns::Service::address).transpose()?;
    let dns_check = dns_address.map(|own| dns::Check {
        own,
        lan: state.config.lan_dns,
    });
    let udp_receive_buffer = transparent_udp
        .as_ref()
        .map(UdpCapture::receive_buffer_size)
        .transpose()?;
    let mut udp = udp::Reactor::start(transparent_udp, state.clone()).await?;
    println!(
        "{}",
        json!({"generation":state.config.generation,"api":control.local_addr()?,
                           "transparent":transparent.as_ref().map(TcpListener::local_addr).transpose()?,
                           "socks":socks.as_ref().map(TcpListener::local_addr).transpose()?,"dns":dns_address,
                           "udp_receive_buffer":udp_receive_buffer})
    );
    let mut services = JoinSet::new();
    if let Some(dns) = dns {
        let state = state.clone();
        services.spawn(dns.serve(state));
    }
    services.spawn(probe::run(state.clone()));
    services.spawn(probe::run_clients(state.clone()));
    let mut streams = JoinSet::new();
    let mut requests = JoinSet::new();
    let [
        mut capture_retry,
        mut socks_retry,
        mut vpn_retry,
        mut control_retry,
    ] = [tokio::time::Instant::now(); 4];
    let mut interval = tokio::time::interval(Duration::from_millis(80));
    let mut next_stream = None;
    while !process::stopping() {
        tokio::select! {
            permit = state.udp_limits.reserve_descriptors(2), if next_stream.is_none() && streams.len() < MAX_STREAMS => {
                next_stream = Some(permit);
            }
            result = accept_retry(&mut capture_retry, || accept(transparent.as_ref())), if next_stream.is_some() => {
                let (stream,peer) = result?;
                let destination = stream.local_addr()?;
                if Some(destination) == transparent.as_ref().and_then(|listener| listener.local_addr().ok()) { continue; }
                let state = state.clone();
                let permit = next_stream.take();
                streams.spawn(async move {
                    let _permit = permit;
                    let _ = transparent_stream(stream,peer,destination,&state).await;
                });
            }
            result = accept_retry(&mut socks_retry, || accept(socks.as_ref())), if next_stream.is_some() => {
                let (stream,peer) = result?;
                let state = state.clone();
                let udp = udp.handle.clone();
                let permit = next_stream.take();
                streams.spawn(async move {
                    let _permit = permit;
                    let _ = socks_stream(stream,peer,state,udp).await;
                });
            }
            result = accept_retry(&mut vpn_retry, || vpn_egress::accept(vpn.as_ref())), if next_stream.is_some() => {
                let stream = result?;
                let state = state.clone();
                let reactor = udp.handle.clone();
                let permit = next_stream.take();
                streams.spawn(async move {
                    let _permit = permit;
                    let _ = vpn_egress::serve(stream, state, reactor).await;
                });
            }
            incoming = accept_retry(&mut control_retry, || control.accept()), if requests.len() < MAX_CONTROL => {
                let (stream,_) = incoming?;
                let state = state.clone();
                requests.spawn(async move { let _ = control::serve(stream,&state,dns_check).await; });
            }
            _ = streams.join_next(), if !streams.is_empty() => (),
            _ = requests.join_next(), if !requests.is_empty() => (),
            done = services.join_next(), if !services.is_empty() => {
                return done.unwrap().map_err(io::Error::other)?;
            }
            result = udp.finished() => return result,
            _ = interval.tick() => (),
        }
    }
    requests.shutdown().await;
    services.shutdown().await;
    streams.shutdown().await;
    Ok(())
}

async fn socks_stream(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<RuntimePlan>,
    udp: Handle,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let target = match tokio::time::timeout(HANDSHAKE, socks::accept(&mut stream)).await?? {
        socks::Incoming::Connect(target) => target,
        socks::Incoming::Associate(target) => {
            return udp::serve_socks(&udp, stream, peer, state, target).await;
        }
    };
    let changes = state.policy_changes();
    let outbound = dial(&state, peer, target).await;
    if let Ok((request, connected)) = outbound {
        socks::respond(&mut stream, 0).await?;
        transfer_tcp(&mut stream, connected, &state, changes, &request).await?;
    } else {
        socks::respond(&mut stream, 1).await?;
    }
    Ok(())
}

async fn transparent_stream(
    mut stream: TcpStream,
    peer: SocketAddr,
    destination: SocketAddr,
    state: &RuntimePlan,
) -> io::Result<()> {
    SockRef::from(&stream).set_mark(BYPASS_MARK)?;
    stream.set_nodelay(true)?;
    let target = Target::Address(destination);
    let changes = state.policy_changes();
    let (request, connected) = dial(state, peer, target).await?;
    transfer_tcp(&mut stream, connected, state, changes, &request).await
}

async fn transfer_tcp(
    inbound: &mut (impl AsyncRead + AsyncWrite + Unpin),
    mut connected: ConnectedTcp<'_>,
    state: &RuntimePlan,
    mut changes: watch::Receiver<()>,
    request: &TcpDial,
) -> io::Result<()> {
    // Forward a short second write even while the first is awaiting an ACK.
    connected.0.set_nodelay(true)?;
    if let Err(error) = tls_retry::prepare(inbound, &mut connected, state, &changes, request).await
    {
        if let Some(recorded) = &connected.2 {
            recorded.failed(&error);
        }
        return Err(error);
    }
    let (mut outbound, observer, recorded, route) = connected;
    let mut inbound = TcpCounter {
        stream: inbound,
        flow: recorded.as_ref(),
    };
    let transfer = async {
        if let Some(observer) = observer {
            observer.copy(&mut inbound, outbound).await
        } else {
            tokio::io::copy_bidirectional(&mut inbound, &mut outbound)
                .await
                .map(drop)
        }
    };
    let result = on_tcp_route(state, &mut changes, &request.flow, &route, transfer).await;
    if let (Some(recorded), Err(error)) = (&recorded, &result) {
        recorded.failed(error);
    }
    result
}

async fn on_tcp_route<T>(
    state: &RuntimePlan,
    changes: &mut watch::Receiver<()>,
    flow: &Flow,
    route: &Route,
    transfer: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::pin!(transfer);
    loop {
        tokio::select! {
            biased;
            Ok(()) = changes.changed() => {
                if route_after(state, flow, Some(&route.method)).is_none_or(|next| {
                    next.method != route.method || next.zapret_mark != route.zapret_mark
                }) {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "KedrTM route changed"));
                }
            }
            result = &mut transfer => return result,
        }
    }
}

async fn restore_target(state: &RuntimePlan, target: Target) -> io::Result<Target> {
    if let Target::Address(address) = &target
        && let Some(domain) = state.dns().fake_domain(address.ip()).await?
    {
        return Ok(Target::Domain(domain, target.port()));
    }
    Ok(target)
}

async fn route_target(
    state: &RuntimePlan,
    peer: SocketAddr,
    target: Target,
    network: &str,
) -> io::Result<Target> {
    use hickory_proto::rr::RecordType;

    let target = restore_target(state, target).await?;
    // Keep an unambiguous DNS name alongside the actual IP. Two names on a
    // shared CDN address must not inherit each other's stability observations.
    if let Target::Address(address) = target
        && let Some(name) = state.dns().domain(address.ip())
    {
        return Ok(Target::Pinned(address, name.to_string()));
    }
    let Target::Domain(name, port) = &target else {
        return Ok(target);
    };
    let snapshot = state.committed();
    if !snapshot.plan.has_geoip() {
        return Ok(target);
    }
    let mut flow = flow(state, peer, &target, network);
    let decision = snapshot.plan.decide(&flow);
    if decision.catalog.is_some() && !snapshot.plan.has_geoip_blocks() {
        return Ok(target);
    }
    let probes = decision.probe_group.and_then(|id| snapshot.probes.get(id));
    let Some(route) = selected_route(
        &decision,
        probes.map(Arc::as_ref),
        network == "tcp",
        None,
        probes.and_then(|g| g.preferred(&state.stability, &target, |_| true)),
    ) else {
        return Ok(target);
    };
    let dns = state.dns();
    let mut rejected = None;
    for kind in [RecordType::A, RecordType::AAAA] {
        let addresses = match dns
            .lookup_geoip(state, &route.method, route.resolver.as_ref(), name, kind)
            .await
        {
            Ok(addresses) => addresses,
            Err(_) if kind == RecordType::A || rejected.is_some() => continue,
            Err(error) => return Err(error),
        };
        for address in addresses {
            flow.destination = Some(address);
            if snapshot.plan.decide(&flow).action != &Action::Reject {
                return Ok(Target::Pinned(
                    SocketAddr::new(address, *port),
                    name.clone(),
                ));
            }
            rejected.get_or_insert(address);
        }
    }
    rejected
        .map(|address| Target::Pinned(SocketAddr::new(address, *port), name.clone()))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "DNS answer contains no addresses for GeoIP",
            )
        })
}

fn flow(state: &RuntimePlan, peer: SocketAddr, target: &Target, network: &str) -> Flow {
    let known_domain = target.ip().and_then(|address| state.dns().domain(address));
    Flow {
        network: network.to_owned(),
        domain: if matches!(target, Target::Pinned(_, name) if !name.is_empty()) {
            target.domain().to_owned()
        } else {
            known_domain
                .as_deref()
                .unwrap_or_else(|| target.domain())
                .to_owned()
        },
        destination: target.ip(),
        resolved_destinations: Vec::new(),
        source: Some(peer.ip()),
        destination_port: Some(target.port()),
        source_port: Some(peer.port()),
        vpn_proxy: None,
        query_type: None,
        protocol: String::new(),
    }
}

#[derive(Clone, PartialEq)]
struct Route {
    method: String,
    resolver: Option<serde_json::Value>,
    zapret_mark: Option<u32>,
}

fn route_after(state: &RuntimePlan, flow: &Flow, existing: Option<&str>) -> Option<Route> {
    let snapshot = state.committed();
    let decision = snapshot.plan.decide(flow);
    let probes = decision.probe_group.and_then(|id| snapshot.probes.get(id));
    selected_route(
        &decision,
        probes.map(Arc::as_ref),
        flow.network == "tcp",
        existing,
        None,
    )
}

fn selected_route(
    decision: &Decision<'_>,
    probes: Option<&probe::Targets>,
    tcp: bool,
    existing: Option<&str>,
    preferred: Option<&str>,
) -> Option<Route> {
    let method = match decision.action {
        Action::Direct => "direct",
        Action::Reject | Action::Dns => return None,
        Action::Proxy { method } => method,
        Action::Chain {
            candidates,
            kill_switch,
            ..
        } => {
            if let Some(probes) = probes {
                match existing {
                    Some(method)
                        if tcp
                            && (candidates.iter().any(|candidate| candidate == method)
                                || !kill_switch && decision.direct_method() == Some(method)) =>
                    {
                        Some(method)
                    }
                    Some(method) if preferred == Some(method) => Some(method),
                    Some(method) => probes.retained_method(method),
                    None => preferred.or_else(|| probes.next_method(tcp)),
                }
            } else {
                candidates
                    .first()
                    .map(String::as_str)
                    .or_else(|| (!kill_switch).then_some("direct"))
            }?
        }
    };
    let method = decision.resolve_method(method)?;
    Some(Route {
        method: method.to_owned(),
        resolver: decision.resolver.cloned(),
        zapret_mark: if tcp {
            decision.zapret_mark(method)
        } else {
            None
        },
    })
}

async fn dial(
    state: &RuntimePlan,
    peer: SocketAddr,
    target: Target,
) -> io::Result<(TcpDial, ConnectedTcp<'_>)> {
    dial_with_proxy(state, peer, target, None).await
}

async fn dial_with_proxy(
    state: &RuntimePlan,
    peer: SocketAddr,
    target: Target,
    proxy: Option<crate::policy::SystemProxy>,
) -> io::Result<(TcpDial, ConnectedTcp<'_>)> {
    let begin = Instant::now();
    let deadline = tokio::time::Instant::from_std(begin + HANDSHAKE);
    let original = target.ip();
    let target =
        tokio::time::timeout_at(deadline, route_target(state, peer, target, "tcp")).await??;
    let mut flow = flow(state, peer, &target, "tcp");
    flow.vpn_proxy = proxy;
    let request = TcpDial {
        peer,
        target,
        flow,
        original,
        begin,
        deadline,
    };
    let connected = tokio::time::timeout_at(deadline, request.connect(state)).await??;
    Ok((request, connected))
}

struct TcpDial {
    peer: SocketAddr,
    target: Target,
    flow: Flow,
    original: Option<IpAddr>,
    begin: Instant,
    deadline: tokio::time::Instant,
}

type ConnectedTcp<'a> = (
    TcpStream,
    Option<probe::Client<'a>>,
    Option<Recorded>,
    Route,
);

#[derive(Default)]
struct TcpReserves<'a> {
    pending: [Option<&'a str>; 2],
    promoted: Option<&'a str>,
}

impl<'a> TcpReserves<'a> {
    fn contains(&self, method: Option<&str>) -> bool {
        self.pending
            .iter()
            .flatten()
            .any(|id| method.is_none_or(|method| *id == method))
    }

    fn retain(&mut self, promoted: Option<&'a str>) -> bool {
        if !self.contains(promoted) {
            return false;
        }
        self.promoted = promoted;
        true
    }

    fn allows(&self, method: &str) -> bool {
        self.promoted.is_none_or(|promoted| promoted == method)
    }
}

struct TcpReserveAttempt<'a, 'route> {
    reserves: &'a Mutex<TcpReserves<'route>>,
    slot: usize,
}

impl<'a, 'route> TcpReserveAttempt<'a, 'route> {
    fn start(
        reserves: &'a Mutex<TcpReserves<'route>>,
        slot: usize,
        method: &'route str,
    ) -> Option<Self> {
        let mut active = reserves.lock().unwrap();
        if !active.allows(method) {
            return None;
        }
        active.pending[slot] = Some(method);
        Some(Self { reserves, slot })
    }
}

impl Drop for TcpReserveAttempt<'_, '_> {
    fn drop(&mut self) {
        self.reserves.lock().unwrap().pending[self.slot] = None;
    }
}

impl TcpDial {
    fn record(
        &self,
        state: &RuntimePlan,
        decision: &Decision<'_>,
        method: &str,
    ) -> Option<Recorded> {
        state
            .journal
            .as_ref()
            .and_then(crate::journal::Recorder::active)
            .map(|journal| {
                journal.start(
                    self.peer,
                    self.original,
                    &self.flow,
                    method,
                    decision.catalog,
                    state.policy(),
                )
            })
    }

    async fn connect<'a>(&self, state: &'a RuntimePlan) -> io::Result<ConnectedTcp<'a>> {
        let mut changes = state.policy_changes();
        let mut snapshot = state.committed();
        loop {
            let latest = {
                let decision = snapshot.plan.decide(&self.flow);
                let pending = self.connect_in(state, &snapshot, &decision);
                tokio::pin!(pending);
                loop {
                    let result = tokio::select! {
                        biased;
                        _ = changes.changed() => None,
                        result = &mut pending => Some(result),
                    };
                    // Irrelevant publications leave the pending handshake in place.
                    let latest = state.committed();
                    if !Arc::ptr_eq(&snapshot, &latest)
                        && latest.plan.decide(&self.flow) != decision
                    {
                        break latest;
                    }
                    if let Some(result) = result {
                        return result;
                    }
                }
            };
            snapshot = latest;
        }
    }

    async fn connect_in<'a>(
        &self,
        state: &'a RuntimePlan,
        snapshot: &Snapshot,
        decision: &Decision<'_>,
    ) -> io::Result<ConnectedTcp<'a>> {
        let target = &self.target;
        let flow = &self.flow;
        let deadline = self.deadline;
        let group = decision.probe_group.and_then(|id| snapshot.probes.get(id));
        if let Some(group) = group {
            group.observe(target);
        }
        let record = |method: &str| self.record(state, decision, method);
        let preferred = group.and_then(|g| g.preferred(&state.stability, target, |_| true));
        let Some(Route {
            method,
            resolver,
            zapret_mark,
        }) = selected_route(decision, group.map(Arc::as_ref), true, None, preferred)
        else {
            let error = io::Error::new(io::ErrorKind::PermissionDenied, "TCP destination rejected");
            if let Some(recorded) = record("reject") {
                recorded.failed(&error);
            }
            return Err(error);
        };
        let observer =
            probe::Client::observe(state, group, &method, target, &flow.domain, self.begin);
        let alternatives_count = match decision.action {
            Action::Chain {
                candidates,
                kill_switch,
                ..
            } => {
                candidates
                    .iter()
                    .filter(|candidate| *candidate != &method)
                    .count()
                    + usize::from(
                        !kill_switch
                            && decision.direct_method().is_some_and(|id| {
                                id != method && !candidates.iter().any(|c| c == id)
                            }),
                    )
            }
            _ => 0,
        };
        let can_fallback = alternatives_count != 0;
        let recorded = record(&method);
        let connect_wait = if can_fallback {
            socks::FAILOVER_CONNECT_WAIT
        } else {
            socks::LOCAL_CONNECT_WAIT
        };
        let dial = tokio::time::timeout_at(
            tcp_attempt_deadline(deadline, can_fallback),
            dial_method(
                state,
                &method,
                resolver.as_ref(),
                target,
                zapret_mark,
                connect_wait,
            ),
        );
        let connect_reserve = |(stream, route, started): (TcpStream, Route, Instant)| {
            if let Some(group) = group {
                group.request_active_check(state, &method);
            }
            let observer =
                probe::Client::observe(state, group, &route.method, target, &flow.domain, started);
            let recorded = record(&route.method);
            if let Some(recorded) = &recorded {
                recorded.connected();
            }
            (stream, observer, recorded, route)
        };
        let (outbound, promoted, retry_transport) = {
            let reserves = Mutex::new(TcpReserves::default());
            let replacement = wait_for_tcp_replacement(state, group, &method, |_| {
                preferred.is_none() || group.is_some_and(|g| !g.can_drain_on(&method))
            });
            let reserve =
                dial_tcp_reserve(state, group, flow, target, &method, decision, &reserves).fuse();
            tokio::pin!(reserve);
            let (outbound, mut promoted) = tokio::select! {
                biased;
                result = dial => (result.map_err(io::Error::from).and_then(|result| result), None),
                next = replacement, if can_fallback => (
                    Err(io::Error::new(io::ErrorKind::Interrupted, "Proxy changed during TCP setup")), Some(next)
                ),
                Some(result) = &mut reserve, if can_fallback => {
                    // A reserve completed while the primary was still stuck in CONNECT.
                    if let Some(group) = group {
                        group.record_path(&state.stability, target, &method, true, self.begin);
                    }
                    return Ok(connect_reserve(result));
                },
            };
            if let (Some(observer), Err(error)) = (&observer, &outbound) {
                observer.dial_failed(error);
            }
            if let Some(recorded) = &recorded {
                match &outbound {
                    Ok(_) => recorded.connected(),
                    Err(error) if promoted.is_none() => recorded.failed(error),
                    Err(_) => (),
                }
            }
            let retry_transport =
                can_fallback && outbound.as_ref().is_err_and(retryable_transport_error);
            if retry_transport
                && let (Some(group), Err(error)) = (group, &outbound)
                && !error
                    .get_ref()
                    .is_some_and(|source| source.is::<ResolveError>())
            {
                group.request_active_check(state, &method);
            }
            if (retry_transport || promoted.is_some())
                && !reserve.is_terminated()
                && reserves.lock().unwrap().retain(promoted)
            {
                // A verified promotion keeps only the matching handshake and leaves time
                // to retry it. A primary transport failure can use any pending reserve.
                let until = if promoted.is_some() || alternatives_count > 1 {
                    tcp_attempt_deadline(deadline, true)
                        .min(tokio::time::Instant::now() + TCP_RESERVE_ATTEMPT)
                } else {
                    deadline
                };
                loop {
                    let replacement = wait_for_tcp_replacement(
                        state,
                        group,
                        promoted.unwrap_or(&method),
                        |next| next != method,
                    );
                    let pending = std::future::poll_fn(|cx| {
                        let result = reserve.as_mut().poll(cx);
                        if result.is_pending()
                            && promoted.is_some()
                            && !reserves.lock().unwrap().contains(promoted)
                        {
                            return Poll::Ready(None);
                        }
                        result
                    });
                    let next = tokio::select! {
                        biased;
                        next = replacement => next,
                        result = tokio::time::timeout_at(until, pending) => {
                            if let Ok(Some(result)) = result {
                                return Ok(connect_reserve(result));
                            }
                            break;
                        }
                    };
                    // The newly confirmed path supersedes any other pending dial. If its
                    // handshake is already running, keep it under the original time limit.
                    promoted = Some(next);
                    if !reserves.lock().unwrap().retain(promoted) {
                        break;
                    }
                }
            }
            (outbound, promoted, retry_transport)
        };
        if promoted.is_some() || retry_transport {
            // The client has not sent any application data to the failed route.
            if let Action::Chain {
                candidates,
                kill_switch,
                ..
            } = decision.action
            {
                let order = group.and_then(|g| g.priorities(&state.stability, target));
                let mut paths = candidates
                    .iter()
                    .enumerate()
                    .filter(|(index, id)| {
                        **id != method && group.is_none_or(|g| g.tcp_reserve_available(*index))
                    })
                    .collect::<Vec<_>>();
                if let Some(order) = &order {
                    paths.sort_by_key(|(index, _)| order.rank(*index));
                }
                let mut alternatives = paths
                    .into_iter()
                    .filter_map(|(_, id)| decision.resolve_method(id))
                    .chain(
                        decision
                            .direct_method()
                            .filter(|id| !kill_switch && !candidates.iter().any(|c| c == id)),
                    )
                    .filter(|id| *id != method)
                    .collect::<VecDeque<_>>();
                let learned = order.as_ref().and_then(|_| alternatives.front().copied());
                let preferred = learned
                    .or_else(|| promoted.filter(|id| alternatives.contains(id)))
                    .or_else(|| {
                        group?
                            .confirmed_tcp_reserve(&method, |_| true)
                            .map(|(id, _)| id)
                    });
                if let Some(index) = alternatives.iter().position(|id| Some(*id) == preferred) {
                    let preferred = alternatives.remove(index).unwrap();
                    alternatives.push_front(preferred);
                }
                let mut deferred = HashSet::new();
                while let Some(candidate) = alternatives.pop_front() {
                    if tokio::time::Instant::now() >= deadline {
                        break;
                    }
                    let zapret_mark = decision.zapret_mark(candidate);
                    let observer = probe::Client::observe(
                        state,
                        group,
                        candidate,
                        target,
                        &flow.domain,
                        Instant::now(),
                    );
                    let more = !alternatives.is_empty();
                    let connect_wait = if more {
                        socks::FAILOVER_CONNECT_WAIT
                    } else {
                        socks::LOCAL_CONNECT_WAIT
                    };
                    let retry = tokio::time::timeout_at(
                        tcp_attempt_deadline(deadline, more),
                        dial_method(
                            state,
                            candidate,
                            decision.resolver,
                            target,
                            zapret_mark,
                            connect_wait,
                        ),
                    );
                    let replacement = wait_for_tcp_replacement(state, group, candidate, |next| {
                        order.is_none() && alternatives.contains(&next)
                    });
                    let retry = tokio::select! {
                        biased;
                        result = retry => result,
                        next = replacement, if more && !deferred.contains(candidate) => {
                            let index = alternatives.iter().position(|&id| id == next).unwrap();
                            let next = alternatives.remove(index).unwrap();
                            // Keep one final attempt if the freshly confirmed route also fails.
                            deferred.insert(candidate);
                            alternatives.push_back(candidate);
                            alternatives.push_front(next);
                            continue;
                        }
                    };
                    let retry = retry.map_err(io::Error::from).and_then(|result| result);
                    if let Ok(stream) = retry {
                        let recorded = record(candidate);
                        if let Some(recorded) = &recorded {
                            recorded.connected();
                        }
                        return Ok((
                            stream,
                            observer,
                            recorded,
                            Route {
                                method: candidate.to_owned(),
                                resolver: decision.resolver.cloned(),
                                zapret_mark,
                            },
                        ));
                    } else if let (Some(observer), Err(error)) = (&observer, &retry) {
                        observer.dial_failed(error);
                    }
                }
            }
        }
        Ok((
            outbound?,
            observer,
            recorded,
            Route {
                method,
                resolver,
                zapret_mark,
            },
        ))
    }
}

async fn wait_for_tcp_replacement<'a>(
    state: &RuntimePlan,
    group: Option<&'a Arc<probe::Targets>>,
    method: &str,
    allowed: impl Fn(&str) -> bool,
) -> &'a str {
    if let Some(group) = group {
        let next = group.wait_for_replacement(method, allowed).await;
        if state.with_current_probe(group, || ()).is_some() {
            return next;
        }
    }
    std::future::pending().await
}

async fn dial_tcp_reserve<'route>(
    state: &RuntimePlan,
    group: Option<&'route Arc<probe::Targets>>,
    flow: &Flow,
    target: &Target,
    primary: &str,
    decision: &Decision<'_>,
    reserves: &Mutex<TcpReserves<'route>>,
) -> Option<(TcpStream, Route, Instant)> {
    let group = group?;
    let direct = state.listeners.contains_key(primary)
        && only_direct_reserve(decision, primary)
        && decision.direct_method() == Some("direct");
    let reserve = |attempted: &HashSet<&str>| {
        if direct {
            return (!attempted.contains("direct")).then_some(("direct", DIRECT_RESERVE_WAIT));
        }
        let eligible =
            |id: &str| !attempted.contains(id) && decision.resolve_method(id) == Some(id);
        if let Some(next) = group.preferred(&state.stability, target, |id| {
            id != primary && id != "direct" && eligible(id)
        }) {
            return Some((next, socks::FAILOVER_CONNECT_WAIT));
        }
        group
            .confirmed_tcp_reserve(primary, eligible)
            .or_else(|| group.unmeasured_tcp_reserve(primary, eligible))
    };
    let mut attempted = HashSet::new();
    let since = tokio::time::Instant::now();
    let minimum = if direct {
        DIRECT_RESERVE_WAIT
    } else {
        socks::FAILOVER_CONNECT_WAIT
    };
    tokio::time::sleep_until(since + minimum).await;
    let (_, wait) = reserve(&attempted)?;
    if wait > minimum {
        tokio::time::sleep_until(since + wait).await;
    }

    let dial_candidate = async |method: &'route str, slot: usize, bounded: bool| {
        let snapshot = state.committed();
        let decision = snapshot.plan.decide(flow);
        let selected_group = decision
            .probe_group
            .and_then(|id| snapshot.probes.get(id))?;
        let allowed = if direct {
            only_direct_reserve(&decision, primary)
        } else {
            matches!(decision.action, Action::Chain { candidates, .. } if candidates.iter().any(|id| id == method))
        };
        if !Arc::ptr_eq(selected_group, group)
            || !allowed
            || decision.resolve_method(method) != Some(method)
        {
            return None;
        }
        let zapret_mark = decision.zapret_mark(method);
        let started = Instant::now();
        let _attempt = TcpReserveAttempt::start(reserves, slot, method)?;
        let dial = dial_method(
            state,
            method,
            decision.resolver,
            target,
            zapret_mark,
            socks::FAILOVER_CONNECT_WAIT,
        );
        let result = if bounded {
            // A silent SOCKS peer can leave the CONNECT reply pending indefinitely.
            tokio::time::timeout(TCP_RESERVE_ATTEMPT, dial)
                .await
                .ok()
                .and_then(Result::ok)
        } else {
            dial.await.ok()
        };
        let stream = result?;
        if !reserves.lock().unwrap().allows(method) {
            return None;
        }
        let latest = state.committed();
        if !Arc::ptr_eq(&snapshot, &latest) {
            let current = latest.plan.decide(flow);
            if current != decision
                || current
                    .probe_group
                    .and_then(|id| latest.probes.get(id))
                    .is_none_or(|current| !Arc::ptr_eq(current, group))
            {
                return None;
            }
        }
        Some((
            stream,
            Route {
                method: method.to_owned(),
                resolver: decision.resolver.cloned(),
                zapret_mark,
            },
            started,
        ))
    };
    let slot = state.tcp_reserve_slots.acquire().await.ok()?;
    let (method, _) = reserve(&attempted)?;
    attempted.insert(method);
    let first = async {
        let _slot = slot;
        dial_candidate(method, 0, false).await
    };
    tokio::pin!(first);
    if reserve(&attempted).is_none() {
        return first.await;
    }

    // Keep the first reserve pending while another can make progress. The original
    // dial also keeps running, and only the winning handshake receives client data.
    let first_pending = tokio::select! {
        biased;
        result = &mut first => {
            if result.is_some() { return result; }
            false
        }
        _ = tokio::time::sleep(TCP_RESERVE_ATTEMPT) => true,
    };
    let others = async {
        while reserve(&attempted).is_some() {
            let _slot = state.tcp_reserve_slots.acquire().await.ok()?;
            let (method, _) = reserve(&attempted)?;
            attempted.insert(method);
            let bounded = reserve(&attempted).is_some();
            if let Some(result) = dial_candidate(method, 1, bounded).await {
                return Some(result);
            }
        }
        None
    };
    if !first_pending {
        return others.await;
    }
    tokio::pin!(others);
    tokio::select! {
        biased;
        result = &mut first => match result {
            Some(result) => Some(result),
            None => others.await,
        },
        result = &mut others => match result {
            Some(result) => Some(result),
            None => first.await,
        },
    }
}

fn only_direct_reserve(decision: &Decision<'_>, primary: &str) -> bool {
    primary != "direct"
        && matches!(decision.action, Action::Chain { candidates, kill_switch: false, .. }
            if candidates.iter().any(|id| id == primary)
                && candidates.iter().all(|id| id == primary || id == "direct"))
}

fn tcp_attempt_deadline(deadline: tokio::time::Instant, reserve: bool) -> tokio::time::Instant {
    if !reserve {
        return deadline;
    }
    let now = tokio::time::Instant::now();
    now + deadline.saturating_duration_since(now) / 2
}

fn retryable_transport_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENODEV | libc::ENETDOWN | libc::EADDRNOTAVAIL)
    ) || matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
    )
}

#[derive(Debug)]
struct ResolveError(io::Error);

impl fmt::Display for ResolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl std::error::Error for ResolveError {}

async fn dial_method(
    state: &RuntimePlan,
    method: &str,
    resolver: Option<&serde_json::Value>,
    target: &Target,
    zapret_mark: Option<u32>,
    connect_wait: Duration,
) -> io::Result<TcpStream> {
    let listener = state.listeners.get(method).copied();
    match target {
        Target::Address(address) | Target::Pinned(address, _) => {
            dial_address(state, method, listener, *address, zapret_mark, connect_wait).await
        }
        Target::Domain(domain, port) => {
            let dns = state.dns();
            if let Some(listener) = listener
                && !dns.overrides(method, resolver)
            {
                return socks::connect(listener, target, connect_wait).await;
            }
            let mut last = io::Error::new(io::ErrorKind::NotFound, "No TCP destination addresses");
            let addresses = dns
                .lookup(state, method, resolver, domain)
                .await
                .map_err(|error| io::Error::new(error.kind(), ResolveError(error)))?;
            for address in addresses {
                match dial_address(
                    state,
                    method,
                    listener,
                    SocketAddr::from((address, *port)),
                    zapret_mark,
                    connect_wait,
                )
                .await
                {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last = error,
                }
            }
            Err(last)
        }
    }
}

async fn dial_address(
    state: &RuntimePlan,
    method: &str,
    listener: Option<u16>,
    address: SocketAddr,
    zapret_mark: Option<u32>,
    connect_wait: Duration,
) -> io::Result<TcpStream> {
    if let Some(listener) = listener {
        socks::connect(listener, &Target::Address(address), connect_wait).await
    } else {
        Egress::for_route(state.policy(), method, zapret_mark)?
            .tcp_async(address)
            .await
    }
}
