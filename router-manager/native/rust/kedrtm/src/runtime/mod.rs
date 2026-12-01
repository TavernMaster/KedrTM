mod control;
mod dns;
pub(crate) use dns::{client_config, dns_addresses, independent_ipv4};
mod probe;
mod snapshot;
mod socks;
mod udp;
mod vpn_egress;

use crate::capture::{BYPASS_MARK, TcpCapture, UdpCapture};
use crate::journal::{Recorded, TcpCounter};
use crate::process;
use crate::routing::{Action, Decision, Flow};
use crate::transport::egress::Egress;
use crate::transport::profiles::invalid;
use serde_json::json;
use snapshot::{Config, RuntimePlan};
use socket2::SockRef;
use socks::Target;
use std::net::{SocketAddr, SocketAddrV4};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{fmt, io};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::JoinSet;

const MAX_STREAMS: usize = 2048;
const MAX_CONTROL: usize = 16;
const HANDSHAKE: Duration = Duration::from_secs(8);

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
    if !state.current().probes.is_empty() {
        services.spawn(probe::run(state.clone()));
        services.spawn(probe::run_clients(state.clone()));
    }
    let mut streams = JoinSet::new();
    let mut requests = JoinSet::new();
    let mut interval = tokio::time::interval(Duration::from_millis(80));
    while !process::stopping() {
        tokio::select! {
            result = accept(transparent.as_ref()), if streams.len() < MAX_STREAMS => {
                let (stream,peer) = result?;
                let destination = stream.local_addr()?;
                if Some(destination) == transparent.as_ref().and_then(|listener| listener.local_addr().ok()) { continue; }
                let state = state.clone();
                streams.spawn(async move {
                    let _ = transparent_stream(stream,peer,destination,&state).await;
                });
            }
            result = accept(socks.as_ref()), if streams.len() < MAX_STREAMS => {
                let (stream,peer) = result?;
                let state = state.clone();
                let udp = udp.handle.clone();
                streams.spawn(async move {
                    let _ = socks_stream(stream,peer,state,udp).await;
                });
            }
            result = vpn_egress::accept(vpn.as_ref()), if streams.len() < MAX_STREAMS => {
                let stream = result?;
                let state = state.clone();
                let reactor = udp.handle.clone();
                streams.spawn(async move { let _ = vpn_egress::serve(stream, state, reactor).await; });
            }
            incoming = control.accept(), if requests.len() < MAX_CONTROL => {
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
    let target = match tokio::time::timeout(HANDSHAKE, socks::accept(&mut stream)).await?? {
        socks::Incoming::Connect(target) => target,
        socks::Incoming::Associate(target) => {
            return udp::serve_socks(&udp, stream, peer, state, target).await;
        }
    };
    let changes = state.policy_changes();
    let outbound = dial(&state, peer, target).await;
    if let Ok((outbound, observer, recorded, flow, route)) = outbound {
        socks::respond(&mut stream, 0).await?;
        transfer_tcp(
            &mut stream,
            outbound,
            observer,
            recorded,
            &state,
            changes,
            &flow,
            &route,
        )
        .await?;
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
    let target = Target::Address(destination);
    let changes = state.policy_changes();
    let (outbound, observer, recorded, flow, route) = dial(state, peer, target).await?;
    transfer_tcp(
        &mut stream,
        outbound,
        observer,
        recorded,
        state,
        changes,
        &flow,
        &route,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "TCP relays hold the route used at connection setup"
)]
async fn transfer_tcp(
    inbound: &mut (impl AsyncRead + AsyncWrite + Unpin),
    mut outbound: TcpStream,
    observer: Option<probe::Client<'_>>,
    recorded: Option<Recorded>,
    state: &RuntimePlan,
    mut changes: watch::Receiver<()>,
    flow: &Flow,
    route: &Route,
) -> io::Result<()> {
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
    tokio::pin!(transfer);
    let result = loop {
        tokio::select! {
            biased;
            Ok(()) = changes.changed() => {
                if route_after(state, flow, Some(&route.method)).as_ref() != Some(route) {
                    break Err(io::Error::new(io::ErrorKind::ConnectionAborted, "KedrTM route changed"));
                }
            }
            result = &mut transfer => break result,
        }
    };
    if let (Some(recorded), Err(error)) = (&recorded, &result) {
        recorded.failed(error);
    }
    result
}

async fn restore_target(state: &RuntimePlan, target: Target) -> io::Result<Target> {
    if let Target::Address(address) = &target
        && let Some(domain) = state.dns.fake_domain(address.ip()).await?
    {
        return Ok(Target::Domain(domain, target.port()));
    }
    Ok(target)
}

fn flow(state: &RuntimePlan, peer: SocketAddr, target: &Target, network: &str) -> Flow {
    let known_domain = target.ip().and_then(|address| state.dns.domain(address));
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
    )
}

fn selected_route(
    decision: &Decision<'_>,
    probes: Option<&probe::Targets>,
    tcp: bool,
    existing: Option<&str>,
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
                                || !kill_switch && method == "direct") =>
                    {
                        Some(method)
                    }
                    Some(method) => probes.retained_method(method),
                    None => probes.next_method(),
                }
            } else {
                candidates
                    .first()
                    .map(String::as_str)
                    .or_else(|| (!kill_switch).then_some("direct"))
            }?
        }
    };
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
) -> io::Result<(
    TcpStream,
    Option<probe::Client<'_>>,
    Option<Recorded>,
    Flow,
    Route,
)> {
    let begin = Instant::now();
    let deadline = tokio::time::Instant::from_std(begin + HANDSHAKE);
    let original = target.ip();
    let target = tokio::time::timeout_at(deadline, restore_target(state, target)).await??;
    let flow = flow(state, peer, &target, "tcp");
    let (method, resolver, observer, catalog, zapret_mark) = {
        let snapshot = state.committed();
        let decision = snapshot.plan.decide(&flow);
        let probes = decision
            .probe_group
            .and_then(|group| snapshot.probes.get(group));
        if let Some(targets) = probes {
            targets.observe(&target);
        }
        let mut observer = None;
        let method = match decision.action {
            Action::Direct => Some("direct".to_owned()),
            Action::Reject | Action::Dns => None,
            Action::Proxy { method } => Some(method.clone()),
            Action::Chain {
                candidates,
                kill_switch,
                ..
            } => {
                if let Some(probes) = probes {
                    if probes.balance {
                        probes.next_method().map(str::to_owned)
                    } else {
                        let (method, observed) =
                            probe::Client::select(state, probes, &target, &flow.domain, begin);
                        observer = observed;
                        method
                    }
                } else {
                    candidates
                        .first()
                        .map(String::as_str)
                        .or_else(|| (!kill_switch).then_some("direct"))
                        .map(str::to_owned)
                }
            }
        };
        let zapret_mark = method.as_deref().and_then(|id| decision.zapret_mark(id));
        (
            method,
            decision.resolver.cloned(),
            observer,
            decision.catalog.map(str::to_owned),
            zapret_mark,
        )
    };
    let record = |method: &str| {
        state
            .journal
            .as_ref()
            .and_then(crate::journal::Recorder::active)
            .map(|journal| {
                journal.start(
                    peer,
                    original,
                    &flow,
                    method,
                    catalog.as_deref(),
                    state.policy(),
                )
            })
    };
    let Some(method) = method else {
        let error = io::Error::new(io::ErrorKind::PermissionDenied, "TCP destination rejected");
        if let Some(recorded) = record("reject") {
            recorded.failed(&error);
        }
        return Err(error);
    };
    let recorded = record(&method);
    let dial = tokio::time::timeout_at(
        deadline,
        dial_method(state, &method, resolver.as_ref(), &target, zapret_mark),
    )
    .await;
    let outbound = dial.map_err(io::Error::from).and_then(|result| result);
    if let (Some(observer), Err(error)) = (&observer, &outbound) {
        observer.dial_failed(error);
    }
    if let Some(recorded) = &recorded {
        match &outbound {
            Ok(_) => recorded.connected(),
            Err(error) => recorded.failed(error),
        }
    }
    if state.listeners.contains_key(&method)
        && outbound.as_ref().is_err_and(|error| {
            matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::UnexpectedEof
            )
        })
    {
        // The local listener is gone or closed the handshake. No client bytes
        // have been sent on the failed connection, so another allowed path is safe.
        let snapshot = state.committed();
        let decision = snapshot.plan.decide(&flow);
        if let Action::Chain {
            candidates,
            kill_switch,
            ..
        } = decision.action
        {
            for candidate in candidates
                .iter()
                .map(String::as_str)
                .chain((!*kill_switch).then_some("direct"))
            {
                if candidate == method {
                    continue;
                }
                let zapret_mark = decision.zapret_mark(candidate);
                let retry = tokio::time::timeout_at(
                    deadline,
                    dial_method(state, candidate, decision.resolver, &target, zapret_mark),
                )
                .await;
                if let Ok(Ok(stream)) = retry {
                    let recorded = record(candidate);
                    if let Some(recorded) = &recorded {
                        recorded.connected();
                    }
                    return Ok((
                        stream,
                        None,
                        recorded,
                        flow,
                        Route {
                            method: candidate.to_owned(),
                            resolver: decision.resolver.cloned(),
                            zapret_mark,
                        },
                    ));
                }
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
            }
        }
    }
    Ok((
        outbound?,
        observer,
        recorded,
        flow,
        Route {
            method,
            resolver,
            zapret_mark,
        },
    ))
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
) -> io::Result<TcpStream> {
    let listener = state.listeners.get(method).copied();
    match target {
        Target::Address(address) | Target::Pinned(address, _) => {
            dial_address(state, method, listener, *address, zapret_mark).await
        }
        Target::Domain(domain, port) => {
            if let Some(listener) = listener
                && !state.dns.overrides(method, resolver)
            {
                return socks::connect(listener, target).await;
            }
            let mut last = io::Error::new(io::ErrorKind::NotFound, "No TCP destination addresses");
            let addresses = state
                .dns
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
) -> io::Result<TcpStream> {
    if let Some(listener) = listener {
        socks::connect(listener, &Target::Address(address)).await
    } else {
        Egress::for_route(state.policy(), method, zapret_mark)?
            .tcp_async(address)
            .await
    }
}
