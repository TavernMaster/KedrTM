use super::{
    flow, restore_target,
    snapshot::RuntimePlan,
    socks::{self, Target},
};
use crate::capture::{self, UdpCapture};
use crate::egress::Egress;
use crate::journal::Recorded;
use crate::profiles::invalid;
use crate::routing::Action;
use serde_json::Value;
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::{self, Instant};

const MAX_WIRE: usize = 65535;
const MAX_SESSIONS: usize = 256;
const MAX_ASSOCIATIONS: usize = 16;
const QUEUE_BYTES: usize = 4 << 20;
const QUEUE_DEPTH: usize = 8;
const IDLE: Duration = Duration::from_secs(300);

pub(super) struct Limits {
    sessions: Arc<Semaphore>,
    buffers: Arc<Semaphore>,
    socks: Semaphore,
}

impl Limits {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Semaphore::new(MAX_SESSIONS)),
            buffers: Arc::new(Semaphore::new(QUEUE_BYTES)),
            socks: Semaphore::new(MAX_ASSOCIATIONS),
        }
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct Key {
    source: SocketAddr,
    destination: Target,
}

struct Packet {
    data: Vec<u8>,
    _memory: OwnedSemaphorePermit,
}

enum Reply {
    Captured(SocketAddrV4),
    Socks(Arc<UdpSocket>),
}

struct Session {
    revision: u64,
    sender: mpsc::Sender<Packet>,
}

#[derive(Default)]
struct Sessions {
    sessions: HashMap<Key, Session>,
    tasks: JoinSet<(Key, u64)>,
    revision: u64,
}

impl Sessions {
    fn deliver(&mut self, state: &Arc<RuntimePlan>, key: Key, reply: Reply, data: &[u8]) {
        let Ok(memory) = state
            .udp_limits
            .buffers
            .clone()
            .try_acquire_many_owned(data.len().max(1) as u32)
        else {
            return;
        };
        let packet = Packet {
            data: data.to_vec(),
            _memory: memory,
        };
        if let Some(existing) = self.sessions.get(&key)
            && !existing.sender.is_closed()
        {
            let _ = existing.sender.try_send(packet);
            return;
        }
        if self.tasks.len() >= MAX_SESSIONS {
            return;
        }
        let Ok(permit) = state.udp_limits.sessions.clone().try_acquire_owned() else {
            return;
        };
        let (sender, input) = mpsc::channel(QUEUE_DEPTH);
        sender.try_send(packet).expect("new UDP queue");
        self.revision = self.revision.wrapping_add(1);
        let revision = self.revision;
        self.sessions
            .insert(key.clone(), Session { sender, revision });
        let state = state.clone();
        self.tasks.spawn(async move {
            let _permit = permit;
            let _ = transfer(&state, &key, reply, input).await;
            (key, revision)
        });
    }

    async fn reap(&mut self) {
        if let Some(Ok((key, revision))) = self.tasks.join_next().await
            && self
                .sessions
                .get(&key)
                .is_some_and(|session| session.revision == revision)
        {
            self.sessions.remove(&key);
        }
    }
}

pub(super) async fn serve_capture(capture: UdpCapture, state: Arc<RuntimePlan>) -> io::Result<()> {
    let capture = capture.into_async()?;
    let mut buffer = vec![0; MAX_WIRE];
    let mut sessions = Sessions::default();
    loop {
        tokio::select! {
            result = capture.receive(&mut buffer) => {
                match result {
                        Ok(packet) => sessions.deliver(
                            &state,
                            Key {
                                source: packet.source.into(),
                                destination: Target::Address(packet.destination.into()),
                            },
                            Reply::Captured(packet.destination),
                            &buffer[..packet.size],
                        ),
                        Err(error) if error.kind() == io::ErrorKind::InvalidData => (),
                        Err(error) => return Err(error),
                }
            }
            _ = sessions.reap(), if !sessions.tasks.is_empty() => (),
        }
    }
}

pub(super) async fn serve_socks(
    mut control: TcpStream,
    peer: SocketAddr,
    state: Arc<RuntimePlan>,
    requested: Target,
) -> io::Result<()> {
    let Target::Address(requested) = requested else {
        socks::respond(&mut control, 8).await?;
        return Ok(());
    };
    let peer_ip = peer.ip().to_canonical();
    if !peer_ip.is_loopback()
        || !requested.ip().is_unspecified() && requested.ip().to_canonical() != peer_ip
    {
        socks::respond(&mut control, 2).await?;
        return Ok(());
    }
    let Ok(_association) = state.udp_limits.socks.try_acquire() else {
        socks::respond(&mut control, 1).await?;
        return Ok(());
    };
    let address = SocketAddr::new(control.local_addr()?.ip(), 0);
    let socket = Arc::new(UdpSocket::bind(address).await?);
    socks::relay(&mut control, socket.local_addr()?).await?;
    let mut buffer = vec![0; MAX_WIRE];
    let mut cable = [0];
    let mut sessions = Sessions::default();
    let mut peer_port = requested.port();
    loop {
        tokio::select! {
            result = socket.recv_from(&mut buffer) => {
                let (size, source) = result?;
                if source.ip().to_canonical() != peer_ip || peer_port != 0 && source.port() != peer_port {
                    continue;
                }
                if let Ok((destination, data)) = socks::decode_udp(&buffer[..size]).await {
                    peer_port = source.port();
                    sessions.deliver(&state, Key { source, destination }, Reply::Socks(socket.clone()), data);
                }
            }
            read = control.read(&mut cable) => {
                read?;
                return Ok(());
            }
            _ = sessions.reap(), if !sessions.tasks.is_empty() => (),
        }
    }
}

async fn transfer(
    state: &RuntimePlan,
    key: &Key,
    reply: Reply,
    mut input: mpsc::Receiver<Packet>,
) -> io::Result<()> {
    let (target, mut remote, recorded) = open_session(state, key).await?;
    let (socket, captured) = match reply {
        Reply::Captured(address) => (Arc::new(capture::udp_reply_socket(address)?), true),
        Reply::Socks(socket) => (socket, false),
    };
    let mut buffer = vec![0; MAX_WIRE];
    let idle = time::sleep(IDLE);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            message = input.recv() => {
                let Some(message) = message else { return Ok(()); };
                remote.send(&target, &message.data).await?;
                if let Some(recorded) = &recorded {
                    recorded.upload(message.data.len());
                }
            }
            result = remote.receive(&mut buffer) => {
                let size = result?;
                if captured {
                    socket.send_to(&buffer[..size], key.source).await?;
                } else {
                    let packet = socks::udp_packet(&key.destination,&buffer[..size])?;
                    socket.send_to(&packet,key.source).await?;
                }
                if let Some(recorded) = &recorded {
                    recorded.download(size);
                }
            }
            _ = &mut idle => return Ok(()),
        }
        idle.as_mut().reset(Instant::now() + IDLE);
    }
}

enum Remote {
    Raw(UdpSocket),
    Gateway(socks::Association),
}

impl Remote {
    async fn send(&self, target: &Target, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Raw(socket) => socket.send(data).await.map(drop),
            Self::Gateway(association) => association.send(target, data).await,
        }
    }

    async fn receive(&mut self, data: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Raw(socket) => socket.recv(data).await,
            Self::Gateway(association) => association.receive(data).await,
        }
    }
}

async fn open_session(
    state: &RuntimePlan,
    key: &Key,
) -> io::Result<(Target, Remote, Option<Recorded>)> {
    let until = Instant::now() + super::HANDSHAKE;
    let target = time::timeout_at(until, restore_target(state, key.destination.clone())).await??;
    let flow = flow(state, key.source, &target, "udp");
    let (method, resolver, catalog) = {
        let snapshot = state.current();
        let decision = snapshot.plan.decide(&flow);
        let method = match decision.action {
            Action::Direct => Some("direct"),
            Action::Reject | Action::Dns => None,
            Action::Proxy { method } => Some(method.as_str()),
            Action::Chain {
                candidates,
                kill_switch,
                ..
            } => {
                if let Some(probes) = decision.probe_group.and_then(|id| snapshot.probes.get(id)) {
                    probes.current_method()
                } else {
                    candidates
                        .first()
                        .map(String::as_str)
                        .or_else(|| (!kill_switch).then_some("direct"))
                }
            }
        };
        (
            method.map(str::to_owned),
            decision.resolver.cloned(),
            decision.catalog.map(str::to_owned),
        )
    };
    let recorded = state.journal.as_ref().map(|journal| {
        journal.start(
            key.source,
            key.destination.ip(),
            &flow,
            method.as_deref().unwrap_or("reject"),
            catalog.as_deref(),
            state.policy(),
        )
    });
    let result = if let Some(method) = method {
        time::timeout_at(
            until,
            open_remote(state, &method, resolver.as_ref(), target),
        )
        .await
        .map_err(io::Error::from)
        .and_then(|result| result)
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "UDP destination rejected",
        ))
    };
    if let Some(recorded) = &recorded {
        match &result {
            Ok(_) => recorded.connected(),
            Err(error) => recorded.failed(error),
        }
    }
    let (target, remote) = result?;
    Ok((target, remote, recorded))
}

async fn open_remote(
    state: &RuntimePlan,
    method: &str,
    resolver: Option<&Value>,
    target: Target,
) -> io::Result<(Target, Remote)> {
    let listener = state.listeners.get(method).copied();
    if let Some(listener) = listener
        && (target.ip().is_some() || !state.dns.overrides(method, resolver))
    {
        return Ok((
            target,
            Remote::Gateway(socks::Association::open(listener).await?),
        ));
    }
    let address = match &target {
        Target::Address(address) => *address,
        Target::Domain(domain, port) => {
            let resolved = state.dns.lookup(state, method, resolver, domain).await?;
            let ip = resolved
                .first()
                .ok_or_else(|| invalid("No UDP destination addresses"))?;
            SocketAddr::from((*ip, *port))
        }
    };
    let remote = if let Some(listener) = listener {
        Remote::Gateway(socks::Association::open(listener).await?)
    } else {
        Remote::Raw(Egress::from_policy(state.policy(), method)?.udp_async(address)?)
    };
    Ok((Target::Address(address), remote))
}
