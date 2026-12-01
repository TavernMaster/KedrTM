use super::{
    Route, flow, restore_target, selected_route,
    snapshot::{RuntimePlan, UdpMatchCursor},
    socks::{self, Target},
};
use crate::capture::{self, UdpCapture};
use crate::journal::Recorded;
use crate::routing::{Action, Flow};
use crate::transport::egress::Egress;
use crate::transport::profiles::invalid;
use serde_json::Value;
use socket2::SockRef;
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::thread;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::runtime::{Builder, Handle};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{self, Instant};

const MAX_WIRE: usize = 65535;
const MAX_SESSIONS: usize = 256;
const MAX_ASSOCIATIONS: usize = 16;
const QUEUE_BYTES: usize = 4 << 20;
// A session must absorb a burst while its relay task is waiting to be scheduled.
const QUEUE_DEPTH: usize = 64;
const SEND_BATCH: usize = 8;
const SOCKS_RECEIVE_BUFFER: usize = 1 << 20;
const UPSTREAM_RECEIVE_BUFFER: usize = 512 << 10;
const IDLE: Duration = Duration::from_secs(300);
const UNANSWERED_IDLE: Duration = Duration::from_secs(15);
const RECLAIM_AFTER: Duration = Duration::from_secs(5);
const RECLAIM_WAIT: Duration = Duration::from_millis(10);
const MAX_PENDING_RECLAIMS: usize = capture::UDP_BATCH_SIZE;
const REPLY_GRACE: Duration = Duration::from_millis(250);
const MAX_EXTRA_RETIRING: usize = 64;
const ASSOCIATION_RECLAIM: Duration = Duration::from_millis(25);
const FAILOVER_ATTEMPT: Duration = Duration::from_millis(750);

pub(super) struct Limits {
    sessions: Arc<Semaphore>,
    pending_reclaims: Arc<Semaphore>,
    buffers: Arc<Semaphore>,
    socks: Arc<Semaphore>,
    extra_retiring: Arc<Semaphore>,
    queue_drops: AtomicU64,
    budget_drops: AtomicU64,
    session_drops: AtomicU64,
    session_evictions: AtomicU64,
    transport_errors: AtomicU64,
    oversized_upstream_drops: AtomicU64,
    oversized_downstream_drops: AtomicU64,
    upstream_send_queue_drops: AtomicU64,
    downstream_send_queue_drops: AtomicU64,
    pub(super) malformed_upstream_drops: AtomicU64,
    capture_kernel_drops: AtomicU64,
    socks_ingress_kernel_drops: AtomicU64,
    upstream_kernel_drops: AtomicU64,
}

impl Limits {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Semaphore::new(MAX_SESSIONS)),
            pending_reclaims: Arc::new(Semaphore::new(MAX_PENDING_RECLAIMS)),
            buffers: Arc::new(Semaphore::new(QUEUE_BYTES)),
            socks: Arc::new(Semaphore::new(MAX_ASSOCIATIONS)),
            extra_retiring: Arc::new(Semaphore::new(MAX_EXTRA_RETIRING)),
            queue_drops: AtomicU64::new(0),
            budget_drops: AtomicU64::new(0),
            session_drops: AtomicU64::new(0),
            session_evictions: AtomicU64::new(0),
            transport_errors: AtomicU64::new(0),
            oversized_upstream_drops: AtomicU64::new(0),
            oversized_downstream_drops: AtomicU64::new(0),
            upstream_send_queue_drops: AtomicU64::new(0),
            downstream_send_queue_drops: AtomicU64::new(0),
            malformed_upstream_drops: AtomicU64::new(0),
            capture_kernel_drops: AtomicU64::new(0),
            socks_ingress_kernel_drops: AtomicU64::new(0),
            upstream_kernel_drops: AtomicU64::new(0),
        }
    }

    pub fn stats(&self) -> Value {
        serde_json::json!({
            "active_sessions":MAX_SESSIONS - self.sessions.available_permits(),
            "queue_drops":self.queue_drops.load(Relaxed),
            "budget_drops":self.budget_drops.load(Relaxed),
            "session_drops":self.session_drops.load(Relaxed),
            "session_evictions":self.session_evictions.load(Relaxed),
            "transport_errors":self.transport_errors.load(Relaxed),
            "oversized_upstream_drops":self.oversized_upstream_drops.load(Relaxed),
            "oversized_downstream_drops":self.oversized_downstream_drops.load(Relaxed),
            "upstream_send_queue_drops":self.upstream_send_queue_drops.load(Relaxed),
            "downstream_send_queue_drops":self.downstream_send_queue_drops.load(Relaxed),
            "malformed_upstream_drops":self.malformed_upstream_drops.load(Relaxed),
            "capture_kernel_drops":self.capture_kernel_drops.load(Relaxed),
            "socks_ingress_kernel_drops":self.socks_ingress_kernel_drops.load(Relaxed),
            "upstream_kernel_drops":self.upstream_kernel_drops.load(Relaxed),
        })
    }
}

pub(super) struct Reactor {
    pub handle: Handle,
    stop: Option<oneshot::Sender<()>>,
    finished: oneshot::Receiver<io::Result<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Reactor {
    pub async fn start(capture: Option<UdpCapture>, state: Arc<RuntimePlan>) -> io::Result<Self> {
        let (ready, started) = oneshot::channel();
        let (stop, stopped) = oneshot::channel();
        let (report, finished) = oneshot::channel();
        let thread = thread::Builder::new()
            .name("kedrtm-udp".to_owned())
            .spawn(move || {
                let result = (|| {
                    let multiple_cpus =
                        thread::available_parallelism().is_ok_and(|count| count.get() > 1);
                    let mut builder = if multiple_cpus {
                        let mut builder = Builder::new_multi_thread();
                        builder.worker_threads(2).thread_name("kedrtm-udp-worker");
                        builder
                    } else {
                        Builder::new_current_thread()
                    };
                    let runtime = builder.enable_all().build()?;
                    let capture = {
                        let _entered = runtime.enter();
                        capture.map(UdpCapture::into_async).transpose()?
                    };
                    if ready.send(runtime.handle().clone()).is_err() {
                        return Ok(());
                    }
                    let result = runtime.block_on(async move {
                        tokio::select! {
                            _ = stopped => Ok(()),
                            result = async {
                                match capture {
                                    Some(capture) => serve_capture(capture, state).await,
                                    None => std::future::pending().await,
                                }
                            } => result,
                        }
                    });
                    runtime.shutdown_background();
                    result
                })();
                let _ = report.send(result);
            })?;
        let handle = match started.await {
            Ok(handle) => handle,
            Err(error) => {
                let _ = thread.join();
                return Err(finished
                    .await
                    .ok()
                    .and_then(Result::err)
                    .unwrap_or_else(|| io::Error::other(error)));
            }
        };
        Ok(Self {
            handle,
            stop: Some(stop),
            finished,
            thread: Some(thread),
        })
    }

    pub async fn finished(&mut self) -> io::Result<()> {
        (&mut self.finished).await.map_err(io::Error::other)?
    }
}

impl Drop for Reactor {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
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

impl Packet {
    fn queued(limits: &Limits, data: &[u8]) -> Option<Self> {
        let memory = match limits
            .buffers
            .clone()
            .try_acquire_many_owned(data.len().max(1) as u32)
        {
            Ok(memory) => memory,
            Err(_) => {
                limits.budget_drops.fetch_add(1, Relaxed);
                return None;
            }
        };
        Some(Self {
            data: data.to_vec(),
            _memory: memory,
        })
    }
}

enum Reply {
    Captured(SocketAddrV4),
    Socks(Arc<UdpSocket>),
    Vpn(mpsc::Sender<(SocketAddr, Packet)>),
}

pub(super) async fn serve_vpn(
    control: tokio::net::UnixStream,
    state: Arc<RuntimePlan>,
    reactor: Handle,
) -> io::Result<()> {
    let _permit = state
        .udp_limits
        .socks
        .clone()
        .try_acquire_owned()
        .map_err(io::Error::other)?;
    let control = control.into_std()?;
    let mut relay = reactor.spawn(async move {
        use super::vpn_egress;
        use tokio::io::AsyncWriteExt as _;
        let _permit = _permit;
        let mut control = tokio::net::UnixStream::from_std(control)?;
        control.write_u8(0).await?;
        let (mut reader, mut writer) = control.into_split();
        let (replies, mut outgoing) = mpsc::channel::<(SocketAddr, Packet)>(QUEUE_DEPTH);
        let source = SocketAddr::from(([127, 0, 0, 2], 0));
        let mut sessions = Sessions::default();
        let upload = async {
            loop {
                let read = vpn_egress::read_frame(&mut reader);
                tokio::pin!(read);
                let frame = loop {
                    tokio::select! {
                        result = &mut read => break result?,
                        _ = sessions.reap(), if !sessions.tasks.is_empty() => (),
                    }
                };
                let Ok((destination, data)) = vpn_egress::parse_target(&frame) else {
                    continue;
                };
                let key = Key {
                    source,
                    destination,
                };
                if data.len() <= 65535
                    && (sessions.sessions.contains_key(&key)
                        || vpn_egress::allowed_interface_target(
                            key.destination.ip().unwrap(),
                            state.policy()["network"]["wan"].as_str().unwrap(),
                        )?)
                {
                    sessions.deliver(&state, key, Reply::Vpn(replies.clone()), data);
                }
            }
        };
        let download = async {
            while let Some((peer, packet)) = outgoing.recv().await {
                vpn_egress::write_datagram(&mut writer, peer, &packet.data).await?;
            }
            Ok(())
        };
        let result = tokio::select! { result = upload => result, result = download => result };
        sessions.tasks.shutdown().await;
        result
    });
    // A cancelled core session also cancels its UDP relay on the separate reactor.
    struct AbortOnDrop(tokio::task::AbortHandle);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _abort = AbortOnDrop(relay.abort_handle());
    (&mut relay).await.map_err(io::Error::other)?
}

struct Session {
    revision: u64,
    sender: mpsc::Sender<Packet>,
    task: tokio::task::AbortHandle,
    last_upload: Instant,
    answered: Arc<AtomicBool>,
}

enum Admission {
    Ready(OwnedSemaphorePermit),
    Reclaim {
        _pending: OwnedSemaphorePermit,
        until: Instant,
    },
}

impl Admission {
    async fn admit(self, limits: &Limits) -> Option<OwnedSemaphorePermit> {
        match self {
            Self::Ready(permit) => Some(permit),
            Self::Reclaim { _pending, until } => {
                time::timeout_at(until, limits.sessions.clone().acquire_owned())
                    .await
                    .ok()?
                    .ok()
            }
        }
    }
}

#[derive(Default)]
struct Sessions {
    sessions: HashMap<Key, Session>,
    tasks: JoinSet<(Key, u64)>,
    revision: u64,
}

impl Sessions {
    fn deliver(&mut self, state: &Arc<RuntimePlan>, key: Key, reply: Reply, data: &[u8]) {
        let now = Instant::now();
        if let Some(existing) = self.sessions.get_mut(&key) {
            existing.last_upload = now;
            match existing.sender.try_reserve() {
                Ok(slot) => {
                    if let Some(packet) = Packet::queued(&state.udp_limits, data) {
                        slot.send(packet);
                    }
                    return;
                }
                Err(mpsc::error::TrySendError::Full(())) => {
                    state.udp_limits.queue_drops.fetch_add(1, Relaxed);
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(())) => (),
            }
        }
        let Some(admission) = self.reserve_session(&state.udp_limits, now) else {
            state.udp_limits.session_drops.fetch_add(1, Relaxed);
            return;
        };
        let Some(packet) = Packet::queued(&state.udp_limits, data) else {
            return;
        };
        let (sender, mut input) = mpsc::channel(QUEUE_DEPTH);
        sender.try_send(packet).expect("new UDP queue");
        self.revision = self.revision.wrapping_add(1);
        let revision = self.revision;
        let answered = Arc::new(AtomicBool::new(false));
        let observed = answered.clone();
        let task_key = key.clone();
        let state = state.clone();
        let task = self.tasks.spawn(async move {
            let Some(_permit) = admission.admit(&state.udp_limits).await else {
                input.close();
                let mut dropped = 0;
                while input.recv().await.is_some() {
                    dropped += 1;
                }
                state.udp_limits.session_drops.fetch_add(dropped, Relaxed);
                return (task_key, revision);
            };
            if transfer(&state, &task_key, reply, input, &observed)
                .await
                .is_err()
            {
                state.udp_limits.transport_errors.fetch_add(1, Relaxed);
            }
            (task_key, revision)
        });
        self.sessions.insert(
            key,
            Session {
                revision,
                sender,
                task,
                last_upload: now,
                answered,
            },
        );
    }

    fn reserve_session(&mut self, limits: &Limits, now: Instant) -> Option<Admission> {
        if self.sessions.len() >= MAX_SESSIONS {
            while let Some(result) = self.tasks.try_join_next() {
                self.remove_finished(result);
            }
        }
        if self.sessions.len() < MAX_SESSIONS
            && let Ok(permit) = limits.sessions.clone().try_acquire_owned()
        {
            return Some(Admission::Ready(permit));
        }
        let pending = limits.pending_reclaims.clone().try_acquire_owned().ok()?;
        let victim = self
            .sessions
            .iter()
            .filter(|(_, session)| {
                !session.answered.load(Relaxed)
                    && now.duration_since(session.last_upload) >= RECLAIM_AFTER
            })
            .min_by_key(|(_, session)| session.last_upload)
            .map(|(key, _)| key.clone())?;
        self.sessions.remove(&victim)?.task.abort();
        limits.session_evictions.fetch_add(1, Relaxed);
        Some(Admission::Reclaim {
            _pending: pending,
            until: now + RECLAIM_WAIT,
        })
    }

    async fn reap(&mut self) {
        if let Some(result) = self.tasks.join_next().await {
            self.remove_finished(result);
        }
    }

    fn remove_finished(&mut self, result: Result<(Key, u64), tokio::task::JoinError>) {
        if let Ok((key, revision)) = result
            && self
                .sessions
                .get(&key)
                .is_some_and(|session| session.revision == revision)
        {
            self.sessions.remove(&key);
        }
    }
}

async fn serve_capture(
    capture: capture::AsyncUdpCapture,
    state: Arc<RuntimePlan>,
) -> io::Result<()> {
    let mut batch = capture::DatagramBatch::new();
    let mut sessions = Sessions::default();
    let mut received = 0;
    loop {
        tokio::select! {
            result = capture.receive(&mut batch) => {
                match result {
                    Ok(count) => received += count,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
                count_kernel_drops(&state.udp_limits.capture_kernel_drops, batch.take_overflow());
                for (packet, data) in batch.packets() {
                    sessions.deliver(
                        &state,
                        Key {
                            source: packet.source.into(),
                            destination: Target::Address(packet.destination.into()),
                        },
                        Reply::Captured(packet.destination),
                        data,
                    );
                }
                if received >= capture::UDP_BATCH_SIZE {
                    received = 0;
                    // Let session tasks drain even when the capture socket remains ready.
                    tokio::task::yield_now().await;
                }
            }
            _ = sessions.reap(), if !sessions.tasks.is_empty() => (),
        }
    }
}

pub(super) async fn serve_socks(
    reactor: &Handle,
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
    let Ok(Ok(association)) = time::timeout(
        ASSOCIATION_RECLAIM,
        state.udp_limits.socks.clone().acquire_owned(),
    )
    .await
    else {
        socks::respond(&mut control, 1).await?;
        return Ok(());
    };
    let control = control.into_std()?;
    reactor
        .spawn(async move {
            let _association = association;
            relay_socks(TcpStream::from_std(control)?, peer_ip, state, requested).await
        })
        .await
        .map_err(io::Error::other)?
}

async fn relay_socks(
    mut control: TcpStream,
    peer_ip: std::net::IpAddr,
    state: Arc<RuntimePlan>,
    requested: SocketAddr,
) -> io::Result<()> {
    let address = SocketAddr::new(control.local_addr()?.ip(), 0);
    let socket = Arc::new(UdpSocket::bind(address).await?);
    capture::reserve_udp_receive_buffer(&SockRef::from(socket.as_ref()), SOCKS_RECEIVE_BUFFER)?;
    capture::track_udp_overflow(socket.as_ref())?;
    let listener = socket.local_addr()?;
    socks::relay(&mut control, listener).await?;
    let mut batch = capture::DatagramBatch::new();
    let mut cable = [0];
    let mut sessions = Sessions::default();
    let mut peer_port = requested.port();
    loop {
        tokio::select! {
            result = batch.receive_plain(&socket, listener) => {
                let count = match result {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    result => result?,
                };
                count_kernel_drops(&state.udp_limits.socks_ingress_kernel_drops, batch.take_overflow());
                for (packet, data) in batch.packets() {
                    let source = SocketAddr::V4(packet.source);
                    if source.ip().to_canonical() == peer_ip && (peer_port == 0 || source.port() == peer_port)
                        && let Ok((destination, data)) = socks::decode_udp(data).await
                    {
                        peer_port = source.port();
                        sessions.deliver(&state, Key { source, destination }, Reply::Socks(socket.clone()), data);
                    }
                }
                if count == capture::UDP_BATCH_SIZE {
                    tokio::task::yield_now().await;
                }
            }
            read = control.read(&mut cable) => {
                sessions.tasks.shutdown().await;
                return read.map(drop);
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
    answered: &AtomicBool,
) -> io::Result<()> {
    let mut changes = state.udp_changes();
    let target = time::timeout(
        super::HANDSHAKE,
        restore_target(state, key.destination.clone()),
    )
    .await??;
    let flow = flow(state, key.source, &target, "udp");
    let open = |requested: Route, failure: Option<(Route, io::Error)>, mut matching| {
        let (target, flow) = (&target, &flow);
        let preferred = requested.clone();
        let recovering = failure.is_some();
        let pending = Box::pin(async move {
            let mut route = preferred.clone();
            let (remote, recorded) = match failure {
                Some((failed, error)) => {
                    route = failed;
                    recover_session(state, key, target, flow, &mut route, &mut matching, error)
                        .await?
                }
                None => open_session(state, key, target, flow, &route, &mut matching).await?,
            };
            Ok::<_, io::Error>(Upstream {
                route,
                preferred,
                remote,
                recorded: recorded.map(Arc::new),
            })
        });
        (requested, recovering, pending)
    };
    let reuse = |session: &Upstream, next: &Route, allowed| {
        session.route == *next || session.preferred == *next && allowed
    };
    let mut matching = None;
    let (initial, mut probe_changes, _) = select_udp_route(state, &flow, None, &mut matching)?;
    let mut opening = Some(open(initial, None, matching));
    let mut active: Option<Upstream> = None;
    let mut send_during_open = false;
    let mut replies = ReplySender::new(reply, key, &state.udp_limits)?;
    let mut buffer = vec![0; MAX_WIRE];
    let mut retiring = RetiringRoutes::default();
    let mut outgoing = Vec::with_capacity(SEND_BATCH);
    let mut upload_wait = None;
    let mut upload_backoff = SendBackoff::default();
    let idle = time::sleep(UNANSWERED_IDLE);
    tokio::pin!(idle);
    loop {
        let reply_pending = replies.pending.is_some();
        let retire_at = if reply_pending {
            retiring.next_deadline()
        } else {
            None
        };
        tokio::select! {
            () = route_changed(&mut changes, &mut probe_changes) => {
                let previous = active.as_ref().map(|session| &session.route);
                let reference = previous.or_else(|| opening.as_ref().map(|(route, _, _)| route));
                let (next, probe, allowed) = select_udp_route(state, &flow, reference, &mut matching)?;
                probe_changes = probe;
                send_during_open = previous.is_some() && allowed;
                if let Some(session) = active.as_mut().filter(|session| reuse(session, &next, allowed)) {
                    session.preferred = next;
                    opening = None;
                } else if opening.as_ref().is_none_or(|(requested, _, _)| *requested != next) {
                    opening = Some(open(next, None, matching));
                }
            }
            result = async { opening.as_mut().unwrap().2.as_mut().await }, if opening.is_some() => {
                let (requested, recovering, _) = opening.take().unwrap();
                let previous = active.as_ref().map(|session| &session.route);
                // The opening and a policy notification can become ready in the same poll.
                let (next, probe, allowed) = select_udp_route(state, &flow, previous.or(Some(&requested)), &mut matching)?;
                probe_changes = probe;
                send_during_open = previous.is_some() && allowed;
                if next != requested {
                    if let Some(session) = active.as_mut().filter(|session| reuse(session, &next, allowed)) {
                        session.preferred = next;
                    } else {
                        opening = Some(open(next, None, matching));
                    }
                    continue;
                }
                let session = match result {
                    Ok(session) => session,
                    Err(_) if send_during_open => {
                        active.as_mut().unwrap().preferred = requested;
                        continue;
                    }
                    Err(error) if !recovering => {
                        opening = Some(open(requested.clone(), Some((requested, error)), matching));
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                if session.route != requested && !fallback_allowed(state, &flow, &session.route, matching) {
                    opening = Some(open(requested, None, matching));
                    continue;
                }
                upload_wait = None;
                upload_backoff = SendBackoff::default();
                if let Some(old) = active.replace(session) {
                    retiring.add(old, &state.udp_limits.extra_retiring);
                }
            }
            reply = retiring.receive(&state.udp_limits), if !reply_pending && !retiring.is_empty() => {
                if let Some((payload, recorded)) = reply
                    && replies.forward(payload, recorded)?
                {
                    answered.store(true, Relaxed);
                    idle.as_mut().reset(Instant::now() + IDLE);
                }
            }
            result = async { active.as_mut().unwrap().remote.receive(&mut buffer, &state.udp_limits).await }, if !reply_pending && active.is_some() => {
                match result {
                    Ok(payload) => {
                        let session = active.as_ref().unwrap();
                        if replies.forward(&buffer[payload], session.recorded.as_ref())? {
                            answered.store(true, Relaxed);
                            idle.as_mut().reset(Instant::now() + IDLE);
                        }
                    }
                    Err(error) => {
                        upload_wait = None;
                        let session = active.take().unwrap();
                        if let Some(recorded) = &session.recorded { recorded.failed(&error); }
                        if opening.is_none() {
                            opening = Some(open(session.preferred, Some((session.route, error)), matching));
                        }
                    }
                }
            }
            result = replies.flush(), if reply_pending => {
                if result? {
                    answered.store(true, Relaxed);
                    idle.as_mut().reset(Instant::now() + IDLE);
                }
            }
            _ = async { time::sleep_until(retire_at.unwrap()).await }, if retire_at.is_some() => {
                retiring.expire(Instant::now());
            }
            // Keep using the established socket during negotiation only if the current rule permits it.
            ready = async {
                match &upload_wait {
                    Some(UploadWait::Writable(socket)) => socket.writable().await.map(|()| true),
                    Some(UploadWait::RetryAt(deadline)) => {
                        time::sleep_until(*deadline).await;
                        Ok(true)
                    }
                    None => Ok(next_batch(&mut input, &mut outgoing).await),
                }
            }, if active.is_some() && (opening.is_none() || send_during_open) => {
                upload_wait = None;
                if matches!(ready, Ok(false)) { return Ok(()); }
                if changes.has_changed().unwrap_or(false)
                    || probe_changes.as_ref().is_some_and(|updates| updates.has_changed().unwrap_or(false))
                {
                    continue;
                }
                let session = active.as_ref().unwrap();
                let mut unsent = outgoing.as_slice();
                let result = ready.and_then(|_| session.remote.try_send(&mut unsent, session.recorded.as_deref()));
                let sent = outgoing.len() - unsent.len();
                if sent != 0 {
                    outgoing.drain(..sent);
                    upload_backoff = SendBackoff::default();
                    let timeout = if answered.load(Relaxed) { IDLE } else { UNANSWERED_IDLE };
                    idle.as_mut().reset(Instant::now() + timeout);
                }
                match result {
                    Ok(()) => (),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        // Only wait for writability inside select so replies and route changes can proceed.
                        upload_wait = Some(UploadWait::Writable(session.remote.sender().0.clone()));
                    }
                    Err(error) if send_buffer_full(&error) && !outgoing.is_empty() => {
                        if let Some(deadline) = upload_backoff.next() {
                            upload_wait = Some(UploadWait::RetryAt(deadline));
                        } else {
                            outgoing.remove(0);
                            upload_backoff = SendBackoff::default();
                            state.udp_limits.upstream_send_queue_drops.fetch_add(1, Relaxed);
                        }
                    }
                    Err(error) if error.raw_os_error() == Some(libc::EMSGSIZE) && !outgoing.is_empty() => {
                        // Any accepted prefix has been removed. The first unsent datagram exceeds the socket's limit.
                        outgoing.remove(0);
                        upload_backoff = SendBackoff::default();
                        state.udp_limits.oversized_upstream_drops.fetch_add(1, Relaxed);
                    }
                    Err(error) => {
                        let session = active.take().unwrap();
                        if let Some(recorded) = &session.recorded { recorded.failed(&error); }
                        if opening.is_none() {
                            opening = Some(open(session.preferred, Some((session.route, error)), matching));
                        }
                    }
                }
            }
            _ = &mut idle => return Ok(()),
        }
    }
}

enum UploadWait {
    Writable(Arc<UdpSocket>),
    RetryAt(Instant),
}

#[derive(Default)]
struct SendBackoff(usize);

impl SendBackoff {
    fn next(&mut self) -> Option<Instant> {
        // ENOBUFS can occur on a writable socket. Space retries without busy polling.
        let delay = [1, 2, 4].get(self.0).copied()?;
        self.0 += 1;
        Some(Instant::now() + Duration::from_millis(delay))
    }
}

fn send_buffer_full(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::ENOBUFS)
}

fn select_udp_route(
    state: &RuntimePlan,
    flow: &Flow,
    existing: Option<&Route>,
    matching: &mut Option<UdpMatchCursor>,
) -> io::Result<(Route, Option<watch::Receiver<()>>, bool)> {
    let published = state.published_routes();
    let decision = published.udp_decision(flow, matching);
    let probes = decision
        .probe_group
        .filter(|_| matches!(decision.action, Action::Chain { .. }))
        .and_then(|id| published.snapshot.probes.get(id))
        .map(Arc::as_ref);
    let updates = probes.map(super::probe::Targets::route_changes);
    let route = selected_route(
        &decision,
        probes,
        false,
        existing.map(|route| route.method.as_str()),
    )
    .ok_or_else(rejected)?;
    let allowed = existing.is_some_and(|route| fallback_permitted(&decision, route));
    Ok((route, updates, allowed))
}

async fn route_changed(policy: &mut watch::Receiver<()>, probe: &mut Option<watch::Receiver<()>>) {
    if let Some(probe) = probe {
        tokio::select! {
            _ = policy.changed() => (),
            Ok(()) = probe.changed() => (),
        }
    } else {
        let _ = policy.changed().await;
    }
}

async fn next_batch(input: &mut mpsc::Receiver<Packet>, outgoing: &mut Vec<Packet>) -> bool {
    if outgoing.is_empty() {
        let Some(message) = input.recv().await else {
            return false;
        };
        outgoing.push(message);
    }
    while outgoing.len() < SEND_BATCH {
        let Ok(message) = input.try_recv() else { break };
        outgoing.push(message);
    }
    true
}

struct Upstream {
    route: Route,
    preferred: Route,
    remote: Remote,
    recorded: Option<Arc<Recorded>>,
}

#[derive(Default)]
struct RetiringRoutes {
    latest: Option<Retiring>,
    earlier: Option<Retiring>,
}

impl RetiringRoutes {
    fn is_empty(&self) -> bool {
        self.latest.is_none() && self.earlier.is_none()
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.earlier
            .as_ref()
            .or(self.latest.as_ref())
            .map(|entry| entry.until)
    }

    fn expire(&mut self, now: Instant) {
        for entry in [&mut self.earlier, &mut self.latest] {
            if entry.as_ref().is_some_and(|entry| entry.until <= now) {
                *entry = None;
            }
        }
    }

    fn add(&mut self, session: Upstream, extra: &Arc<Semaphore>) {
        let now = Instant::now();
        if let Some(mut previous) = self.latest.take().filter(|entry| now < entry.until) {
            // Retain the prior deadline when another switch happens during its reply window.
            drop(self.earlier.take());
            if let Ok(permit) = extra.clone().try_acquire_owned() {
                previous._extra = Some(permit);
                self.earlier = Some(previous);
            }
        }
        self.latest = Some(Retiring::new(session, now + REPLY_GRACE));
    }

    async fn receive(&mut self, limits: &Limits) -> Option<(&[u8], Option<&Arc<Recorded>>)> {
        let (latest, received) = tokio::select! {
            result = async { self.latest.as_mut().unwrap().receive(limits).await }, if self.latest.is_some() => (true, result),
            result = async { self.earlier.as_mut().unwrap().receive(limits).await }, if self.earlier.is_some() => (false, result),
            else => return None,
        };
        let entry = if latest {
            &mut self.latest
        } else {
            &mut self.earlier
        };
        let Some(payload) = received else {
            *entry = None;
            return None;
        };
        let old = entry.as_ref().unwrap();
        Some((&old.buffer[payload], old.session.recorded.as_ref()))
    }
}

struct Retiring {
    session: Upstream,
    until: Instant,
    buffer: Vec<u8>,
    _extra: Option<OwnedSemaphorePermit>,
}

impl Retiring {
    fn new(session: Upstream, until: Instant) -> Self {
        Self {
            session,
            until,
            buffer: vec![0; MAX_WIRE],
            _extra: None,
        }
    }

    async fn receive(&mut self, limits: &Limits) -> Option<Range<usize>> {
        if Instant::now() >= self.until {
            return None;
        }
        let received = time::timeout_at(
            self.until,
            self.session.remote.receive(&mut self.buffer, limits),
        )
        .await
        .ok()?
        .ok()?;
        (Instant::now() < self.until).then_some(received)
    }
}

fn fallback_allowed(
    state: &RuntimePlan,
    flow: &Flow,
    route: &Route,
    mut matching: Option<UdpMatchCursor>,
) -> bool {
    let published = state.published_routes();
    let decision = published.udp_decision(flow, &mut matching);
    fallback_permitted(&decision, route)
}

fn fallback_permitted(decision: &crate::routing::Decision<'_>, route: &Route) -> bool {
    match decision.action {
        Action::Chain {
            candidates,
            kill_switch,
            ..
        } => {
            decision.resolver == route.resolver.as_ref()
                && (candidates.contains(&route.method)
                    || (!kill_switch && route.method == "direct"))
        }
        _ => false,
    }
}

struct ReplySender<'a> {
    link: ReplyLink,
    key: &'a Key,
    limits: &'a Limits,
    scratch: Vec<u8>,
    pending: Option<PendingReply>,
}

enum ReplyLink {
    Socket(Arc<UdpSocket>, bool),
    Vpn(mpsc::Sender<(SocketAddr, Packet)>),
}

struct PendingReply {
    packet: Packet,
    payload_len: usize,
    recorded: Option<Arc<Recorded>>,
    backoff: SendBackoff,
    retry_at: Option<Instant>,
}

impl<'a> ReplySender<'a> {
    fn new(reply: Reply, key: &'a Key, limits: &'a Limits) -> io::Result<Self> {
        let link = match reply {
            Reply::Captured(address) => {
                ReplyLink::Socket(Arc::new(capture::udp_reply_socket(address)?), true)
            }
            Reply::Socks(socket) => ReplyLink::Socket(socket, false),
            Reply::Vpn(sender) => ReplyLink::Vpn(sender),
        };
        Ok(Self {
            link,
            key,
            limits,
            scratch: Vec::new(),
            pending: None,
        })
    }

    fn forward(&mut self, payload: &[u8], recorded: Option<&Arc<Recorded>>) -> io::Result<bool> {
        let mut large_reply = Vec::new();
        let ReplyLink::Socket(socket, captured) = &self.link else {
            if let Some(packet) = Packet::queued(self.limits, payload) {
                self.pending = Some(PendingReply {
                    packet,
                    payload_len: payload.len(),
                    recorded: recorded.cloned(),
                    backoff: SendBackoff::default(),
                    retry_at: None,
                });
            }
            return Ok(false);
        };
        let wire = if *captured {
            payload
        } else {
            let reply = if payload.len() <= 2048 {
                &mut self.scratch
            } else {
                &mut large_reply
            };
            socks::udp_packet_into(&self.key.destination, payload, reply)?;
            reply.as_slice()
        };
        let result = socket.try_send_to(wire, self.key.source);
        let congested = result.as_ref().is_err_and(send_buffer_full);
        if result
            .as_ref()
            .is_err_and(|error| congested || error.kind() == io::ErrorKind::WouldBlock)
        {
            // Hold just one reply while the kernel buffers any subsequent datagrams.
            self.pending = Packet::queued(self.limits, wire).map(|packet| {
                let mut backoff = SendBackoff::default();
                let retry_at = if congested { backoff.next() } else { None };
                PendingReply {
                    packet,
                    payload_len: payload.len(),
                    recorded: recorded.cloned(),
                    backoff,
                    retry_at,
                }
            });
            return Ok(false);
        }
        self.complete(result, payload.len(), recorded.map(Arc::as_ref))
    }

    async fn flush(&mut self) -> io::Result<bool> {
        if let ReplyLink::Vpn(sender) = &self.link {
            let slot = sender.reserve().await.map_err(io::Error::other)?;
            let reply = self.pending.take().unwrap();
            let ip = self.key.destination.ip().unwrap();
            slot.send((
                SocketAddr::new(ip, self.key.destination.port()),
                reply.packet,
            ));
            return self.complete(
                Ok(reply.payload_len),
                reply.payload_len,
                reply.recorded.as_deref(),
            );
        }
        let ReplyLink::Socket(socket, _) = &self.link else {
            unreachable!()
        };
        let reply = self.pending.as_mut().unwrap();
        if let Some(deadline) = reply.retry_at {
            time::sleep_until(deadline).await;
        }
        let result = socket.send_to(&reply.packet.data, self.key.source).await;
        if result.as_ref().is_err_and(send_buffer_full)
            && let Some(deadline) = reply.backoff.next()
        {
            reply.retry_at = Some(deadline);
            return Ok(false);
        }
        let reply = self.pending.take().unwrap();
        self.complete(result, reply.payload_len, reply.recorded.as_deref())
    }

    fn complete(
        &self,
        sent: io::Result<usize>,
        payload_len: usize,
        recorded: Option<&Recorded>,
    ) -> io::Result<bool> {
        match sent {
            Ok(_) => {
                if let Some(recorded) = recorded {
                    recorded.download(payload_len);
                }
                Ok(true)
            }
            Err(error) if error.raw_os_error() == Some(libc::EMSGSIZE) => {
                self.limits.oversized_downstream_drops.fetch_add(1, Relaxed);
                Ok(false)
            }
            Err(error) if send_buffer_full(&error) => {
                self.limits
                    .downstream_send_queue_drops
                    .fetch_add(1, Relaxed);
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }
}

enum Remote {
    Raw {
        socket: Arc<UdpSocket>,
        drops: capture::RxOverflow,
    },
    Gateway {
        association: socks::Association,
        header: Vec<u8>,
    },
}

impl Remote {
    fn raw(socket: UdpSocket) -> io::Result<Self> {
        capture::reserve_udp_receive_buffer(&SockRef::from(&socket), UPSTREAM_RECEIVE_BUFFER)?;
        capture::track_udp_overflow(&socket)?;
        Ok(Self::Raw {
            socket: Arc::new(socket),
            drops: capture::RxOverflow::default(),
        })
    }

    async fn gateway(port: u16, target: &Target) -> io::Result<Self> {
        let mut association = socks::Association::open(port).await?;
        association.track_overflow(UPSTREAM_RECEIVE_BUFFER)?;
        Ok(Self::Gateway {
            association,
            header: socks::udp_packet(target, &[])?,
        })
    }

    fn sender(&self) -> (&Arc<UdpSocket>, &[u8]) {
        match self {
            Self::Raw { socket, .. } => (socket, &[][..]),
            Self::Gateway {
                association,
                header,
            } => (association.datagrams(), header.as_slice()),
        }
    }

    fn try_send(&self, packets: &mut &[Packet], recorded: Option<&Recorded>) -> io::Result<()> {
        let (socket, header) = self.sender();
        while !packets.is_empty() {
            let sent = if header.is_empty() && packets.len() == 1 {
                socket.try_send(&packets[0].data)?;
                1
            } else {
                socket.try_io(tokio::io::Interest::WRITABLE, || {
                    send_packet_batch(socket, header, packets)
                })?
            };
            if let Some(recorded) = recorded {
                recorded.upload(packets[..sent].iter().map(|packet| packet.data.len()).sum());
            }
            *packets = &packets[sent..];
        }
        Ok(())
    }

    async fn receive(&mut self, data: &mut [u8], limits: &Limits) -> io::Result<Range<usize>> {
        let (result, drops) = match self {
            Self::Raw { socket, drops } => {
                let result = drops.receive(socket, data).await.map(|size| 0..size);
                (result, drops.take())
            }
            Self::Gateway { association, .. } => {
                let result = association
                    .receive(data, &limits.malformed_upstream_drops)
                    .await;
                (result, association.take_overflow())
            }
        };
        count_kernel_drops(&limits.upstream_kernel_drops, drops);
        result
    }
}

fn count_kernel_drops(counter: &AtomicU64, drops: u64) {
    if drops != 0 {
        counter.fetch_add(drops, Relaxed);
    }
}

fn send_packet_batch(socket: &UdpSocket, header: &[u8], packets: &[Packet]) -> io::Result<usize> {
    let mut messages: [libc::mmsghdr; SEND_BATCH] = unsafe { std::mem::zeroed() };
    let mut vectors: [[libc::iovec; 2]; SEND_BATCH] = unsafe { std::mem::zeroed() };
    for (index, packet) in packets.iter().enumerate() {
        vectors[index] = [header, packet.data.as_slice()].map(|data| libc::iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        });
        messages[index].msg_hdr.msg_iov = vectors[index].as_mut_ptr();
        messages[index].msg_hdr.msg_iovlen = vectors[index].len() as _;
    }
    // The kernel reads from the iovecs synchronously and never writes into the
    // borrowed payload or header. The socket is connected and nonblocking.
    let sent = unsafe {
        libc::sendmmsg(
            socket.as_raw_fd(),
            messages.as_mut_ptr(),
            packets.len() as libc::c_uint,
            libc::MSG_DONTWAIT,
        )
    };
    match sent {
        ..0 => Err(io::Error::last_os_error()),
        0 => Err(io::ErrorKind::WriteZero.into()),
        count => Ok(count as usize),
    }
}

fn rejected() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "UDP destination rejected")
}

async fn recover_session(
    state: &RuntimePlan,
    key: &Key,
    target: &Target,
    flow: &Flow,
    failed: &mut Route,
    matching: &mut Option<UdpMatchCursor>,
    error: io::Error,
) -> io::Result<(Remote, Option<Recorded>)> {
    if !matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
    ) {
        return Err(error);
    }
    let (candidates, kill_switch, resolver) = {
        let published = state.published_routes();
        let decision = published.udp_decision(flow, matching);
        let Action::Chain {
            candidates,
            kill_switch,
            ..
        } = decision.action
        else {
            return Err(error);
        };
        (candidates.clone(), *kill_switch, decision.resolver.cloned())
    };
    let deadline = Instant::now() + super::HANDSHAKE;
    for method in candidates
        .iter()
        .map(String::as_str)
        .chain((!kill_switch).then_some("direct"))
    {
        if method == failed.method {
            continue;
        }
        let next = Route {
            method: method.to_owned(),
            resolver: resolver.clone(),
            zapret_mark: None,
        };
        let until = deadline.min(Instant::now() + FAILOVER_ATTEMPT);
        if let Ok(Ok(session)) = time::timeout_at(
            until,
            open_session(state, key, target, flow, &next, matching),
        )
        .await
        {
            *failed = next;
            return Ok(session);
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    Err(error)
}

async fn open_session(
    state: &RuntimePlan,
    key: &Key,
    target: &Target,
    flow: &Flow,
    route: &Route,
    matching: &mut Option<UdpMatchCursor>,
) -> io::Result<(Remote, Option<Recorded>)> {
    let recorded = state
        .journal
        .as_ref()
        .and_then(crate::journal::Recorder::active)
        .map(|journal| {
            let published = state.published_routes();
            let decision = published.udp_decision(flow, matching);
            journal.start(
                key.source,
                key.destination.ip(),
                flow,
                &route.method,
                decision.catalog,
                state.policy(),
            )
        });
    let result = time::timeout(
        super::HANDSHAKE,
        open_remote(
            state,
            &route.method,
            route.resolver.as_ref(),
            target.clone(),
        ),
    )
    .await
    .map_err(io::Error::from)
    .and_then(|result| result);
    if let Some(recorded) = &recorded {
        match &result {
            Ok(_) => recorded.connected(),
            Err(error) => recorded.failed(error),
        }
    }
    Ok((result?, recorded))
}

async fn open_remote(
    state: &RuntimePlan,
    method: &str,
    resolver: Option<&Value>,
    target: Target,
) -> io::Result<Remote> {
    let listener = state.listeners.get(method).copied();
    if let Some(listener) = listener
        && (target.ip().is_some() || !state.dns.overrides(method, resolver))
    {
        return Remote::gateway(listener, &target).await;
    }
    let address = match &target {
        Target::Address(address) | Target::Pinned(address, _) => *address,
        Target::Domain(domain, port) => {
            let resolved = state.dns.lookup(state, method, resolver, domain).await?;
            let ip = resolved
                .first()
                .ok_or_else(|| invalid("No UDP destination addresses"))?;
            SocketAddr::from((*ip, *port))
        }
    };
    if let Some(listener) = listener {
        Remote::gateway(listener, &Target::Address(address)).await
    } else {
        Remote::raw(Egress::from_policy(state.policy(), method)?.udp_async(address)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rapid_switches_keep_both_reply_windows_and_release_the_extra_slot() -> io::Result<()> {
        async fn upstream() -> io::Result<(Upstream, UdpSocket, SocketAddr)> {
            let peer = UdpSocket::bind("127.0.0.1:0").await?;
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            let address = socket.local_addr()?;
            socket.connect(peer.local_addr()?).await?;
            let route = Route {
                method: "direct".to_owned(),
                resolver: None,
                zapret_mark: None,
            };
            Ok((
                Upstream {
                    route: route.clone(),
                    preferred: route,
                    remote: Remote::raw(socket)?,
                    recorded: None,
                },
                peer,
                address,
            ))
        }

        let first = upstream().await?;
        let second = upstream().await?;
        let extra = Arc::new(Semaphore::new(1));
        let limits = Limits::new();
        let mut routes = RetiringRoutes::default();
        routes.add(first.0, &extra);
        let until = Instant::now() + Duration::from_secs(5);
        routes.latest.as_mut().unwrap().until = until;
        routes.add(second.0, &extra);
        routes.latest.as_mut().unwrap().until = until;
        assert_eq!(routes.earlier.as_ref().unwrap().until, until);
        assert_eq!(extra.available_permits(), 0);

        first.1.send_to(b"first", first.2).await?;
        second.1.send_to(b"second", second.2).await?;
        let mut replies = Vec::new();
        for _ in 0..2 {
            replies.push(routes.receive(&limits).await.unwrap().0.to_vec());
        }
        replies.sort();
        assert_eq!(replies, [b"first".to_vec(), b"second".to_vec()]);

        routes.earlier.as_mut().unwrap().until = Instant::now();
        first.1.send_to(b"expired", first.2).await?;
        assert!(routes.receive(&limits).await.is_none());
        assert_eq!(extra.available_permits(), 1);
        assert!(routes.latest.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_batch_keeps_only_datagrams_the_kernel_has_not_accepted() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(peer.local_addr().unwrap()).await.unwrap();
        let limits = Limits::new();
        let packets = [
            Packet::queued(&limits, b"sent").unwrap(),
            Packet::queued(&limits, &vec![0; MAX_WIRE]).unwrap(),
            Packet::queued(&limits, b"queued").unwrap(),
        ];
        let mut unsent = packets.as_slice();
        let remote = Remote::raw(socket).unwrap();
        remote.sender().0.writable().await.unwrap();
        let error = remote.try_send(&mut unsent, None).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EMSGSIZE));
        assert_eq!(unsent.len(), 2);
        assert_eq!(unsent[1].data, b"queued");
        let mut received = [0; 8];
        let size = time::timeout(Duration::from_secs(1), peer.recv(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received[..size], b"sent");
    }

    #[tokio::test]
    async fn oversized_datagrams_preserve_the_queue_and_association() -> io::Result<()> {
        const DOMAIN: &str = "udp-size.fixture.test";
        const IPV4_UDP_LIMIT: usize = 65_507;
        let control = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let relay = UdpSocket::bind("127.0.0.1:0").await?;
        let root = tempfile::tempdir()?;
        let policy = root.path().join("policy.json");
        let rules = root.path().join("rules.json");
        let listeners = root.path().join("listeners.json");
        std::fs::write(
            &rules,
            serde_json::to_vec(&serde_json::json!({
                "version":3,"rules":[{"domain":[DOMAIN]}]
            }))?,
        )?;
        std::fs::write(
            &listeners,
            serde_json::to_vec(&serde_json::json!({
                "listeners":{"proxy":control.local_addr()?.port()}
            }))?,
        )?;
        std::fs::write(
            &policy,
            serde_json::to_vec(&serde_json::json!({
                "version":1,"network":{"wan":"lo","lan_ipv4":["192.0.2.0/24"]},
                "methods":[{"id":"proxy","kind":"socks","managed":true,"credential_ref":format!("c_{}", "1".repeat(32))}],
                "catalogs":[{"id":"game","path":rules,"format":"source"}],
                "assignments":[{"catalog":"game","network":"udp","method":"proxy"}]
            }))?,
        )?;
        let config = serde_json::from_value(serde_json::json!({
            "generation":"1".repeat(32),"policy":policy,"slots":{"game":rules},
            "control":"127.0.0.1:0","listeners":listeners
        }))?;
        let state = RuntimePlan::start(config)?;
        let (send, input) = mpsc::channel(QUEUE_DEPTH);
        let oversized = vec![0; IPV4_UDP_LIMIT];
        for data in [b"before".as_slice(), &oversized, b"after"] {
            let packet = Packet::queued(&state.udp_limits, data).unwrap();
            assert!(send.try_send(packet).is_ok());
        }
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        let reply = Reply::Socks(Arc::new(UdpSocket::bind("127.0.0.1:0").await?));
        let key = Key {
            source: client.local_addr()?,
            destination: Target::Domain(DOMAIN.to_owned(), 9443),
        };
        let answered = AtomicBool::new(false);
        time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                result = transfer(&state, &key, reply, input, &answered) => {
                    result?;
                    Err(io::Error::other("UDP flow closed before the test reply"))
                }
                result = async {
                    let (mut stream, _) = control.accept().await?;
                    assert!(matches!(socks::accept(&mut stream).await?, socks::Incoming::Associate(_)));
                    socks::relay(&mut stream, relay.local_addr()?).await?;
                    let mut buffer = [0; 64];
                    let (size, peer) = relay.recv_from(&mut buffer).await?;
                    assert_eq!(socks::decode_udp(&buffer[..size]).await?.1, b"before");
                    let (size, same_peer) = relay.recv_from(&mut buffer).await?;
                    assert_eq!(same_peer, peer);
                    assert_eq!(socks::decode_udp(&buffer[..size]).await?.1, b"after");
                    let address = Target::Address("192.0.2.90:9443".parse().unwrap());
                    let header_size = socks::udp_packet(&address, b"")?.len();
                    let too_large = socks::udp_packet(&address, &oversized[..IPV4_UDP_LIMIT - header_size])?;
                    relay.send_to(&too_large, peer).await?;
                    while state.udp_limits.oversized_downstream_drops.load(Relaxed) == 0 {
                        tokio::task::yield_now().await;
                    }
                    // The larger domain header cannot carry this reply to the client.
                    assert!(!answered.load(Relaxed));
                    let valid_reply = socks::udp_packet(&address, b"after")?;
                    relay.send_to(&valid_reply, peer).await?;
                    let size = client.recv(&mut buffer).await?;
                    let (target, payload) = socks::decode_udp(&buffer[..size]).await?;
                    assert!(target == key.destination);
                    assert_eq!(payload, b"after");
                    Ok::<(), io::Error>(())
                } => result
            }
        }).await??;
        assert_eq!(state.udp_limits.oversized_upstream_drops.load(Relaxed), 1);
        assert_eq!(state.udp_limits.oversized_downstream_drops.load(Relaxed), 1);
        assert_eq!(state.udp_limits.buffers.available_permits(), QUEUE_BYTES);
        Ok(())
    }

    #[tokio::test]
    async fn a_stale_unanswered_flow_makes_room_without_evicting_answered_or_recent_flows() {
        let limits = Limits::new();
        let _other_sessions = limits
            .sessions
            .clone()
            .try_acquire_many_owned((MAX_SESSIONS - 3) as u32)
            .unwrap();
        let mut sessions = Sessions::default();
        let now = Instant::now();
        let make_key = |port| Key {
            source: SocketAddr::from(([127, 0, 0, 1], port)),
            destination: Target::Address(SocketAddr::from(([192, 0, 2, 1], 19000))),
        };
        let stale = make_key(41000);
        let answered = make_key(41001);
        let active = make_key(41002);
        for (key, age, has_reply) in [
            (stale.clone(), RECLAIM_AFTER, false),
            (answered.clone(), 2 * RECLAIM_AFTER, true),
            (active.clone(), Duration::ZERO, false),
        ] {
            let permit = limits.sessions.clone().try_acquire_owned().unwrap();
            let (sender, _receiver) = mpsc::channel(1);
            let task = sessions.tasks.spawn(async move {
                let _permit = permit;
                std::future::pending::<(Key, u64)>().await
            });
            sessions.sessions.insert(
                key,
                Session {
                    revision: 0,
                    sender,
                    task,
                    last_upload: now - age,
                    answered: Arc::new(AtomicBool::new(has_reply)),
                },
            );
        }
        let admission = sessions.reserve_session(&limits, now).unwrap();
        assert!(matches!(admission, Admission::Reclaim { .. }));
        assert_eq!(
            limits.pending_reclaims.available_permits(),
            MAX_PENDING_RECLAIMS - 1
        );
        assert!(!sessions.sessions.contains_key(&stale));
        assert!(sessions.sessions.contains_key(&answered));
        assert!(sessions.sessions.contains_key(&active));
        let _new_session = admission.admit(&limits).await.unwrap();
        assert_eq!(limits.sessions.available_permits(), 0);
        assert_eq!(
            limits.pending_reclaims.available_permits(),
            MAX_PENDING_RECLAIMS
        );
        assert_eq!(limits.session_evictions.load(Relaxed), 1);
        assert!(sessions.reserve_session(&limits, now).is_none());
    }

    #[tokio::test]
    async fn an_occupied_reclaimed_slot_does_not_pause_established_udp() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let policy = root.path().join("policy.json");
        std::fs::write(
            &policy,
            br#"{"version":1,"network":{"wan":"lo","lan_ipv4":["192.0.2.0/24"]},"methods":[],"catalogs":[],"assignments":[]}"#,
        )?;
        let config = serde_json::from_value(serde_json::json!({
            "generation":"1".repeat(32),"policy":policy,"slots":{},
            "control":"127.0.0.1:0","socks":"127.0.0.1:0"
        }))?;
        let state = Arc::new(RuntimePlan::start(config)?);
        // Model a worker whose socket is still closing after its task was cancelled.
        let _occupied = state
            .udp_limits
            .sessions
            .clone()
            .try_acquire_many_owned(MAX_SESSIONS as u32)
            .unwrap();
        let mut sessions = Sessions::default();
        let now = Instant::now();
        let key = |port| Key {
            source: "127.0.0.1:41000".parse().unwrap(),
            destination: Target::Address(SocketAddr::from(([192, 0, 2, 1], port))),
        };
        let stale = key(51000);
        let live = key(51001);
        let new = key(51002);
        let mut register = |key, last_upload, answered| {
            let (sender, receiver) = mpsc::channel(QUEUE_DEPTH);
            let task = sessions.tasks.spawn(std::future::pending::<(Key, u64)>());
            sessions.sessions.insert(
                key,
                Session {
                    revision: 0,
                    sender,
                    task,
                    last_upload,
                    answered: Arc::new(AtomicBool::new(answered)),
                },
            );
            receiver
        };
        let _stale_input = register(stale.clone(), now - RECLAIM_AFTER, false);
        let mut live_input = register(live.clone(), now, true);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);

        sessions.deliver(
            &state,
            new.clone(),
            Reply::Socks(socket.clone()),
            b"pending",
        );
        sessions.deliver(
            &state,
            new.clone(),
            Reply::Socks(socket.clone()),
            b"also pending",
        );
        sessions.deliver(&state, live, Reply::Socks(socket), b"established");
        assert_eq!(live_input.try_recv().unwrap().data, b"established");
        assert_eq!(state.udp_limits.sessions.available_permits(), 0);
        assert!(!sessions.sessions.contains_key(&stale));
        assert!(sessions.sessions.contains_key(&new));

        time::timeout(Duration::from_secs(1), async {
            while sessions.sessions.contains_key(&new) {
                sessions.reap().await;
            }
        })
        .await?;
        assert_eq!(state.udp_limits.session_drops.load(Relaxed), 2);
        assert_eq!(
            state.udp_limits.pending_reclaims.available_permits(),
            MAX_PENDING_RECLAIMS
        );
        Ok(())
    }
}
