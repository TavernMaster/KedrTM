use super::{
    Route, flow,
    probe::Traffic,
    retryable_transport_error, route_target, selected_route,
    snapshot::{RuntimePlan, UdpMatchCursor},
    socks::{self, Target},
};
use crate::capture::{self, UdpCapture};
use crate::journal::Recorded;
use crate::routing::{Action, Flow};
use crate::transport::egress::Egress;
use crate::transport::profiles::invalid;
use futures_util::{StreamExt, stream};
use serde_json::Value;
use socket2::SockRef;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::runtime::{Builder, Handle};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{self, Instant};

mod discord;
mod quic;

const MAX_WIRE: usize = 65535;
const BASE_SESSIONS: usize = 256;
const MAX_SESSIONS: usize = 1024;
const MAX_ASSOCIATIONS: usize = 16;
const MAX_VPN_ASSOCIATIONS: usize = 128;
const QUEUE_BYTES: usize = 4 << 20;
// A session must absorb a burst while its relay task is waiting to be scheduled.
const QUEUE_DEPTH: usize = 512;
const VPN_REPLY_QUEUE_DEPTH: usize = 64;
const SEND_BATCH: usize = 8;
const SOCKS_RECEIVE_BUFFER: usize = 1 << 20;
const UPSTREAM_RECEIVE_BUFFER: usize = 2 << 20;
const IDLE: Duration = Duration::from_secs(300);
const UNANSWERED_IDLE: Duration = Duration::from_secs(15);
const RECLAIM_AFTER: Duration = Duration::from_secs(5);
const RECLAIM_WAIT: Duration = Duration::from_millis(10);
const MAX_PENDING_RECLAIMS: usize = capture::UDP_BATCH_SIZE;
const REPLY_GRACE: Duration = Duration::from_millis(250);
const MAX_EXTRA_RETIRING: usize = 64;
const ASSOCIATION_RECLAIM: Duration = Duration::from_millis(250);
const ASSOCIATION_RETRY_START: Duration = Duration::from_millis(100);
const ASSOCIATION_RETRY_MAX: Duration = Duration::from_secs(1);
const FAILOVER_ATTEMPT: Duration = Duration::from_millis(750);
const REPLY_CHECK_WAIT: Duration = Duration::from_millis(400);
const UDP_PROBE_WAIT: Duration = Duration::from_millis(400);
const UDP_RESERVE_PROBES: usize = 2;
const UDP_RECOVERY_INTERVAL: Duration = Duration::from_secs(4);

pub(super) struct Limits {
    session_capacity: usize,
    sessions: Arc<Semaphore>,
    traffic_fds: Arc<Semaphore>,
    pending_reclaims: Arc<Semaphore>,
    buffers: Arc<Semaphore>,
    socks: Arc<Semaphore>,
    vpn: Arc<Semaphore>,
    extra_retiring: Arc<Semaphore>,
    udp_checks: Semaphore,
    udp_recovery_check: Arc<Semaphore>,
    queue_drops: AtomicU64,
    budget_drops: AtomicU64,
    session_drops: AtomicU64,
    session_evictions: AtomicU64,
    transport_errors: AtomicU64,
    local_association_retries: AtomicU64,
    oversized_upstream_drops: AtomicU64,
    oversized_downstream_drops: AtomicU64,
    upstream_send_queue_drops: AtomicU64,
    downstream_send_queue_drops: AtomicU64,
    pub(super) malformed_upstream_drops: AtomicU64,
    capture: OnceLock<capture::AsyncUdpCapture>,
    capture_kernel_drops: AtomicU64,
    socks_ingress_kernel_drops: AtomicU64,
    upstream_kernel_drops: AtomicU64,
}

impl Limits {
    pub fn new() -> Self {
        // On Linux _SC_OPEN_MAX reflects the process's current soft limit.
        let open_files =
            usize::try_from(unsafe { libc::sysconf(libc::_SC_OPEN_MAX) }).unwrap_or_default();
        let session_capacity = session_capacity(
            crate::process::total_memory_kib().unwrap_or_default(),
            open_files,
        );
        // Listeners, control requests and runtime internals need headroom even
        // when all available traffic capacity has been requested.
        let traffic_fds = if open_files == 0 {
            Semaphore::MAX_PERMITS
        } else {
            open_files
                .saturating_sub(24)
                .clamp(5, Semaphore::MAX_PERMITS)
        };
        Self {
            session_capacity,
            sessions: Arc::new(Semaphore::new(session_capacity)),
            traffic_fds: Arc::new(Semaphore::new(traffic_fds)),
            pending_reclaims: Arc::new(Semaphore::new(MAX_PENDING_RECLAIMS)),
            buffers: Arc::new(Semaphore::new(QUEUE_BYTES)),
            socks: Arc::new(Semaphore::new(MAX_ASSOCIATIONS)),
            // A VPN association reads one length-prefixed frame. It does not
            // allocate the SOCKS receive batch. Leave room for its first flow.
            vpn: Arc::new(Semaphore::new(
                (traffic_fds / 5)
                    .clamp(1, MAX_VPN_ASSOCIATIONS)
                    .min(session_capacity),
            )),
            extra_retiring: Arc::new(Semaphore::new(MAX_EXTRA_RETIRING)),
            udp_checks: Semaphore::new(2),
            udp_recovery_check: Arc::new(Semaphore::new(1)),
            queue_drops: AtomicU64::new(0),
            budget_drops: AtomicU64::new(0),
            session_drops: AtomicU64::new(0),
            session_evictions: AtomicU64::new(0),
            transport_errors: AtomicU64::new(0),
            local_association_retries: AtomicU64::new(0),
            oversized_upstream_drops: AtomicU64::new(0),
            oversized_downstream_drops: AtomicU64::new(0),
            upstream_send_queue_drops: AtomicU64::new(0),
            downstream_send_queue_drops: AtomicU64::new(0),
            malformed_upstream_drops: AtomicU64::new(0),
            capture: OnceLock::new(),
            capture_kernel_drops: AtomicU64::new(0),
            socks_ingress_kernel_drops: AtomicU64::new(0),
            upstream_kernel_drops: AtomicU64::new(0),
        }
    }

    pub fn stats(&self) -> Value {
        let reported = self.capture_kernel_drops.load(Relaxed);
        let capture_drops = self
            .capture
            .get()
            .map_or(reported, |c| c.kernel_drops(reported));
        serde_json::json!({
            "session_capacity":self.session_capacity,
            "active_sessions":self.session_capacity - self.sessions.available_permits(),
            "queue_drops":self.queue_drops.load(Relaxed),
            "budget_drops":self.budget_drops.load(Relaxed),
            "session_drops":self.session_drops.load(Relaxed),
            "session_evictions":self.session_evictions.load(Relaxed),
            "transport_errors":self.transport_errors.load(Relaxed),
            "local_association_retries":self.local_association_retries.load(Relaxed),
            "oversized_upstream_drops":self.oversized_upstream_drops.load(Relaxed),
            "oversized_downstream_drops":self.oversized_downstream_drops.load(Relaxed),
            "upstream_send_queue_drops":self.upstream_send_queue_drops.load(Relaxed),
            "downstream_send_queue_drops":self.downstream_send_queue_drops.load(Relaxed),
            "malformed_upstream_drops":self.malformed_upstream_drops.load(Relaxed),
            "capture_kernel_drops":capture_drops,
            "socks_ingress_kernel_drops":self.socks_ingress_kernel_drops.load(Relaxed),
            "upstream_kernel_drops":self.upstream_kernel_drops.load(Relaxed),
        })
    }

    pub(super) async fn reserve_descriptors(&self, count: u32) -> OwnedSemaphorePermit {
        self.traffic_fds
            .clone()
            .acquire_many_owned(count)
            .await
            .expect("traffic descriptor budget is never closed")
    }
}

async fn reserve_association(pool: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    time::timeout(ASSOCIATION_RECLAIM, pool.clone().acquire_owned())
        .await
        .ok()?
        .ok()
}

fn session_capacity(memory_kib: usize, open_files: usize) -> usize {
    // Each active relay has packet buffers and may hold both current and
    // retiring sockets. Leave descriptor capacity for TCP and control traffic.
    let target = (memory_kib / 2048)
        .min(open_files / 8)
        .clamp(BASE_SESSIONS, MAX_SESSIONS);
    if open_files == 0 {
        return target;
    }
    // A captured flow through SOCKS holds a transparent reply socket, a UDP
    // socket and a TCP control connection. Keep 40 descriptors for listeners,
    // management and TCP relays, including streams still closing.
    target.min((open_files.saturating_sub(40) / 3).max(1))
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
                    let cpus = thread::available_parallelism().map_or(1, |count| count.get());
                    let mut builder = if cpus > 1 {
                        let mut builder = Builder::new_multi_thread();
                        builder
                            .worker_threads(cpus.saturating_sub(2).clamp(2, 4))
                            .thread_name("kedrtm-udp-worker");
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
    Vpn(
        mpsc::Sender<(SocketAddr, Packet)>,
        Option<Arc<crate::policy::SystemProxy>>,
    ),
}

pub(super) async fn serve_vpn(
    control: tokio::net::UnixStream,
    proxy: Option<crate::policy::SystemProxy>,
    state: Arc<RuntimePlan>,
    reactor: Handle,
) -> io::Result<()> {
    let association = reserve_association(&state.udp_limits.vpn)
        .await
        .ok_or_else(|| io::Error::other("No UDP association slots"))?;
    let proxy = proxy.map(Arc::new);
    let control = control.into_std()?;
    let mut relay = reactor.spawn(async move {
        use super::vpn_egress;
        use tokio::io::AsyncWriteExt as _;
        let mut control = tokio::net::UnixStream::from_std(control)?;
        control.write_u8(0).await?;
        let (mut reader, mut writer) = control.into_split();
        let (replies, mut outgoing) = mpsc::channel::<(SocketAddr, Packet)>(VPN_REPLY_QUEUE_DEPTH);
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
                    sessions.deliver(
                        &state,
                        key,
                        Reply::Vpn(replies.clone(), proxy.clone()),
                        data,
                    );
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
        sessions.close_association(association).await;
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
    async fn admit(self, limits: &Limits) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let session = match self {
            Self::Ready(permit) => Some(permit),
            Self::Reclaim { _pending, until } => {
                time::timeout_at(until, limits.sessions.clone().acquire_owned())
                    .await
                    .ok()?
                    .ok()
            }
        }?;
        let descriptors = time::timeout(UNANSWERED_IDLE, limits.reserve_descriptors(3))
            .await
            .ok()?;
        Some((session, descriptors))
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
        // Reserving a session can evict an unanswered flow. Do it only once
        // the first packet of its replacement is ready to queue.
        let Some(packet) = Packet::queued(&state.udp_limits, data) else {
            return;
        };
        let Some(admission) = self.reserve_session(&state.udp_limits, now) else {
            state.udp_limits.session_drops.fetch_add(1, Relaxed);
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
        if self.sessions.len() >= limits.session_capacity {
            while let Some(result) = self.tasks.try_join_next() {
                self.remove_finished(result);
            }
        }
        if self.sessions.len() < limits.session_capacity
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

    async fn close_association(&mut self, association: OwnedSemaphorePermit) {
        self.tasks.abort_all();
        // Make room for a replacement flow before admitting the next client.
        // Reaping the remaining flows can take longer than the association admission timeout.
        self.tasks.join_next().await;
        drop(association);
        while self.tasks.join_next().await.is_some() {}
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
    let capture = state.udp_limits.capture.get_or_init(|| capture);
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
                if received >= capture::UDP_CAPTURE_BATCH_SIZE {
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
    let Some(association) = reserve_association(&state.udp_limits.socks).await else {
        socks::respond(&mut control, 1).await?;
        return Ok(());
    };
    let control = control.into_std()?;
    reactor
        .spawn(async move {
            relay_socks(
                TcpStream::from_std(control)?,
                peer_ip,
                state,
                requested,
                association,
            )
            .await
        })
        .await
        .map_err(io::Error::other)?
}

async fn relay_socks(
    mut control: TcpStream,
    peer_ip: std::net::IpAddr,
    state: Arc<RuntimePlan>,
    requested: SocketAddr,
    association: OwnedSemaphorePermit,
) -> io::Result<()> {
    let address = SocketAddr::new(control.local_addr()?.ip(), 0);
    let socket = Arc::new(UdpSocket::bind(address).await?);
    capture::reserve_udp_receive_buffer(&SockRef::from(socket.as_ref()), SOCKS_RECEIVE_BUFFER)?;
    capture::track_udp_overflow(socket.as_ref())?;
    let listener = socket.local_addr()?;
    socks::relay(&mut control, listener).await?;
    let mut batch = capture::DatagramBatch::<{ capture::UDP_BATCH_SIZE }>::new();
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
                sessions.close_association(association).await;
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
        route_target(state, key.source, key.destination.clone(), "udp"),
    )
    .await??;
    let mut flow = flow(state, key.source, &target, "udp");
    if let Reply::Vpn(_, proxy) = &reply {
        flow.vpn_proxy = proxy.as_deref().cloned();
    }
    struct Opening<F> {
        requested: Route,
        started: Instant,
        recovering: bool,
        failover_at: Option<Instant>,
        pending: F,
    }
    let open = |requested: Route,
                failure: Option<(Route, io::Error, Instant)>,
                using_active: bool,
                mut matching| {
        let (target, flow) = (&target, &flow);
        let preferred = requested.clone();
        let started = failure
            .as_ref()
            .map_or_else(Instant::now, |(_, _, started)| *started);
        let deadline = started + super::HANDSHAKE;
        let recovering = failure.is_some();
        let pending = Box::pin(async move {
            let mut route = preferred.clone();
            let (remote, recorded) = match failure {
                Some((failed, error, _)) => {
                    route = failed;
                    recover_session(
                        state,
                        key,
                        target,
                        flow,
                        &mut route,
                        &mut matching,
                        error,
                        started,
                    )
                    .await?
                }
                None => {
                    let until = if using_active {
                        deadline
                    } else {
                        first_attempt_deadline(state, target, flow, &route, &mut matching, deadline)
                    };
                    // A shorter first attempt reserves time for another allowed route.
                    match open_session(state, key, target, flow, &route, &mut matching, until).await
                    {
                        Err(error)
                            if !using_active
                                && until == deadline
                                && retryable_local_session(state, target, &route, &error) =>
                        {
                            let published = state.published_routes();
                            if matches!(
                                published.udp_decision(flow, &mut matching).action,
                                Action::Chain { .. }
                            ) {
                                // The chain's reserves can become eligible while the relay starts.
                                return Err(error);
                            }
                            retry_local_session(
                                state,
                                key,
                                target,
                                flow,
                                &route,
                                &mut matching,
                                error,
                                Instant::now() + UNANSWERED_IDLE,
                            )
                            .await?
                        }
                        result => result?,
                    }
                }
            };
            Ok::<_, io::Error>(Upstream {
                route,
                preferred,
                remote,
                recorded: recorded.map(Arc::new),
                traffic: None,
                reply_watch: ReplyWatch::default(),
                dns_check: None,
                last_send: None,
                voice_discovered: false,
            })
        });
        Opening {
            requested,
            started,
            recovering,
            failover_at: None,
            pending,
        }
    };
    let recover = |opening: &mut Option<Opening<_>>,
                   session: Upstream,
                   error: io::Error,
                   matching: &mut Option<UdpMatchCursor>| {
        if let Some(attempt) = opening {
            // The old relay could carry traffic while this handoff waited. Once it
            // closes, leave time to try another route without restarting this dial.
            let deadline = attempt.started + super::HANDSHAKE;
            let until = first_attempt_deadline(
                state,
                &target,
                &flow,
                &attempt.requested,
                matching,
                deadline,
            );
            attempt.failover_at = (until < deadline).then_some(until);
        } else {
            *opening = Some(open(
                session.preferred,
                Some((session.route, error, Instant::now())),
                false,
                *matching,
            ));
        }
    };
    let reuse = |session: &Upstream, next: &Route, allowed| {
        session.route == *next || session.preferred == *next && allowed
    };
    let wait_for_route = |until: &mut Option<Instant>,
                          active: &mut Option<Upstream>,
                          retiring: &mut RetiringRoutes,
                          matching| {
        until.get_or_insert_with(|| Instant::now() + UNANSWERED_IDLE);
        if let Some(old) = active.take() {
            let allowed = fallback_allowed(state, &flow, &old.route, matching);
            retiring.add(old, &state.udp_limits.extra_retiring, allowed);
        }
    };
    let mut matching = None;
    let mut selection = select_udp_route(state, &target, &flow, None, &mut matching)?;
    let mut active = None;
    let mut outgoing = Vec::with_capacity(SEND_BATCH);
    let mut replies = ReplySender::new(reply, key, &state.udp_limits)?;
    if selection.1.is_some() || target.port() == 443 {
        if !next_batch(&mut input, &mut outgoing).await {
            return Ok(());
        }
        quic::filter(state, &target, &flow, &mut matching, &mut outgoing);
        let Some(first) = outgoing.first() else {
            return Err(rejected());
        };
        if discord::is_discovery(&first.data) {
            let deadline = Instant::now() + super::HANDSHAKE;
            while let Some(route) = &selection.0 {
                let Some(attempt) =
                    discord::Discovery::new(state, key, &target, &flow, route, matching, first)
                else {
                    break;
                };
                let result = tokio::select! {
                    biased;
                    _ = changes.changed() => None,
                    result = attempt.run(deadline) => Some(result),
                };
                if let Some(result) = result
                    && !changes.has_changed().unwrap_or(false)
                {
                    let (session, response) = result?;
                    if replies.forward(&response, session.recorded.as_ref())? {
                        answered.store(true, Relaxed);
                    }
                    active = Some(session);
                    outgoing.remove(0);
                    break;
                }
                selection = select_udp_route(state, &target, &flow, None, &mut matching)?;
            }
        }
    }
    let (initial, mut probe_changes, _) = selection;
    let mut blocked_until = initial.is_none().then(|| Instant::now() + UNANSWERED_IDLE);
    let mut opening = initial
        .filter(|_| active.is_none())
        .map(|route| open(route, None, false, matching));
    let mut udp_check: Option<Pin<Box<dyn Future<Output = Option<Instant>> + Send + '_>>> = None;
    let mut quic_check: Option<Pin<Box<dyn Future<Output = ()> + Send + '_>>> = None;
    let mut quic_key = None;
    let mut send_during_open = false;
    let mut handoff_retry: Option<(Instant, Duration)> = None;
    let mut buffer = vec![0; MAX_WIRE];
    let mut retiring = RetiringRoutes::default();
    let mut upload_wait = None;
    let mut upload_backoff = SendBackoff::default();
    let idle = time::sleep(if answered.load(Relaxed) {
        IDLE
    } else {
        UNANSWERED_IDLE
    });
    tokio::pin!(idle);
    loop {
        let reply_pending = replies.pending.is_some();
        // Only a live sender needs another handoff. An idle flow keeps its normal expiry.
        let retry_at = handoff_retry
            .filter(|&(at, _)| {
                opening.is_none()
                    && (active
                        .as_ref()
                        .and_then(|s| s.last_send)
                        .is_some_and(|sent| sent >= at)
                        || !outgoing.is_empty())
            })
            .map(|(at, _)| at);
        let retire_at = if reply_pending {
            retiring.next_deadline()
        } else {
            None
        };
        let check_at = active.as_ref().and_then(Upstream::check_deadline);
        tokio::select! {
            retry_due = route_changed(&mut changes, &mut probe_changes, retry_at) => {
                let previous = active.as_ref().map(|session| &session.route);
                let reference = active.as_ref().map(|session| (&session.route, session.voice_discovered))
                    .or_else(|| opening.as_ref().map(|attempt| (&attempt.requested, false)));
                let (next, probe, allowed) = select_udp_route(state, &target, &flow, reference, &mut matching)?;
                retiring.limit_revoked(|route| fallback_allowed(state, &flow, route, matching));
                probe_changes = probe;
                send_during_open = previous.is_some() && allowed;
                let Some(next) = next else {
                    udp_check = None;
                    wait_for_route(&mut blocked_until, &mut active, &mut retiring, matching);
                    opening = None;
                    upload_wait = None;
                    handoff_retry = None;
                    continue;
                };
                blocked_until = None;
                if active.as_ref().is_none_or(|session| session.route == next || session.preferred != next) {
                    handoff_retry = None;
                }
                if let Some(session) = active.as_mut().filter(|session| reuse(session, &next, allowed && !retry_due)) {
                    if session.refresh_probe(state, &flow, &mut matching) {
                        udp_check = None;
                    }
                    session.preferred = next;
                    opening = None;
                } else if opening.as_ref().is_none_or(|attempt| attempt.requested != next) {
                    opening = Some(open(next, None, send_during_open, matching));
                }
            }
            result = async {
                let attempt = opening.as_mut().unwrap();
                let pending = attempt.pending.as_mut();
                match attempt.failover_at {
                    Some(until) => time::timeout_at(until, pending).await?,
                    None => pending.await,
                }
            }, if opening.is_some() => {
                let Opening { requested, started, recovering, .. } = opening.take().unwrap();
                let previous = active.as_ref().map(|session| &session.route);
                // The opening and a policy notification can become ready in the same poll.
                let reference = active.as_ref().map(|session| (&session.route, session.voice_discovered))
                    .unwrap_or((&requested, false));
                let (next, probe, allowed) = select_udp_route(state, &target, &flow, Some(reference), &mut matching)?;
                probe_changes = probe;
                send_during_open = previous.is_some() && allowed;
                let Some(next) = next else {
                    udp_check = None;
                    wait_for_route(&mut blocked_until, &mut active, &mut retiring, matching);
                    upload_wait = None;
                    handoff_retry = None;
                    continue;
                };
                if next != requested {
                    if let Some(session) = active.as_mut().filter(|session| reuse(session, &next, allowed)) {
                        if session.refresh_probe(state, &flow, &mut matching) {
                            udp_check = None;
                        }
                        session.preferred = next;
                    } else {
                        opening = Some(open(next, None, send_during_open, matching));
                    }
                    continue;
                }
                let mut session = match result {
                    Ok(session) => session,
                    Err(error) if send_during_open => {
                        handoff_retry = retryable_transport_error(&error).then(|| {
                            let delay = handoff_retry.map_or(Duration::from_millis(250), |(_, last)| {
                                (last * 2).min(Duration::from_secs(4))
                            });
                            (Instant::now() + delay, delay)
                        });
                        active.as_mut().unwrap().preferred = requested;
                        continue;
                    }
                    Err(error) if !recovering => {
                        opening = Some(open(requested.clone(), Some((requested, error, started)), false, matching));
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                if session.route != requested && !fallback_allowed(state, &flow, &session.route, matching) {
                    opening = Some(open(requested, None, send_during_open, matching));
                    continue;
                }
                upload_wait = None;
                upload_backoff = SendBackoff::default();
                handoff_retry = None;
                if !input.is_empty() || !outgoing.is_empty() {
                    idle.as_mut().reset(Instant::now() + if answered.load(Relaxed) { IDLE } else { UNANSWERED_IDLE });
                }
                udp_check = None;
                session.refresh_probe(state, &flow, &mut matching);
                if let Some(old) = active.replace(session) {
                    let allowed = fallback_allowed(state, &flow, &old.route, matching);
                    retiring.add(old, &state.udp_limits.extra_retiring, allowed);
                }
            }
            _ = async { quic_check.as_mut().unwrap().await }, if quic_check.is_some() => {
                quic_check = None;
            }
            reply = retiring.receive(&state.udp_limits), if !reply_pending && !retiring.is_empty() => {
                if reply.is_some() && let Some(key) = quic_key.take() {
                    quic_check = None;
                    state.stability.quic_reply(&key);
                }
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
                        // Application replies can arrive out of order. Let the independent
                        // check establish whether the current path still reaches the resolver.
                        let session = active.as_mut().unwrap();
                        if let Some(key) = quic_key.take() {
                            quic_check = None;
                            state.stability.quic_reply(&key);
                        }
                        session.received_reply(state, &target);
                        if replies.forward(&buffer[payload], session.recorded.as_ref())? {
                            answered.store(true, Relaxed);
                            idle.as_mut().reset(Instant::now() + IDLE);
                        }
                    }
                    Err(error) => {
                        udp_check = None;
                        upload_wait = None;
                        let session = active.take().unwrap();
                        session.report_first_outcome(state, &target, true);
                        if let Some(recorded) = &session.recorded { recorded.failed(&error); }
                        recover(&mut opening, session, error, &mut matching);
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
            _ = async { time::sleep_until(check_at.unwrap()).await }, if check_at.is_some() && !reply_pending && opening.is_none() && udp_check.is_none() => {
                let session = active.as_mut().unwrap();
                let Some((sent_at, first_check)) = session.reply_watch.request_check(Instant::now()) else { continue; };
                if first_check && let Some(traffic) = &session.traffic {
                    // UDP applications can legitimately send without a reply. Only expedite
                    // independent active checks and keep the path until they publish a change.
                    traffic.request_active_check(state);
                }
                if let Some(resolver) = session.dns_check {
                    let last_sent_at = session.last_send.unwrap_or(sent_at);
                    udp_check = Some(Box::pin(check_udp_routes(state, &flow, session.route.clone(), resolver, matching, last_sent_at)));
                }
            }
            retry_at = async { udp_check.as_mut().unwrap().await }, if udp_check.is_some() => {
                udp_check = None;
                if let Some(retry_at) = retry_at {
                    active.as_mut().unwrap().reply_watch.defer(retry_at);
                }
            },
            // Queue unsent datagrams while replacing a path with confirmed losses.
            ready = async {
                match &upload_wait {
                    Some(UploadWait::Writable(socket)) => socket.writable().await.map(|()| true),
                    Some(UploadWait::RetryAt(deadline)) => {
                        time::sleep_until(*deadline).await;
                        Ok(true)
                    }
                    None => Ok(next_batch(&mut input, &mut outgoing).await),
                }
            }, if active.as_ref().is_some_and(|session| session.remote.accepts_upload())
                && (opening.is_none() || send_during_open) => {
                upload_wait = None;
                if matches!(ready, Ok(false)) { return Ok(()); }
                if changes.has_changed().unwrap_or(false)
                    || probe_changes.as_ref().is_some_and(|updates| updates.has_changed().unwrap_or(false))
                {
                    continue;
                }
                let session = active.as_mut().unwrap();
                let initial = quic::filter(state, &target, &flow, &mut matching, &mut outgoing);
                if outgoing.is_empty() { continue; }
                let mut unsent = outgoing.as_slice();
                let result = ready.and_then(|_| session.remote.try_send(&mut unsent, session.recorded.as_deref()));
                let sent = outgoing.len() - unsent.len();
                if sent != 0 {
                    let now = Instant::now();
                    session.sent(now);
                    if let Some((index, address)) = initial
                        && index < sent && quic_check.is_none()
                    {
                        quic_key = Some(address.clone());
                        quic_check = Some(Box::pin(quic::check(state, key.source, &target, &flow, address, now.into_std())));
                    }
                    outgoing.drain(..sent);
                    upload_backoff = SendBackoff::default();
                    let timeout = if answered.load(Relaxed) { IDLE } else { UNANSWERED_IDLE };
                    idle.as_mut().reset(now + timeout);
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
                        udp_check = None;
                        let mut session = active.take().unwrap();
                        if !outgoing.is_empty() && !session.reply_watch.answered {
                            session.reply_watch.first_sent.get_or_insert_with(Instant::now);
                        }
                        session.report_first_outcome(state, &target, true);
                        if let Some(recorded) = &session.recorded { recorded.failed(&error); }
                        recover(&mut opening, session, error, &mut matching);
                    }
                }
            }
            _ = async { time::sleep_until(blocked_until.unwrap()).await }, if blocked_until.is_some() => return Ok(()),
            _ = &mut idle, if blocked_until.is_none() => {
                if opening.is_none() || (input.is_empty() && outgoing.is_empty()) {
                    return Ok(());
                }
                // The handshake has its own deadline. Packets still queued for it are not idle.
                idle.as_mut().reset(Instant::now() + UNANSWERED_IDLE);
            }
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
    target: &Target,
    flow: &Flow,
    existing: Option<(&Route, bool)>,
    matching: &mut Option<UdpMatchCursor>,
) -> io::Result<(Option<Route>, Option<watch::Receiver<()>>, bool)> {
    let published = state.published_routes();
    let decision = published.udp_decision(flow, matching);
    let probes = decision
        .probe_group
        .filter(|_| matches!(decision.action, Action::Chain { .. }))
        .and_then(|id| published.snapshot.probes.get(id))
        .map(Arc::as_ref);
    let updates = probes.map(super::probe::Targets::route_changes);
    if let Some((route, true)) = existing
        && fallback_permitted(&decision, route)
    {
        // The destination learned this association's external address and port.
        return Ok((Some(route.clone()), updates, true));
    }
    let mut route = selected_route(
        &decision,
        probes,
        false,
        existing.map(|(route, _)| route.method.as_str()),
        probes.and_then(|g| g.preferred(&state.stability, target, |_| true)),
    );
    if let Some(route) = &mut route
        && let Some(method) = probes.and_then(|group| group.verified_udp_reserve(&route.method))
    {
        let next = Route {
            method,
            ..route.clone()
        };
        if fallback_permitted(&decision, &next) {
            *route = next;
        }
    }
    if route.is_none()
        && !matches!(
            decision.action,
            Action::Chain { candidates, kill_switch: true, .. }
                if probes.is_some() && !candidates.is_empty()
        )
    {
        return Err(rejected());
    }
    let allowed = existing.is_some_and(|(route, _)| {
        fallback_permitted(&decision, route)
            && probes.is_none_or(|group| group.can_drain_on(&route.method))
    });
    Ok((route, updates, allowed))
}

fn udp_probe_target(resolver: Option<&Value>) -> Option<SocketAddr> {
    let resolver = resolver?;
    if resolver["type"] != "udp" {
        return None;
    }
    let address: IpAddr = resolver["server"].as_str()?.parse().ok()?;
    let port = match resolver.get("server_port") {
        Some(value) => u16::try_from(value.as_u64()?).ok()?,
        None => 53,
    };
    (port != 0 && address.is_ipv4()).then_some(SocketAddr::new(address, port))
}

pub(in crate::runtime) fn schedule_udp_recovery(
    state: &Arc<RuntimePlan>,
    group: &Arc<super::probe::Targets>,
) {
    let Some(resolver) = udp_probe_target(group.udp_resolver()) else {
        return;
    };
    let Ok(slot) = state
        .udp_limits
        .udp_recovery_check
        .clone()
        .try_acquire_owned()
    else {
        return;
    };
    let now = std::time::Instant::now();
    let next = now + UDP_RECOVERY_INTERVAL;
    let Some(Some(method)) =
        state.with_current_probe(group, || group.begin_udp_recovery(now, next))
    else {
        return;
    };
    let state = Arc::clone(state);
    let group = Arc::clone(group);
    tokio::spawn(async move {
        let _slot = slot;
        if udp_path_responds(&state, &method, resolver).await {
            state.with_current_probe(&group, || group.confirm_udp_recovery(&method, next));
        }
    });
}

async fn udp_path_responds(state: &RuntimePlan, method: &str, resolver: SocketAddr) -> bool {
    matches!(
        time::timeout(
            UDP_PROBE_WAIT,
            super::dns::probe_udp(state, method, resolver)
        )
        .await,
        Ok(Ok(()))
    )
}

async fn check_udp_routes(
    state: &RuntimePlan,
    flow: &Flow,
    route: Route,
    resolver: SocketAddr,
    mut matching: Option<UdpMatchCursor>,
    last_sent_at: Instant,
) -> Option<Instant> {
    use super::probe::UdpCheckAdmission;

    let published = state.published_routes();
    let decision = published.udp_decision(flow, &mut matching);
    let Action::Chain { candidates, .. } = decision.action else {
        return None;
    };
    let Some(group) = decision
        .probe_group
        .and_then(|id| published.snapshot.probes.get(id))
    else {
        return None;
    };
    if !fallback_permitted(&decision, &route)
        || !state.listeners.contains_key(&route.method)
        || udp_probe_target(group.udp_resolver()) != Some(resolver)
    {
        return None;
    }
    let mut reserves: Vec<_> = candidates
        .iter()
        .filter(|method| {
            *method != &route.method
                && state.listeners.contains_key(method.as_str())
                && group.udp_reserve_available(method)
        })
        .cloned()
        .collect();
    if reserves.is_empty() {
        return None;
    }
    match state.with_current_probe(group, || {
        group.begin_udp_check(
            std::time::Instant::now(),
            last_sent_at.into_std(),
            &route.method,
            &mut reserves,
        )
    })? {
        UdpCheckAdmission::Start => (),
        UdpCheckAdmission::Covered => return None,
        UdpCheckAdmission::RetryAt(until) => return Some(Instant::from_std(until)),
    }
    let Ok(Ok(_slot)) =
        time::timeout(super::HANDSHAKE, state.udp_limits.udp_checks.acquire()).await
    else {
        return None;
    };
    if state.with_current_probe(group, || ()).is_none() {
        return None;
    }

    let reserve = async {
        let probes = stream::iter(reserves)
            .map(|method| async move {
                udp_path_responds(state, &method, resolver)
                    .await
                    .then_some(method)
            })
            .buffered(UDP_RESERVE_PROBES);
        tokio::pin!(probes);
        // Probe concurrently and consume the outcomes in route order.
        while let Some(outcome) = probes.next().await {
            if outcome.is_some() {
                return outcome;
            }
        }
        None
    };
    tokio::pin!(reserve);
    let primary = udp_path_responds(state, &route.method, resolver);
    tokio::pin!(primary);
    let reserve = match tokio::select! {
        responding = &mut primary => {
            if responding { return None; }
            reserve.await
        }
        reserve = &mut reserve => {
            // Even a fast reserve must wait for the primary's outcome.
            if reserve.is_none() || primary.await { return None; }
            reserve
        }
    } {
        Some(reserve) => reserve,
        None => return None,
    };
    state.with_current_probe(group, || {
        // This probe reached the DNS resolver, not the client's destination.
        // Keep the handoff UDP-only and let recovery checks clear it.
        group.publish_udp_handoff(
            &route.method,
            &reserve,
            std::time::Instant::now() + UDP_RECOVERY_INTERVAL,
        );
    });
    None
}

async fn route_changed(
    policy: &mut watch::Receiver<()>,
    probe: &mut Option<watch::Receiver<()>>,
    retry_at: Option<Instant>,
) -> bool {
    let changed = async {
        if let Some(probe) = probe {
            tokio::select! {
                _ = policy.changed() => (),
                Ok(()) = probe.changed() => (),
            }
        } else {
            let _ = policy.changed().await;
        }
    };
    if let Some(at) = retry_at {
        time::timeout_at(at, changed).await.is_err()
    } else {
        changed.await;
        false
    }
}

async fn next_batch(input: &mut mpsc::Receiver<Packet>, outgoing: &mut Vec<Packet>) -> bool {
    // Send a retained prefix before draining the channel again. Tokio's
    // try_recv can park this worker while a concurrent send is publishing.
    !outgoing.is_empty() || input.recv_many(outgoing, SEND_BATCH).await != 0
}

struct Upstream {
    route: Route,
    preferred: Route,
    remote: Remote,
    recorded: Option<Arc<Recorded>>,
    traffic: Option<Traffic>,
    reply_watch: ReplyWatch,
    dns_check: Option<SocketAddr>,
    last_send: Option<Instant>,
    voice_discovered: bool,
}

#[derive(Default)]
struct ReplyWatch {
    first_sent: Option<Instant>,
    answered: bool,
    pending_since: Option<Instant>,
    checked: Option<ReplyCheck>,
}

struct ReplyCheck {
    sent_at: Instant,
    next_check_at: Instant,
}

impl ReplyWatch {
    fn deadline(&self, udp_check_enabled: bool) -> Option<Instant> {
        if !udp_check_enabled && (!self.answered || self.checked.is_some()) {
            return None;
        }
        let deadline = self.pending_since? + REPLY_CHECK_WAIT;
        Some(
            self.checked
                .as_ref()
                .map_or(deadline, |check| deadline.max(check.next_check_at)),
        )
    }

    fn sent(&mut self, now: Instant) {
        if !self.answered {
            self.first_sent.get_or_insert(now);
        }
        self.pending_since.get_or_insert(now);
    }

    fn request_check(&mut self, requested_at: Instant) -> Option<(Instant, bool)> {
        let sent_at = self.pending_since.take()?;
        let first = self.checked.is_none();
        self.checked = Some(ReplyCheck {
            sent_at,
            next_check_at: requested_at + super::probe::UDP_CHECK_INTERVAL,
        });
        Some((sent_at, first))
    }

    fn defer(&mut self, retry_at: Instant) {
        if let Some(check) = &mut self.checked {
            // Only keep the signal if no application reply has cleared it.
            self.pending_since = Some(check.sent_at);
            check.next_check_at = retry_at;
        }
    }

    fn rearm(&mut self) {
        if let Some(check) = self.checked.take() {
            self.pending_since = Some(check.sent_at);
        }
    }

    fn received_reply(&mut self) {
        self.answered = true;
        self.first_sent = None;
        self.pending_since = None;
        self.checked = None;
    }
}

impl Upstream {
    fn refresh_probe(
        &mut self,
        state: &RuntimePlan,
        flow: &Flow,
        matching: &mut Option<UdpMatchCursor>,
    ) -> bool {
        let published = state.published_routes();
        let decision = published.udp_decision(flow, matching);
        let group = decision
            .probe_group
            .and_then(|id| published.snapshot.probes.get(id));
        if match (&self.traffic, group) {
            (Some(traffic), Some(group)) => traffic.belongs_to(group),
            (None, None) => true,
            _ => false,
        } {
            return false;
        }
        self.traffic = Traffic::new(group, &self.route.method);
        self.dns_check = if self.active_checks_enabled() {
            udp_probe_target(group.and_then(|group| group.udp_resolver()))
        } else {
            None
        };
        // A missing reply can still be checked under the new rule.
        self.reply_watch.rearm();
        true
    }

    fn active_checks_enabled(&self) -> bool {
        matches!(self.remote, Remote::Gateway { .. })
            && self
                .traffic
                .as_ref()
                .is_some_and(Traffic::active_checks_enabled)
    }

    fn check_deadline(&self) -> Option<Instant> {
        self.active_checks_enabled()
            .then(|| self.reply_watch.deadline(self.dns_check.is_some()))
            .flatten()
    }

    fn sent(&mut self, now: Instant) {
        self.last_send = Some(now);
        self.reply_watch.sent(now);
    }

    fn received_reply(&mut self, state: &RuntimePlan, target: &Target) {
        if self.last_send.is_none() {
            return;
        }
        self.report_first_outcome(state, target, false);
        self.reply_watch.received_reply();
    }

    fn report_first_outcome(&self, state: &RuntimePlan, target: &Target, failed: bool) {
        if let Some(sent) = self.reply_watch.first_sent
            && let Some(traffic) = &self.traffic
        {
            traffic.record(state, sent.into_std(), failed);
            traffic.record_path(state, target, sent.into_std(), failed);
        }
    }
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
            .iter()
            .chain(&self.latest)
            .map(|entry| entry.until)
            .min()
    }

    fn limit_revoked(&mut self, permitted: impl Fn(&Route) -> bool) {
        let until = Instant::now() + REPLY_GRACE;
        for entry in self.latest.iter_mut().chain(&mut self.earlier) {
            if entry.until > until && !permitted(&entry.session.route) {
                entry.until = until;
            }
        }
    }

    fn expire(&mut self, now: Instant) {
        for entry in [&mut self.earlier, &mut self.latest] {
            if entry.as_ref().is_some_and(|entry| entry.until <= now) {
                *entry = None;
            }
        }
    }

    fn add(&mut self, session: Upstream, extra: &Arc<Semaphore>, permitted: bool) {
        // An association that never sent a datagram has no replies to drain.
        let Some(sent) = session.last_send else {
            return;
        };
        let now = Instant::now();
        if let Some(mut previous) = self.latest.take().filter(|entry| now < entry.until) {
            // Retain the prior deadline when another switch happens during its reply window.
            drop(self.earlier.take());
            if let Ok(permit) = extra.clone().try_acquire_owned() {
                previous._extra = Some(permit);
                self.earlier = Some(previous);
            }
        }
        // Replies to requests already sent can arrive after new traffic moved to the reserve.
        let until = if permitted {
            (sent + UNANSWERED_IDLE).max(now + REPLY_GRACE)
        } else {
            now + REPLY_GRACE
        };
        self.latest = Some(Retiring::new(session, until));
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
                && decision.zapret_mark(&route.method) == route.zapret_mark
                && (candidates
                    .iter()
                    .any(|id| decision.resolve_method(id) == Some(route.method.as_str()))
                    || (!kill_switch && decision.direct_method() == Some(route.method.as_str())))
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
            Reply::Vpn(sender, _) => ReplyLink::Vpn(sender),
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
    fn accepts_upload(&self) -> bool {
        match self {
            Self::Raw { .. } => true,
            Self::Gateway { association, .. } => association.accepts_upload(),
        }
    }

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

fn first_attempt_deadline(
    state: &RuntimePlan,
    target: &Target,
    flow: &Flow,
    route: &Route,
    matching: &mut Option<UdpMatchCursor>,
    deadline: Instant,
) -> Instant {
    let published = state.published_routes();
    let decision = published.udp_decision(flow, matching);
    let Action::Chain {
        candidates,
        kill_switch,
        ..
    } = decision.action
    else {
        return deadline;
    };
    let group = decision
        .probe_group
        .and_then(|id| published.snapshot.probes.get(id));
    if !candidates.iter().any(|method| {
        method != &route.method && group.is_none_or(|group| group.udp_reserve_available(method))
    }) && (*kill_switch || decision.direct_method().is_none_or(|id| route.method == id))
    {
        return deadline;
    }
    // Reserve time for the alternatives. A local SOCKS UDP association does
    // not wait for an upstream connection unless it needs DNS first.
    let now = Instant::now();
    let reserve = deadline.saturating_duration_since(now) / 2;
    let local_socks = state.listeners.contains_key(&route.method)
        && !resolve_here(state, &route.method, route.resolver.as_ref(), target);
    now + if local_socks {
        reserve.min(FAILOVER_ATTEMPT)
    } else {
        reserve
    }
}

async fn recover_session(
    state: &RuntimePlan,
    key: &Key,
    target: &Target,
    flow: &Flow,
    failed: &mut Route,
    matching: &mut Option<UdpMatchCursor>,
    error: io::Error,
    started: Instant,
) -> io::Result<(Remote, Option<Recorded>)> {
    if !retryable_transport_error(&error) {
        return Err(error);
    }
    let deadline = started + UNANSWERED_IDLE;
    let mut delay = ASSOCIATION_RETRY_START;
    let mut original_wait = FAILOVER_ATTEMPT;
    loop {
        let (candidates, resolver, group) = {
            let published = state.published_routes();
            let decision = published.udp_decision(flow, matching);
            let Action::Chain {
                candidates,
                kill_switch,
                ..
            } = decision.action
            else {
                if matches!(decision.action, Action::Proxy { .. })
                    && selected_route(&decision, None, false, None, None).as_ref() == Some(&*failed)
                    && retryable_local_session(state, target, failed, &error)
                {
                    return retry_local_session(
                        state,
                        key,
                        target,
                        flow,
                        failed,
                        matching,
                        error,
                        started + super::HANDSHAKE,
                    )
                    .await;
                }
                return Err(error);
            };
            let group = decision
                .probe_group
                .and_then(|id| published.snapshot.probes.get(id))
                .cloned();
            if let Some(group) = &group {
                group.request_active_check(state, &failed.method);
            }
            let direct = decision
                .direct_method()
                .filter(|id| !kill_switch && !candidates.iter().any(|c| c == id));
            let mut paths = candidates.iter().enumerate().collect::<Vec<_>>();
            if let Some(order) = group
                .as_ref()
                .and_then(|g| g.priorities(&state.stability, target))
            {
                paths.sort_by_key(|(index, _)| order.rank(*index));
            }
            let paths = paths
                .into_iter()
                .filter_map(|(_, id)| decision.resolve_method(id))
                .chain(direct)
                .filter(|&method| method != failed.method)
                .chain(fallback_permitted(&decision, failed).then_some(failed.method.as_str()))
                .map(str::to_owned)
                .collect::<Vec<_>>();
            (paths, decision.resolver.cloned(), group)
        };
        let available = |method: &str| {
            group
                .as_ref()
                .is_none_or(|group| group.udp_reserve_available(method))
        };
        let has_reserve = candidates
            .iter()
            .any(|method| method != &failed.method && available(method));
        for method in candidates {
            if Instant::now() >= deadline {
                return Err(error);
            }
            if !available(&method) {
                continue;
            }
            if method == failed.method && retryable_local_session(state, target, failed, &error) {
                state
                    .udp_limits
                    .local_association_retries
                    .fetch_add(1, Relaxed);
            }
            let original = method == failed.method;
            let next = if original {
                failed.clone()
            } else {
                Route {
                    method,
                    resolver: resolver.clone(),
                    zapret_mark: None,
                }
            };
            let wait = match (original, has_reserve) {
                (true, false) => super::HANDSHAKE,
                (true, true) => original_wait,
                (false, _) => FAILOVER_ATTEMPT,
            };
            let until = deadline.min(Instant::now() + wait);
            match open_session(state, key, target, flow, &next, matching, until).await {
                Ok(session) if available(&next.method) => {
                    *failed = next;
                    return Ok(session);
                }
                Err(error) if original && error.kind() == io::ErrorKind::TimedOut => {
                    // Give a slow relay its normal handshake window on the next round.
                    original_wait = super::HANDSHAKE;
                }
                _ => {}
            }
        }
        // Keep the queued datagrams while the chain can still recover. Try every
        // eligible reserve again instead of spending the rest of the window on one relay.
        let retry_at = Instant::now() + delay;
        if retry_at >= deadline {
            return Err(error);
        }
        time::sleep_until(retry_at).await;
        delay = (delay * 2).min(ASSOCIATION_RETRY_MAX);
    }
}

fn retryable_local_session(
    state: &RuntimePlan,
    target: &Target,
    route: &Route,
    error: &io::Error,
) -> bool {
    retryable_transport_error(error)
        && state.listeners.contains_key(&route.method)
        && !resolve_here(state, &route.method, route.resolver.as_ref(), target)
}

async fn retry_local_session(
    state: &RuntimePlan,
    key: &Key,
    target: &Target,
    flow: &Flow,
    route: &Route,
    matching: &mut Option<UdpMatchCursor>,
    mut last_error: io::Error,
    deadline: Instant,
) -> io::Result<(Remote, Option<Recorded>)> {
    let mut delay = ASSOCIATION_RETRY_START;
    loop {
        let retry_at = Instant::now() + delay;
        if retry_at >= deadline {
            return Err(last_error);
        }
        time::sleep_until(retry_at).await;
        if Instant::now() >= deadline {
            return Err(last_error);
        }
        state
            .udp_limits
            .local_association_retries
            .fetch_add(1, Relaxed);
        match open_session(state, key, target, flow, route, matching, deadline).await {
            Err(error) if retryable_transport_error(&error) => {
                last_error = error;
                delay = (delay * 2).min(ASSOCIATION_RETRY_MAX);
            }
            result => return result,
        }
    }
}

async fn open_session(
    state: &RuntimePlan,
    key: &Key,
    target: &Target,
    flow: &Flow,
    route: &Route,
    matching: &mut Option<UdpMatchCursor>,
    deadline: Instant,
) -> io::Result<(Remote, Option<Recorded>)> {
    let published = state.published_routes();
    let decision = published.udp_decision(flow, matching);
    let recorded = state
        .journal
        .as_ref()
        .and_then(crate::journal::Recorder::active)
        .map(|journal| {
            journal.start(
                key.source,
                key.destination.ip(),
                flow,
                &route.method,
                decision.catalog,
                state.policy(),
            )
        });
    let started = std::time::Instant::now();
    let result = time::timeout_at(
        deadline,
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
    if result.as_ref().is_err_and(retryable_transport_error)
        && let Some(group) = decision
            .probe_group
            .and_then(|id| published.snapshot.probes.get(id))
    {
        group.record_path(&state.stability, target, &route.method, true, started);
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
        && !resolve_here(state, method, resolver, &target)
    {
        return Remote::gateway(listener, &target).await;
    }
    let address = match &target {
        Target::Address(address) | Target::Pinned(address, _) => *address,
        Target::Domain(domain, port) => {
            let resolved = state.dns().lookup(state, method, resolver, domain).await?;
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

fn resolve_here(
    state: &RuntimePlan,
    method: &str,
    resolver: Option<&Value>,
    target: &Target,
) -> bool {
    target.ip().is_none() && state.dns().overrides(method, resolver)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_udp_reply_can_be_checked_again_after_a_rule_edit() {
        let sent = Instant::now();
        let deadline = sent + REPLY_CHECK_WAIT;
        let mut first = ReplyWatch::default();
        first.sent(sent);
        assert_eq!(first.request_check(deadline), Some((sent, true)));
        assert!(first.deadline(true).is_none());
        first.rearm();
        assert_eq!(first.deadline(true), Some(deadline));

        let mut established = ReplyWatch::default();
        established.received_reply();
        established.sent(sent);
        assert_eq!(established.request_check(deadline), Some((sent, true)));
        assert!(established.deadline(false).is_none());
        established.rearm();
        assert_eq!(established.deadline(false), Some(deadline));
    }

    #[test]
    fn udp_recheck_needs_new_upload_and_respects_the_probe_interval() {
        let sent = Instant::now();
        let checked = sent + REPLY_CHECK_WAIT;
        let cooldown = checked + super::super::probe::UDP_CHECK_INTERVAL;
        let mut watch = ReplyWatch::default();
        watch.sent(sent);
        assert_eq!(watch.request_check(checked), Some((sent, true)));
        assert!(watch.deadline(true).is_none());

        let next_sent = checked + Duration::from_millis(50);
        watch.sent(next_sent);
        assert_eq!(watch.deadline(true), Some(cooldown));
        assert!(watch.deadline(false).is_none());
        assert_eq!(watch.request_check(cooldown), Some((next_sent, false)));
        assert!(watch.deadline(true).is_none());

        let later = cooldown + Duration::from_secs(5);
        watch.sent(later);
        assert_eq!(watch.deadline(true), Some(later + REPLY_CHECK_WAIT));
        watch.received_reply();
        assert!(watch.deadline(true).is_none());
    }

    #[test]
    fn deferred_udp_check_keeps_the_loss_until_its_deadline_or_reply() {
        let sent = Instant::now();
        let requested = sent + REPLY_CHECK_WAIT;
        let retry = requested + Duration::from_millis(700);
        let mut watch = ReplyWatch::default();
        watch.sent(sent);
        assert_eq!(watch.request_check(requested), Some((sent, true)));
        watch.defer(retry);
        assert_eq!(watch.deadline(true), Some(retry));
        assert_eq!(watch.request_check(retry), Some((sent, false)));

        watch.received_reply();
        watch.defer(retry + Duration::from_millis(20));
        assert!(watch.deadline(true).is_none());
    }

    #[tokio::test]
    async fn udp_handoff_retry_wakes_without_a_policy_or_socket_event() {
        let (policy, mut changes) = watch::channel(());
        let (_health, probe) = watch::channel(());
        let mut probe = Some(probe);
        let deadline = Instant::now() + Duration::from_millis(25);
        let retry = time::timeout(
            Duration::from_secs(1),
            route_changed(&mut changes, &mut probe, Some(deadline)),
        )
        .await
        .expect("queued UDP should wake the handoff when its backoff expires");
        assert!(retry && Instant::now() >= deadline);

        policy.send_replace(());
        let retry = time::timeout(
            Duration::from_secs(1),
            route_changed(
                &mut changes,
                &mut probe,
                Some(deadline + Duration::from_secs(10)),
            ),
        )
        .await
        .expect("a policy update should interrupt the handoff backoff");
        assert!(!retry);
    }

    #[tokio::test]
    async fn udp_upload_sends_the_retained_prefix_before_reading_the_next_batch() {
        let limits = Limits::new();
        let (sender, mut input) = mpsc::channel(SEND_BATCH + 1);
        for sequence in 1..=SEND_BATCH + 1 {
            sender
                .send(Packet::queued(&limits, &[sequence as u8]).unwrap())
                .await
                .unwrap();
        }
        drop(sender);

        let mut outgoing = vec![Packet::queued(&limits, &[0]).unwrap()];
        assert!(next_batch(&mut input, &mut outgoing).await);
        assert_eq!(outgoing.len(), 1);
        assert_eq!(outgoing[0].data, &[0]);
        outgoing.clear();

        assert!(next_batch(&mut input, &mut outgoing).await);
        assert_eq!(outgoing.len(), SEND_BATCH);
        for (index, packet) in outgoing.drain(..).enumerate() {
            assert_eq!(packet.data, &[(index + 1) as u8]);
        }

        assert!(next_batch(&mut input, &mut outgoing).await);
        assert_eq!(outgoing.len(), 1);
        assert_eq!(outgoing.pop().unwrap().data, &[(SEND_BATCH + 1) as u8]);
        assert!(!next_batch(&mut input, &mut outgoing).await);
    }

    #[test]
    fn udp_session_limit_respects_memory_and_open_files() {
        assert_eq!(session_capacity(0, 0), 256);
        assert_eq!(session_capacity(1024 * 1024, 64), 8);
        assert_eq!(session_capacity(1024 * 1024, 128), 29);
        assert_eq!(session_capacity(128 * 1024, 8192), 256);
        assert_eq!(session_capacity(1024 * 1024, 1024), 256);
        assert_eq!(session_capacity(1024 * 1024, 8192), 512);
        assert_eq!(session_capacity(2048 * 1024, 4096), 512);
        assert_eq!(session_capacity(4096 * 1024, 65536), 1024);
    }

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
                    traffic: None,
                    reply_watch: ReplyWatch::default(),
                    dns_check: None,
                    last_send: None,
                    voice_discovered: false,
                },
                peer,
                address,
            ))
        }

        let mut first = upstream().await?;
        let mut second = upstream().await?;
        let extra = Arc::new(Semaphore::new(1));
        let limits = Limits::new();
        let mut routes = RetiringRoutes::default();
        let sent = Instant::now();
        first.0.last_send = Some(sent);
        second.0.last_send = Some(sent);
        routes.add(first.0, &extra, true);
        routes.add(second.0, &extra, false);

        // A policy refresh can open and supersede another route before any UDP is sent.
        // Those sockets must not displace routes with requests still awaiting replies.
        routes.add(upstream().await?.0, &extra, true);
        routes.add(upstream().await?.0, &extra, false);
        assert_eq!(
            routes.earlier.as_ref().unwrap().until,
            sent + UNANSWERED_IDLE
        );
        let short = routes.latest.as_ref().unwrap().until;
        assert!(short < sent + UNANSWERED_IDLE);
        assert_eq!(routes.next_deadline(), Some(short));
        assert_eq!(extra.available_permits(), 0);

        first.1.send_to(b"first", first.2).await?;
        second.1.send_to(b"second", second.2).await?;
        let mut replies = Vec::new();
        for _ in 0..2 {
            replies.push(routes.receive(&limits).await.unwrap().0.to_vec());
        }
        replies.sort();
        assert_eq!(replies, [b"first".to_vec(), b"second".to_vec()]);

        routes.limit_revoked(|_| false);
        assert!(routes.earlier.as_ref().unwrap().until <= Instant::now() + REPLY_GRACE);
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
        check_queued_relay(TestHandshake::Ready).await
    }

    #[tokio::test]
    async fn a_closed_local_handshake_preserves_the_queued_datagrams() -> io::Result<()> {
        check_queued_relay(TestHandshake::Closed(1)).await
    }

    #[tokio::test]
    async fn repeated_local_handshake_failures_preserve_the_queued_datagrams() -> io::Result<()> {
        check_queued_relay(TestHandshake::Closed(2)).await
    }

    #[tokio::test]
    async fn queued_datagrams_survive_a_slow_local_association_retry() -> io::Result<()> {
        check_queued_relay(TestHandshake::Delayed).await
    }

    #[tokio::test]
    async fn discord_discovery_falls_back_to_the_association_that_answers() -> io::Result<()> {
        for primary_answers in [false, true] {
            check_discord_discovery(primary_answers).await?;
        }
        Ok(())
    }

    async fn check_discord_discovery(primary_answers: bool) -> io::Result<()> {
        const DOMAIN: &str = "voice.fixture.test";
        let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let reserve = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let root = tempfile::tempdir()?;
        let rules = root.path().join("rules.json");
        let policy = root.path().join("policy.json");
        let listeners = root.path().join("listeners.json");
        std::fs::write(
            &rules,
            serde_json::json!({
                "version":3,"rules":[{"domain":[DOMAIN]}]
            })
            .to_string(),
        )?;
        std::fs::write(&policy, serde_json::json!({
            "version":1,"network":{"wan":"lo","lan_ipv4":["192.0.2.0/24"]},
            "methods":[
                {"id":"primary","kind":"socks","managed":true,"credential_ref":format!("c_{}", "1".repeat(32))},
                {"id":"reserve","kind":"socks","managed":true,"credential_ref":format!("c_{}", "2".repeat(32))}
            ],
            "catalogs":[{"id":"discord","path":rules,"format":"source"}],
            "assignments":[{
                "catalog":"discord","network":"udp","method":"primary",
                "failover":["primary","reserve"],"kill_switch":true
            }]
        }).to_string())?;
        std::fs::write(&listeners, serde_json::json!({
            "listeners":{"primary":primary.local_addr()?.port(),"reserve":reserve.local_addr()?.port()}
        }).to_string())?;
        let config = serde_json::from_value(serde_json::json!({
            "generation":"1".repeat(32),"policy":policy,"slots":{"discord":rules},
            "control":"127.0.0.1:0","listeners":listeners
        }))?;
        let state = RuntimePlan::start(config)?;
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        let key = Key {
            source: client.local_addr()?,
            destination: Target::Domain(DOMAIN.to_owned(), 50000),
        };
        let reply = Reply::Socks(Arc::new(UdpSocket::bind("127.0.0.1:0").await?));
        let answered = AtomicBool::new(false);
        let (send, input) = mpsc::channel(QUEUE_DEPTH);
        let mut discovery = [0; 74];
        discovery[..8].copy_from_slice(&[0, 1, 0, 70, 0, 0, 0, 42]);
        let queue = |data| {
            send.try_send(Packet::queued(&state.udp_limits, data).unwrap())
                .unwrap()
        };
        queue(&discovery);

        let relay = async |listener: &tokio::net::TcpListener, valid| {
            let (mut control, _) = listener.accept().await?;
            assert!(matches!(
                socks::accept(&mut control).await?,
                socks::Incoming::Associate(_)
            ));
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            socks::relay(&mut control, socket.local_addr()?).await?;
            let mut buffer = [0; 512];
            let (size, peer) = socket.recv_from(&mut buffer).await?;
            let (target, data) = socks::decode_udp(&buffer[..size]).await?;
            assert_eq!(target, key.destination);
            assert_eq!(data, discovery);
            let mut response = discovery;
            response[1] = 2;
            response[7] = if valid { 42 } else { 41 };
            response[8..17].copy_from_slice(b"192.0.2.1");
            response[72..].copy_from_slice(&12345u16.to_be_bytes());
            socket
                .send_to(&socks::udp_packet(&target, &response)?, peer)
                .await?;
            if valid {
                let (size, media_peer) = socket.recv_from(&mut buffer).await?;
                assert_eq!(media_peer, peer);
                assert_eq!(socks::decode_udp(&buffer[..size]).await?.1, b"voice");
                socket.send_to(&buffer[..size], peer).await?;
            } else {
                assert_eq!(
                    control.read_u8().await.unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
            }
            Ok::<_, io::Error>(())
        };
        let server = async {
            if primary_answers {
                tokio::select! {
                    result = relay(&primary, true) => result,
                    result = reserve.accept() => {
                        result?;
                        Err(io::Error::other("healthy discovery should stay on the primary"))
                    }
                }
            } else {
                tokio::try_join!(relay(&primary, false), relay(&reserve, true))?;
                Ok(())
            }
        };
        let client_exchange = async {
            let mut buffer = [0; 512];
            let size = client.recv(&mut buffer).await?;
            let (_, response) = socks::decode_udp(&buffer[..size]).await?;
            assert_eq!(&response[..8], &[0, 2, 0, 70, 0, 0, 0, 42]);
            queue(b"voice");
            let size = client.recv(&mut buffer).await?;
            assert_eq!(socks::decode_udp(&buffer[..size]).await?.1, b"voice");
            Ok::<_, io::Error>(())
        };
        time::timeout(Duration::from_secs(3), async {
            tokio::select! {
                result = transfer(&state, &key, reply, input, &answered) => {
                    result?;
                    Err(io::Error::other("voice flow closed before the test reply"))
                }
                result = async { tokio::try_join!(server, client_exchange) } => result.map(|_| ()),
            }
        })
        .await??;
        assert!(answered.load(Relaxed));
        Ok(())
    }

    #[tokio::test]
    async fn established_udp_session_reopens_after_the_local_relay_restarts() -> io::Result<()> {
        check_queued_relay(TestHandshake::Restart { kill_switch: false }).await
    }

    #[tokio::test]
    async fn established_udp_session_reopens_with_kill_switch_and_one_proxy() -> io::Result<()> {
        check_queued_relay(TestHandshake::Restart { kill_switch: true }).await
    }

    #[derive(PartialEq)]
    enum TestHandshake {
        Ready,
        Closed(u64),
        Delayed,
        Restart { kill_switch: bool },
    }

    async fn check_queued_relay(handshake: TestHandshake) -> io::Result<()> {
        let failures = match handshake {
            TestHandshake::Ready => 0,
            TestHandshake::Closed(count) => count,
            TestHandshake::Delayed => 1,
            TestHandshake::Restart { .. } => 2,
        };
        let restart = matches!(handshake, TestHandshake::Restart { .. });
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
        let mut assignment = serde_json::json!({"catalog":"game","network":"udp","method":"proxy"});
        if matches!(handshake, TestHandshake::Restart { kill_switch: true }) {
            assignment["failover"] = serde_json::json!(["proxy"]);
            assignment["kill_switch"] = serde_json::json!(true);
        }
        std::fs::write(
            &policy,
            serde_json::to_vec(&serde_json::json!({
                "version":1,"network":{"wan":"lo","lan_ipv4":["192.0.2.0/24"]},
                "methods":[{"id":"proxy","kind":"socks","managed":true,"credential_ref":format!("c_{}", "1".repeat(32))}],
                "catalogs":[{"id":"game","path":rules,"format":"source"}],
                "assignments":[assignment]
            }))?,
        )?;
        let config = serde_json::from_value(serde_json::json!({
            "generation":"1".repeat(32),"policy":policy,"slots":{"game":rules},
            "control":"127.0.0.1:0","listeners":listeners
        }))?;
        let state = RuntimePlan::start(config)?;
        let (send, input) = mpsc::channel(QUEUE_DEPTH);
        let oversized = vec![0; IPV4_UDP_LIMIT];
        let enqueue = |data| {
            let packet = Packet::queued(&state.udp_limits, data).unwrap();
            assert!(send.try_send(packet).is_ok());
        };
        let enqueue_batch = || {
            for data in [b"before".as_slice(), &oversized, b"after"] {
                enqueue(data);
            }
        };
        if restart {
            enqueue(b"warmup");
        } else {
            enqueue_batch();
        }
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        let reply = Reply::Socks(Arc::new(UdpSocket::bind("127.0.0.1:0").await?));
        let key = Key {
            source: client.local_addr()?,
            destination: Target::Domain(DOMAIN.to_owned(), 9443),
        };
        let answered = AtomicBool::new(false);
        let timeout = match handshake {
            TestHandshake::Delayed => Duration::from_secs(30),
            TestHandshake::Restart { .. } => Duration::from_secs(4),
            _ => Duration::from_secs(2),
        };
        time::timeout(timeout, async {
            tokio::select! {
                result = transfer(&state, &key, reply, input, &answered) => {
                    result?;
                    Err(io::Error::other("UDP flow closed before the test reply"))
                }
                result = async {
                    let mut buffer = [0; 64];
                    if restart {
                        let (mut original, _) = control.accept().await?;
                        assert!(matches!(socks::accept(&mut original).await?, socks::Incoming::Associate(_)));
                        socks::relay(&mut original, relay.local_addr()?).await?;
                        let (size, peer) = relay.recv_from(&mut buffer).await?;
                        assert_eq!(socks::decode_udp(&buffer[..size]).await?.1, b"warmup");
                        relay.send_to(&buffer[..size], peer).await?;
                        let size = client.recv(&mut buffer).await?;
                        assert_eq!(socks::decode_udp(&buffer[..size]).await?.1, b"warmup");
                        drop(original);
                    }
                    for attempt in 0..failures {
                        let (mut first, _) = control.accept().await?;
                        assert!(matches!(socks::accept(&mut first).await?, socks::Incoming::Associate(_)));
                        if restart && attempt == 0 {
                            enqueue_batch();
                        }
                        if handshake == TestHandshake::Delayed {
                            assert_eq!(first.read(&mut [0]).await?, 0);
                        }
                        drop(first);
                    }
                    let (mut stream, _) = control.accept().await?;
                    assert!(matches!(socks::accept(&mut stream).await?, socks::Incoming::Associate(_)));
                    if handshake == TestHandshake::Delayed {
                        time::sleep(Duration::from_secs(8)).await;
                    }
                    socks::relay(&mut stream, relay.local_addr()?).await?;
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
                    assert_eq!(answered.load(Relaxed), restart);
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
        assert_eq!(
            state.udp_limits.local_association_retries.load(Relaxed),
            failures + u64::from(restart)
        );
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
            .try_acquire_many_owned((limits.session_capacity - 3) as u32)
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
            .try_acquire_many_owned(state.udp_limits.session_capacity as u32)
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

        let full = state
            .udp_limits
            .buffers
            .clone()
            .try_acquire_many_owned(QUEUE_BYTES as u32)
            .unwrap();
        sessions.deliver(
            &state,
            new.clone(),
            Reply::Socks(socket.clone()),
            b"no buffer space",
        );
        assert!(sessions.sessions.contains_key(&stale));
        assert!(!sessions.sessions.contains_key(&new));
        assert_eq!(state.udp_limits.session_evictions.load(Relaxed), 0);
        assert_eq!(state.udp_limits.budget_drops.load(Relaxed), 1);
        drop(full);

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
