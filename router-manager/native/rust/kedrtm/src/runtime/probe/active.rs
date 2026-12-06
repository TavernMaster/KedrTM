use super::Targets;
use crate::policy::BalanceMode;
use crate::routing::{ProbeHost, ProbeTarget};
use crate::runtime::{
    dial_method,
    snapshot::RuntimePlan,
    socks::{self, Target},
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use http::{Method, Request, header};
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::{AbortHandle, Id, JoinSet};
use tokio::time::{self, MissedTickBehavior};
use tokio_rustls::TlsConnector;

const INTERVAL: Duration = Duration::from_secs(10);
pub(super) const BALANCE_INTERVAL: Duration = Duration::from_secs(2);
pub(super) const PROBE_WAIT: Duration = Duration::from_millis(1500);
const CONNECTION_LIMIT: usize = 4;
const FAILOVER_SLOTS: usize = 2;
const GROUP_TASKS: usize = 8;
const FAILURE_LIMIT: usize = 8;

type ProbeFailure = (usize, Measurement);

pub(in crate::runtime) struct ProbeSlots {
    shared: Semaphore,
    reserve: Semaphore,
    failovers: watch::Sender<usize>,
}

#[derive(Clone, Copy)]
pub(super) enum ProbeKind {
    Active,
    UrgentActive,
    Recovery,
    Failover,
}

pub(super) struct FailoverCheck<'a>(&'a watch::Sender<usize>);

impl Drop for FailoverCheck<'_> {
    fn drop(&mut self) {
        self.0.send_if_modified(|active| {
            *active -= 1;
            *active == 0
        });
    }
}

impl ProbeSlots {
    pub fn new() -> Self {
        Self {
            shared: Semaphore::new(CONNECTION_LIMIT - FAILOVER_SLOTS),
            reserve: Semaphore::new(FAILOVER_SLOTS),
            failovers: watch::channel(0).0,
        }
    }

    pub(super) fn track_failover(&self) -> FailoverCheck<'_> {
        self.failovers.send_if_modified(|active| {
            *active += 1;
            *active == 1
        });
        FailoverCheck(&self.failovers)
    }

    async fn sample<F>(&self, kind: ProbeKind, check: impl Fn() -> F) -> Outcome
    where
        F: Future<Output = Outcome>,
    {
        if matches!(kind, ProbeKind::Failover | ProbeKind::UrgentActive) {
            let _slot = tokio::select! {
                biased;
                slot = self.reserve.acquire() => slot,
                slot = self.shared.acquire() => slot,
            }
            .expect("probe slots stay open");
            return check().await;
        }

        let mut failovers = self.failovers.subscribe();
        loop {
            let can_borrow = *failovers.borrow_and_update() == 0;
            let (slot, borrowed) = tokio::select! {
                biased;
                _ = failovers.changed() => continue,
                slot = self.shared.acquire() => (slot, false),
                slot = self.reserve.acquire(), if can_borrow => (slot, true),
            };
            let _slot = slot.expect("probe slots stay open");
            if !borrowed {
                return check().await;
            }
            // Restart a routine probe that lent its slot to failover without recording a failure.
            tokio::select! {
                biased;
                _ = failovers.wait_for(|count| *count != 0) => (),
                outcome = check() => return outcome,
            }
        }
    }
}

#[derive(Clone, Serialize)]
pub(super) struct Measurement {
    pub(super) method: String,
    pub(super) attempts: u8,
    pub(super) failed: u8,
    #[serde(skip_serializing_if = "zero")]
    pub(super) unconfirmed: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) unavailable: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) stale: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) failures: Vec<Failure>,
}

#[derive(Clone, Serialize)]
pub(super) struct Failure {
    pub(super) address: String,
    pub(super) time: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) stage: Option<&'static str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) shared: bool,
}

impl Measurement {
    pub(super) fn new(method: String) -> Self {
        Self {
            method,
            attempts: 0,
            failed: 0,
            unconfirmed: 0,
            latency_ms: None,
            unavailable: false,
            stale: false,
            failures: Vec::new(),
        }
    }

    pub(super) fn finish_latency(&mut self, total: Duration) {
        let passed = self.attempts - self.failed;
        if passed != 0 {
            let average = total / u32::from(passed) + Duration::from_micros(500);
            self.latency_ms = Some((average.as_millis() as u64).max(1));
        }
    }
}

fn zero(count: &u8) -> bool {
    *count == 0
}

pub(super) enum Outcome {
    Passed(Duration),
    Failed,
    Unconfirmed,
}

struct PendingGroup {
    group: Arc<Targets>,
    urgent: bool,
}

fn queue_before_background(pending: &mut VecDeque<PendingGroup>, request: PendingGroup) {
    let index = pending
        .iter()
        .position(|queued| !queued.urgent)
        .unwrap_or(pending.len());
    pending.insert(index, request);
}

struct RunningGroup {
    request: PendingGroup,
    task: AbortHandle,
    aborting: bool,
    due: bool,
    expedite: bool,
}

impl RunningGroup {
    fn abort(&mut self) {
        self.aborting = true;
        self.task.abort();
    }
}

fn prioritize_requested_checks(
    groups: &BTreeMap<String, Arc<Targets>>,
    pending: &mut VecDeque<PendingGroup>,
    running: &mut HashMap<Id, RunningGroup>,
) {
    for group in groups.values().filter(|group| group.methods.len() > 1) {
        if !std::mem::take(&mut group.observed.lock().unwrap().check_requested) {
            continue;
        }
        if let Some(job) = running
            .values_mut()
            .find(|job| Arc::ptr_eq(&job.request.group, group))
        {
            job.expedite = true;
            if !job.request.urgent && !job.aborting {
                job.abort();
            }
        } else {
            pending.retain(|queued| !Arc::ptr_eq(&queued.group, group));
            queue_before_background(
                pending,
                PendingGroup {
                    group: group.clone(),
                    urgent: true,
                },
            );
        }
    }
}

pub(in crate::runtime) async fn run(state: Arc<RuntimePlan>) -> io::Result<()> {
    let mut timer = time::interval(BALANCE_INTERVAL);
    let mut next_regular = time::Instant::now();
    let mut policy = state.probe_changes();
    let active_groups = || {
        state
            .committed()
            .probes
            .iter()
            .filter(|(_, group)| !group.passive)
            .map(|(id, group)| (id.clone(), group.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    let mut groups = active_groups();
    let mut pending = VecDeque::<PendingGroup>::new();
    let mut running = HashMap::<Id, RunningGroup>::new();
    let mut workers = JoinSet::new();
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        while workers.len() < GROUP_TASKS {
            let Some(request) = pending.pop_front() else {
                break;
            };
            let task = workers.spawn(measure_group(
                state.clone(),
                request.group.clone(),
                request.urgent,
            ));
            running.insert(
                task.id(),
                RunningGroup {
                    request,
                    task,
                    aborting: false,
                    due: false,
                    expedite: false,
                },
            );
        }
        // The socket budget only helps once an urgent group has a worker.
        // Yield one background worker at a time and let its round retry.
        if pending.front().is_some_and(|request| request.urgent)
            && !running.values().any(|job| job.aborting)
            && let Some(job) = running.values_mut().find(|job| !job.request.urgent)
        {
            job.due = true;
            job.abort();
        }
        tokio::select! {
            _ = policy.changed() => {
                let next = active_groups();
                let retained = |group: &Arc<Targets>| {
                    next.get(&group.id).is_some_and(|new| Arc::ptr_eq(group, new))
                };
                pending.retain(|request| retained(&request.group));
                for job in running.values_mut() {
                    if !retained(&job.request.group) {
                        job.due = false;
                        job.expedite = false;
                        job.abort();
                    }
                }
                // New rules can use the released probe slots immediately.
                for (id, group) in next.iter().rev() {
                    if !groups.get(id).is_some_and(|old| Arc::ptr_eq(old, group)) {
                        queue_before_background(&mut pending, PendingGroup { group: group.clone(), urgent: false });
                    }
                }
                if groups.is_empty() && !next.is_empty() {
                    timer.reset();
                    next_regular = time::Instant::now() + INTERVAL;
                }
                groups = next;
                // Traffic can request checks after publication and before this
                // worker observes the new group through the policy watch.
                prioritize_requested_checks(&groups, &mut pending, &mut running);
            }
            _ = state.active_probe_wake.notified() => {
                prioritize_requested_checks(&groups, &mut pending, &mut running);
            }
            tick = timer.tick(), if !groups.is_empty() => {
                let regular = tick >= next_regular;
                if regular { next_regular = tick + INTERVAL; }
                let eligible = |g: &Targets| regular || g.methods.len() > 1;
                let mut scheduled: HashSet<_> = pending.iter().map(|request| request.group.id.as_str()).collect();
                for job in running.values_mut() {
                    let group = &job.request.group;
                    if groups.get(&group.id).is_some_and(|g| Arc::ptr_eq(g, group)) {
                        job.due |= eligible(group);
                        scheduled.insert(group.id.as_str());
                    }
                }
                let due: Vec<_> = groups.values()
                    .filter(|g| eligible(g) && !scheduled.contains(g.id.as_str()))
                    .map(|group| PendingGroup { group: group.clone(), urgent: false }).collect();
                pending.extend(due);
            }
            Some(result) = workers.join_next_with_id(), if !workers.is_empty() => {
                let id = match result {
                    Ok((id, result)) => { result?; id }
                    Err(error) if error.is_cancelled() => error.id(),
                    Err(error) => return Err(io::Error::other(error)),
                };
                if let Some(mut job) = running.remove(&id) {
                    if job.expedite {
                        job.request.urgent = true;
                        queue_before_background(&mut pending, job.request);
                    } else if job.due {
                        job.request.urgent = false;
                        pending.push_back(job.request);
                    }
                }
            }
        }
    }
}

async fn measure_group(
    state: Arc<RuntimePlan>,
    group: Arc<Targets>,
    urgent: bool,
) -> io::Result<()> {
    if state.with_current_probe(&group, || ()).is_none() {
        return Ok(());
    }
    super::super::udp::schedule_udp_recovery(&state, &group);
    let (selected, mut selection) = {
        let observed = group.observed.lock().unwrap();
        let targets = group.active_targets(&observed);
        let mut selection = observed.selection.clone();
        if observed.tested != *targets {
            selection.reset_streaks();
        }
        (Arc::<[ProbeTarget]>::from(targets.as_ref()), selection)
    };
    if selected.is_empty() {
        return Ok(());
    }
    let _priority = urgent.then(|| state.probe_slots.track_failover());
    let kind = if urgent {
        ProbeKind::UrgentActive
    } else {
        ProbeKind::Active
    };
    let incumbent = selection.selected;
    let balances_connections = group.balance != BalanceMode::Priority;
    // Each path can report at most one partial result per round.
    let (first_failure, mut failures) = mpsc::channel::<ProbeFailure>(group.methods.len().max(1));
    let mut workers = JoinSet::new();
    for (index, method) in group.methods.iter().cloned().enumerate() {
        let state = state.clone();
        let group = group.clone();
        let targets = selected.clone();
        let report = (group.methods.len() > 1
            && (index == incumbent || balances_connections && selection.available(index)))
        .then(|| (index, first_failure.clone()));
        workers.spawn(async move {
            let zapret_mark = group.zapret_marks.get(&method).copied();
            let sample = measure_path(
                &state,
                method,
                group.resolver.as_ref(),
                &targets,
                kind,
                zapret_mark,
                report,
            )
            .await;
            (index, sample)
        });
    }
    drop(first_failure);
    let mut results = vec![None; group.methods.len()];
    let mut previous = None;
    while !workers.is_empty() {
        tokio::select! {
            Some(result) = workers.join_next() => {
                let (index, sample) = result.map_err(io::Error::other)?;
                results[index] = Some(sample);
            }
            Some((index, partial)) = failures.recv() => {
                if results[index].is_none() {
                    results[index] = Some(partial);
                }
            }
        }
        let blocked = group.kill_switch && selection.selected == results.len();
        let switched = (blocked || !workers.is_empty())
            && selection.promote_confirmed_reserve(&results, group.balance, group.kill_switch);
        let member_unavailable = balances_connections
            && !workers.is_empty()
            && selection.exclude_failed_members(&results);
        if switched || member_unavailable {
            state.with_current_probe(&group, || {
                let mut observed = group.observed.lock().unwrap();
                if *selected != *group.active_targets(&observed) {
                    return;
                }
                // Publish the checks that changed routing. Pending paths keep
                // their last sample until the round completes.
                let previous = previous.get_or_insert_with(|| {
                    if observed.tested == *selected {
                        std::mem::take(&mut observed.measurements)
                    } else {
                        Vec::new()
                    }
                });
                observed.measurements = results
                    .iter()
                    .zip(&group.methods)
                    .enumerate()
                    .filter_map(|(index, (sample, method))| {
                        let last = previous.iter().find(|row| row.method == *method);
                        let mut row = if let Some(sample) = sample {
                            let mut fresh = sample.clone();
                            keep_failures(&mut fresh, last);
                            fresh
                        } else {
                            let mut last = last?.clone();
                            last.stale = true;
                            last
                        };
                        row.unavailable = !selection.available(index);
                        Some(row)
                    })
                    .collect();
                observed.tested = selected.to_vec();
                observed.selection = selection.clone();
                drop(observed);
                group.changes.send_replace(());
            });
        }
    }
    let mut samples = results.into_iter().map(Option::unwrap).collect::<Vec<_>>();
    let round = selection.observe(&mut samples, group.balance);
    if selection.needs_direct(&round, group.single, group.kill_switch) {
        if state.with_current_probe(&group, || ()).is_none() {
            return Ok(());
        }
        samples.push(
            measure_path(
                &state,
                "direct".to_owned(),
                group.resolver.as_ref(),
                &selected,
                kind,
                None,
                None,
            )
            .await,
        );
    }
    state.with_current_probe(&group, || {
        let mut observed = group.observed.lock().unwrap();
        if *selected != *group.active_targets(&observed) {
            return;
        }
        let changed_targets = selection.apply(
            round,
            &samples,
            selected.len(),
            group.single,
            group.kill_switch,
            || group.rotate_targets(&mut observed),
        );
        if changed_targets {
            selection.reset_streaks();
        } else {
            if observed.tested == *selected {
                let previous = previous.as_ref().unwrap_or(&observed.measurements);
                for sample in &mut samples {
                    let last = previous.iter().find(|row| row.method == sample.method);
                    keep_failures(sample, last);
                }
            }
            observed.tested = selected.to_vec();
            observed.tested_at = Some(Instant::now());
            observed.measurements = samples;
        }
        let route_changed = observed
            .selection
            .route_changed(&selection, group.balance != BalanceMode::Priority);
        observed.selection = selection;
        drop(observed);
        if route_changed {
            group.changes.send_replace(());
        }
    });
    Ok(())
}

fn keep_failures(sample: &mut Measurement, previous: Option<&Measurement>) {
    if let Some(previous) = previous {
        let remaining = FAILURE_LIMIT.saturating_sub(sample.failures.len());
        sample
            .failures
            .extend(previous.failures.iter().take(remaining).cloned());
    }
}

async fn measure_path(
    state: &RuntimePlan,
    method: String,
    resolver: Option<&Value>,
    targets: &[ProbeTarget],
    kind: ProbeKind,
    zapret_mark: Option<u32>,
    mut first_failure: Option<(usize, mpsc::Sender<ProbeFailure>)>,
) -> Measurement {
    let mut sample = Measurement::new(method);
    let mut total = Duration::ZERO;
    let mut checks: FuturesUnordered<_> = targets
        .iter()
        .map(|target| async {
            let destination = match &target.host {
                ProbeHost::Address(address) => {
                    Target::Address(SocketAddr::new(*address, target.port))
                }
                ProbeHost::Domain(domain) => Target::Domain(domain.clone(), target.port),
            };
            let tls_name = target.tls.then(|| destination.domain());
            let outcome = sample_once(
                state,
                &sample.method,
                resolver,
                &destination,
                tls_name,
                kind,
                zapret_mark,
            )
            .await;
            (destination, outcome)
        })
        .collect();
    // Targets share the global connection limit. An unreachable first target
    // must not delay starting independent checks on the same path.
    while let Some((destination, outcome)) = checks.next().await {
        match outcome {
            Outcome::Passed(delay) => {
                sample.attempts += 1;
                total += delay;
            }
            Outcome::Failed => {
                sample.attempts += 1;
                sample.failed += 1;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                sample.failures.push(Failure {
                    address: destination.authority(),
                    time: now.as_secs(),
                    stage: None,
                    shared: false,
                });
                if !checks.is_empty()
                    && let Some((index, report)) = first_failure.take()
                {
                    let mut partial = sample.clone();
                    partial.finish_latency(total);
                    partial.stale = true;
                    let _ = report.try_send((index, partial));
                }
            }
            Outcome::Unconfirmed => sample.unconfirmed += 1,
        }
    }
    drop(checks);
    sample.finish_latency(total);
    sample
}

pub(super) async fn sample_once(
    state: &RuntimePlan,
    method: &str,
    resolver: Option<&Value>,
    destination: &Target,
    tls_name: Option<&str>,
    kind: ProbeKind,
    zapret_mark: Option<u32>,
) -> Outcome {
    let verify_http = matches!(kind, ProbeKind::Active | ProbeKind::UrgentActive);
    state
        .probe_slots
        .sample(kind, || {
            sample_connection(
                state,
                method,
                resolver,
                destination,
                tls_name,
                verify_http,
                zapret_mark,
            )
        })
        .await
}

pub(super) async fn try_spare_tls_probe(
    state: &RuntimePlan,
    method: &str,
    resolver: Option<&Value>,
    destination: &Target,
    tls_name: &str,
    zapret_mark: Option<u32>,
) -> Option<Outcome> {
    let _slot = state.probe_slots.shared.try_acquire().ok()?;
    Some(
        sample_connection(
            state,
            method,
            resolver,
            destination,
            Some(tls_name),
            false,
            zapret_mark,
        )
        .await,
    )
}

async fn sample_connection(
    state: &RuntimePlan,
    method: &str,
    resolver: Option<&Value>,
    destination: &Target,
    tls_name: Option<&str>,
    verify_http: bool,
    zapret_mark: Option<u32>,
) -> Outcome {
    let check = || async {
        let begin = Instant::now();
        let stream = dial_method(
            state,
            method,
            resolver,
            destination,
            zapret_mark,
            socks::FAILOVER_CONNECT_WAIT,
        )
        .await?;
        if let Some(name) = tls_name {
            let delay = verify_tls(state.dns().tls(), stream, name, verify_http, begin).await?;
            return Ok::<_, io::Error>(Outcome::Passed(delay));
        }
        // The local gateway can acknowledge CONNECT while its remote dial or
        // protocol handshake is pending.
        if !state.listeners.contains_key(method) {
            return Ok(Outcome::Passed(begin.elapsed()));
        }
        if !verify_http
            && matches!(time::timeout(Duration::from_millis(250), stream.peek(&mut [0])).await, Ok(Ok(n)) if n > 0)
        {
            return Ok(Outcome::Passed(begin.elapsed()));
        }
        Ok(Outcome::Unconfirmed)
    };
    match time::timeout(PROBE_WAIT, check()).await {
        Ok(Ok(sample)) => sample,
        _ => Outcome::Failed,
    }
}

async fn verify_tls(
    connector: &TlsConnector,
    stream: TcpStream,
    host: &str,
    verify_http: bool,
    started: Instant,
) -> io::Result<Duration> {
    let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    let stream = connector.connect(name, stream).await?;
    let delay = started.elapsed();
    if verify_http {
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(8192)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        let request = Request::builder()
            .method(Method::HEAD)
            .uri("/")
            .header(header::HOST, host)
            .header(header::CONNECTION, "close")
            .body(Empty::<bytes::Bytes>::new())
            .map_err(io::Error::other)?;
        let response = sender.send_request(request);
        tokio::pin!(connection, response);
        let result = tokio::select! {
            biased;
            response = &mut response => response,
            closed = &mut connection => {
                closed.map_err(io::Error::other)?;
                response.await
            }
        };
        result.map_err(io::Error::other)?;
    }
    Ok(delay)
}
