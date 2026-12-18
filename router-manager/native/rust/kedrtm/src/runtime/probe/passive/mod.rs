use super::Targets;
use super::active::{Failure, Measurement, Outcome, ProbeKind, sample_once, try_spare_tls_probe};
use super::selection::best_path;
use crate::routing::TARGET_LIMIT;
use crate::runtime::{snapshot::RuntimePlan, socks::Target};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::ops::Bound::{Excluded, Included, Unbounded};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;
use tokio::task::{AbortHandle, Id, JoinSet};
use tokio::time;

mod client;
pub(in crate::runtime) use client::{Client, TLS_RESPONSE_WAIT};

const WINDOW: Duration = Duration::from_secs(45);
const INTERVAL: Duration = Duration::from_secs(2);
const COOLDOWN: Duration = Duration::from_secs(2);
const RECOVERY_INTERVAL: Duration = Duration::from_secs(45);
const SAMPLES: usize = 12;
const FAILURE_THRESHOLD: u8 = 3;
const GROUP_TASKS: usize = 8;
const TLS_RESPONSE_TIMEOUT: &str = "tls_response_timeout";
const TLS_CONFIRMATION_DELAY: Duration = Duration::from_millis(750);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Endpoint {
    destination: Target,
    server_name: Option<String>,
}

struct Sample {
    endpoint: Endpoint,
    at: Instant,
    checked: Option<Instant>,
    wall_time: u64,
    latency: Duration,
    stage: Option<&'static str>,
    failures: u8,
    shared: bool,
}

impl Sample {
    fn needs_check(&self) -> bool {
        match self.stage {
            None => false,
            Some("first_response_timeout" | "dns") => self.failures == FAILURE_THRESHOLD,
            Some(_) => true,
        }
    }

    fn pending_check(&self, now: Instant) -> bool {
        self.needs_check()
            && now.saturating_duration_since(self.at) <= WINDOW
            && self.checked.is_none_or(|checked| self.at > checked)
    }
}

#[derive(Default)]
pub(super) struct ClientHealth {
    samples: VecDeque<Sample>,
    verified: Option<(Instant, Vec<Measurement>)>,
    next_check: Option<Instant>,
    epoch: u64,
    recovery: Option<(Instant, Arc<[Endpoint]>)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Route {
    selected: usize,
    epoch: u64,
}

#[derive(Clone)]
struct Check {
    targets: Arc<[Endpoint]>,
    route: Route,
    recovering: bool,
    stagger_confirmation: bool,
}

struct ScheduledConfirmation {
    earliest: time::Instant,
    probe: JoinSet<Option<Measurement>>,
}

struct RunningCheck {
    group: Arc<Targets>,
    task: AbortHandle,
    check: Check,
    aborting: bool,
}

impl RunningCheck {
    fn abort(&mut self) {
        self.aborting = true;
        self.task.abort();
    }

    fn failover_obsolete(&self, state: &RuntimePlan) -> bool {
        !self.check.recovering
            && state
                .with_current_probe(&self.group, || {
                    let mut observed = self.group.observed.lock().unwrap();
                    if observed.clients.route(observed.selection.selected) != self.check.route {
                        return true;
                    }
                    let now = Instant::now();
                    if observed.clients.has_failures(&self.check.targets, now) {
                        return false;
                    }
                    observed.clients.retry_failures(&self.check.targets, now);
                    true
                })
                .unwrap_or(true)
    }
}

impl Check {
    fn winner(&self, samples: &[Measurement]) -> usize {
        let current = self.route.selected;
        let confirmed = samples[current].passed();
        if self.recovering {
            return (0..current)
                .find(|&index| samples[index].passed() > 0 && samples[index].passed() >= confirmed)
                .unwrap_or(current);
        }
        let best = best_path(samples, current);
        if samples[best].passed() > confirmed {
            best
        } else {
            current
        }
    }

    fn clean_reserve(
        &self,
        samples: &[Measurement],
        proxy_count: usize,
        expected: Option<usize>,
    ) -> Option<usize> {
        if self.recovering || samples[self.route.selected].failed == 0 {
            return None;
        }
        let candidate = expected.unwrap_or_else(|| best_path(samples, self.route.selected));
        samples[..proxy_count]
            .get(candidate)
            .filter(|sample| usize::from(sample.passed()) == self.targets.len())
            .map(|_| candidate)
    }
}

impl ClientHealth {
    fn route(&self, selected: usize) -> Route {
        Route {
            selected,
            epoch: self.epoch,
        }
    }

    fn record(&mut self, mut update: Sample) -> bool {
        let mut withdrawn = false;
        self.samples.retain(|sample| {
            let fresh = update.at.saturating_duration_since(sample.at) <= WINDOW;
            withdrawn |= !fresh && sample.needs_check();
            fresh
        });
        if let Some(index) = self
            .samples
            .iter()
            .position(|sample| sample.endpoint == update.endpoint)
        {
            let previous = &self.samples[index];
            if update.at < previous.at {
                return withdrawn;
            }
            update.checked = previous.checked;
            if update.stage.is_some() {
                update.failures = (previous.failures + 1).min(FAILURE_THRESHOLD);
            }
            withdrawn |= previous.needs_check() && !update.needs_check();
            self.samples.remove(index);
        } else if self.samples.len() == SAMPLES {
            withdrawn |= self
                .samples
                .pop_front()
                .is_some_and(|sample| sample.needs_check());
        }
        let wake = update.needs_check() || withdrawn;
        self.samples.push_back(update);
        wake
    }

    pub(super) fn recent_verified(&self, now: Instant) -> &[Measurement] {
        self.verified
            .as_ref()
            .filter(|(at, _)| now.saturating_duration_since(*at) <= WINDOW)
            .map_or(&[], |(_, samples)| samples.as_slice())
    }

    pub(super) fn has_recent_probe(&self, method: &str) -> bool {
        self.recent_verified(Instant::now())
            .iter()
            .any(|sample| sample.method == method && sample.attempts != 0)
    }

    pub(super) fn status(&self, selected: Option<&str>) -> Vec<Measurement> {
        let now = Instant::now();
        let mut results = self.recent_verified(now).to_vec();
        if let Some(selected) = selected {
            let mut current = Measurement::new(selected.to_owned());
            let mut total = Duration::ZERO;
            for sample in self
                .samples
                .iter()
                .rev()
                .filter(|sample| now.saturating_duration_since(sample.at) <= WINDOW)
            {
                current.attempts += 1;
                if let Some(stage) = sample.stage {
                    current.failed += 1;
                    if current.failures.len() < 8 {
                        current.failures.push(Failure {
                            address: sample.endpoint.destination.authority(),
                            time: sample.wall_time,
                            stage: Some(stage),
                            shared: sample.shared,
                        });
                    }
                } else {
                    total += sample.latency;
                }
            }
            if current.attempts != 0 {
                current.finish_latency(total);
                if let Some(past) = results.iter_mut().find(|sample| sample.method == selected) {
                    *past = current;
                } else {
                    results.push(current);
                }
            }
        }
        results
    }

    fn failure_due(&self, now: Instant) -> bool {
        self.next_check.is_none_or(|next| now >= next)
            && self.samples.iter().any(|sample| sample.pending_check(now))
    }

    fn has_failures(&self, targets: &[Endpoint], now: Instant) -> bool {
        targets.iter().all(|endpoint| {
            self.samples.iter().any(|sample| {
                sample.endpoint == *endpoint
                    && sample.needs_check()
                    && now.saturating_duration_since(sample.at) <= WINDOW
            })
        })
    }

    fn retry_failures(&mut self, targets: &[Endpoint], now: Instant) {
        for sample in &mut self.samples {
            if targets.contains(&sample.endpoint)
                && sample.needs_check()
                && now.saturating_duration_since(sample.at) <= WINDOW
            {
                sample.checked = None;
                self.next_check = None;
            }
        }
    }

    fn next_failure(&mut self, route: Route, now: Instant) -> Option<Check> {
        if self.next_check.is_some_and(|next| now < next) {
            return None;
        }
        let mut tls_stall = false;
        let targets = self
            .samples
            .iter_mut()
            .rev()
            .filter(|sample| sample.pending_check(now))
            .take(TARGET_LIMIT)
            .map(|sample| {
                sample.checked = Some(sample.at);
                tls_stall = sample.stage == Some(TLS_RESPONSE_TIMEOUT);
                sample.endpoint.clone()
            })
            .collect::<Vec<_>>();
        if targets.is_empty() {
            return None;
        }
        self.next_check = Some(now + COOLDOWN);
        Some(Check {
            stagger_confirmation: tls_stall && targets.len() == 1,
            targets: targets.into(),
            route,
            recovering: false,
        })
    }

    fn next_recovery(&mut self, route: Route, now: Instant) -> Option<Check> {
        let (after, targets) = self.recovery.as_mut()?;
        if now < *after
            || self.samples.iter().any(|sample| sample.pending_check(now))
            || !self.samples.iter().any(|sample| {
                sample.stage.is_none() && now.saturating_duration_since(sample.at) <= WINDOW
            })
        {
            return None;
        }
        *after = now + RECOVERY_INTERVAL;
        Some(Check {
            targets: targets.clone(),
            route,
            recovering: true,
            stagger_confirmation: false,
        })
    }
}

pub(in crate::runtime) async fn run_clients(state: Arc<RuntimePlan>) -> io::Result<()> {
    let mut timer = time::interval(INTERVAL);
    let mut groups_changed = state.probe_changes();
    let mut workers = JoinSet::new();
    let mut running = HashMap::<Id, RunningCheck>::new();
    let mut last_started = String::new();
    timer.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
    loop {
        let snapshot = state.committed();
        for job in running.values_mut() {
            if !job.aborting
                && (!snapshot
                    .probes
                    .get(&job.group.id)
                    .is_some_and(|group| Arc::ptr_eq(group, &job.group))
                    || job.failover_obsolete(&state))
            {
                job.abort();
            }
        }
        // Continue after the last group served when all worker slots were occupied.
        let groups = snapshot
            .probes
            .range::<str, _>((Excluded(last_started.as_str()), Unbounded))
            .chain(
                snapshot
                    .probes
                    .range::<str, _>((Unbounded, Included(last_started.as_str()))),
            )
            .filter(|(_, group)| group.passive);
        let mut started = None;
        let mut failure_waiting = false;
        for (id, group) in groups.clone() {
            if !state
                .with_current_probe(group, || {
                    let observed = group.observed.lock().unwrap();
                    can_check(group, observed.selection.selected)
                        && observed.clients.failure_due(Instant::now())
                })
                .unwrap_or(false)
            {
                continue;
            }
            if let Some(job) = running
                .values_mut()
                .find(|job| Arc::ptr_eq(&job.group, group))
            {
                if job.check.recovering {
                    if !job.aborting {
                        job.abort();
                    }
                    failure_waiting = true;
                }
                continue;
            }
            if workers.len() == GROUP_TASKS {
                failure_waiting = true;
                continue;
            }
            if let Some(check) = state
                .with_current_probe(group, || next_group_check(group, false))
                .flatten()
            {
                start_check(&state, &mut workers, &mut running, group, check);
                started = Some(id);
            }
        }
        if failure_waiting
            && workers.len() == GROUP_TASKS
            && !running.values().any(|job| job.aborting)
            && let Some(job) = running.values_mut().find(|job| job.check.recovering)
        {
            job.abort();
        }
        if !failure_waiting {
            for (id, group) in groups {
                if workers.len() == GROUP_TASKS {
                    break;
                }
                if running.values().any(|job| Arc::ptr_eq(&job.group, group)) {
                    continue;
                }
                if let Some(check) = state
                    .with_current_probe(group, || next_group_check(group, true))
                    .flatten()
                {
                    start_check(&state, &mut workers, &mut running, group, check);
                    started = Some(id);
                }
            }
        }
        if let Some(id) = started {
            last_started.clone_from(id);
        }

        tokio::select! {
            _ = timer.tick(), if snapshot.probes.values().any(|g| g.passive) => (),
            _ = state.probe_wake.notified() => (),
            _ = groups_changed.changed() => timer.reset(),
            Some(result) = workers.join_next_with_id(), if !workers.is_empty() => {
                let (id, cancelled) = match result {
                    Ok((id, result)) => { result?; (id, false) }
                    Err(error) if error.is_cancelled() => (error.id(), true),
                    Err(error) => return Err(io::Error::other(error)),
                };
                if let Some(job) = running.remove(&id)
                    && cancelled
                    && job.check.recovering
                {
                    state.with_current_probe(&job.group, || {
                        let mut observed = job.group.observed.lock().unwrap();
                        if observed.clients.route(observed.selection.selected) == job.check.route
                            && let Some((after, _)) = &mut observed.clients.recovery
                        {
                            *after = Instant::now() + INTERVAL;
                        }
                    });
                }
            }
        }
    }
}

fn start_check(
    state: &Arc<RuntimePlan>,
    workers: &mut JoinSet<io::Result<()>>,
    running: &mut HashMap<Id, RunningCheck>,
    group: &Arc<Targets>,
    check: Check,
) {
    let task = workers.spawn(check_group(state.clone(), group.clone(), check.clone()));
    running.insert(
        task.id(),
        RunningCheck {
            group: group.clone(),
            task,
            check,
            aborting: false,
        },
    );
}

fn can_check(group: &Targets, selected: usize) -> bool {
    group.path(selected).is_some() && (!group.kill_switch || group.methods.len() > 1)
}

fn next_group_check(group: &Targets, recovering: bool) -> Option<Check> {
    let mut observed = group.observed.lock().unwrap();
    let selected = observed.selection.selected;
    if !can_check(group, selected) {
        return None;
    }
    let route = observed.clients.route(selected);
    let now = Instant::now();
    if recovering {
        observed.clients.next_recovery(route, now)
    } else {
        observed.clients.next_failure(route, now)
    }
}

async fn check_group(state: Arc<RuntimePlan>, group: Arc<Targets>, check: Check) -> io::Result<()> {
    if state.with_current_probe(&group, || ()).is_none() {
        return Ok(());
    }
    let started = Instant::now();
    let _priority = (!check.recovering).then(|| state.probe_slots.track_failover());
    let (reserve_ready, confirmation) = staggered_confirmation(&state, &group, &check).unzip();
    let (mut results, clean_reserve) =
        check_paths(&state, &group, &check, None, None, reserve_ready).await?;
    let mut winner = clean_reserve.unwrap_or_else(|| check.winner(&results));
    if winner != check.route.selected {
        let incumbent = &results[check.route.selected];
        let incomplete =
            usize::from(incumbent.attempts + incumbent.unconfirmed) < check.targets.len();
        let prefetched = confirmation.and_then(|confirmation| {
            // Prompt failures can start a fresh confirmation immediately.
            (time::Instant::now() >= confirmation.earliest
                && usize::from(incumbent.failed) == check.targets.len())
            .then_some(confirmation.probe)
        });
        if check.recovering || incomplete || incumbent.passed() != 0 {
            time::sleep(Duration::from_secs(1)).await;
        }
        if state.with_current_probe(&group, || ()).is_none() {
            return Ok(());
        }
        let confirmed;
        (results, confirmed) =
            check_paths(&state, &group, &check, clean_reserve, prefetched, None).await?;
        if winner != confirmed.unwrap_or_else(|| check.winner(&results)) {
            winner = check.route.selected;
        }
    }
    state.with_current_probe(&group, || {
        let mut observed = group.observed.lock().unwrap();
        if observed.clients.route(observed.selection.selected) != check.route {
            return;
        }
        let now = Instant::now();
        if !check.recovering && !observed.clients.has_failures(&check.targets, now) {
            observed.clients.retry_failures(&check.targets, now);
            return;
        }
        if !check.recovering
            || !observed
                .clients
                .samples
                .iter()
                .any(|sample| sample.pending_check(now))
        {
            if results.iter().any(|sample| sample.passed() != 0) {
                // A reset after an actual reply can be transient. Withdraw that
                // penalty only after checking the very same destination. A
                // connect failure or an unanswered upload still needs a reserve.
                if group.auto_balance()
                    && !check.recovering
                    && winner == check.route.selected
                    && usize::from(results[winner].passed()) == check.targets.len()
                    && let Some(method) = group.methods.get(winner)
                {
                    for sample in &observed.clients.samples {
                        if sample.stage == Some("tcp_stream")
                            && check.targets.contains(&sample.endpoint)
                        {
                            group.record_path(
                                &state.stability,
                                &sample.endpoint.destination,
                                method,
                                false,
                                started,
                            );
                        }
                    }
                }
                results.retain(|sample| sample.attempts != 0 || sample.unconfirmed != 0);
                observed.clients.verified = Some((Instant::now(), results));
                if winner != check.route.selected {
                    observed.selection.selected = winner;
                    observed.clients.epoch = observed.clients.epoch.wrapping_add(1);
                    observed.clients.samples.clear();
                    observed.clients.recovery = (winner > 0)
                        .then(|| (Instant::now() + RECOVERY_INTERVAL, check.targets.clone()));
                    group.changes.send_replace(());
                }
            } else if !check.recovering
                && results.len() > 1
                && results.iter().all(|sample| {
                    usize::from(sample.failed) == check.targets.len() && sample.unconfirmed == 0
                })
            {
                for sample in &mut observed.clients.samples {
                    if check.targets.contains(&sample.endpoint) {
                        sample.shared = true;
                    }
                }
            }
        }
    });
    Ok(())
}

fn staggered_confirmation(
    state: &Arc<RuntimePlan>,
    group: &Arc<Targets>,
    check: &Check,
) -> Option<(oneshot::Sender<()>, ScheduledConfirmation)> {
    if !check.stagger_confirmation {
        return None;
    }
    let index = check.route.selected;
    let method = group.path(index)?.to_owned();
    let earliest = time::Instant::now() + TLS_CONFIRMATION_DELAY;
    let endpoint = check.targets.first()?.clone();
    let (state, group) = (state.clone(), group.clone());
    let (reserve_ready, ready) = oneshot::channel();
    let mut probe = JoinSet::new();
    probe.spawn(async move {
        ready.await.ok()?;
        time::sleep_until(earliest).await;
        let outcome = try_spare_tls_probe(
            &state,
            &method,
            group.resolver.as_ref(),
            &endpoint.destination,
            endpoint.server_name.as_deref()?,
            group.zapret_marks.get(&method).copied(),
        )
        .await?;
        let mut sample = Measurement::new(method);
        let mut total = Duration::ZERO;
        record_probe(&mut sample, &endpoint, outcome, &mut total);
        sample.finish_latency(total);
        Some(sample)
    });
    Some((reserve_ready, ScheduledConfirmation { earliest, probe }))
}

async fn check_paths(
    state: &Arc<RuntimePlan>,
    group: &Arc<Targets>,
    check: &Check,
    expected: Option<usize>,
    mut prefetched: Option<JoinSet<Option<Measurement>>>,
    mut reserve_ready: Option<oneshot::Sender<()>>,
) -> io::Result<(Vec<Measurement>, Option<usize>)> {
    let mut workers = JoinSet::new();
    let mut results = Vec::new();
    let mut watch_failure = !check.recovering && check.targets.len() > 1;
    let kind = if check.recovering {
        ProbeKind::Recovery
    } else {
        ProbeKind::Failover
    };
    let (report, mut first_failure) = oneshot::channel();
    let mut report = watch_failure.then_some(report);
    for (index, method) in group
        .methods
        .iter()
        .map(String::as_str)
        .chain((!group.kill_switch).then_some("direct"))
        .enumerate()
    {
        if check.recovering && index > check.route.selected {
            break;
        }
        results.push(Measurement::new(method.to_owned()));
        let state = state.clone();
        let group = group.clone();
        let method = method.to_owned();
        let targets = check.targets.clone();
        let report = if index == check.route.selected {
            report.take()
        } else {
            None
        };
        let confirmation = if index == check.route.selected {
            prefetched.take()
        } else {
            None
        };
        workers.spawn(async move {
            let sample = if let Some(mut pending) = confirmation
                && let Some(result) = pending.join_next().await
                && let Some(sample) = result.map_err(io::Error::other)?
            {
                sample
            } else {
                measure_path(&state, &group, method, &targets, kind, report).await
            };
            Ok::<_, io::Error>((index, sample))
        });
    }
    while !workers.is_empty() {
        tokio::select! {
            biased;
            Some(result) = workers.join_next() => {
                let (index, sample) = result.map_err(io::Error::other)??;
                if index != check.route.selected
                    && usize::from(sample.passed()) == check.targets.len()
                    && let Some(ready) = reserve_ready.take()
                {
                    let _ = ready.send(());
                }
                results[index] = sample;
                if index == check.route.selected {
                    watch_failure = false;
                }
            }
            result = &mut first_failure, if watch_failure => {
                watch_failure = false;
                if let Ok(sample) = result {
                    results[check.route.selected] = sample;
                }
            }
        }
        // A proxy with no losses can finish the round once the incumbent has a confirmed loss.
        // An early choice must pass again before routing is updated.
        if !workers.is_empty()
            && let Some(reserve) = check.clean_reserve(&results, group.methods.len(), expected)
        {
            return Ok((results, Some(reserve)));
        }
    }
    Ok((results, None))
}

async fn measure_path(
    state: &RuntimePlan,
    group: &Targets,
    method: String,
    targets: &[Endpoint],
    kind: ProbeKind,
    mut report: Option<oneshot::Sender<Measurement>>,
) -> Measurement {
    let mut result = Measurement::new(method);
    let mut total = Duration::ZERO;
    for (position, endpoint) in targets.iter().enumerate() {
        let outcome = sample_once(
            state,
            &result.method,
            group.resolver.as_ref(),
            &endpoint.destination,
            endpoint.server_name.as_deref(),
            kind,
            group.zapret_marks.get(&result.method).copied(),
        )
        .await;
        let failed = matches!(outcome, Outcome::Failed);
        record_probe(&mut result, endpoint, outcome, &mut total);
        if failed
            && position + 1 < targets.len()
            && let Some(report) = report.take()
        {
            result.finish_latency(total);
            let _ = report.send(result.clone());
        }
    }
    result.finish_latency(total);
    result
}

fn record_probe(
    sample: &mut Measurement,
    endpoint: &Endpoint,
    outcome: Outcome,
    total: &mut Duration,
) {
    match outcome {
        Outcome::Passed(delay) => {
            sample.attempts += 1;
            *total += delay;
        }
        Outcome::Failed => {
            sample.attempts += 1;
            sample.failed += 1;
            sample.failures.push(Failure {
                address: endpoint.destination.authority(),
                time: wall_time(),
                stage: Some("reserve_check"),
                shared: false,
            });
        }
        Outcome::Unconfirmed => sample.unconfirmed += 1,
    }
}

fn wall_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_retracted_sample_requeues_only_the_failed_targets_in_its_check() {
        let now = Instant::now();
        let endpoint = |name: &str| Endpoint {
            destination: Target::Domain(name.to_owned(), 443),
            server_name: Some(name.to_owned()),
        };
        let recovered = endpoint("recovered.test");
        let failing = endpoint("failing.test");
        let unrelated = endpoint("unrelated.test");
        let sample = |endpoint, at, stage, checked| Sample {
            endpoint,
            at,
            stage,
            checked,
            failures: u8::from(stage.is_some()),
            wall_time: 0,
            latency: Duration::ZERO,
            shared: false,
        };
        let mut clients = ClientHealth::default();
        clients.record(sample(
            recovered.clone(),
            now,
            Some(TLS_RESPONSE_TIMEOUT),
            None,
        ));
        clients.record(sample(
            failing.clone(),
            now,
            Some(TLS_RESPONSE_TIMEOUT),
            None,
        ));
        clients.record(sample(
            unrelated,
            now,
            Some(TLS_RESPONSE_TIMEOUT),
            Some(now),
        ));
        let route = clients.route(0);
        let check = clients.next_failure(route, now).unwrap();
        let replied_at = now + Duration::from_millis(100);
        assert!(clients.record(sample(recovered, replied_at, None, None)));
        assert!(!clients.has_failures(&check.targets, replied_at));
        clients.retry_failures(&check.targets, replied_at);
        let retry = clients.next_failure(route, replied_at).unwrap();
        assert_eq!(&*retry.targets, &[failing]);
    }
}
