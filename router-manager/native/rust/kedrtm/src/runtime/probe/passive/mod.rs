use super::Targets;
use super::active::{Failure, Measurement, Outcome, sample_once};
use super::selection::best_path;
use crate::routing::TARGET_LIMIT;
use crate::runtime::{snapshot::RuntimePlan, socks::Target};
use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::task::JoinSet;
use tokio::time;

mod client;
pub(in crate::runtime) use client::Client;

const WINDOW: Duration = Duration::from_secs(45);
const INTERVAL: Duration = Duration::from_secs(5);
const COOLDOWN: Duration = Duration::from_secs(10);
const RECOVERY_INTERVAL: Duration = Duration::from_secs(45);
const SAMPLES: usize = 12;
const FAILURE_THRESHOLD: u8 = 3;
const GROUP_TASKS: usize = 8;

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

struct Check {
    targets: Arc<[Endpoint]>,
    route: Route,
    recovering: bool,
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
}

impl ClientHealth {
    fn route(&self, selected: usize) -> Route {
        Route {
            selected,
            epoch: self.epoch,
        }
    }

    fn record(&mut self, mut update: Sample) -> bool {
        self.samples
            .retain(|sample| update.at.saturating_duration_since(sample.at) <= WINDOW);
        if let Some(index) = self
            .samples
            .iter()
            .position(|sample| sample.endpoint == update.endpoint)
        {
            let previous = &self.samples[index];
            if update.at < previous.at {
                return false;
            }
            update.checked = previous.checked;
            if update.stage.is_some() {
                update.failures = (previous.failures + 1).min(FAILURE_THRESHOLD);
            }
            self.samples.remove(index);
        } else if self.samples.len() == SAMPLES {
            self.samples.pop_front();
        }
        let due = update.failures == FAILURE_THRESHOLD;
        self.samples.push_back(update);
        due
    }

    pub(super) fn status(&self, selected: Option<&str>) -> Vec<Measurement> {
        let now = Instant::now();
        let mut results = self
            .verified
            .as_ref()
            .filter(|(at, _)| now.saturating_duration_since(*at) <= WINDOW)
            .map_or_else(Vec::new, |(_, samples)| samples.clone());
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

    fn next_check(&mut self, now: Instant) -> Vec<Endpoint> {
        if self.next_check.is_some_and(|next| now < next) {
            return Vec::new();
        }
        let targets = self
            .samples
            .iter_mut()
            .rev()
            .filter(|sample| {
                sample.failures == FAILURE_THRESHOLD
                    && now.saturating_duration_since(sample.at) <= WINDOW
                    && sample.checked.is_none_or(|checked| sample.at > checked)
            })
            .take(TARGET_LIMIT)
            .map(|sample| {
                sample.checked = Some(sample.at);
                sample.endpoint.clone()
            })
            .collect::<Vec<_>>();
        if !targets.is_empty() {
            self.next_check = Some(now + COOLDOWN);
        }
        targets
    }

    fn next(&mut self, route: Route, now: Instant) -> Option<Check> {
        let suspects = self.next_check(now);
        if !suspects.is_empty() {
            return Some(Check {
                targets: suspects.into(),
                route,
                recovering: false,
            });
        }
        let (after, targets) = self.recovery.as_mut()?;
        if now < *after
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
        })
    }
}

pub(in crate::runtime) async fn run_clients(state: Arc<RuntimePlan>) -> io::Result<()> {
    let mut timer = time::interval(INTERVAL);
    timer.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = timer.tick() => (),
            _ = state.probe_wake.notified() => (),
        }
        let active = state
            .current()
            .probes
            .values()
            .filter(|group| group.passive)
            .cloned()
            .collect::<Vec<_>>();
        let mut groups = JoinSet::new();
        for group in active {
            if groups.len() == GROUP_TASKS {
                groups
                    .join_next()
                    .await
                    .unwrap()
                    .map_err(io::Error::other)??;
            }
            groups.spawn(check_group(state.clone(), group));
        }
        while let Some(result) = groups.join_next().await {
            result.map_err(io::Error::other)??;
        }
    }
}

async fn check_group(state: Arc<RuntimePlan>, group: Arc<Targets>) -> io::Result<()> {
    if state.with_current_probe(&group, || ()).is_none() {
        return Ok(());
    }
    let check = {
        let mut observed = group.observed.lock().unwrap();
        let selected = observed.selection.selected;
        if group.path(selected).is_none() || group.kill_switch && group.methods.len() == 1 {
            return Ok(());
        }
        let route = observed.clients.route(selected);
        observed.clients.next(route, Instant::now())
    };
    let Some(check) = check else {
        return Ok(());
    };
    let mut results = check_paths(&state, &group, &check).await?;
    let mut winner = check.winner(&results);
    if winner != check.route.selected {
        time::sleep(Duration::from_secs(1)).await;
        if state.with_current_probe(&group, || ()).is_none() {
            return Ok(());
        }
        results = check_paths(&state, &group, &check).await?;
        if winner != check.winner(&results) {
            winner = check.route.selected;
        }
    }
    state.with_current_probe(&group, || {
        let mut observed = group.observed.lock().unwrap();
        if observed.clients.route(observed.selection.selected) == check.route
            && (check.recovering
                || check.targets.iter().all(|endpoint| {
                    observed.clients.samples.iter().any(|sample| {
                        sample.endpoint == *endpoint
                            && sample.failures == FAILURE_THRESHOLD
                            && sample.at.elapsed() <= WINDOW
                    })
                }))
        {
            if results.iter().any(|sample| sample.passed() != 0) {
                observed.clients.verified = Some((Instant::now(), results));
                if winner != check.route.selected {
                    observed.selection.selected = winner;
                    observed.clients.epoch = observed.clients.epoch.wrapping_add(1);
                    observed.clients.samples.clear();
                    observed.clients.recovery = (winner > 0)
                        .then(|| (Instant::now() + RECOVERY_INTERVAL, check.targets.clone()));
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

async fn check_paths(
    state: &Arc<RuntimePlan>,
    group: &Arc<Targets>,
    check: &Check,
) -> io::Result<Vec<Measurement>> {
    let mut workers = JoinSet::new();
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
        let state = state.clone();
        let group = group.clone();
        let method = method.to_owned();
        let targets = check.targets.clone();
        workers.spawn(async move {
            let mut result = Measurement::new(method);
            let mut total = Duration::ZERO;
            for endpoint in &*targets {
                match sample_once(
                    &state,
                    &result.method,
                    group.resolver.as_ref(),
                    &endpoint.destination,
                    endpoint.server_name.as_deref(),
                    false,
                    group.zapret_marks.get(&result.method).copied(),
                )
                .await
                {
                    Outcome::Passed(delay) => {
                        result.attempts += 1;
                        total += delay;
                    }
                    Outcome::Failed => {
                        result.attempts += 1;
                        result.failed += 1;
                        result.failures.push(Failure {
                            address: endpoint.destination.authority(),
                            time: wall_time(),
                            stage: Some("reserve_check"),
                            shared: false,
                        });
                    }
                    Outcome::Unconfirmed => result.unconfirmed += 1,
                }
            }
            result.finish_latency(total);
            (index, result)
        });
    }
    let mut results = Vec::new();
    while let Some(result) = workers.join_next().await {
        results.push(result.map_err(io::Error::other)?);
    }
    results.sort_by_key(|(index, _)| *index);
    Ok(results
        .into_iter()
        .map(|(_, measurement)| measurement)
        .collect())
}

fn wall_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
