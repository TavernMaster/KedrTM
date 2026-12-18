use super::{Targets, active::Measurement};
use crate::routing::ProbeTarget;
use crate::runtime::snapshot::RuntimePlan;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);
const MAX_SAMPLES: usize = 12;

#[derive(Default)]
pub(super) struct Recent(BTreeMap<String, VecDeque<Sample>>);

struct Sample {
    at: Instant,
    elapsed: Duration,
    failed: bool,
}

impl Recent {
    // IP-only targets can leave the active checks unconfirmed. Give repeated
    // client failures two probe intervals to clear before trying this path again.
    pub(super) fn failing(&self, method: &str, now: Instant) -> bool {
        self.0.get(method).is_some_and(|samples| {
            samples.len() >= 2
                && samples.iter().rev().take(2).all(|s| {
                    s.failed
                        && now.saturating_duration_since(s.at) < 2 * super::active::BALANCE_INTERVAL
                })
        })
    }

    fn record(&mut self, method: &str, at: Instant, elapsed: Duration, failed: bool) {
        let queue = self.0.entry(method.to_owned()).or_default();
        if queue.len() == MAX_SAMPLES {
            queue.pop_front();
        }
        queue.push_back(Sample {
            at,
            elapsed,
            failed,
        });
    }

    pub fn status(&self, now: Instant) -> Vec<Measurement> {
        self.0
            .iter()
            .filter_map(|(method, queue)| {
                let last = queue.back()?;
                let mut row = Measurement::new(method.clone());
                row.stale = now.saturating_duration_since(last.at) > WINDOW;
                let reference = if row.stale { last.at } else { now };
                let mut total = Duration::ZERO;
                for sample in queue
                    .iter()
                    .filter(|sample| reference.saturating_duration_since(sample.at) <= WINDOW)
                {
                    row.attempts += 1;
                    if sample.failed {
                        row.failed += 1;
                    } else {
                        total += sample.elapsed;
                    }
                }
                row.finish_latency(total);
                Some(row)
            })
            .collect()
    }
}

pub(in crate::runtime) struct Traffic {
    group: Arc<Targets>,
    index: usize,
}

// The observer follows the TCP attempt or UDP association through completion,
// cancellation and handoff. Probe connections never acquire an observer.
impl Drop for Traffic {
    fn drop(&mut self) {
        if let Some(count) = self.group.active_flows.get(self.index) {
            count.fetch_sub(1, Relaxed);
        }
    }
}

impl Traffic {
    pub fn new(group: Option<&Arc<Targets>>, method: &str) -> Option<Self> {
        let group = group?;
        let index = group.methods.iter().position(|entry| entry == method)?;
        if let Some(count) = group.active_flows.get(index) {
            count.fetch_add(1, Relaxed);
        }
        Some(Self {
            group: group.clone(),
            index,
        })
    }

    fn method(&self) -> &str {
        &self.group.methods[self.index]
    }

    pub fn record(&self, state: &RuntimePlan, started: Instant, failed: bool) {
        state.with_current_probe(&self.group, || {
            let mut observed = self.group.observed.lock().unwrap();
            let now = Instant::now();
            observed.traffic.record(
                self.method(),
                now,
                now.saturating_duration_since(started),
                failed,
            );
        });
    }

    pub fn record_path(
        &self,
        state: &RuntimePlan,
        target: &crate::runtime::socks::Target,
        started: Instant,
        failed: bool,
    ) {
        if self.group.auto_balance() {
            state
                .stability
                .outcome(&self.group.scope.key(target), self.index, failed, started);
        }
    }

    pub fn request_active_check(&self, state: &RuntimePlan) {
        self.group.request_active_check(state, self.method());
    }

    pub fn request_active_tcp_check(&self, state: &RuntimePlan, target: Option<ProbeTarget>) {
        self.group
            .request_active_check_for(state, self.method(), target);
    }

    pub fn active_checks_enabled(&self) -> bool {
        !self.group.passive && self.group.methods.len() > 1
    }

    pub fn belongs_to(&self, group: &Arc<Targets>) -> bool {
        Arc::ptr_eq(&self.group, group)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_client_failures_expire_or_clear_on_success() {
        let now = Instant::now();
        let mut recent = Recent::default();
        recent.record("a", now, Duration::ZERO, true);
        assert!(!recent.failing("a", now));
        recent.record("a", now, Duration::ZERO, true);
        assert!(recent.failing("a", now));
        assert!(!recent.failing("b", now));
        assert!(!recent.failing("a", now + 2 * super::super::active::BALANCE_INTERVAL));
        recent.record("a", now, Duration::ZERO, false);
        assert!(!recent.failing("a", now));
    }

    #[test]
    fn keeps_last_client_window_until_new_outcomes_arrive() {
        let now = Instant::now();
        let mut recent = Recent::default();
        assert!(recent.status(now).is_empty());
        recent.record(
            "primary",
            now - WINDOW - Duration::from_secs(5),
            Duration::ZERO,
            true,
        );
        recent.record("primary", now, Duration::from_millis(40), false);
        recent.record("primary", now, Duration::ZERO, true);
        recent.record("reserve", now, Duration::from_millis(20), false);
        let rows = recent.status(now);
        assert_eq!(
            (rows[0].attempts, rows[0].failed, rows[0].latency_ms),
            (2, 1, Some(40))
        );
        assert_eq!((rows[1].attempts, rows[1].failed), (1, 0));
        assert!(rows.iter().all(|row| !row.stale));
        let later = now + WINDOW + Duration::from_millis(1);
        let rows = recent.status(later);
        assert!(rows.iter().all(|row| row.stale));
        assert_eq!(
            (rows[0].attempts, rows[0].failed, rows[0].latency_ms),
            (2, 1, Some(40))
        );
        recent.record("primary", later, Duration::from_millis(55), false);
        let rows = recent.status(later);
        assert_eq!(
            (rows[0].attempts, rows[0].failed, rows[0].latency_ms),
            (1, 0, Some(55))
        );
        assert!(!rows[0].stale && rows[1].stale);
    }
}
