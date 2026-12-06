use super::{Targets, active::Measurement};
use crate::routing::ProbeTarget;
use crate::runtime::snapshot::RuntimePlan;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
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
    method: String,
}

impl Traffic {
    pub fn new(group: Option<&Arc<Targets>>, method: &str) -> Option<Self> {
        let group = group.filter(|group| group.methods.iter().any(|entry| entry == method))?;
        Some(Self {
            group: group.clone(),
            method: method.to_owned(),
        })
    }

    pub fn record(&self, state: &RuntimePlan, started: Instant, failed: bool) {
        state.with_current_probe(&self.group, || {
            let mut observed = self.group.observed.lock().unwrap();
            let now = Instant::now();
            observed.traffic.record(
                &self.method,
                now,
                now.saturating_duration_since(started),
                failed,
            );
        });
    }

    pub fn request_active_check(&self, state: &RuntimePlan) {
        self.group.request_active_check(state, &self.method);
    }

    pub fn request_active_tcp_check(&self, state: &RuntimePlan, target: Option<ProbeTarget>) {
        self.group
            .request_active_check_for(state, &self.method, target);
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
