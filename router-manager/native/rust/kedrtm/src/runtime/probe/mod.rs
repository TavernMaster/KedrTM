use super::socks::Target;
use crate::routing::{ProbeGroup, ProbeTarget, TARGET_LIMIT};
use serde::Serialize;
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

mod active;
mod passive;
mod selection;
use active::Measurement;
pub(super) use active::{ProbeSlots, run};
use passive::ClientHealth;
pub(super) use passive::{Client, run_clients};
use selection::Selection;

pub(super) struct Targets {
    pub id: String,
    pub catalog: String,
    pub configured: Arc<[ProbeTarget]>,
    methods: Vec<String>,
    resolver: Option<Value>,
    zapret_marks: crate::routing::ZapretMarks,
    passive: bool,
    single: bool,
    kill_switch: bool,
    pub balance: bool,
    changes: watch::Sender<()>,
    observed: Mutex<Observed>,
}

struct Observed {
    primary: Vec<ProbeTarget>,
    recent: VecDeque<ProbeTarget>,
    measurements: Vec<Measurement>,
    selection: Selection,
    use_observed: bool,
    tested: Vec<ProbeTarget>,
    clients: ClientHealth,
    next_candidate: usize,
}

#[derive(Serialize)]
pub(super) struct TargetStatus<'a> {
    catalog: &'a str,
    configured: &'a [ProbeTarget],
    observed: Vec<ProbeTarget>,
    recent: VecDeque<ProbeTarget>,
    waiting_for_targets: bool,
}

#[derive(Serialize)]
pub(super) struct ProbeStatus<'a> {
    catalog: &'a str,
    methods: &'a [String],
    waiting_for_targets: bool,
    selected: Option<&'a str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    balanced: bool,
    measurements: Vec<Measurement>,
}

impl Targets {
    pub fn new(group: &ProbeGroup<'_>, configured: Arc<[ProbeTarget]>) -> Self {
        Self {
            id: group.id.to_owned(),
            catalog: group.catalog.to_owned(),
            configured,
            methods: group.methods.to_vec(),
            resolver: group.resolver.cloned(),
            zapret_marks: group.zapret_marks.clone(),
            passive: group.passive,
            single: group.single,
            kill_switch: group.kill_switch,
            balance: group.balance,
            changes: watch::Sender::new(()),
            observed: Mutex::new(Observed {
                primary: Vec::new(),
                recent: VecDeque::new(),
                measurements: Vec::new(),
                selection: Selection::new(group.methods.len()),
                use_observed: false,
                tested: Vec::new(),
                clients: ClientHealth::default(),
                next_candidate: 0,
            }),
        }
    }

    pub fn route_changes(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    fn selected_targets<'a>(&'a self, observed: &'a Observed) -> &'a [ProbeTarget] {
        if self.configured.is_empty() || observed.use_observed {
            &observed.primary
        } else {
            &self.configured
        }
    }

    fn path(&self, selected: usize) -> Option<&str> {
        self.methods
            .get(selected)
            .map(String::as_str)
            .or_else(|| (!self.kill_switch).then_some("direct"))
    }

    pub fn next_method(&self) -> Option<&str> {
        let mut observed = self.observed.lock().unwrap();
        if self.balance {
            let total = self.methods.len();
            if let Some(index) = (0..total)
                .map(|offset| (observed.next_candidate + offset) % total)
                .find(|&index| observed.selection.available(index))
            {
                observed.next_candidate = (index + 1) % total;
                return self.path(index);
            }
        }
        self.path(observed.selection.selected)
    }

    pub fn retained_method(&self, previous: &str) -> Option<&str> {
        let selection = &self.observed.lock().unwrap().selection;
        if self.balance
            && let Some(index) = self.methods.iter().position(|method| method == previous)
            && selection.available(index)
        {
            return self.path(index);
        }
        self.path(selection.selected)
    }

    pub fn same_group(&self, group: &ProbeGroup<'_>) -> bool {
        self.catalog == group.catalog
            && self.methods == group.methods
            && self.resolver.as_ref() == group.resolver
            && &self.zapret_marks == group.zapret_marks
            && self.passive == group.passive
            && self.single == group.single
            && self.kill_switch == group.kill_switch
            && self.balance == group.balance
    }

    pub fn preserve_route(&self, previous: &Self) {
        let old = &previous.observed.lock().unwrap().selection;
        let mut observed = self.observed.lock().unwrap();
        if self.methods == previous.methods && self.kill_switch == previous.kill_switch {
            observed.selection = old.clone();
            observed.selection.reset_streaks();
        } else if let Some(method) = previous.path(old.selected)
            && let Some(index) = self
                .methods
                .iter()
                .position(|candidate| candidate == method)
        {
            observed.selection.selected = index;
        }
    }

    fn rotate_targets(&self, observed: &mut Observed) -> bool {
        if self.configured.is_empty() || observed.use_observed {
            if observed.recent.is_empty() {
                return false;
            }
            observed.primary = observed.recent.drain(..).collect();
        } else {
            let distinct = |target: &ProbeTarget| !self.configured.contains(target);
            if !observed.primary.iter().any(distinct) {
                if !observed.recent.iter().any(distinct) {
                    return false;
                }
                observed.primary = observed.recent.drain(..).collect();
            }
            observed.use_observed = true;
        }
        observed.tested.clear();
        observed.measurements.clear();
        true
    }

    pub fn measurement_status(&self) -> ProbeStatus<'_> {
        let observed = self.observed.lock().unwrap();
        let selected = self.path(observed.selection.selected);
        let measurements = if self.passive {
            observed.clients.status(selected)
        } else {
            observed.measurements.clone()
        };
        ProbeStatus {
            catalog: &self.catalog,
            methods: &self.methods,
            waiting_for_targets: if self.passive {
                measurements.is_empty()
            } else {
                self.selected_targets(&observed).is_empty()
            },
            selected,
            balanced: self.balance,
            measurements,
        }
    }

    pub fn observe(&self, target: &Target) {
        if self.single && !self.configured.is_empty() {
            return;
        }
        let Some(target) = ProbeTarget::new(target.domain(), target.ip(), target.port()) else {
            return;
        };
        let mut observed = self.observed.lock().unwrap();
        if observed.primary.contains(&target) {
            return;
        }
        if observed.primary.len() < TARGET_LIMIT {
            observed.primary.push(target);
        } else {
            if let Some(index) = observed.recent.iter().position(|item| item == &target) {
                observed.recent.remove(index);
            } else if observed.recent.len() == TARGET_LIMIT {
                observed.recent.pop_front();
            }
            observed.recent.push_back(target);
        }
    }

    pub fn status(&self) -> TargetStatus<'_> {
        let observed = self.observed.lock().unwrap();
        TargetStatus {
            catalog: &self.catalog,
            configured: &self.configured,
            observed: observed.primary.clone(),
            recent: observed.recent.clone(),
            waiting_for_targets: self.selected_targets(&observed).is_empty(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_between_available_paths() {
        let methods = ["sub--a".to_owned(), "sub--b".to_owned(), "other".to_owned()];
        let pool = Targets::new(
            &ProbeGroup {
                id: "pool",
                catalog: "rule",
                methods: &methods,
                resolver: None,
                zapret_marks: &Default::default(),
                passive: false,
                single: false,
                kill_switch: true,
                balance: true,
            },
            Arc::from([]),
        );
        let next = || pool.next_method().unwrap();
        assert_eq!(
            [next(), next(), next(), next()],
            ["sub--a", "sub--b", "other", "sub--a"]
        );
        let mut samples = methods
            .iter()
            .map(|method| {
                let mut sample = Measurement::new(method.clone());
                sample.attempts = 1;
                sample.failed = u8::from(method == "sub--b");
                sample
            })
            .collect::<Vec<_>>();
        for _ in 0..2 {
            pool.observed
                .lock()
                .unwrap()
                .selection
                .observe(&mut samples);
        }
        assert_eq!([next(), next(), next()], ["other", "sub--a", "other"]);
    }
}
