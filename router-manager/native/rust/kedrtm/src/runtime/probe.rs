use super::socks::Target;
use crate::routing::{ProbeGroup, ProbeTarget, TARGET_LIMIT};
use serde::Serialize;
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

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
    passive: bool,
    single: bool,
    kill_switch: bool,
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
            passive: group.passive,
            single: group.single,
            kill_switch: group.kill_switch,
            observed: Mutex::new(Observed {
                primary: Vec::new(),
                recent: VecDeque::new(),
                measurements: Vec::new(),
                selection: Selection::new(group.methods.len()),
                use_observed: false,
                tested: Vec::new(),
                clients: ClientHealth::default(),
            }),
        }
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

    pub fn current_method(&self) -> Option<&str> {
        self.path(self.observed.lock().unwrap().selection.selected)
    }

    pub fn preserve_route(&self, previous: &Self) {
        let mut selection = previous.observed.lock().unwrap().selection.clone();
        selection.reset_streaks();
        self.observed.lock().unwrap().selection = selection;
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
