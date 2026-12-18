use super::snapshot::RuntimePlan;
use super::socks::{FAILOVER_CONNECT_WAIT, Target};
use super::stability::{Priorities, Scope, Table};
use crate::policy::BalanceMode;
use crate::routing::{ProbeGroup, ProbeTarget, TARGET_LIMIT};
use serde::Serialize;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

mod active;
mod passive;
mod selection;
mod traffic;
use active::Measurement;
pub(super) use active::{ProbeSlots, run};
use passive::ClientHealth;
pub(super) use passive::{Client, TLS_RESPONSE_WAIT, run_clients};
use selection::Selection;
pub(super) use traffic::Traffic;

pub(super) const UDP_CHECK_INTERVAL: Duration = active::BALANCE_INTERVAL;
const UDP_RESERVES_PER_CHECK: usize = 8;
const CLIENT_TARGET_WINDOW: Duration = Duration::from_secs(60);

pub(super) struct Targets {
    pub id: String,
    pub catalog: String,
    pub configured: Arc<[ProbeTarget]>,
    methods: Vec<String>,
    active_flows: Vec<AtomicUsize>,
    resolver: Option<Value>,
    zapret_marks: crate::routing::ZapretMarks,
    passive: bool,
    single: bool,
    kill_switch: bool,
    balance: BalanceMode,
    pub scope: Scope,
    changes: watch::Sender<()>,
    observed: Mutex<Observed>,
}

struct Observed {
    primary: Vec<ProbeTarget>,
    recent: VecDeque<ProbeTarget>,
    client_target: Option<(ProbeTarget, Instant)>,
    measurements: Vec<Measurement>,
    selection: Selection,
    use_observed: bool,
    tested: Vec<ProbeTarget>,
    tested_at: Option<Instant>,
    last_check_request: Option<Instant>,
    check_requested: bool,
    udp_checks: BTreeMap<String, UdpCheckHistory>,
    udp_handoffs: BTreeMap<String, (String, Instant)>,
    clients: ClientHealth,
    traffic: traffic::Recent,
    next_candidate: usize,
}

#[derive(Default)]
struct UdpCheckHistory {
    last_check: Option<Instant>,
    next_reserve: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum UdpCheckAdmission {
    Start,
    Covered,
    RetryAt(Instant),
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    traffic: Vec<Measurement>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    udp_reserves: BTreeMap<String, String>,
}

impl Targets {
    pub fn new(group: &ProbeGroup<'_>, configured: Arc<[ProbeTarget]>) -> Self {
        Self {
            id: group.id.to_owned(),
            catalog: group.catalog.to_owned(),
            configured,
            methods: group.methods.to_vec(),
            active_flows: if group.balance == BalanceMode::Distribution {
                group.methods.iter().map(|_| AtomicUsize::new(0)).collect()
            } else {
                Vec::new()
            },
            resolver: group.resolver.cloned(),
            zapret_marks: group.zapret_marks.clone(),
            passive: group.passive,
            single: group.single,
            kill_switch: group.kill_switch,
            balance: group.balance,
            scope: Scope::new(),
            changes: watch::Sender::new(()),
            observed: Mutex::new(Observed {
                primary: Vec::new(),
                recent: VecDeque::new(),
                client_target: None,
                measurements: Vec::new(),
                selection: Selection::new(group.methods.len()),
                use_observed: false,
                tested: Vec::new(),
                tested_at: None,
                last_check_request: None,
                check_requested: false,
                udp_checks: BTreeMap::new(),
                udp_handoffs: Default::default(),
                clients: ClientHealth::default(),
                traffic: traffic::Recent::default(),
                next_candidate: 0,
            }),
        }
    }

    pub fn route_changes(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    pub async fn wait_for_replacement(&self, method: &str, allowed: impl Fn(&str) -> bool) -> &str {
        let mut changes = self.route_changes();
        loop {
            if let Some(next) = self.retained_method(method)
                && next != method
                && allowed(next)
            {
                return next;
            }
            changes
                .changed()
                .await
                .expect("group owns its route sender");
        }
    }

    fn selected_targets<'a>(&'a self, observed: &'a Observed) -> &'a [ProbeTarget] {
        if self.configured.is_empty() || observed.use_observed {
            &observed.primary
        } else {
            &self.configured
        }
    }

    fn active_targets<'a>(&'a self, observed: &'a Observed) -> Cow<'a, [ProbeTarget]> {
        let targets = self.selected_targets(observed);
        let Some((client, _)) = observed
            .client_target
            .as_ref()
            .filter(|(_, at)| at.elapsed() < CLIENT_TARGET_WINDOW)
        else {
            return Cow::Borrowed(targets);
        };
        if targets.contains(client) {
            return Cow::Borrowed(targets);
        }
        Cow::Owned(
            std::iter::once(client)
                .chain(targets)
                .take(TARGET_LIMIT)
                .cloned()
                .collect(),
        )
    }

    fn path(&self, selected: usize) -> Option<&str> {
        self.methods
            .get(selected)
            .map(String::as_str)
            .or_else(|| (!self.kill_switch).then_some("direct"))
    }

    fn eligible(&self, observed: &Observed, index: usize, tcp: bool, now: Instant) -> bool {
        if self.balance != BalanceMode::Distribution {
            return observed.selection.available(index);
        }
        let method = &self.methods[index];
        observed.selection.stable(index)
            && (tcp || !observed.udp_handoffs.contains_key(method))
            && !observed.traffic.failing(method, now)
    }

    pub fn auto_balance(&self) -> bool {
        self.balance == BalanceMode::Auto && self.methods.len() > 1
    }

    pub fn priorities(&self, table: &Table, target: &Target) -> Option<Priorities> {
        if !self.auto_balance() {
            return None;
        }
        table.priorities(&self.scope.key(target))
    }

    pub fn preferred(
        &self,
        table: &Table,
        target: &Target,
        allowed: impl Fn(&str) -> bool,
    ) -> Option<&str> {
        let order = self.priorities(table, target)?;
        let observed = self.observed.lock().unwrap();
        self.methods
            .iter()
            .enumerate()
            .filter(|(index, id)| observed.selection.available(*index) && allowed(id))
            .min_by_key(|(index, _)| order.rank(*index))
            .map(|(_, method)| method.as_str())
    }

    pub fn record_path(
        &self,
        table: &Table,
        target: &Target,
        method: &str,
        failed: bool,
        started: Instant,
    ) {
        if self.auto_balance()
            && let Some(index) = self.methods.iter().position(|id| id == method)
        {
            table.outcome(&self.scope.key(target), index, failed, started);
        }
    }

    pub fn next_method(&self, tcp: bool) -> Option<&str> {
        let mut observed = self.observed.lock().unwrap();
        if self.balance == BalanceMode::Distribution {
            let total = self.methods.len();
            let now = Instant::now();
            // Rotate ties, including bursts whose UDP associations are still opening.
            let next = (0..total)
                .map(|offset| (observed.next_candidate + offset) % total)
                .filter(|&index| self.eligible(&observed, index, tcp, now))
                .min_by_key(|&i| self.active_flows[i].load(Relaxed));
            if let Some(index) = next {
                observed.next_candidate = (index + 1) % total;
                return self.path(index);
            }
        }
        // If every path is impaired, keep the normal single-path fallback and KillSwitch.
        self.path(observed.selection.selected)
    }

    pub fn retained_method(&self, previous: &str) -> Option<&str> {
        let selection = &self.observed.lock().unwrap().selection;
        if self.balance != BalanceMode::Priority
            && let Some(index) = self.methods.iter().position(|method| method == previous)
            && selection.available(index)
        {
            return self.path(index);
        }
        self.path(selection.selected)
    }

    pub fn tcp_reserve_available(&self, index: usize) -> bool {
        (!self.auto_balance() && self.balance != BalanceMode::Distribution)
            || self.eligible(&self.observed.lock().unwrap(), index, true, Instant::now())
    }

    pub fn confirmed_tcp_reserve(
        &self,
        method: &str,
        eligible: impl Fn(&str) -> bool,
    ) -> Option<(&str, Duration)> {
        let observed = self.observed.lock().unwrap();
        let measurements = if self.passive {
            observed.clients.recent_verified(Instant::now())
        } else {
            if observed.tested_at?.elapsed() > active::BALANCE_INTERVAL + active::PROBE_WAIT {
                return None;
            }
            &observed.measurements
        };
        let primary = measurements.iter().find(|row| row.method == method)?;
        let now = Instant::now();
        let (index, _) = self
            .methods
            .iter()
            .enumerate()
            .filter(|(index, id)| {
                id.as_str() != method
                    && id.as_str() != "direct"
                    && self.eligible(&observed, *index, true, now)
                    && eligible(id)
            })
            .filter_map(|(index, id)| {
                let row = measurements.iter().find(|row| row.method == *id)?;
                (!row.stale && row.clean()).then_some((index, row))
            })
            .min_by_key(|(index, row)| {
                if self.balance == BalanceMode::Distribution {
                    (0, self.active_flows[*index].load(Relaxed) as u64)
                } else {
                    observed.selection.rank(*index, row, self.balance)
                }
            })?;
        let wait = primary.latency_ms.map_or(FAILOVER_CONNECT_WAIT, |latency| {
            Duration::from_millis(latency.saturating_mul(2)).max(FAILOVER_CONNECT_WAIT)
        });
        Some((&self.methods[index], wait))
    }

    pub fn unmeasured_tcp_reserve(
        &self,
        method: &str,
        eligible: impl Fn(&str) -> bool,
    ) -> Option<(&str, Duration)> {
        let observed = self.observed.lock().unwrap();
        let now = Instant::now();
        let (_, reserve) = self.methods.iter().enumerate().find(|(index, id)| {
            id.as_str() != method
                && id.as_str() != "direct"
                && self.eligible(&observed, *index, true, now)
                && eligible(id)
                && (!self.passive || !observed.clients.has_recent_probe(id))
                && observed
                    .measurements
                    .iter()
                    .all(|row| row.method.as_str() != id.as_str() || row.attempts == 0)
        })?;
        Some((reserve, FAILOVER_CONNECT_WAIT))
    }

    pub fn request_active_check(self: &Arc<Self>, state: &RuntimePlan, method: &str) {
        self.request_active_check_for(state, method, None);
    }

    fn request_active_check_for(
        self: &Arc<Self>,
        state: &RuntimePlan,
        method: &str,
        target: Option<ProbeTarget>,
    ) {
        let requested = state.with_current_probe(self, || {
            let mut observed = self.observed.lock().unwrap();
            let now = Instant::now();
            if !self.mark_check_requested(&mut observed, method, now) {
                return false;
            }
            if let Some(target) = target {
                observed.client_target = Some((target, now));
            }
            true
        });
        if requested == Some(true) {
            state.active_probe_wake.notify_one();
        }
    }

    fn mark_check_requested(&self, observed: &mut Observed, method: &str, now: Instant) -> bool {
        if self.passive
            || self.methods.len() < 2
            || self.selected_targets(observed).is_empty()
            || observed.check_requested
            || observed
                .last_check_request
                .is_some_and(|last| now.duration_since(last) < active::BALANCE_INTERVAL)
            || !self.methods.iter().enumerate().any(|(index, id)| {
                id == method
                    && (observed.selection.selected == index || observed.selection.available(index))
            })
        {
            return false;
        }
        observed.last_check_request = Some(now);
        observed.check_requested = true;
        true
    }

    pub fn can_drain_on(&self, method: &str) -> bool {
        let selection = &self.observed.lock().unwrap().selection;
        self.methods
            .iter()
            .position(|id| id == method)
            .is_none_or(|i| selection.available(i) || i == selection.selected)
    }

    pub fn udp_reserve_available(&self, method: &str) -> bool {
        self.methods
            .iter()
            .position(|id| id == method)
            .is_none_or(|index| {
                self.eligible(&self.observed.lock().unwrap(), index, false, Instant::now())
            })
    }

    pub fn begin_udp_check(
        &self,
        now: Instant,
        last_sent_at: Instant,
        failed: &str,
        reserves: &mut Vec<String>,
    ) -> UdpCheckAdmission {
        let mut observed = self.observed.lock().unwrap();
        let Observed {
            udp_checks,
            udp_handoffs,
            ..
        } = &mut *observed;
        let history = udp_checks.entry(failed.to_owned()).or_default();
        if let Some(last) = history.last_check {
            if last_sent_at <= last {
                return UdpCheckAdmission::Covered;
            }
            let next = last + UDP_CHECK_INTERVAL;
            if now < next {
                return UdpCheckAdmission::RetryAt(next);
            }
        }
        history.last_check = Some(now);
        // Confirmed failures also get their own recovery probes, so try other paths first.
        reserves.sort_by_key(|method| udp_handoffs.contains_key(method));
        let total = reserves.len();
        if total > UDP_RESERVES_PER_CHECK {
            // A subscription can expand a short priority list into many endpoints.
            // Continue with the next window on a later check instead of repeating the prefix.
            let start = history.next_reserve % total;
            reserves.rotate_left(start);
            reserves.truncate(UDP_RESERVES_PER_CHECK);
            history.next_reserve = (start + UDP_RESERVES_PER_CHECK) % total;
        }
        UdpCheckAdmission::Start
    }

    pub fn publish_udp_handoff(&self, failed: &str, reserve: &str, next_check: Instant) {
        let mut observed = self.observed.lock().unwrap();
        // A newly verified reserve can replace the reserve of an earlier failure.
        observed.udp_handoffs.remove(reserve);
        for (alternate, _) in observed.udp_handoffs.values_mut() {
            if alternate == failed {
                *alternate = reserve.to_owned();
            }
        }
        observed
            .udp_handoffs
            .insert(failed.to_owned(), (reserve.to_owned(), next_check));
        drop(observed);
        self.changes.send_replace(());
    }

    pub fn verified_udp_reserve(&self, method: &str) -> Option<String> {
        let observed = self.observed.lock().unwrap();
        let (reserve, _) = observed.udp_handoffs.get(method)?;
        let index = self
            .methods
            .iter()
            .position(|candidate| candidate == reserve)?;
        observed.selection.available(index).then(|| reserve.clone())
    }

    pub fn udp_resolver(&self) -> Option<&Value> {
        self.resolver.as_ref()
    }

    pub fn begin_udp_recovery(&self, now: Instant, next: Instant) -> Option<String> {
        let mut observed = self.observed.lock().unwrap();
        let (method, (_, due)) = observed
            .udp_handoffs
            .iter_mut()
            .min_by_key(|(_, (_, due))| *due)?;
        if *due > now {
            return None;
        }
        *due = next;
        Some(method.clone())
    }

    pub fn confirm_udp_recovery(&self, method: &str, next: Instant) {
        let mut observed = self.observed.lock().unwrap();
        if observed
            .udp_handoffs
            .get(method)
            .is_some_and(|(_, due)| *due == next)
        {
            observed.udp_handoffs.remove(method);
            drop(observed);
            self.changes.send_replace(());
        }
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
        // A passive chain may not probe again until the next failure. Apply
        // an explicit change of priority immediately for new connections.
        if self.balance == BalanceMode::Priority
            && (previous.balance != self.balance || self.methods != previous.methods)
            && let Some(first) = self.methods.iter().position(|id| {
                previous
                    .methods
                    .iter()
                    .position(|old_id| old_id == id)
                    .is_none_or(|index| old.available(index))
            })
        {
            observed.selection.selected = first;
        }
    }

    pub fn inherit_udp_handoffs(&self, previous: &Self) {
        if self.passive
            || self.methods.len() < 2
            || self.resolver != previous.resolver
            || !self
                .resolver
                .as_ref()
                .is_some_and(|resolver| resolver["type"] == "udp")
        {
            return;
        }
        let old = previous.observed.lock().unwrap();
        let mut observed = self.observed.lock().unwrap();
        for (failed, (reserve, due)) in &old.udp_handoffs {
            if self.methods.contains(failed)
                && self.methods.contains(reserve)
                && previous
                    .methods
                    .iter()
                    .position(|method| method == reserve)
                    .is_some_and(|index| old.selection.available(index))
            {
                observed
                    .udp_handoffs
                    .insert(failed.clone(), (reserve.clone(), *due));
            }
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
        observed.tested_at = None;
        observed.measurements.clear();
        true
    }

    pub fn measurement_status(&self) -> ProbeStatus<'_> {
        let observed = self.observed.lock().unwrap();
        let mut selected = self.path(observed.selection.selected);
        let mut measurements = if self.passive {
            observed.clients.status(selected)
        } else {
            observed.measurements.clone()
        };
        let now = Instant::now();
        let mut traffic = observed.traffic.status(now);
        if self.balance == BalanceMode::Distribution {
            // LuCI reads both sets of rows and uses selected as the fallback
            // when no pool member is eligible. Reporting must not advance ties.
            let members: BTreeSet<_> = (0..self.methods.len())
                .filter(|&i| self.eligible(&observed, i, true, now))
                .map(|i| self.methods[i].as_str())
                .collect();
            if !members.is_empty() && selected.is_none_or(|id| !members.contains(id)) {
                selected = self
                    .methods
                    .iter()
                    .map(String::as_str)
                    .find(|id| members.contains(id));
            }
            for row in measurements.iter_mut().chain(&mut traffic) {
                if row.method != "direct" {
                    row.unavailable = !members.contains(row.method.as_str());
                }
            }
        }
        ProbeStatus {
            catalog: &self.catalog,
            methods: &self.methods,
            waiting_for_targets: if self.passive {
                measurements.is_empty()
            } else {
                self.selected_targets(&observed).is_empty()
            },
            selected,
            balanced: self.balance == BalanceMode::Distribution,
            measurements,
            traffic,
            udp_reserves: observed
                .udp_handoffs
                .iter()
                .map(|(method, (reserve, _))| (method.clone(), reserve.clone()))
                .collect(),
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
    fn udp_handoffs_survive_only_compatible_rule_edits() {
        let methods = ["first", "second", "third"].map(str::to_owned);
        let dns = serde_json::json!({"type":"udp","server":"192.0.2.1"});
        let group = |methods: &[String], resolver: &Value, balance| {
            Targets::new(
                &ProbeGroup {
                    id: "chain",
                    catalog: "rule",
                    methods,
                    resolver: Some(resolver),
                    zapret_marks: &Default::default(),
                    passive: false,
                    single: false,
                    kill_switch: true,
                    balance,
                },
                Arc::from([]),
            )
        };
        let original = group(&methods, &dns, BalanceMode::Auto);
        let due = Instant::now() + Duration::from_secs(4);
        original.publish_udp_handoff("first", "second", due);

        let edited = group(&methods, &dns, BalanceMode::Priority);
        edited.inherit_udp_handoffs(&original);
        assert_eq!(
            edited.verified_udp_reserve("first").as_deref(),
            Some("second")
        );
        assert!(
            edited
                .begin_udp_recovery(due - Duration::from_millis(1), due)
                .is_none()
        );
        assert_eq!(
            edited
                .begin_udp_recovery(due, due + Duration::from_secs(4))
                .as_deref(),
            Some("first")
        );

        let without_reserve = group(
            &[methods[0].clone(), methods[2].clone()],
            &dns,
            BalanceMode::Priority,
        );
        without_reserve.inherit_udp_handoffs(&original);
        assert!(without_reserve.verified_udp_reserve("first").is_none());

        let changed_dns = serde_json::json!({"type":"udp","server":"192.0.2.2"});
        let edited = group(&methods, &changed_dns, BalanceMode::Priority);
        edited.inherit_udp_handoffs(&original);
        assert!(edited.verified_udp_reserve("first").is_none());
    }

    #[test]
    fn udp_reserve_checks_reach_the_tail_and_defer_known_failed_paths() {
        let methods: Vec<_> = (0..13).map(|i| format!("p{i}")).collect();
        let group = Targets::new(
            &ProbeGroup {
                id: "chain",
                catalog: "rule",
                methods: &methods,
                resolver: None,
                zapret_marks: &Default::default(),
                passive: false,
                single: false,
                kill_switch: true,
                balance: BalanceMode::Priority,
            },
            Arc::from([]),
        );
        let now = Instant::now();
        group.publish_udp_handoff("p1", "p2", now + UDP_CHECK_INTERVAL);
        let mut first = methods[1..].to_vec();
        let sent = now - Duration::from_millis(1);
        assert_eq!(
            group.begin_udp_check(now, sent, "p0", &mut first),
            UdpCheckAdmission::Start
        );
        assert_eq!(first, methods[2..10]);

        let mut next = methods[1..].to_vec();
        let due = now + UDP_CHECK_INTERVAL;
        assert_eq!(
            group.begin_udp_check(now, sent, "p0", &mut next),
            UdpCheckAdmission::Covered
        );
        let newer = now + Duration::from_millis(10);
        assert_eq!(
            group.begin_udp_check(newer, newer, "p0", &mut next),
            UdpCheckAdmission::RetryAt(due)
        );
        let mut distinct = methods
            .iter()
            .filter(|id| id.as_str() != "p1")
            .cloned()
            .collect();
        assert_eq!(
            group.begin_udp_check(now, sent, "p1", &mut distinct),
            UdpCheckAdmission::Start
        );
        assert_eq!(distinct, [&methods[0..1], &methods[2..9]].concat());
        assert_eq!(
            group.begin_udp_check(due, newer, "p0", &mut next),
            UdpCheckAdmission::Start
        );
        assert_eq!(next.len(), UDP_RESERVES_PER_CHECK);
        assert_eq!(next[..4], ["p10", "p11", "p12", "p1"]);
    }

    #[test]
    fn udp_reserve_can_change_again_without_restoring_an_unconfirmed_primary() {
        let methods = ["first", "second", "third"].map(str::to_owned);
        let group = Targets::new(
            &ProbeGroup {
                id: "chain",
                catalog: "rule",
                methods: &methods,
                resolver: None,
                zapret_marks: &Default::default(),
                passive: false,
                single: false,
                kill_switch: true,
                balance: BalanceMode::Priority,
            },
            Arc::from([]),
        );
        let now = Instant::now();
        let check_due = now + Duration::from_secs(4);
        let next = check_due + Duration::from_secs(4);
        group.publish_udp_handoff("first", "second", check_due);
        assert!(group.begin_udp_recovery(now, next).is_none());
        assert_eq!(
            group.begin_udp_recovery(check_due, next).as_deref(),
            Some("first")
        );

        group.publish_udp_handoff("second", "third", next);
        assert_eq!(
            group.verified_udp_reserve("first").as_deref(),
            Some("third")
        );
        assert_eq!(
            group.verified_udp_reserve("second").as_deref(),
            Some("third")
        );
        group.confirm_udp_recovery("first", check_due);
        assert_eq!(
            group.verified_udp_reserve("first").as_deref(),
            Some("third")
        );
        group.confirm_udp_recovery("first", next);
        assert!(group.verified_udp_reserve("first").is_none());
        assert_eq!(
            group.verified_udp_reserve("second").as_deref(),
            Some("third")
        );
    }

    fn pool(methods: &[String], balance: BalanceMode) -> Arc<Targets> {
        Arc::new(Targets::new(
            &ProbeGroup {
                id: "pool",
                catalog: "rule",
                methods,
                resolver: None,
                zapret_marks: &Default::default(),
                passive: false,
                single: false,
                kill_switch: true,
                balance,
            },
            Arc::from([]),
        ))
    }

    #[test]
    fn distribution_counts_live_flows_and_releases_cancelled_attempts() {
        let methods = ["sub--a", "sub--b", "other"].map(str::to_owned);
        let group = pool(&methods, BalanceMode::Distribution);
        let next = || group.next_method(true).unwrap();
        let active = (0..6)
            .map(|_| Traffic::new(Some(&group), next()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            group
                .active_flows
                .iter()
                .map(|n| n.load(Relaxed))
                .collect::<Vec<_>>(),
            [2, 2, 2]
        );
        assert!(group.measurement_status().balanced);
        drop(active);
        let first = Traffic::new(Some(&group), next()).unwrap();
        let second = Traffic::new(Some(&group), next()).unwrap();
        assert_eq!(next(), "other");
        assert_eq!(next(), "other");
        drop(second);
        assert_eq!(next(), "sub--b");
        assert_eq!(group.retained_method("sub--a"), Some("sub--a"));
        drop(first);
        assert!(group.active_flows.iter().all(|n| n.load(Relaxed) == 0));
    }

    #[test]
    fn distribution_uses_one_fallback_during_shared_loss_and_respects_kill_switch() {
        let group = pool(&["a".into(), "b".into()], BalanceMode::Distribution);
        let check = |losses: [u8; 2]| {
            let mut rows = losses.map(|failed| {
                let mut row = Measurement::new(String::new());
                row.attempts = 4;
                row.failed = failed;
                row
            });
            let selection = &mut group.observed.lock().unwrap().selection;
            let round = selection.observe(&mut rows, group.balance);
            selection.apply(round, &rows, 4, false, group.kill_switch, || false);
        };
        check([2, 1]);
        assert_eq!(group.next_method(true), Some("b"));
        assert_eq!(group.next_method(false), Some("b"));
        for _ in 0..2 {
            check([4, 4]);
        }
        assert_eq!(group.next_method(true), None);
        assert_eq!(group.next_method(false), None);
        for _ in 0..2 {
            check([0, 0]);
        }
        assert_eq!(group.next_method(true), Some("a"));
        assert_eq!(group.next_method(false), Some("b"));
    }

    #[test]
    fn distribution_skips_failed_udp_paths_only_for_udp() {
        let methods = ["a", "b", "c"].map(str::to_owned);
        let group = pool(&methods, BalanceMode::Distribution);
        group.publish_udp_handoff("a", "b", Instant::now());
        let udp = || group.next_method(false).unwrap();
        assert_eq!([udp(), udp(), udp(), udp()], ["b", "c", "b", "c"]);
        assert_eq!(group.next_method(true), Some("a"));
    }

    #[test]
    fn switching_to_priority_or_reordering_uses_the_first_available_proxy() {
        let methods = ["a", "b"].map(str::to_owned);
        let auto = pool(&methods, BalanceMode::Auto);
        auto.observed.lock().unwrap().selection.selected = 1;
        let ordered = pool(&methods, BalanceMode::Priority);
        ordered.preserve_route(&auto);
        assert_eq!(ordered.next_method(true), Some("a"));

        let reordered = pool(&["b".into(), "a".into()], BalanceMode::Priority);
        reordered.preserve_route(&ordered);
        assert_eq!(reordered.next_method(true), Some("b"));
    }

    #[test]
    fn auto_keeps_the_selected_subscription_server_across_connections() {
        let methods = ["sub--a", "sub--b", "other"].map(str::to_owned);
        let group = pool(&methods, BalanceMode::Auto);
        assert!(group.auto_balance());
        for selected in [0, 1, 2] {
            group.observed.lock().unwrap().selection.selected = selected;
            assert_eq!(group.next_method(true), Some(methods[selected].as_str()));
            assert_eq!(group.next_method(false), Some(methods[selected].as_str()));
        }
    }
}
