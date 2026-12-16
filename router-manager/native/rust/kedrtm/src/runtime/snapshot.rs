use super::dns::{Check, Dns};
use super::probe::{ProbeSlots, Targets};
use super::udp::Limits;
use crate::{
    catalog::{self, Format},
    journal::Recorder,
    policy,
    routing::{
        Decision, Flow, Network, Plan, ProbeTarget, RuleSet, UdpMatcherChange, UdpMatcherDelta,
    },
    transport::profiles::invalid,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tokio::sync::{Mutex, Notify, Semaphore, watch};

pub(super) type Hashes = BTreeMap<String, String>;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub generation: String,
    pub policy: PathBuf,
    pub slots: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub hashes: Option<Hashes>,
    pub listeners: Option<PathBuf>,
    pub transparent: Option<SocketAddrV4>,
    pub socks: Option<SocketAddrV4>,
    pub control: SocketAddrV4,
    pub control_token: Option<String>,
    pub control_admin_token: Option<String>,
    pub dns: Option<SocketAddrV4>,
    pub lan_dns: Option<SocketAddrV4>,
    pub dns_check_name: Option<String>,
    pub fakeip_cache: Option<PathBuf>,
    #[serde(default)]
    pub journal: bool,
    #[serde(default)]
    pub journal_on_demand: bool,
    #[serde(default)]
    pub module_disabled_methods: BTreeSet<String>,
}

impl Config {
    pub fn load(path: &Path) -> io::Result<Self> {
        let raw = policy::read_regular(path, 8 << 20)?;
        serde_json::from_slice::<Self>(&raw)
            .map_err(|_| invalid("Invalid KedrTM core configuration"))?
            .validate()
    }

    pub(super) fn validate(self) -> io::Result<Self> {
        let config = &self;
        if !hexadecimal(&config.generation, 32)
            || config.transparent.is_none() && config.socks.is_none() && config.dns.is_none()
            || !config.control.ip().is_loopback()
            || config
                .dns
                .is_some_and(|address| !address.ip().is_loopback())
            || config
                .lan_dns
                .is_some_and(|address| !address.ip().is_loopback() || address.port() == 0)
            || config
                .dns_check_name
                .as_deref()
                .is_some_and(|name| crate::policy::network::dns_name(name).is_err())
            || config
                .socks
                .is_some_and(|address| !address.ip().is_loopback())
            || config
                .control_token
                .iter()
                .chain(config.control_admin_token.iter())
                .any(|token| {
                    token.len() < 16
                        || token.len() > 128
                        || !token
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                })
            || config.slots.values().any(|path| !path.is_absolute())
            || config
                .fakeip_cache
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
            || config.slots.values().collect::<BTreeSet<_>>().len() != config.slots.len()
            || config.slots.len() > 4096
        {
            return Err(invalid("Invalid KedrTM core configuration"));
        }
        Ok(self)
    }
}

fn hexadecimal(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(super) struct Snapshot {
    pub config: Config,
    pub plan: Plan,
    pub dns: Arc<Dns>,
    pub hashes: Hashes,
    pub probes: BTreeMap<String, Arc<Targets>>,
    compiled: HashMap<String, Arc<RuleSet>>,
    sources: Arc<Sources>,
}

fn read_slot(path: &Path) -> io::Result<(Vec<u8>, String)> {
    let binary = path.extension().is_some_and(|ext| ext == "srs");
    let raw = policy::read_regular(path, if binary { 4 << 20 } else { 8 << 20 })?;
    let observed = hex::encode(Sha256::digest(&raw));
    Ok((raw, observed))
}

fn slot_format(path: &Path) -> io::Result<Format> {
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("srs") => Ok(Format::Binary),
        Some("json") => Ok(Format::Source),
        _ => Err(invalid("Unknown core catalog format")),
    }
}

struct Sources {
    paths: BTreeMap<String, PathBuf>,
    policy: Value,
    listeners: Arc<BTreeMap<String, u16>>,
}

impl Sources {
    fn read(config: &Config) -> io::Result<Arc<Self>> {
        let (_, mut document) = policy::load_file(&config.policy)?;
        policy::mask_module_methods(&mut document, &config.module_disabled_methods);
        let ids = document["catalogs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect::<BTreeSet<_>>();
        if config.slots.keys().any(|id| !ids.contains(id.as_str()))
            || document["assignments"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| !config.slots.contains_key(row["catalog"].as_str().unwrap()))
        {
            return Err(invalid("Core catalog registry differs from the policy"));
        }
        Ok(Arc::new(Self {
            paths: config.slots.clone(),
            policy: document,
            listeners: Arc::new(load_listeners(config.listeners.as_deref())?),
        }))
    }

    fn load(
        self: &Arc<Self>,
        config: &Config,
        expected: Option<&Hashes>,
        previous: Option<&Snapshot>,
    ) -> io::Result<Snapshot> {
        if expected.is_some_and(|expected| expected.keys().ne(self.paths.keys())) {
            return Err(invalid(
                "Core catalog hash registry does not match its slots",
            ));
        }
        let mut hashes = Hashes::new();
        let mut compiled = HashMap::new();
        let mut definitions = HashMap::new();
        let mut expand_domains = BTreeSet::new();
        for (id, path) in &self.paths {
            let (raw, observed) = read_slot(path)?;
            if expected.is_some_and(|expected| expected[id] != observed) {
                return Err(invalid("Core catalog checksum mismatch"));
            }
            let format = slot_format(path)?;
            if matches!(format, Format::Source) || raw.len() <= 128 << 10 {
                expand_domains.insert(id.as_str());
            }
            let existing = previous
                .filter(|snapshot| {
                    snapshot.hashes.get(id) == Some(&observed)
                        && snapshot
                            .sources
                            .paths
                            .get(id)
                            .and_then(|old| old.extension())
                            == path.extension()
                })
                .and_then(|snapshot| snapshot.compiled.get(id));
            let rules = if let Some(rules) = existing {
                rules.clone()
            } else {
                let definition = catalog::decode(&raw, format)?;
                let rules = Arc::new(RuleSet::compile(&definition).map_err(invalid)?);
                definitions.insert(id.clone(), definition);
                rules
            };
            compiled.insert(id.clone(), rules);
            hashes.insert(id.clone(), observed);
        }
        let plan = Plan::compile_resolved(&self.policy, &self.listeners, |id| {
            Ok(compiled.get(id).cloned())
        })
        .map_err(invalid)?;
        let mut configured: HashMap<&str, Arc<[ProbeTarget]>> = HashMap::new();
        if let Some(previous) = previous {
            for targets in previous.probes.values() {
                if previous
                    .compiled
                    .get(&targets.catalog)
                    .zip(compiled.get(&targets.catalog))
                    .is_some_and(|(before, after)| Arc::ptr_eq(before, after))
                {
                    configured.insert(&targets.catalog, targets.configured.clone());
                }
            }
        }
        let mut probes = BTreeMap::new();
        for group in plan.probe_groups() {
            let catalog = group.catalog;
            let same_source = previous.filter(|snapshot| {
                snapshot
                    .compiled
                    .get(catalog)
                    .zip(compiled.get(catalog))
                    .is_some_and(|(before, after)| Arc::ptr_eq(before, after))
            });
            let handle = same_source
                .and_then(|snapshot| snapshot.probes.get(group.id))
                .filter(|targets| targets.same_group(&group))
                .cloned();
            let handle = if let Some(handle) = handle {
                handle
            } else {
                let targets = match configured.entry(catalog) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.get().clone(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        if !definitions.contains_key(catalog) {
                            // A previously compiled catalog can acquire its first probe group.
                            let path = &self.paths[catalog];
                            let (raw, observed) = read_slot(path)?;
                            if observed != hashes[catalog] {
                                return Err(invalid(
                                    "Core catalog changed while preparing the snapshot",
                                ));
                            }
                            definitions.insert(
                                catalog.to_owned(),
                                catalog::decode(&raw, slot_format(path)?)?,
                            );
                        }
                        entry
                            .insert(
                                plan.configured_tcp_targets(
                                    catalog,
                                    &definitions[catalog],
                                    expand_domains.contains(catalog),
                                )
                                .into(),
                            )
                            .clone()
                    }
                };
                Arc::new(Targets::new(&group, targets))
            };
            probes.insert(group.id.to_owned(), handle);
        }
        for (id, path) in &self.paths {
            if read_slot(path)?.1 != hashes[id] {
                return Err(invalid("Core catalog changed while preparing the snapshot"));
            }
        }
        let dns = Dns::for_policy(
            &self.policy,
            config.fakeip_cache.as_deref(),
            previous.map(|before| (&before.sources.policy["network"]["dns"], &before.dns)),
        )?;
        Ok(Snapshot {
            config: config.clone(),
            plan,
            dns,
            hashes,
            probes,
            compiled,
            sources: self.clone(),
        })
    }
}

pub(super) struct RuntimePlan {
    pub config: Config,
    pub listeners: Arc<BTreeMap<String, u16>>,
    pub probe_slots: ProbeSlots,
    pub probe_wake: Notify,
    pub active_probe_wake: Notify,
    pub tcp_reserve_slots: Semaphore,
    pub udp_limits: Limits,
    pub stability: super::stability::Table,
    pub journal: Option<Recorder>,
    startup: Arc<Sources>,
    current: RwLock<Snapshots>,
    reload: Mutex<()>,
    policy_changes: watch::Sender<()>,
    udp_changes: watch::Sender<()>,
    probe_changes: watch::Sender<()>,
}

struct Snapshots {
    active: Arc<Snapshot>,
    committed: Arc<PublishedRoutes>,
}

pub(super) struct PublishedRoutes {
    pub snapshot: Arc<Snapshot>,
    match_revision: u64,
    last_delta: Option<Arc<UdpMatcherDelta>>,
}

#[derive(Clone, Copy)]
pub(super) struct UdpMatchCursor {
    revision: u64,
    winner: Option<usize>,
}

impl PublishedRoutes {
    pub fn udp_decision(&self, flow: &Flow, cursor: &mut Option<UdpMatchCursor>) -> Decision<'_> {
        let plan = &self.snapshot.plan;
        let mut decision = plan.decide_udp(flow, || {
            let winner = match (cursor.as_ref(), self.last_delta.as_deref()) {
                (Some(previous), _) if previous.revision == self.match_revision => previous.winner,
                (Some(previous), Some(delta))
                    if previous.revision.wrapping_add(1) == self.match_revision =>
                {
                    plan.rematch_udp(flow, previous.winner, delta)
                }
                _ => plan.udp_match(flow),
            };
            *cursor = Some(UdpMatchCursor {
                revision: self.match_revision,
                winner,
            });
            winner
        });
        if flow.destination.is_some() {
            decision.resolver = None;
        }
        decision
    }
}

struct PendingReload<'a> {
    current: &'a RwLock<Snapshots>,
    previous: Option<Arc<Snapshot>>,
}

impl Drop for PendingReload<'_> {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            let rejected = {
                let mut current = self.current.write().unwrap();
                std::mem::replace(&mut current.active, previous)
            };
            drop(rejected);
        }
    }
}

impl RuntimePlan {
    pub fn start(config: Config) -> io::Result<Self> {
        let sources = Sources::read(&config)?;
        let snapshot = Arc::new(sources.load(&config, config.hashes.as_ref(), None)?);
        let journal = config
            .journal
            .then(|| Recorder::new(config.journal_on_demand))
            .transpose()?;
        Ok(Self {
            config,
            listeners: sources.listeners.clone(),
            probe_slots: ProbeSlots::new(),
            probe_wake: Notify::new(),
            active_probe_wake: Notify::new(),
            tcp_reserve_slots: Semaphore::new(super::MAX_TCP_RESERVE_DIALS),
            udp_limits: Limits::new(),
            stability: super::stability::Table::new(),
            journal,
            startup: sources,
            current: RwLock::new(Snapshots {
                active: snapshot.clone(),
                committed: Arc::new(PublishedRoutes {
                    snapshot,
                    match_revision: 0,
                    last_delta: None,
                }),
            }),
            reload: Mutex::new(()),
            policy_changes: watch::Sender::new(()),
            udp_changes: watch::Sender::new(()),
            probe_changes: watch::Sender::new(()),
        })
    }

    pub fn current(&self) -> Arc<Snapshot> {
        self.current.read().unwrap().active.clone()
    }

    pub fn committed(&self) -> Arc<Snapshot> {
        self.current.read().unwrap().committed.snapshot.clone()
    }

    pub fn dns(&self) -> Arc<Dns> {
        self.current.read().unwrap().committed.snapshot.dns.clone()
    }

    pub fn published_routes(&self) -> Arc<PublishedRoutes> {
        self.current.read().unwrap().committed.clone()
    }

    pub fn policy(&self) -> &Value {
        &self.startup.policy
    }

    pub fn policy_changes(&self) -> watch::Receiver<()> {
        self.policy_changes.subscribe()
    }

    pub fn udp_changes(&self) -> watch::Receiver<()> {
        self.udp_changes.subscribe()
    }

    pub fn probe_changes(&self) -> watch::Receiver<()> {
        self.probe_changes.subscribe()
    }

    fn publish_routes(&self, notify_tcp: bool) {
        let (previous, active) = {
            let current = self.current.read().unwrap();
            (current.committed.clone(), current.active.clone())
        };
        let same_probe = |id: &str| match (previous.snapshot.probes.get(id), active.probes.get(id))
        {
            (Some(old), Some(new)) => Arc::ptr_eq(old, new),
            (None, None) => true,
            _ => false,
        };
        let probes_changed = previous.snapshot.probes.len() != active.probes.len()
            || active.probes.keys().any(|id| !same_probe(id));
        let udp_changed =
            !previous
                .snapshot
                .plan
                .same_routes(&active.plan, Network::Udp, same_probe);
        let tcp_changed = notify_tcp
            && !previous
                .snapshot
                .plan
                .same_routes(&active.plan, Network::Tcp, same_probe);
        let change = if udp_changed {
            previous.snapshot.plan.udp_matcher_change(&active.plan)
        } else {
            UdpMatcherChange::Unchanged
        };
        let (match_revision, last_delta) = match change {
            UdpMatcherChange::Unchanged => (previous.match_revision, previous.last_delta.clone()),
            UdpMatcherChange::Incremental(delta) => (
                previous.match_revision.wrapping_add(1),
                Some(Arc::new(delta)),
            ),
            UdpMatcherChange::Reordered => (previous.match_revision.wrapping_add(1), None),
        };
        {
            let mut current = self.current.write().unwrap();
            // UDP checks still publish to the old group until the commit. Copy their latest
            // confirmed handoffs while swapping the snapshot so none are lost in that gap.
            for (id, targets) in &active.probes {
                if let Some(old) = previous.snapshot.probes.get(id)
                    && !Arc::ptr_eq(old, targets)
                {
                    targets.inherit_udp_handoffs(old);
                }
            }
            current.committed = Arc::new(PublishedRoutes {
                snapshot: active,
                match_revision,
                last_delta,
            });
        }
        if udp_changed {
            self.udp_changes.send_replace(());
        }
        if probes_changed {
            self.probe_changes.send_replace(());
        }
        if tcp_changed {
            self.policy_changes.send_replace(());
        }
    }

    pub async fn apply_policy(&self, from: &str, config: Config) -> io::Result<()> {
        let _reload = self.reload.lock().await;
        let active = self.current();
        if active.config.generation == config.generation
            && config.hashes.as_ref() == Some(&active.hashes)
        {
            return Ok(());
        }
        if active.config.generation != from
            || config.control != self.config.control
            || config.socks != self.config.socks
            || config.transparent != self.config.transparent
            || config.dns != self.config.dns
            || config.lan_dns != self.config.lan_dns
            || config.dns_check_name != self.config.dns_check_name
            || config.fakeip_cache != self.config.fakeip_cache
            || config.journal != self.config.journal
            || config.journal_on_demand != self.config.journal_on_demand
            || config.hashes.is_none()
        {
            return Err(invalid("Core policy cannot be applied in place"));
        }
        let startup = self.startup.clone();
        let before = active.clone();
        let pending = tokio::task::spawn_blocking(move || {
            let sources = Sources::read(&config)?;
            if !policy::network::same_except_dns(
                &sources.policy["network"],
                &startup.policy["network"],
            ) || sources.policy["methods"] != startup.policy["methods"]
                || sources.listeners != startup.listeners
            {
                return Err(invalid("The network or proxy transports changed"));
            }
            sources.load(&config, config.hashes.as_ref(), Some(&active))
        })
        .await
        .map_err(io::Error::other)??;
        if !Arc::ptr_eq(&pending.dns, &before.dns) {
            pending
                .dns
                .verify_resolvers(self, &before.dns)
                .await
                .map_err(|_| invalid("Candidate DNS resolver did not pass the readiness check"))?;
        }
        self.replace(pending);
        self.publish_routes(true);
        self.probe_wake.notify_one();
        Ok(())
    }

    fn replace(&self, snapshot: Snapshot) -> Arc<Snapshot> {
        let mut current = self.current.write().unwrap();
        for (id, targets) in &snapshot.probes {
            if let Some(previous) = current.active.probes.get(id)
                && !Arc::ptr_eq(previous, targets)
            {
                targets.preserve_route(previous);
            }
        }
        std::mem::replace(&mut current.active, Arc::new(snapshot))
    }

    pub fn with_current_probe<T>(
        &self,
        scope: &Arc<Targets>,
        action: impl FnOnce() -> T,
    ) -> Option<T> {
        let current = self.current.read().unwrap();
        current
            .committed
            .snapshot
            .probes
            .get(&scope.id)
            .filter(|current| Arc::ptr_eq(current, scope))
            .map(|_| action())
    }

    pub async fn reload(
        &self,
        generation: &str,
        changes: Hashes,
        check: Option<Check>,
    ) -> io::Result<Value> {
        let _reload = self.reload.lock().await;
        let active = self.current();
        if generation != active.config.generation {
            return Err(invalid("Core generation changed"));
        }
        let mut expected = active.hashes.clone();
        for (id, hash) in &changes {
            if !expected.contains_key(id) || !hexadecimal(hash, 64) {
                return Err(invalid("Unknown core catalog or invalid checksum"));
            }
            expected.insert(id.clone(), hash.clone());
        }
        let pending = tokio::task::spawn_blocking(move || {
            active
                .sources
                .load(&active.config, Some(&expected), Some(&active))
        })
        .await
        .map_err(io::Error::other)??;
        let previous = self.replace(pending);
        let mut pending = PendingReload {
            current: &self.current,
            previous: Some(previous),
        };
        let dns_checks = if let Some(check) = check {
            check
                .verify(self)
                .await
                .map_err(|_| invalid("Catalog publication DNS verification failed"))?
        } else {
            0
        };
        pending.previous = None;
        // Keep traffic on the committed catalog while DNS checks exercise the candidate.
        // An accepted catalog changes new TCP connections, leaving existing streams open.
        self.publish_routes(false);
        Ok(json!({"generation":generation,"hashes":changes,"dns_checks":dns_checks}))
    }
}

fn load_listeners(path: Option<&Path>) -> io::Result<BTreeMap<String, u16>> {
    #[derive(Deserialize)]
    struct Manifest {
        listeners: BTreeMap<String, u16>,
    }
    let Some(path) = path else {
        return Ok(BTreeMap::new());
    };
    let bytes = policy::read_regular(path, 1 << 20)?;
    let manifest: Manifest = serde_json::from_slice(&bytes)
        .map_err(|_| invalid("Invalid xray-rust listener manifest"))?;
    if manifest.listeners.values().any(|&port| port == 0)
        || manifest.listeners.values().collect::<BTreeSet<_>>().len() != manifest.listeners.len()
    {
        return Err(invalid("Invalid xray-rust listener port"));
    }
    Ok(manifest.listeners)
}
