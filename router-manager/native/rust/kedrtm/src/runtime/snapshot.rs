use super::dns::{Check, Dns};
use super::probe::{ProbeSlots, Targets};
use super::udp::Limits;
use crate::{
    catalog::{self, Format},
    journal::Book,
    policy,
    profiles::invalid,
    routing::{Plan, ProbeTarget},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tokio::sync::{Mutex, Notify};

pub(super) type Hashes = BTreeMap<String, String>;

#[derive(Deserialize)]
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
    pub dns: Option<SocketAddrV4>,
    pub lan_dns: Option<SocketAddrV4>,
    pub dns_check_name: Option<String>,
    pub fakeip_cache: Option<PathBuf>,
    #[serde(default)]
    pub journal: bool,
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
            || config.control_token.as_ref().is_some_and(|token| {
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
    pub plan: Plan,
    pub hashes: Hashes,
    pub probes: BTreeMap<String, Arc<Targets>>,
}

fn read_slot(path: &Path) -> io::Result<(Vec<u8>, String)> {
    let binary = path.extension().is_some_and(|ext| ext == "srs");
    let raw = policy::read_regular(path, if binary { 4 << 20 } else { 8 << 20 })?;
    let observed = hex::encode(Sha256::digest(&raw));
    Ok((raw, observed))
}

struct Sources {
    paths: BTreeMap<String, PathBuf>,
    policy: Value,
}

impl Sources {
    fn load(&self, expected: Option<&Hashes>, previous: Option<&Snapshot>) -> io::Result<Snapshot> {
        if expected.is_some_and(|expected| expected.keys().ne(self.paths.keys())) {
            return Err(invalid(
                "Core catalog hash registry does not match its slots",
            ));
        }
        let mut hashes = Hashes::new();
        let mut definitions = HashMap::new();
        let mut expand_domains = BTreeSet::new();
        for (id, path) in &self.paths {
            let (raw, observed) = read_slot(path)?;
            if expected.is_some_and(|expected| expected[id] != observed) {
                return Err(invalid("Core catalog checksum mismatch"));
            }
            let format = match path.extension().and_then(|extension| extension.to_str()) {
                Some("srs") => Format::Binary,
                Some("json") => Format::Source,
                _ => return Err(invalid("Unknown core catalog format")),
            };
            let definition = catalog::decode(&raw, format)?;
            if matches!(format, Format::Source) || raw.len() <= 128 << 10 {
                expand_domains.insert(id.as_str());
            }
            definitions.insert(id.clone(), definition);
            hashes.insert(id.clone(), observed);
        }
        let plan = Plan::compile(&self.policy, &definitions).map_err(invalid)?;
        let mut configured: HashMap<&str, Arc<[ProbeTarget]>> = HashMap::new();
        let mut probes = BTreeMap::new();
        for group in plan.probe_groups() {
            let catalog = group.catalog;
            let handle = previous
                .filter(|snapshot| snapshot.hashes[catalog] == hashes[catalog])
                .and_then(|snapshot| snapshot.probes.get(group.id))
                .cloned()
                .unwrap_or_else(|| {
                    let targets = configured.entry(catalog).or_insert_with(|| {
                        plan.configured_tcp_targets(
                            catalog,
                            &definitions[catalog],
                            expand_domains.contains(catalog),
                        )
                        .into()
                    });
                    Arc::new(Targets::new(&group, targets.clone()))
                });
            probes.insert(group.id.to_owned(), handle);
        }
        for (id, path) in &self.paths {
            if read_slot(path)?.1 != hashes[id] {
                return Err(invalid("Core catalog changed while preparing the snapshot"));
            }
        }
        Ok(Snapshot {
            plan,
            hashes,
            probes,
        })
    }
}

pub(super) struct RuntimePlan {
    pub config: Config,
    pub listeners: BTreeMap<String, u16>,
    pub dns: Dns,
    pub probe_slots: ProbeSlots,
    pub probe_wake: Notify,
    pub udp_limits: Limits,
    pub journal: Option<Book>,
    sources: Arc<Sources>,
    current: RwLock<Arc<Snapshot>>,
    reload: Mutex<()>,
}

struct PendingReload<'a> {
    current: &'a RwLock<Arc<Snapshot>>,
    previous: Option<Arc<Snapshot>>,
}

impl Drop for PendingReload<'_> {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            *self.current.write().unwrap() = previous;
        }
    }
}

impl RuntimePlan {
    pub fn start(config: Config) -> io::Result<Self> {
        let (_, document) = policy::load_file(&config.policy)?;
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
        let listeners = load_listeners(config.listeners.as_deref())?;
        let sources = Arc::new(Sources {
            paths: config.slots.clone(),
            policy: document,
        });
        let snapshot = sources.load(config.hashes.as_ref(), None)?;
        let dns = Dns::new(&sources.policy, config.fakeip_cache.as_deref())?;
        let journal = config.journal.then(Book::default);
        Ok(Self {
            config,
            listeners,
            dns,
            probe_slots: ProbeSlots::new(),
            probe_wake: Notify::new(),
            udp_limits: Limits::new(),
            journal,
            sources,
            current: RwLock::new(Arc::new(snapshot)),
            reload: Mutex::new(()),
        })
    }

    pub fn current(&self) -> Arc<Snapshot> {
        self.current.read().unwrap().clone()
    }

    pub fn policy(&self) -> &Value {
        &self.sources.policy
    }

    pub fn with_current_probe<T>(
        &self,
        scope: &Arc<Targets>,
        action: impl FnOnce() -> T,
    ) -> Option<T> {
        let current = self.current.read().unwrap();
        current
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
        if generation != self.config.generation {
            return Err(invalid("Core generation changed"));
        }
        let _reload = self.reload.lock().await;
        let active = self.current();
        let mut expected = active.hashes.clone();
        for (id, hash) in &changes {
            if !expected.contains_key(id) || !hexadecimal(hash, 64) {
                return Err(invalid("Unknown core catalog or invalid checksum"));
            }
            expected.insert(id.clone(), hash.clone());
        }
        let source = self.sources.clone();
        let pending =
            tokio::task::spawn_blocking(move || source.load(Some(&expected), Some(&active)))
                .await
                .map_err(io::Error::other)??;
        let previous = {
            let mut current = self.current.write().unwrap();
            for (id, targets) in &pending.probes {
                if let Some(previous) = current.probes.get(id)
                    && !Arc::ptr_eq(previous, targets)
                {
                    targets.preserve_route(previous);
                }
            }
            std::mem::replace(&mut *current, Arc::new(pending))
        };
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
