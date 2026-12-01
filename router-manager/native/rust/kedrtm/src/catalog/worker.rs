use super::{
    Format, artifacts, decode_binary, digest, garbage, index, load, overlap, publication, refresh,
    schedule::Schedule, slots, srs, storage,
};
use crate::{policy, process, routing, transport::profiles::invalid};
use serde::Deserialize;
use serde_json::{Value, json};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MINIMUM_MEMORY: u64 = 72 * 1024;
const HISTORY_INTERVAL: Duration = Duration::from_secs(3600);
const LOCKS: [&str; 5] = [
    "kedrtm-admission.lock",
    "kedrtm-catalog-sync.lock",
    "kedrtm-job.lock",
    "kedrtm-policy.lock",
    "kedrtm-core.lock",
];

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    configuration: PathBuf,
    lock_directory: PathBuf,
    assets: PathBuf,
    bootstrap: String,
    references: Vec<PathBuf>,
    allow_shadow: bool,
    controller: Option<PathBuf>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            configuration: "/etc/kedrtm".into(),
            lock_directory: "/var/lock".into(),
            assets: "/usr/share/kedrtm/catalogs".into(),
            bootstrap: String::new(),
            references: vec!["/root".into()],
            allow_shadow: false,
            controller: None,
        }
    }
}

struct Worker {
    settings: Settings,
    sync: PathBuf,
    catalogs: PathBuf,
    core: PathBuf,
    jobs: PathBuf,
    policy: PathBuf,
    marker: PathBuf,
    backup: PathBuf,
    locks: [PathBuf; 5],
    history_checked: Cell<Option<Instant>>,
}

impl Worker {
    fn new(settings: Settings) -> io::Result<Self> {
        if [
            &settings.configuration,
            &settings.lock_directory,
            &settings.assets,
        ]
        .into_iter()
        .any(|path| !path.is_absolute())
        {
            return Err(invalid("Invalid catalog worker paths"));
        }
        let base = &settings.configuration;
        let mut locks = LOCKS.map(|name| settings.lock_directory.join(name));
        if let Some(controller) = &settings.controller {
            if !controller.is_absolute() {
                return Err(invalid("Invalid catalog worker controller path"));
            }
            let [job, policy, core] = crate::controller::catalog_lock_paths(
                controller,
                &base.join("core"),
                &base.join("policy.json"),
                &base.join("jobs"),
            )?;
            [locks[2], locks[3], locks[4]] = [job, policy, core];
        }
        let sync = base.join("catalog-sync");
        storage::mkdirs(&sync)?;
        Ok(Self {
            catalogs: base.join("catalogs"),
            core: base.join("core"),
            jobs: base.join("jobs"),
            policy: base.join("policy.json"),
            marker: base.join("catalog-publication-active.json"),
            backup: sync.join("policy-backups"),
            settings,
            sync,
            locks,
            history_checked: Cell::new(None),
        })
    }

    fn extend_locks(&self, files: &mut Vec<File>) -> io::Result<()> {
        for path in &self.locks[files.len()..] {
            let file = open_lock(path)?;
            file.try_lock().map_err(io::Error::from)?;
            files.push(file);
        }
        Ok(())
    }

    fn lock_descriptors(&self, files: &[File]) -> Vec<Value> {
        self.locks
            .iter()
            .zip(files)
            .map(|(path, file)| json!({"path":path,"fd":file.as_raw_fd()}))
            .collect()
    }

    fn refresh<'a>(
        &'a self,
        item: &'a Value,
        policy: &'a Value,
        revision: &'a str,
        now: f64,
    ) -> refresh::Refresh<'a> {
        refresh::Refresh {
            item,
            policy,
            id: item["id"].as_str().unwrap(),
            root: &self.sync,
            catalog_root: &self.catalogs,
            revision,
            bootstrap: &self.settings.bootstrap,
            now,
        }
    }

    fn snapshot(&self) -> io::Result<Option<(Value, Value, String)>> {
        let state = if let Some(config) = &self.settings.controller {
            let Some(state) = crate::controller::catalog_owner(config, &self.core)? else {
                return Ok(None);
            };
            state
        } else {
            match storage::read::<Value>(&self.core.join("state.json")) {
                Ok(state) => state,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            }
        };
        let generation = state["generation"]
            .as_str()
            .filter(|id| storage::version(id))
            .ok_or_else(|| invalid("Invalid worker generation receipt"))?
            .to_owned();
        let record = storage::read::<Value>(
            &self
                .core
                .join("generations")
                .join(&generation)
                .join("manifest.json"),
        )?;
        Ok(Some((state, record, generation)))
    }

    fn tick(&self) -> io::Result<Value> {
        let timer = open_lock(
            &self
                .settings
                .lock_directory
                .join("kedrtm-catalog-timer.lock"),
        )?;
        timer.try_lock().map_err(io::Error::from)?;
        let mut files = Vec::new();
        self.extend_locks(&mut files)?;
        let pending_marker = fs::symlink_metadata(&self.marker).is_ok();
        let history = if pending_marker {
            None
        } else {
            self.collect_history()
        };
        let mut result = self.tick_locked(files, pending_marker)?;
        if let Some(history) = history {
            result["history"] = history;
        }
        Ok(result)
    }

    fn collect_history(&self) -> Option<Value> {
        let config = self.settings.controller.as_ref()?;
        if self
            .history_checked
            .get()
            .is_some_and(|time| time.elapsed() < HISTORY_INTERVAL)
        {
            return None;
        }
        let result = crate::controller::collect_history(
            config,
            &self.settings.configuration,
            &self.locks[2..],
            &self.settings.references,
        );
        if matches!(&result, Ok(None)) {
            return None;
        }
        self.history_checked.set(Some(Instant::now()));
        match result {
            Ok(report) => report,
            Err(error) => {
                eprintln!("KedrTM history collection: {error}");
                Some(json!({"error":"HistoryCollectionError"}))
            }
        }
    }

    fn tick_locked(&self, mut files: Vec<File>, pending_marker: bool) -> io::Result<Value> {
        let locks = self.lock_descriptors(&files);
        let Some((state, record, generation)) = self.snapshot()? else {
            if pending_marker {
                return Err(storage::recovery(
                    "Catalog publication owner is unavailable",
                ));
            }
            return Ok(status("inactive"));
        };
        let pid = state["pid"]
            .as_u64()
            .or_else(|| state["identity"]["pid"].as_u64())
            .unwrap_or(0);
        let ticks = state["start_ticks"]
            .as_u64()
            .or_else(|| state["identity"]["start_ticks"].as_u64())
            .unwrap_or(0);
        let alive = u32::try_from(pid).ok().is_some_and(|pid| {
            process::ProcessId {
                pid,
                start_ticks: ticks,
            }
            .alive()
        });
        let mut publication = json!({"coreRoot":self.core,"syncRoot":self.sync,"policy":self.policy,"backup":self.backup,
                                     "marker":self.marker,"generation":generation,"record":record,"locks":locks,"controller":self.settings.controller,
                                     "pid":pid,"start_ticks":ticks,"api":record["api"].as_str().unwrap_or_default()});
        if pending_marker {
            let marker: Value = storage::read(&self.marker)?;
            publication["operation"] = json!("recover");
            publication["proposal"] = marker["proposal"].clone();
            publication["cold"] = json!(!alive);
            let mut result = status("recovered");
            result["recovery"] = publication::execute(publication, &mut io::empty())?;
            return Ok(result);
        }
        if memory()? < MINIMUM_MEMORY {
            return Ok(status("waiting_for_memory"));
        }
        if state["switch_pending"] == true
            || state["ready"] == false
            || !(alive
                && (state["phase"] == "active" && state["capture_applied"] == true
                    || state["phase"] == "shadow" && self.settings.allow_shadow))
        {
            return Ok(status("waiting_for_active_owner"));
        }
        let wanted = if self.settings.controller.is_some() {
            3
        } else {
            2
        };
        if record["version"] != wanted {
            return Ok(status("waiting_for_working_slots"));
        }
        let (raw, policy) = policy::load_file(&self.policy)?;
        let revision = digest::sha256(&raw);
        let directory = self.core.join("generations").join(&generation);
        let record: slots::Record = serde_json::from_value(record)?;
        if slots::Store::open(&directory, &record)?
            .head(false, true)?
            .revision
            != revision
        {
            return Ok(status("waiting_for_active_owner"));
        }
        let now = now()?;
        let collection = match garbage::execute(
            json!({"policy":self.policy,"root":self.sync,"catalogs":self.catalogs,"core":self.core,
            "jobs":self.jobs,"backups":self.backup,"references":self.settings.references,"keep":2,"grace":3600.0,
            "now":now,"scanFiles":4096,"scanBytes":64<<20,"deleteObjects":8,"deleteBytes":32<<20,"locks":locks}),
        ) {
            Ok(result) => result,
            Err(_) => {
                let mut result = status("waiting_for_storage");
                result["collection_error"] = json!("CatalogReferenceError");
                return Ok(result);
            }
        };
        let mut schedule = Schedule::read(&self.sync)?;
        let catalogs = policy["catalogs"].as_array().unwrap();
        let byid = catalogs
            .iter()
            .map(|row| (row["id"].as_str().unwrap(), row))
            .collect::<BTreeMap<_, _>>();
        schedule
            .catalogs
            .0
            .retain(|(id, _)| byid.contains_key(id.as_str()));
        for (id, row) in &mut schedule.catalogs.0 {
            let item = byid[id.as_str()];
            if let Some(proposal) = row["pending"].as_str() {
                let refresh = self.refresh(item, &policy, &revision, now);
                let accepted =
                    artifacts::proposal(&self.sync, proposal, artifacts::ReadMode::Receipt)
                        .is_ok_and(|(_, receipt, _)| {
                            receipt["phase"] == "accepted"
                                && receipt["accepted_revision"] == revision
                        });
                if !accepted
                    && (row["entry"] != artifacts::source_revision(item)?
                        || !refresh.reusable(proposal))
                {
                    row.as_object_mut().unwrap().remove("pending");
                    row["next_check"] = json!(now);
                }
            }
        }
        schedule.write(&self.sync)?;
        let mut attempts = self.attempts()?;
        let pending = schedule
            .catalogs
            .0
            .iter()
            .filter_map(|(_, row)| row["pending"].as_str())
            .collect::<BTreeSet<_>>();
        attempts.retain(|id, _| pending.contains(id.as_str()));
        let mut results = Vec::new();
        let start = Instant::now();
        let mut attempted = BTreeSet::new();
        let mut storage_wait = false;
        for _ in 0..4 {
            if start.elapsed() >= Duration::from_secs(45)
                || process::stopping()
                || memory()? < MINIMUM_MEMORY
            {
                break;
            }
            let next = schedule.catalogs.0.iter().find_map(|(id, row)| {
                let proposal = row["pending"].as_str()?;
                if attempted.contains(id.as_str())
                    || attempts.get(proposal).is_some_and(|try_again| {
                        try_again.next_try > now && number(row, "last_attempt") <= now
                    })
                {
                    return None;
                }
                Some((id.clone(), proposal.to_owned()))
            });
            if let Some((id, proposal)) = next {
                attempted.insert(id.clone());
                let result = self.publish(
                    byid[id.as_str()],
                    &policy,
                    &revision,
                    &proposal,
                    &directory,
                    &publication,
                );
                let (phase, applied) = match result {
                    Ok(result) => (
                        result["phase"]
                            .as_str()
                            .unwrap_or("publication_pending")
                            .to_owned(),
                        result["applied"] == true,
                    ),
                    Err(error) if error.raw_os_error() == Some(libc::ENOSPC) => {
                        storage_wait = true;
                        ("waiting_for_storage".into(), false)
                    }
                    Err(_) => ("publication_pending".into(), false),
                };
                results.push(json!({"id":id,"phase":phase,"applied":applied}));
                if applied || phase == "awaiting_choice" {
                    attempts.remove(&proposal);
                } else {
                    let failures = attempts
                        .get(&proposal)
                        .map_or(1, |row| (row.failures + 1).min(32));
                    attempts.insert(
                        proposal,
                        Attempt {
                            failures,
                            next_try: now + delay(failures),
                        },
                    );
                }
                self.write_attempts(&attempts)?;
                if applied || storage_wait || fs::symlink_metadata(&self.marker).is_ok() {
                    break;
                }
                continue;
            }
            let due = byid
                .iter()
                .filter_map(|(&id, item)| {
                    if attempted.contains(id) {
                        return None;
                    }
                    let row = schedule
                        .catalogs
                        .0
                        .iter()
                        .find(|(other, _)| other == id)
                        .map(|(_, row)| row)
                        .unwrap_or(&Value::Null);
                    let source = artifacts::source_revision(item).ok()?;
                    let same = row["entry"] == source;
                    let due = !same
                        || number(row, "last_attempt") > now
                        || number(row, "next_check") <= now && !row["pending"].is_string();
                    due.then_some((number(row, "last_attempt"), id, *item, source, row.clone()))
                })
                .min_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(b.1)));
            let Some((_, id, item, identity, previous)) = due else {
                break;
            };
            // Keep the catalog writer locks while preparing the proposal, but release
            // the controller locks before DNS, download and compilation.
            files.truncate(2);
            let refresh = self.refresh(item, &policy, &revision, now);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let remaining = Duration::from_secs(45).saturating_sub(start.elapsed());
            let prepared = runtime.block_on(async {
                tokio::select! {
                    outcome = tokio::time::timeout(remaining,refresh.prepare()) => outcome.unwrap_or_else(|_| Ok(json!({"phase":"failed","failure":"download"}))),
                    _ = stopping() => Ok(Value::Null),
                }
            })?;
            if prepared.is_null() {
                break;
            }
            schedule
                .catalogs
                .set(id, schedule_row(&identity, &previous, now, &prepared)?);
            schedule.write(&self.sync)?;
            if prepared["phase"] != "prepared" {
                attempted.insert(id.to_owned());
            }
            if prepared["failure"] == "storage" {
                storage_wait = true;
                break;
            }
            match self.extend_locks(&mut files) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    files.truncate(2);
                    break;
                }
                Err(error) => return Err(error),
            }
            let (current, _) = policy::load_file(&self.policy)?;
            if digest::sha256(&current) != revision
                || !self
                    .snapshot()?
                    .is_some_and(|(owner, _, id)| owner == state && id == generation)
            {
                break;
            }
            publication["locks"] = json!(self.lock_descriptors(&files));
        }
        self.write_attempts(&attempts)?;
        let phase = if results.iter().any(|row| row["applied"] == true) {
            "updated"
        } else if storage_wait {
            "waiting_for_storage"
        } else {
            "idle"
        };
        Ok(json!({"phase":phase,"results":results,"collection":collection,"core_restarted":false}))
    }

    fn attempts(&self) -> io::Result<BTreeMap<String, Attempt>> {
        let file = self.sync.join("timer-state.json");
        match storage::read::<Retry>(&file) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(error) => Err(error),
            Ok(state)
                if state.version == 1
                    && state.attempts.iter().all(|(id, entry)| {
                        storage::version(id)
                            && entry.failures <= 32
                            && entry.next_try.is_finite()
                            && entry.next_try >= 0.0
                    }) =>
            {
                Ok(state.attempts)
            }
            Ok(_) => Err(invalid("Invalid catalog timer state")),
        }
    }

    fn write_attempts(&self, attempts: &BTreeMap<String, Attempt>) -> io::Result<()> {
        storage::write_json(
            &self.sync.join("timer-state.json"),
            &json!({"version":1,"attempts":attempts}),
        )
    }

    fn publish(
        &self,
        item: &Value,
        policy: &Value,
        revision: &str,
        proposal: &str,
        directory: &Path,
        template: &Value,
    ) -> io::Result<Value> {
        let mut request = template.clone();
        request["proposal"] = json!(proposal);
        request["revision"] = json!(revision);
        let (bundle, receipt, _) =
            artifacts::proposal(&self.sync, proposal, artifacts::ReadMode::Bundle)?;
        let refresh = self.refresh(item, policy, revision, now()?);
        let loaded = refresh.load()?;
        let prepared = refresh::Loaded::from_bundle(bundle)?;
        let record: slots::Record = serde_json::from_value(template["record"].clone())?;
        let store = slots::Store::open(directory, &record)?;
        let head = store.head(false, true)?;
        let catalog = refresh.id;
        if receipt["id"] != catalog {
            return Err(invalid("Catalog proposal identity changed"));
        }
        if receipt["phase"] == "accepted"
            && (receipt["accepted_revision"] == revision || prepared.binary == loaded.binary)
        {
            request["operation"] = json!("accept");
            request["entries"] = json!(
                head.hashes
                    .get(catalog)
                    .map(|_| vec![json!({"id":catalog})])
                    .unwrap_or_default()
            );
            drop(store);
            return publication::execute(request, &mut io::empty());
        }
        if receipt["source_identity"] != loaded.identity(item)? {
            return Err(invalid("Catalog or patch changed before publication"));
        }
        let before = self.rules_or_seed(item, &loaded, &store, &head)?;
        let detector = overlap::Detector::new(
            overlap::optional_list(&before["rules"])?,
            overlap::optional_list(&prepared.effective["rules"])?,
            overlap::optional_list(&policy["network"]["lan_ipv4"])?,
        )?;
        let proposals = self.sync.join("proposals").join(proposal);
        let decision_file = proposals.join("conflicts.json");
        let decision = match storage::read::<Value>(&decision_file) {
            Ok(decision) if decision["policy_revision"] == revision => decision,
            Ok(_) => Value::Null,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Value::Null,
            Err(error) => return Err(error),
        };
        if decision["questions"].is_array() && !decision["choices"].is_array() {
            return Ok(json!({"phase":"awaiting_choice","applied":false}));
        }
        let mut conflicts = Vec::new();
        if detector.changed() {
            for other in policy["catalogs"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["id"] != catalog)
            {
                let other_refresh = self.refresh(other, policy, revision, now()?);
                if let Ok(other_loaded) = other_refresh.load() {
                    let rules = self.rules_or_seed(other, &other_loaded, &store, &head)?;
                    let label = other.get("label").unwrap_or(&other["id"]);
                    conflicts.extend(detector.inspect(
                        other_refresh.id,
                        label,
                        overlap::optional_list(&rules["rules"])?,
                    )?);
                }
            }
        }
        let resolution = overlap::resolve(
            json!({"catalogs":policy["catalogs"],"id":catalog,"conflicts":conflicts,"decision":decision}),
        )?;
        if resolution["questions"].is_array() {
            let mut pending = resolution;
            pending["policy_revision"] = json!(revision);
            storage::write_json(&decision_file, &pending)?;
            return Ok(json!({"phase":"awaiting_choice","applied":false}));
        }
        if conflicts.is_empty()
            && item["url"].is_string()
            && prepared.overlay["operations"]
                .as_array()
                .is_some_and(Vec::is_empty)
            && index::seed(&self.settings.assets, item)?.is_some_and(|binary| {
                decode_binary(&binary).is_ok_and(|source| source == prepared.base)
            })
            && head
                .hashes
                .get(catalog)
                .is_none_or(|hash| *hash == digest::sha256(&prepared.binary))
        {
            artifacts::store(
                &json!({"root":self.catalogs,"id":catalog,"base_ruleset":prepared.base,"overlay":prepared.overlay,
                "upstream":prepared.upstream,"remote_item":item}),
                &prepared.binary,
            )?;
            request["operation"] = json!("accept");
            request["seed"] = json!(true);
            request["entries"] = json!(
                head.hashes
                    .get(catalog)
                    .map(|_| vec![json!({"id":catalog})])
                    .unwrap_or_default()
            );
            drop(store);
            return publication::execute(request, &mut io::empty());
        }
        let exclusions = resolution["exclusions"].as_object().unwrap();
        let policy_size = storage::bytes(&self.policy)?.len();
        let mut candidate = policy.clone();
        let mut changes = Vec::new();
        let mut entries = Vec::new();
        for row in candidate["catalogs"].as_array_mut().unwrap().iter_mut() {
            let id = row["id"].as_str().unwrap().to_owned();
            let excluded = exclusions.get(&id).and_then(Value::as_object);
            if id != catalog && excluded.is_none() {
                continue;
            }
            let owned;
            let loaded = if id == catalog {
                &prepared
            } else {
                owned = self.refresh(row, policy, revision, now()?).load()?;
                &owned
            };
            let mut edit = json!({"base_ruleset":loaded.base,"overlay":loaded.overlay,"upstream":loaded.upstream,"ruleset":loaded.effective});
            if edit["base_ruleset"].is_null() {
                let base = self.rules_or_seed(row, loaded, &store, &head)?;
                if base.is_null() {
                    return Err(invalid(
                        "Catalog conflict requires a packaged or cached source",
                    ));
                }
                edit["base_ruleset"] = base.clone();
                edit["ruleset"] = base;
            }
            let binary = if let Some(excluded) = excluded {
                overlap::subtract_from(&mut edit, excluded)?;
                routing::validate_source(&edit["ruleset"]).map_err(invalid)?;
                srs::encode(&edit["ruleset"])?
            } else {
                prepared.binary.clone()
            };
            let size =
                storage::encoded(&edit, super::SOURCE_LIMIT as usize)?.len() + binary.len() + 65536;
            storage::space([
                (self.catalogs.as_path(), size as u64),
                (self.core.as_path(), (size + policy_size * 3) as u64),
            ])?;
            edit["root"] = json!(self.catalogs);
            edit["id"] = json!(id);
            let stored = artifacts::store(&edit, &binary)?;
            let row = row.as_object_mut().unwrap();
            row.remove("url");
            row.remove("update_interval");
            row.insert("path".into(), stored["path"].clone());
            row.insert("format".into(), json!("binary"));
            if head.hashes.contains_key(&id) {
                let slot = store.slot(&id)?;
                let source = slot.extension() == Some(OsStr::new("json"));
                let content = if source {
                    storage::encoded(&edit["ruleset"], super::SOURCE_LIMIT as usize)?
                } else {
                    binary
                };
                entries.push(json!({"id":id,"format":if source { "source" } else { "binary" },"size":content.len()}));
                changes.push(content);
            }
        }
        policy::validate(&candidate).map_err(invalid)?;
        let after = storage::encoded(&candidate, super::SOURCE_LIMIT as usize)?;
        request["operation"] = json!("publish");
        request["entries"] = json!(entries);
        request["afterSize"] = json!(after.len());
        let data = std::iter::once(after)
            .chain(changes)
            .flatten()
            .collect::<Vec<_>>();
        drop(store);
        publication::execute(request, &mut Cursor::new(data))
    }

    fn rules_or_seed(
        &self,
        item: &Value,
        loaded: &refresh::Loaded,
        store: &slots::Store<'_>,
        head: &slots::Head,
    ) -> io::Result<Value> {
        if !loaded.effective.is_null() {
            return Ok(loaded.effective.clone());
        }
        let id = item["id"].as_str().unwrap();
        if head.hashes.contains_key(id) {
            return load(&store.slot(id)?, Format::Auto);
        }
        index::seed(&self.settings.assets, item)?
            .as_deref()
            .map_or(Ok(Value::Null), decode_binary)
    }
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    failures: u8,
    next_try: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Retry {
    version: u8,
    attempts: BTreeMap<String, Attempt>,
}

fn status(phase: &str) -> Value {
    json!({"phase":phase,"core_restarted":false})
}
fn number(row: &Value, field: &str) -> f64 {
    row[field].as_f64().unwrap_or(0.0)
}
fn delay(failures: u8) -> f64 {
    f64::from((60_u32 << failures.saturating_sub(1).min(6)).min(3600))
}

fn schedule_row(identity: &str, previous: &Value, now: f64, result: &Value) -> io::Result<Value> {
    let phase = result["phase"].as_str().unwrap_or_default();
    let last_success = if matches!(phase, "prepared" | "unchanged") {
        now
    } else {
        number(previous, "last_success")
    };
    let mut row = json!({"entry":identity,"phase":phase,"last_attempt":now,"last_success":last_success,"failures":0});
    let interval = match phase {
        "failed" => {
            let old = if previous["entry"] == identity {
                previous["failures"].as_u64().unwrap_or(0)
            } else {
                0
            };
            let failures = old.saturating_add(1).min(32) as u8;
            row["failures"] = json!(failures);
            row["failure"] = result["failure"].clone();
            delay(failures)
        }
        "prepared" | "unchanged" | "local" => {
            if phase == "prepared" {
                row["pending"] = result["proposal"].clone();
            }
            result["interval"]
                .as_f64()
                .unwrap_or(refresh::DEFAULT_INTERVAL)
        }
        _ => return Err(invalid("Invalid catalog preparation result")),
    };
    row["next_check"] = json!(now + interval);
    Ok(row)
}

fn now() -> io::Result<f64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|now| now.as_secs_f64())
        .map_err(io::Error::other)
}

fn memory() -> io::Result<u64> {
    let data = fs::read_to_string("/proc/meminfo")?;
    data.lines()
        .find_map(|line| {
            line.strip_prefix("MemAvailable:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .ok_or_else(|| invalid("Linux did not report available memory"))
}

fn open_lock(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

async fn stopping() {
    while !process::stopping() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub fn worker(mode: &OsStr, settings: Option<&Path>) -> io::Result<()> {
    let mode = mode
        .to_str()
        .filter(|mode| matches!(*mode, "tick" | "serve-once" | "serve"))
        .ok_or_else(|| invalid("Invalid catalog worker mode"))?;
    let settings = settings.map(storage::read).transpose()?.unwrap_or_default();
    let worker = Worker::new(settings)?;
    process::install_stop_handlers()?;
    loop {
        let result = match worker.tick() {
            Ok(value) => value,
            Err(error) if mode == "tick" => return Err(error),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && mode == "serve" => {
                status("waiting_for_active_owner")
            }
            Err(_) => {
                json!({"phase":"pending","error_class":"CatalogWorkerError","core_restarted":false})
            }
        };
        storage::write_json(&worker.sync.join("worker-status.json"), &result)?;
        if mode == "tick" {
            println!("{result}");
        }
        if mode != "serve" || process::stopping() {
            return Ok(());
        }
        for _ in 0..240 {
            if process::stopping() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

pub(crate) fn recover_worker(settings: &Path) -> io::Result<()> {
    let worker = Worker::new(storage::read(settings)?)?;
    if fs::symlink_metadata(&worker.marker).is_ok() {
        worker.tick()?;
    }
    Ok(())
}

pub(crate) fn bootstrap_for(file: Option<&Path>) -> io::Result<String> {
    let settings: Settings = file.map(storage::read).transpose()?.unwrap_or_default();
    Ok(settings.bootstrap)
}

pub(crate) fn sync_status(configuration: &Path) -> io::Result<Value> {
    let root = configuration.join("catalog-sync");
    let mut catalogs = Vec::new();
    for (id, row) in Schedule::read(&root)?.catalogs.0 {
        let mut info = json!({"id":id,"prepared":false});
        for field in [
            "phase",
            "last_attempt",
            "last_success",
            "next_check",
            "failures",
            "failure",
        ] {
            if let Some(value) = row.get(field) {
                info[field] = value.clone();
            }
        }
        if let Some(proposal) = row["pending"].as_str() {
            match artifacts::proposal(&root, proposal, artifacts::ReadMode::Receipt) {
                Ok((_, receipt, _)) => {
                    info["prepared"] = json!(receipt["phase"] == "prepared");
                    if info["prepared"] == true
                        && let Some(choice) = conflict(&root, proposal)?
                        && choice.get("choices").is_none()
                    {
                        info["conflict"] = json!({"proposal":proposal,"stamp":choice["stamp"],
                            "questions":choice["questions"]});
                    }
                }
                Err(_) => {
                    info["phase"] = json!("failed");
                    info["failure"] = json!("missing_proposal");
                }
            }
        }
        catalogs.push(info);
    }
    let observed = optional::<Value>(&root.join("worker-status.json"))?;
    let state = optional::<Retry>(&root.join("timer-state.json"))?;
    let attempts = state.as_ref().map(|row| &row.attempts);
    Ok(json!({
        "worker_phase": observed.as_ref().and_then(|row| row["phase"].as_str()).unwrap_or("not_started"),
        "check_interval":60, "publication_pending": fs::symlink_metadata(configuration.join("catalog-publication-active.json")).is_ok(),
        "retrying":attempts.map_or(0,BTreeMap::len),
        "next_retry":attempts.and_then(|rows| rows.values().map(|row| row.next_try).min_by(f64::total_cmp)),
        "catalogs":catalogs,
    }))
}

fn optional<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match storage::read(path) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn conflict(root: &Path, proposal: &str) -> io::Result<Option<Value>> {
    if !storage::version(proposal) {
        return Err(invalid("Invalid catalog conflict identifier"));
    }
    optional(&root.join("proposals").join(proposal).join("conflicts.json"))
}

pub(crate) fn resolve_choice(
    configuration: &Path,
    revision: &str,
    proposal: &str,
    stamp: &str,
    choices: Vec<String>,
) -> io::Result<Value> {
    let root = configuration.join("catalog-sync");
    let changed = || invalid("Catalog conflict changed");
    let (_, receipt, _) = artifacts::proposal(&root, proposal, artifacts::ReadMode::Receipt)?;
    let schedule = Schedule::read(&root)?;
    let mut record = conflict(&root, proposal)?.ok_or_else(changed)?;
    if receipt["phase"] != "prepared"
        || record["stamp"] != stamp
        || record["policy_revision"] != revision
        || !schedule
            .catalogs
            .0
            .iter()
            .any(|(id, row)| receipt["id"] == id.as_str() && row["pending"] == proposal)
    {
        return Err(changed());
    }
    let questions = record["questions"].as_array().ok_or_else(changed)?;
    if choices.len() != questions.len()
        || questions.iter().zip(&choices).any(|(question, choice)| {
            question["catalogs"]
                .as_array()
                .is_none_or(|catalogs| !catalogs.iter().any(|row| row["id"] == choice.as_str()))
        })
    {
        return Err(invalid("Select one owner per conflicting address"));
    }
    if let Some(old) = record.get("choices")
        && *old != json!(choices)
    {
        return Err(changed());
    }
    record["choices"] = json!(choices);
    storage::write_json(
        &root.join("proposals").join(proposal).join("conflicts.json"),
        &record,
    )?;
    Ok(json!({"saved":true,"awaiting_publication":true}))
}
