use super::{Settings, activation, jobs, operating, service};
use crate::{catalog::storage, policy, process, transport::profiles::invalid};
use regex::bytes::Regex;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::{self, DirEntry};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime};

const GRACE: Duration = Duration::from_hours(48);
const KEEP_JOBS: usize = 16;
const KEEP_GENERATIONS: usize = 8;
const JOBS_PER_PASS: usize = 32;
const GENERATIONS_PER_PASS: usize = 8;
const MAX_ENTRIES: usize = 16_384;
const MAX_REFERENCE: u64 = 8 << 20;
const MAX_REFERENCE_BYTES: u64 = 64 << 20;
const JOB_PAYLOAD: &[&str] = &[
    "candidate.json",
    "candidate.lock",
    "checkpoint.json",
    "context.json",
    "core-before.json",
    "policy-before.json",
    "worker.log",
];
static GENERATION_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[0-9a-f]{32}").unwrap());

#[derive(Default, Serialize)]
pub(super) struct Collected {
    pub job_files: usize,
    pub generations: usize,
}

pub(super) fn collect(
    settings: &Settings,
    config: &Path,
    sync: &Path,
    references: &[PathBuf],
    now: SystemTime,
) -> io::Result<Option<Collected>> {
    if settings.package_fenced()
        || settings
            .core_root
            .join("runtime-switch.json")
            .symlink_metadata()
            .is_ok()
        || jobs::require_terminal(settings, config).is_err()
        || operating::require_terminal(settings, config).is_err()
    {
        return Ok(None);
    }
    activation::catalog_state(settings, config)?;
    let cutoff = now
        .checked_sub(GRACE)
        .ok_or_else(|| invalid("Invalid KedrTM history collection time"))?;
    let job_files = compact_jobs(&settings.jobs_root, cutoff)?;
    let generations = prune_generations(settings, config, sync, references, cutoff)?;
    Ok(Some(Collected {
        job_files,
        generations,
    }))
}

fn entries(path: &Path) -> io::Result<Vec<DirEntry>> {
    match storage::dir(path) {
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    }
    let entries = fs::read_dir(path)?
        .take(MAX_ENTRIES + 1)
        .collect::<io::Result<Vec<_>>>()?;
    if entries.len() > MAX_ENTRIES {
        return Err(invalid("Too many KedrTM history entries"));
    }
    Ok(entries)
}

fn identified_dirs(path: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let mut found = Vec::new();
    for entry in entries(path)? {
        let Ok(id) = entry.file_name().into_string() else {
            continue;
        };
        if storage::version(&id) && entry.file_type()?.is_dir() {
            found.push((id, entry.path()));
        }
    }
    Ok(found)
}

fn compact_jobs(root: &Path, cutoff: SystemTime) -> io::Result<usize> {
    let active = jobs::optional::<Value>(&root.join("active.json"))?;
    let active = active.as_ref().and_then(|value| value["job"].as_str());
    let mut terminal = Vec::new();
    for (id, path) in identified_dirs(root)? {
        let status = path.join("status.json");
        if let Ok(Some(receipt)) = jobs::optional::<Value>(&status)
            && receipt["phase"].as_str().is_some_and(jobs::terminal)
        {
            terminal.push((fs::symlink_metadata(status)?.modified()?, id, path));
        }
    }
    terminal.sort_unstable();
    let eligible = terminal.len().saturating_sub(KEEP_JOBS);
    let mut removed = 0;
    let mut changed = 0;
    for (finished, id, path) in terminal.into_iter().take(eligible) {
        if finished >= cutoff || changed == JOBS_PER_PASS || process::stopping() {
            break;
        }
        if Some(id.as_str()) == active {
            continue;
        }
        let mut files = 0;
        for name in JOB_PAYLOAD {
            let file = path.join(name);
            match file.symlink_metadata() {
                Ok(metadata) if metadata.is_file() && metadata.modified()? < cutoff => {
                    fs::remove_file(file)?;
                    files += 1;
                }
                Ok(_) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
        if files != 0 {
            storage::sync_dir(&path)?;
            removed += files;
            changed += 1;
        }
    }
    Ok(removed)
}

#[derive(Default)]
struct References {
    known: BTreeSet<String>,
    pinned: BTreeSet<String>,
    visited: BTreeSet<PathBuf>,
    aliases: BTreeSet<PathBuf>,
    scanned_bytes: u64,
}

impl References {
    fn pin_ids(&mut self, data: &[u8]) {
        for id in GENERATION_ID.find_iter(data) {
            let id = std::str::from_utf8(id.as_bytes()).unwrap();
            if self.known.contains(id) {
                self.pinned.insert(id.to_owned());
            }
        }
    }

    fn scan(&mut self, path: &Path, excluded: &[&Path]) -> io::Result<()> {
        self.pin_ids(path.as_os_str().as_encoded_bytes());
        self.pin_alias(path)?;
        let mut pending = vec![path.to_owned()];
        while let Some(path) = pending.pop() {
            if process::stopping() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "KedrTM history scan interrupted",
                ));
            }
            if excluded.contains(&path.as_path()) || !self.visited.insert(path.clone()) {
                continue;
            }
            if self.visited.len() > MAX_ENTRIES {
                return Err(invalid("Too many KedrTM history references"));
            }
            let info = match path.symlink_metadata() {
                Ok(info) => info,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if info.is_symlink() {
                self.pin_ids(fs::read_link(&path)?.as_os_str().as_encoded_bytes());
                self.pin_alias(&path)?;
            } else if info.is_dir() {
                pending.extend(entries(&path)?.into_iter().map(|entry| entry.path()));
            } else if info.is_file()
                && path
                    .extension()
                    .is_some_and(|extension| extension == "json")
            {
                self.scanned_bytes = self.scanned_bytes.saturating_add(info.len());
                if self.scanned_bytes > MAX_REFERENCE_BYTES {
                    return Err(invalid("KedrTM history reference scan exceeded its budget"));
                }
                let bytes = policy::read_regular(&path, MAX_REFERENCE)?;
                self.pin_ids(&bytes);
                if let Ok(document) = serde_json::from_slice::<Value>(&bytes) {
                    self.pin_strings(&document)?;
                }
            }
        }
        Ok(())
    }

    fn pin_alias(&mut self, path: &Path) -> io::Result<()> {
        if path.is_absolute() && self.aliases.insert(path.to_owned()) {
            if self.aliases.len() > MAX_ENTRIES {
                return Err(invalid("Too many KedrTM history reference paths"));
            }
            if let Ok(target) = path.canonicalize() {
                self.pin_ids(target.as_os_str().as_encoded_bytes());
            }
        }
        Ok(())
    }

    fn pin_strings(&mut self, document: &Value) -> io::Result<()> {
        let mut pending = vec![document];
        while let Some(item) = pending.pop() {
            match item {
                Value::String(text) => {
                    self.pin_ids(text.as_bytes());
                    self.pin_alias(Path::new(text))?;
                }
                Value::Array(items) => pending.extend(items),
                Value::Object(items) => {
                    for (key, value) in items {
                        self.pin_ids(key.as_bytes());
                        pending.push(value);
                    }
                }
                _ => (),
            }
        }
        Ok(())
    }
}

fn prune_generations(
    settings: &Settings,
    config: &Path,
    sync: &Path,
    references: &[PathBuf],
    cutoff: SystemTime,
) -> io::Result<usize> {
    let core = &settings.core_root;
    let root = core.join("generations");
    let trash = core.join("generation-trash");
    let mut removed = 0;
    for (_, path) in identified_dirs(&trash)?
        .into_iter()
        .take(GENERATIONS_PER_PASS)
    {
        if process::stopping() {
            return Ok(removed);
        }
        fs::remove_dir_all(path)?;
        storage::sync_dir(&trash)?;
        removed += 1;
    }
    let mut refs = References::default();
    let mut candidates = Vec::new();
    for (id, path) in identified_dirs(&root)? {
        let manifest = path.join("manifest.json");
        refs.known.insert(id.clone());
        let record = jobs::optional::<Value>(&manifest);
        if record.is_ok_and(|value| {
            value.is_none_or(|value| value["version"] == 3 && value["generation"] == id)
        }) && path
            .join("live/inflight.json")
            .symlink_metadata()
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
        {
            let modified = fs::symlink_metadata(&path)?.modified()?;
            candidates.push((modified, id, path));
        } else {
            refs.pinned.insert(id);
        }
    }
    candidates.sort_unstable();
    let eligible = candidates.len().saturating_sub(KEEP_GENERATIONS);
    if removed == GENERATIONS_PER_PASS
        || candidates
            .first()
            .is_none_or(|(modified, _, _)| *modified >= cutoff)
        || eligible == 0
    {
        return Ok(removed);
    }

    let services = core.join("services");
    let tokens = settings.jobs_root.join("tokens");
    let excluded = [
        root.as_path(),
        trash.as_path(),
        services.as_path(),
        tokens.as_path(),
    ];
    for path in references.iter().chain([
        core,
        &settings.jobs_root,
        &settings.backup_root,
        &settings.policy,
        &sync.join("policy-backups"),
    ]) {
        if !path.is_absolute()
            || path == Path::new("/")
            || path
                .components()
                .any(|part| part == std::path::Component::ParentDir)
        {
            return Err(invalid("Invalid KedrTM history reference path"));
        }
        refs.scan(path, &excluded)?;
    }
    if let Some(parent) = config.parent() {
        // Controller receipts may preserve a generation even while the core is stopped.
        for entry in entries(parent)? {
            if !entry.file_type()?.is_dir() {
                refs.scan(&entry.path(), &excluded)?;
            }
        }
    }
    for (index, (modified, id, _)) in candidates.iter().enumerate() {
        let live = match service::owner(settings, id) {
            Ok(None) => false,
            Ok(Some(owner)) => {
                owner.worker.alive()
                    || owner.core.is_some_and(process::ProcessId::alive)
                    || owner.proxies.is_some_and(process::ProcessId::alive)
            }
            Err(_) => true,
        };
        if live || index >= eligible || *modified >= cutoff {
            refs.pinned.insert(id.clone());
        }
    }
    protect_snapshot_references(&mut refs, &root, &excluded)?;
    for (_, id, path) in candidates {
        if removed == GENERATIONS_PER_PASS || process::stopping() {
            break;
        }
        if refs.pinned.contains(&id) {
            continue;
        }
        storage::mkdirs(&trash)?;
        let retired = trash.join(id);
        // Remove the generation from the published namespace before deleting files.
        fs::rename(path, &retired)?;
        storage::sync_dir(&root)?;
        storage::sync_dir(&trash)?;
        fs::remove_dir_all(retired)?;
        storage::sync_dir(&trash)?;
        removed += 1;
    }
    Ok(removed)
}

fn protect_snapshot_references(
    refs: &mut References,
    root: &Path,
    excluded: &[&Path],
) -> io::Result<()> {
    // Retained snapshots may include absolute catalog paths into older snapshots.
    for (id, path) in identified_dirs(root)? {
        let already_pinned = refs.pinned.contains(&id);
        for member in ["policy.json", "catalog-updates"] {
            refs.scan(&path.join(member), excluded)?;
        }
        if !already_pinned {
            refs.pinned.remove(&id);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs::{File, FileTimes};

    fn id(number: usize) -> String {
        format!("{number:032x}")
    }

    fn age(path: &Path, number: usize) {
        File::open(path)
            .unwrap()
            .set_times(
                FileTimes::new().set_modified(
                    SystemTime::UNIX_EPOCH + Duration::from_secs(100 + number as u64),
                ),
            )
            .unwrap();
    }

    fn cutoff() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1000)
    }

    #[test]
    fn compacts_only_old_terminal_jobs_and_keeps_receipts() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        storage::write_json(&root.join("active.json"), &json!({"job":id(0)})).unwrap();
        for number in 0..KEEP_JOBS + 4 {
            let path = root.join(id(number));
            storage::mkdirs(&path).unwrap();
            let phase = if number == 2 { "applying" } else { "applied" };
            storage::write_json(&path.join("status.json"), &json!({"phase":phase})).unwrap();
            storage::write(&path.join("candidate.json"), b"{}").unwrap();
            storage::write(&path.join("request.json"), b"{}").unwrap();
            age(&path.join("status.json"), number);
            age(&path.join("candidate.json"), number);
        }
        let tokens = root.join("tokens");
        storage::mkdirs(&tokens).unwrap();
        storage::write_json(&tokens.join("token.json"), &json!({"job":id(1)})).unwrap();
        assert_eq!(compact_jobs(root, cutoff()).unwrap(), 2);
        assert_eq!(compact_jobs(root, cutoff()).unwrap(), 0);
        for number in [1, 3] {
            let path = root.join(id(number));
            assert!(path.join("status.json").is_file());
            assert!(path.join("request.json").is_file());
            assert!(!path.join("candidate.json").exists());
        }
        for number in [0, 2, 4] {
            assert!(root.join(id(number)).join("candidate.json").is_file());
        }
        assert!(tokens.join("token.json").is_file());
    }

    #[test]
    fn retires_unreferenced_snapshots_and_resumes_trash_cleanup() {
        let fixture = tempfile::tempdir().unwrap();
        let base = fixture.path();
        let settings: Settings = serde_json::from_value(json!({
            "policy":base.join("policy.json"),"core_root":base.join("core"),
            "jobs_root":base.join("jobs"),"policy_lock":base.join("policy.lock"),
            "core_lock":base.join("core.lock"),"job_lock":base.join("job.lock"),
            "backup_root":base.join("backups"),"assets":base.join("assets"),
            "vault":base.join("credentials"),"xray":base.join("xray"),
            "compatibility":base.join("compat"),"fakeip_cache":base.join("cache.db")
        }))
        .unwrap();
        let root = settings.core_root.join("generations");
        let trash = settings.core_root.join("generation-trash").join(id(90));
        storage::mkdirs(&trash).unwrap();
        storage::write(&trash.join("partial"), b"interrupted").unwrap();
        for number in 0..KEEP_GENERATIONS + 7 {
            let path = root.join(id(number));
            storage::mkdirs(&path).unwrap();
            let version = if number == 5 { 2 } else { 3 };
            storage::write_json(
                &path.join("manifest.json"),
                &json!({
                    "version":version,"generation":id(number)
                }),
            )
            .unwrap();
            if number == 5 {
                storage::write_json(
                    &path.join("policy.json"),
                    &json!({"source":root.join(id(4))}),
                )
                .unwrap();
            }
            age(&path, number);
        }
        let escaped = format!(
            "{{\"generation\":\"\\u0030{}\",\"active\":false}}",
            &id(0)[1..]
        );
        storage::write(
            &settings.core_root.join("runtime-state.json"),
            escaped.as_bytes(),
        )
        .unwrap();
        storage::mkdirs(&settings.backup_root).unwrap();
        let alias = base.join("alias");
        std::os::unix::fs::symlink(root.join(id(1)), &alias).unwrap();
        storage::write_json(
            &settings.backup_root.join("backup.json"),
            &json!({"ref":alias}),
        )
        .unwrap();
        storage::mkdirs(&settings.jobs_root).unwrap();
        storage::write_json(
            &settings.jobs_root.join("pending.json"),
            &json!({"previous":id(2)}),
        )
        .unwrap();
        let result = prune_generations(
            &settings,
            &base.join("controller.json"),
            &base.join("catalog-sync"),
            &[],
            cutoff(),
        )
        .unwrap();
        assert_eq!(result, 3);
        for number in [0, 1, 2, 4, 5, 7] {
            assert!(root.join(id(number)).is_dir(), "{number}");
        }
        for number in [3, 6] {
            assert!(!root.join(id(number)).exists(), "{number}");
        }
        assert!(!trash.exists());
    }
}
