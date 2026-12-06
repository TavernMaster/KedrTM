use super::{Format, SOURCE_LIMIT, digest, frame, storage};
use crate::transport::profiles::invalid;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub(super) type Hashes = BTreeMap<String, String>;
const INVALID: &str = "Invalid catalog slot request";
const CHECKSUM: &str = "Invalid working catalog checksum";
const ID: &str = "Invalid catalog publication identifier";
const SLOT_CHANGED: &str = "Working catalog differs from its committed receipt";
const SNAPSHOT_CHANGED: &str = "Publication rule snapshot changed";
const POINTER_CHANGED: &str = "Publication pointer changed";

#[derive(Default, Deserialize)]
struct SlotFormats {
    #[serde(default)]
    formats: Option<BTreeMap<String, String>>,
}

#[derive(Default, Deserialize)]
pub(super) struct Record {
    #[serde(default, rename = "policy_revision")]
    revision: String,
    #[serde(default, rename = "baseline_policy_revision")]
    baseline: String,
    #[serde(default, rename = "catalogs")]
    hashes: Hashes,
    #[serde(default)]
    rule_slots: SlotFormats,
    #[serde(default)]
    catalog_slots: Option<SlotFormats>,
}

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Head {
    version: u8,
    #[serde(rename = "policy_revision")]
    pub revision: String,
    pub hashes: Hashes,
    pub update: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Journal {
    version: u8,
    update: String,
    pub before: Head,
    pub after: Head,
    pub changed: Vec<String>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    Staged,
    Installed,
    Verified,
    Committed,
    RolledBack,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    phase: Phase,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pointer {
    update: String,
}

#[derive(Deserialize)]
pub(super) struct Entry {
    #[serde(alias = "ID")]
    pub id: String,
    #[serde(default, alias = "Format")]
    format: String,
    #[serde(default, alias = "Size")]
    size: u64,
}

#[derive(Deserialize)]
pub(super) struct Request {
    #[serde(alias = "Operation")]
    operation: String,
    #[serde(alias = "Directory")]
    directory: PathBuf,
    #[serde(default, alias = "Record")]
    record: Record,
    #[serde(default, alias = "Update")]
    update: String,
    #[serde(default, alias = "Revision")]
    revision: String,
    #[serde(default)]
    allow_inflight: bool,
    #[serde(default)]
    verify_files: bool,
    #[serde(default, alias = "Entries")]
    entries: Vec<Entry>,
    #[serde(default)]
    before_size: u64,
    #[serde(default)]
    after_size: u64,
    #[serde(default, alias = "Acknowledged")]
    acknowledged: Hashes,
}

pub(super) struct Store<'a> {
    pub directory: &'a Path,
    record: &'a Record,
    _lock: File,
}

impl Record {
    fn format(&self, id: &str) -> &str {
        self.rule_slots
            .formats
            .as_ref()
            .or_else(|| {
                self.catalog_slots
                    .as_ref()
                    .and_then(|legacy| legacy.formats.as_ref())
            })
            .and_then(|formats| formats.get(id))
            .map_or("", String::as_str)
    }

    fn initial(&self) -> Head {
        let revision = if self.baseline.is_empty() {
            &self.revision
        } else {
            &self.baseline
        };
        Head {
            version: 1,
            revision: revision.clone(),
            hashes: self.hashes.clone(),
            update: None,
        }
    }
}

pub(crate) struct SlotSnapshot {
    pub revision: String,
    pub hashes: BTreeMap<String, String>,
    pub sources: BTreeMap<String, PathBuf>,
    pub policy: PathBuf,
}

pub(crate) struct PreparedSlots {
    pub hashes: Hashes,
    pub formats: BTreeMap<String, String>,
}

pub(crate) fn initialize_generation<'a>(
    directory: &Path,
    revision: &str,
    catalogs: impl Iterator<Item = io::Result<(&'a str, Format, Vec<u8>)>>,
    previous: Option<&Path>,
) -> io::Result<PreparedSlots> {
    let lock = storage::dir(directory)?;
    lock.lock()?;
    let rules = directory.join("rules");
    storage::mkdirs(&rules)?;
    let previous = previous
        .map(|path| path.join("rules"))
        .filter(|path| storage::dir(path).is_ok());
    let live = live_stage(directory)?;
    let mut files = storage::StagedFiles::default();
    let mut hashes = Hashes::new();
    let mut formats = BTreeMap::new();
    for catalog in catalogs {
        let (id, format, bytes) = catalog?;
        let format = match format {
            Format::Source => "source",
            Format::Binary => "binary",
            Format::Auto => return Err(invalid(INVALID)),
        };
        if hashes.len() >= 4096 || bytes.len() as u64 > SOURCE_LIMIT || hashes.contains_key(id) {
            return Err(invalid("Invalid working catalog content"));
        }
        let name = filename(id, format)?;
        let hash = digest::sha256(&bytes);
        let baseline = rules.join(&name);
        if !previous
            .as_ref()
            .is_some_and(|dir| reuse_snapshot(&dir.join(&name), &baseline, &bytes))
        {
            files.write_snapshot(&baseline, &bytes)?;
        }
        // Only the read-only baselines can share an inode across generations.
        files.write(&live.path().join(name), &bytes)?;
        hashes.insert(id.to_owned(), hash);
        formats.insert(id.to_owned(), format.to_owned());
    }
    files.flush()?;
    storage::sync_dir(&rules)?;
    publish_initial(directory, live, revision, &hashes)?;
    Ok(PreparedSlots { hashes, formats })
}

fn reuse_snapshot(source: &Path, destination: &Path, expected: &[u8]) -> bool {
    fs::symlink_metadata(source)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().readonly())
        && storage::bytes(source).is_ok_and(|bytes| bytes == expected)
        && fs::hard_link(source, destination).is_ok()
}

pub(crate) fn read_generation_slots(
    directory: &Path,
    manifest: &Value,
) -> io::Result<SlotSnapshot> {
    let record: Record = serde_json::from_value(manifest.clone())
        .map_err(|_| invalid("Invalid prepared catalog registry"))?;
    let store = Store::open(directory, &record)?;
    let head = store.head(false, true)?;
    let policy = match &head.update {
        Some(update) => store.transaction_dir(update)?.join("policy-after.json"),
        None => directory.join("policy.json"),
    };
    let sources = head
        .hashes
        .keys()
        .map(|id| Ok((id.clone(), store.slot_path(id)?)))
        .collect::<io::Result<BTreeMap<_, _>>>()?;
    Ok(SlotSnapshot {
        revision: head.revision,
        hashes: head.hashes,
        sources,
        policy,
    })
}

fn filename(id: &str, format: &str) -> io::Result<String> {
    if !storage::catalog_id(id) {
        return Err(invalid("Invalid policy identifier"));
    }
    let extension = match format {
        "source" => "json",
        "binary" => "srs",
        _ => return Err(invalid("Invalid working catalog format")),
    };
    Ok(format!("{id}.{extension}"))
}

pub(super) fn exact_bytes(input: &mut impl Read, size: u64) -> io::Result<Vec<u8>> {
    if size > SOURCE_LIMIT {
        return Err(invalid("Invalid working catalog content"));
    }
    let mut bytes = vec![0; size as usize];
    input
        .read_exact(&mut bytes)
        .map_err(|_| invalid("Incomplete working catalog input"))?;
    Ok(bytes)
}

fn live_stage(directory: &Path) -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix(".kedr-live-")
        .tempdir_in(directory)
}

fn publish_initial(
    directory: &Path,
    live: tempfile::TempDir,
    revision: &str,
    hashes: &Hashes,
) -> io::Result<()> {
    let head = Head {
        version: 1,
        revision: revision.to_owned(),
        hashes: hashes.clone(),
        update: None,
    };
    storage::write_staged(&live.path().join("head.json"), &serde_json::to_vec(&head)?)?;
    storage::publish_dir(live, &directory.join("live"))
}

fn entries_valid(entries: &[Entry]) -> io::Result<()> {
    if entries.len() > 4096 {
        return Err(invalid("Too many working catalogs"));
    }
    let mut seen = BTreeSet::new();
    for entry in entries {
        if !storage::catalog_id(&entry.id) || entry.size > SOURCE_LIMIT || !seen.insert(&entry.id) {
            return Err(invalid("Invalid working catalog content"));
        }
    }
    Ok(())
}

impl<'a> Store<'a> {
    pub fn open(directory: &'a Path, record: &'a Record) -> io::Result<Self> {
        if directory.as_os_str().is_empty() {
            return Err(invalid(INVALID));
        }
        let lock = storage::dir(directory)?;
        lock.lock()?;
        for id in record.hashes.keys() {
            filename(id, record.format(id))?;
        }
        Ok(Self {
            directory,
            record,
            _lock: lock,
        })
    }

    fn live(&self, name: &str) -> PathBuf {
        self.directory.join("live").join(name)
    }

    fn updates(&self) -> PathBuf {
        self.directory.join("catalog-updates")
    }

    pub fn transaction_dir(&self, update: &str) -> io::Result<PathBuf> {
        if !storage::version(update) {
            return Err(invalid(ID));
        }
        storage::dir(&self.updates())?;
        let target = self.updates().join(update);
        storage::dir(&target)?;
        Ok(target)
    }

    pub fn slot(&self, id: &str) -> io::Result<PathBuf> {
        storage::dir(&self.directory.join("live"))?;
        self.slot_path(id)
    }

    fn slot_path(&self, id: &str) -> io::Result<PathBuf> {
        Ok(self.live(&filename(id, self.record.format(id))?))
    }

    fn check_head(&self, head: &Head) -> io::Result<()> {
        if head.version != 1 || head.hashes.keys().ne(self.record.hashes.keys()) {
            return Err(invalid("Invalid working catalog head"));
        }
        if !storage::hash(&head.revision) || head.hashes.values().any(|value| !storage::hash(value))
        {
            return Err(invalid(CHECKSUM));
        }
        if head
            .update
            .as_ref()
            .is_some_and(|update| !storage::version(update))
        {
            return Err(invalid(ID));
        }
        Ok(())
    }

    fn read_head(&self) -> io::Result<Head> {
        storage::dir(&self.directory.join("live"))?;
        let head = storage::read(&self.live("head.json"))?;
        self.check_head(&head)?;
        Ok(head)
    }

    pub fn pointer(&self) -> io::Result<Option<String>> {
        storage::dir(&self.directory.join("live"))?;
        let pointer: Pointer = match storage::read(&self.live("inflight.json")) {
            Ok(pointer) => pointer,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !storage::version(&pointer.update) {
            return Err(invalid("Invalid publication recovery pointer"));
        }
        Ok(Some(pointer.update))
    }

    pub fn head(&self, allow_inflight: bool, verify_files: bool) -> io::Result<Head> {
        if !allow_inflight && self.pointer()?.is_some() {
            return Err(storage::recovery("Catalog publication requires recovery"));
        }
        let current = self.read_head()?;
        let path = if let Some(update) = &current.update {
            let (journal, phase) = self.transaction(update)?;
            if current != journal.after || phase != Phase::Committed {
                return Err(storage::recovery(
                    "Working catalogs have no committed receipt",
                ));
            }
            self.transaction_dir(update)?.join("policy-after.json")
        } else {
            if current != self.record.initial() {
                return Err(invalid("Initial catalog head changed"));
            }
            self.directory.join("policy.json")
        };
        storage::checked(&path, &current.revision, "Working catalog policy changed")?;
        if verify_files {
            for (id, hash) in &current.hashes {
                storage::checked(&self.slot_path(id)?, hash, SLOT_CHANGED)?;
            }
        }
        Ok(current)
    }

    pub fn transaction(&self, update: &str) -> io::Result<(Journal, Phase)> {
        let target = self.transaction_dir(update)?;
        let journal: Journal = storage::read(&target.join("transaction.json"))?;
        if journal.version != 1 || journal.update != update {
            return Err(invalid("Invalid catalog publication journal"));
        }
        self.check_head(&journal.before)?;
        self.check_head(&journal.after)?;
        if journal.after.update.as_deref() != Some(update) {
            return Err(invalid("Publication refers to another generation"));
        }
        let names = journal.changed.iter().collect::<BTreeSet<_>>();
        if names.len() != journal.changed.len() {
            return Err(invalid("Invalid catalog publication journal"));
        }
        if names
            .iter()
            .any(|name| !self.record.hashes.contains_key(*name))
        {
            return Err(invalid("Publication refers to another generation"));
        }
        for (id, hash) in &journal.before.hashes {
            if !names.contains(id) && journal.after.hashes[id] != *hash {
                return Err(invalid("Publication changed an unjournalled catalog"));
            }
        }
        for (side, head) in [("before", &journal.before), ("after", &journal.after)] {
            storage::checked(
                &target.join(format!("policy-{side}.json")),
                &head.revision,
                "Publication policy snapshot changed",
            )?;
            let directory = target.join(side);
            if !names.is_empty() {
                storage::dir(&directory)?;
            }
            for id in &journal.changed {
                storage::checked(&directory.join(id), &head.hashes[id], SNAPSHOT_CHANGED)?;
            }
        }
        let Status { phase } = storage::read(&target.join("phase.json"))?;
        Ok((journal, phase))
    }

    fn initialize(
        &self,
        revision: &str,
        entries: &[Entry],
        input: &mut impl Read,
        snapshots: bool,
    ) -> io::Result<Value> {
        if !storage::hash(revision) {
            return Err(invalid(CHECKSUM));
        }
        entries_valid(entries)?;
        let dir = live_stage(self.directory)?;
        let mut files = storage::StagedFiles::default();
        let mut formats = BTreeMap::new();
        let mut hashes = Hashes::new();
        for entry in entries {
            let name = filename(&entry.id, &entry.format)?;
            let (bytes, hash) = if snapshots {
                let hash = self
                    .record
                    .hashes
                    .get(&entry.id)
                    .filter(|hash| storage::hash(hash))
                    .ok_or_else(|| invalid(CHECKSUM))?;
                let rules = self.directory.join("rules");
                storage::dir(&rules)?;
                let bytes = storage::checked(
                    &rules.join(&name),
                    hash,
                    "Prepared catalog snapshot changed",
                )?;
                (bytes, hash.clone())
            } else {
                let bytes = exact_bytes(input, entry.size)?;
                let hash = digest::sha256(&bytes);
                (bytes, hash)
            };
            files.write(&dir.path().join(name), &bytes)?;
            hashes.insert(entry.id.clone(), hash);
            formats.insert(&entry.id, &entry.format);
        }
        files.flush()?;
        publish_initial(self.directory, dir, revision, &hashes)?;
        Ok(json!({"formats":formats}))
    }

    pub fn stage(
        &self,
        before: &[u8],
        after: &[u8],
        entries: &[Entry],
        input: &mut impl Read,
    ) -> io::Result<String> {
        entries_valid(entries)?;
        let previous = self.head(false, true)?;
        if digest::sha256(before) != previous.revision
            || (entries.is_empty() && before == after)
            || entries
                .iter()
                .any(|entry| !previous.hashes.contains_key(&entry.id))
        {
            return Err(invalid(
                "Publication has a stale policy or unknown catalogs",
            ));
        }
        let update = storage::uuid()?;
        let base = self.updates();
        storage::mkdirs(&base)?;
        storage::sync_dir(self.directory)?;
        let temp = tempfile::Builder::new()
            .prefix(".kedr-update-")
            .tempdir_in(&base)?;
        let mut next = Head {
            version: 1,
            revision: digest::sha256(after),
            hashes: previous.hashes.clone(),
            update: Some(update.clone()),
        };
        let mut changed = Vec::new();
        for side in ["before", "after"] {
            storage::mkdirs(&temp.path().join(side))?;
        }
        for entry in entries {
            let id = &entry.id;
            let old = storage::checked(&self.slot(id)?, &previous.hashes[id], SLOT_CHANGED)?;
            let new = exact_bytes(input, entry.size)?;
            storage::write(&temp.path().join("before").join(id), &old)?;
            storage::write(&temp.path().join("after").join(id), &new)?;
            changed.push(id.clone());
            next.hashes.insert(id.clone(), digest::sha256(&new));
        }
        changed.sort_unstable();
        storage::write(&temp.path().join("policy-before.json"), before)?;
        storage::write(&temp.path().join("policy-after.json"), after)?;
        let journal = Journal {
            version: 1,
            update: update.clone(),
            before: previous,
            after: next,
            changed,
        };
        storage::write_json(&temp.path().join("transaction.json"), &journal)?;
        storage::write_json(
            &temp.path().join("phase.json"),
            &Status {
                phase: Phase::Staged,
            },
        )?;
        storage::publish_dir(temp, &base.join(&update))?;
        Ok(update)
    }

    fn set_phase(&self, update: &str, phase: Phase) -> io::Result<()> {
        storage::write_json(
            &self.transaction_dir(update)?.join("phase.json"),
            &Status { phase },
        )
    }

    fn copy_changed(&self, journal: &Journal, side: &str, hashes: &Hashes) -> io::Result<()> {
        let source = self.transaction_dir(&journal.update)?.join(side);
        for id in &journal.changed {
            let data = storage::checked(&source.join(id), &hashes[id], SNAPSHOT_CHANGED)?;
            storage::write(&self.slot(id)?, &data)?;
        }
        Ok(())
    }

    pub fn install(&self, update: &str) -> io::Result<()> {
        let (journal, phase) = self.transaction(update)?;
        if phase != Phase::Staged || self.head(false, true)? != journal.before {
            return Err(invalid("Publication is not the next prepared update"));
        }
        storage::write_json(
            &self.live("inflight.json"),
            &Pointer {
                update: update.to_owned(),
            },
        )?;
        self.copy_changed(&journal, "after", &journal.after.hashes)?;
        self.set_phase(update, Phase::Installed)
    }

    pub fn verified(&self, update: &str, acknowledged: &Hashes) -> io::Result<()> {
        let (journal, phase) = self.transaction(update)?;
        if phase != Phase::Installed
            || acknowledged.len() != journal.changed.len()
            || journal
                .changed
                .iter()
                .any(|id| acknowledged.get(id) != journal.after.hashes.get(id))
        {
            return Err(invalid("Core has not acknowledged this catalog update"));
        }
        self.set_phase(update, Phase::Verified)
    }

    pub fn commit(&self, update: &str, revision: &str) -> io::Result<Head> {
        let (journal, phase) = self.transaction(update)?;
        if phase != Phase::Verified || journal.after.revision != revision {
            return Err(invalid(
                "Desired policy does not match verified working catalogs",
            ));
        }
        if self.pointer()?.as_deref() != Some(update) {
            return Err(invalid(POINTER_CHANGED));
        }
        for (id, hash) in &journal.after.hashes {
            storage::checked(
                &self.slot(id)?,
                hash,
                "Working catalog changed before commit",
            )?;
        }
        storage::write_json(&self.live("head.json"), &journal.after)?;
        self.set_phase(update, Phase::Committed)?;
        storage::remove_file(&self.live("inflight.json"))?;
        Ok(journal.after)
    }

    pub fn recover(&self, revision: &str, finishing: &str) -> io::Result<Value> {
        let update = self.pointer()?;
        if !finishing.is_empty() && update.as_deref() != Some(finishing) {
            return Err(storage::recovery(POINTER_CHANGED));
        }
        let Some(update) = update else {
            return Ok(json!({"phase":"unchanged","head":self.head(false,true)?}));
        };
        let (journal, phase) = self.transaction(&update)?;
        if revision != journal.before.revision && revision != journal.after.revision {
            return Err(storage::recovery(
                "Concurrent desired-policy change; refusing catalog rollback",
            ));
        }
        if !finishing.is_empty()
            && (revision != journal.before.revision || phase == Phase::Committed)
        {
            return Err(storage::recovery(
                "Restored policy did not retain its exact revision",
            ));
        }
        let current = self.read_head()?;
        if current != journal.before && current != journal.after {
            return Err(storage::recovery(
                "Another catalog publication owns the working head",
            ));
        }
        if phase == Phase::Committed {
            if revision != journal.after.revision || current != journal.after {
                return Err(storage::recovery(
                    "Committed catalog publication has mismatched policy",
                ));
            }
            self.head(true, true)?;
            storage::remove_file(&self.live("inflight.json"))?;
            return Ok(json!({"phase":"committed","head":current}));
        }
        for (id, before) in &journal.before.hashes {
            let digest = digest::sha256(&storage::bytes(&self.slot(id)?)?);
            if digest != *before && (!finishing.is_empty() || digest != journal.after.hashes[id]) {
                return Err(storage::recovery("Unjournalled working catalog change"));
            }
        }
        if finishing.is_empty() {
            self.copy_changed(&journal, "before", &journal.before.hashes)?;
        }
        if revision != journal.before.revision {
            return Ok(
                json!({"phase":"restore_policy","update":update,"revision":journal.before.revision}),
            );
        }
        storage::write_json(&self.live("head.json"), &journal.before)?;
        self.set_phase(&update, Phase::RolledBack)?;
        storage::remove_file(&self.live("inflight.json"))?;
        Ok(json!({"phase":"rolled_back","head":journal.before}))
    }

    pub fn discard(&self, update: &str) -> io::Result<()> {
        let (journal, phase) = self.transaction(update)?;
        if self.head(false, true)? != journal.before
            || !matches!(phase, Phase::Staged | Phase::RolledBack)
        {
            return Err(storage::recovery(
                "Catalog inverse did not restore the journalled head",
            ));
        }
        if phase == Phase::RolledBack {
            return Ok(());
        }
        self.set_phase(update, Phase::RolledBack)
    }
}

impl Request {
    fn run(self, input: &mut impl Read) -> io::Result<Value> {
        let store = Store::open(&self.directory, &self.record)?;
        match self.operation.as_str() {
            "initialize" | "initialize-snapshots" => store.initialize(
                &self.revision,
                &self.entries,
                input,
                self.operation == "initialize-snapshots",
            ),
            "head" => Ok(json!({"head":store.head(self.allow_inflight,self.verify_files)?})),
            "transaction" => {
                let (journal, phase) = store.transaction(&self.update)?;
                Ok(json!({"journal":journal,"phase":phase}))
            }
            "stage" => {
                let before = exact_bytes(input, self.before_size)?;
                let after = exact_bytes(input, self.after_size)?;
                Ok(json!({"update":store.stage(&before,&after,&self.entries,input)?}))
            }
            "install" => {
                store.install(&self.update)?;
                Ok(json!({}))
            }
            "verified" => {
                store.verified(&self.update, &self.acknowledged)?;
                Ok(json!({}))
            }
            "commit" => Ok(json!({"head":store.commit(&self.update,&self.revision)?})),
            "recover" => store.recover(&self.revision, &self.update),
            "discard-staged" => {
                store.discard(&self.update)?;
                Ok(json!({}))
            }
            _ => Err(invalid("Invalid catalog slot operation")),
        }
    }
}

pub fn slots(mut input: impl Read, output: impl Write) -> io::Result<()> {
    let result = frame::read(&mut input, frame::LIMIT)
        .and_then(|request| serde_json::from_value::<Request>(request).map_err(Into::into))
        .map_err(|_| invalid(INVALID))
        .and_then(|request| request.run(&mut input));
    frame::reply(output, result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn reuses_only_matching_read_only_baselines() -> io::Result<()> {
        let previous = tempfile::tempdir()?;
        let next = tempfile::tempdir()?;
        let revision = "1".repeat(64);
        let catalogs = |changed: &[u8]| {
            [
                ("same", b"same".as_slice()),
                ("changed", changed),
                ("writable", b"writable".as_slice()),
            ]
            .map(|(id, bytes)| Ok((id, Format::Source, bytes.to_vec())))
            .into_iter()
        };
        initialize_generation(previous.path(), &revision, catalogs(b"before"), None)?;
        let baseline = |root: &Path, file: &str| root.join("rules").join(file);
        fs::set_permissions(
            baseline(previous.path(), "writable.json"),
            fs::Permissions::from_mode(0o600),
        )?;
        initialize_generation(
            next.path(),
            &revision,
            catalogs(b"after"),
            Some(previous.path()),
        )?;
        for (file, linked) in [
            ("same.json", true),
            ("changed.json", false),
            ("writable.json", false),
        ] {
            let old = fs::metadata(baseline(previous.path(), file))?;
            let new = fs::metadata(baseline(next.path(), file))?;
            assert_eq!(old.ino() == new.ino(), linked);
            assert!(new.permissions().readonly());
        }
        let previous_slot = previous.path().join("live/same.json");
        let next_slot = next.path().join("live/same.json");
        fs::write(previous_slot, b"modified")?;
        assert_eq!(fs::read(&next_slot)?, b"same");
        fs::write(next_slot, b"edited")?;
        assert_eq!(fs::read(baseline(next.path(), "same.json"))?, b"same");
        assert_eq!(fs::read(baseline(next.path(), "changed.json"))?, b"after");
        previous.close()?;
        assert_eq!(fs::read(baseline(next.path(), "same.json"))?, b"same");
        Ok(())
    }
}
