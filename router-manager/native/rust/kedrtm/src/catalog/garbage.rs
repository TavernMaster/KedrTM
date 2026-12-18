use super::{artifacts::resolved, frame, publication, schedule::Schedule, slots, storage};
use crate::{policy, process, transport::profiles::invalid};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

const CHANGED: &str = "Catalog references changed before collection";
const INVALID: &str = "Invalid catalog collection budget or retention";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    policy: PathBuf,
    root: PathBuf,
    catalogs: PathBuf,
    core: PathBuf,
    jobs: PathBuf,
    backups: PathBuf,
    #[serde(default)]
    references: Vec<PathBuf>,
    locks: Vec<publication::Lock>,
    keep: usize,
    scan_files: usize,
    scan_bytes: u64,
    delete_objects: usize,
    delete_bytes: u64,
    grace: f64,
    now: f64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    device: u64,
    inode: u64,
    mode: u32,
    size: u64,
    changed: i128,
    modified: i128,
}

impl Stamp {
    fn from(metadata: &Metadata) -> Self {
        let time =
            |seconds: i64, nanos: i64| i128::from(seconds) * 1_000_000_000 + i128::from(nanos);
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            mode: metadata.mode(),
            size: metadata.size(),
            changed: time(metadata.ctime(), metadata.ctime_nsec()),
            modified: time(metadata.mtime(), metadata.mtime_nsec()),
        }
    }
    fn directory(self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFDIR
    }
    fn newest(self) -> i128 {
        self.changed.max(self.modified)
    }
    fn oldest(self) -> i128 {
        self.changed.min(self.modified)
    }
    fn same_node(self, other: Self) -> bool {
        (self.device, self.inode, self.mode) == (other.device, other.inode, other.mode)
    }
}

enum Layout {
    Version,
    Journal,
    Proposal,
    Temporary,
}

impl Layout {
    fn member(&self, parts: &[&str], dir: bool) -> bool {
        match (self, parts, dir) {
            (Self::Version, ["rules.srs" | "source.json" | "stats.json"], false) => true,
            (Self::Version, [file], false) => temporary(file),
            (Self::Journal, ["before" | "after"], true) => true,
            (
                Self::Journal,
                ["transaction.json" | "phase.json" | "policy-before.json" | "policy-after.json"],
                false,
            ) => true,
            (Self::Journal, [file], false) => temporary(file),
            (Self::Journal, ["before" | "after", id], false) => {
                storage::catalog_id(id) || temporary(id)
            }
            (Self::Proposal, ["catalogs"], true) => true,
            (Self::Proposal, ["catalogs", id], true) => storage::catalog_id(id),
            (Self::Proposal, ["catalogs", id, uuid, tail @ ..], _) if storage::catalog_id(id) => {
                if temporary(uuid) {
                    Self::Temporary.member(tail, dir)
                } else {
                    storage::version(uuid)
                        && if tail.is_empty() {
                            dir
                        } else {
                            Self::Version.member(tail, dir)
                        }
                }
            }
            (Self::Proposal, [file], false) => {
                matches!(*file, "proposal.json" | "conflicts.json") || temporary(file)
            }
            (Self::Proposal, [download, rest @ ..], _) if download.starts_with("download-") => {
                !rest.is_empty() || dir
            }
            (Self::Temporary, _, _) => parts.len() <= 6,
            _ => false,
        }
    }
}

fn temporary(name: &str) -> bool {
    [
        ".kedr-live-",
        ".kedr-update-",
        ".kedr-artifact-",
        ".kedr-",
        ".cache-",
        ".core-",
    ]
    .iter()
    .find_map(|prefix| name.strip_prefix(prefix))
    .is_some_and(|tail| {
        (6..=10).contains(&tail.len())
            && tail
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            || name.starts_with(".kedr-")
                && (1..=10).contains(&tail.len())
                && tail.bytes().all(|byte| byte.is_ascii_digit())
    })
}

struct Object {
    group: String,
    members: BTreeMap<PathBuf, Stamp>,
    bytes: u64,
    newest: i128,
    oldest: i128,
}

struct Collector<'a> {
    request: &'a Request,
    observed: BTreeMap<PathBuf, Option<Stamp>>,
    aliases: BTreeMap<PathBuf, PathBuf>,
    pinned: BTreeSet<PathBuf>,
    objects: BTreeMap<PathBuf, Object>,
    identifiers: BTreeMap<String, Vec<PathBuf>>,
    exclude: BTreeSet<PathBuf>,
    opaque_before: i128,
    files: usize,
    read_bytes: u64,
}

impl<'a> Collector<'a> {
    fn new(request: &'a Request) -> Self {
        Self {
            request,
            observed: BTreeMap::new(),
            aliases: BTreeMap::new(),
            pinned: BTreeSet::new(),
            objects: BTreeMap::new(),
            identifiers: BTreeMap::new(),
            exclude: BTreeSet::new(),
            opaque_before: i128::MIN,
            files: 0,
            read_bytes: 0,
        }
    }

    fn stamp(path: &Path) -> io::Result<Option<Stamp>> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_file() || metadata.is_dir() => {
                Ok(Some(Stamp::from(&metadata)))
            }
            Ok(_) => Err(storage::recovery("Linked or special catalog reference")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn observe(&mut self, path: &Path) -> io::Result<Option<Stamp>> {
        let stamp = Self::stamp(path)?;
        if let Some(previous) = self.observed.get(path) {
            if *previous != stamp {
                return Err(storage::recovery(
                    "Catalog reference changed during planning",
                ));
            }
        } else {
            if self.observed.len() >= self.request.scan_files.saturating_mul(2) {
                return Err(storage::recovery("Catalog reference entry budget exceeded"));
            }
            self.observed.insert(path.to_owned(), stamp);
        }
        Ok(stamp)
    }

    fn entries(&mut self, path: &Path) -> io::Result<Vec<PathBuf>> {
        let Some(stamp) = self.observe(path)? else {
            return Ok(Vec::new());
        };
        if !stamp.directory() {
            return Err(storage::recovery("Catalog path is not a directory"));
        }
        let mut entries = fs::read_dir(path)?
            .take(self.request.scan_files.saturating_add(1))
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<io::Result<Vec<_>>>()?;
        if entries.len() > self.request.scan_files {
            return Err(storage::recovery(
                "Too many entries in catalog reference directory",
            ));
        }
        entries.sort_unstable();
        self.observe(path)?;
        Ok(entries)
    }

    fn read(&mut self, path: &Path, stamp: Stamp, preview: bool) -> io::Result<Vec<u8>> {
        self.files += 1;
        let length = if preview {
            stamp.size.min(512)
        } else {
            stamp.size
        };
        self.read_bytes = self.read_bytes.saturating_add(length);
        if self.files > self.request.scan_files
            || self.read_bytes > self.request.scan_bytes
            || length > 32 << 20
        {
            return Err(storage::recovery(
                "Catalog reference scan exceeded its budget",
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)?;
        if Stamp::from(&file.metadata()?) != stamp {
            return Err(storage::recovery(CHANGED));
        }
        let bytes = policy::read_bounded(
            if preview {
                file.take(length)
            } else {
                file.take(length + 1)
            },
            length,
        )?;
        self.observe(path)?;
        Ok(bytes)
    }

    fn json(&mut self, path: &Path) -> io::Result<Value> {
        let stamp = self
            .observe(path)?
            .filter(|stamp| !stamp.directory())
            .ok_or_else(|| invalid("Catalog reference file is missing"))?;
        let bytes = self.read(path, stamp, false)?;
        serde_json::from_str(&super::json_text(&bytes)?)
            .map_err(|_| storage::recovery("Invalid JSON catalog reference"))
    }

    fn history(&mut self, path: &Path, group: String, layout: Layout) -> io::Result<()> {
        let stamp = self
            .observe(path)?
            .ok_or_else(|| storage::recovery(CHANGED))?;
        let mut members = BTreeMap::from([(path.to_owned(), stamp)]);
        if stamp.directory() {
            let mut pending = self.entries(path)?;
            while let Some(member) = pending.pop() {
                let stamp = self
                    .observe(&member)?
                    .ok_or_else(|| storage::recovery(CHANGED))?;
                let parts = member
                    .strip_prefix(path)
                    .unwrap()
                    .iter()
                    .map(|part| part.to_str().unwrap_or(""))
                    .collect::<Vec<_>>();
                if parts.contains(&"") || !layout.member(&parts, stamp.directory()) {
                    return Err(storage::recovery("Unknown member of catalog history"));
                }
                if stamp.directory() {
                    pending.extend(self.entries(&member)?);
                }
                members.insert(member, stamp);
            }
        } else if !matches!(layout, Layout::Temporary) {
            return Err(storage::recovery("Unknown catalog history entry"));
        }
        let bytes = members
            .values()
            .filter(|stamp| !stamp.directory())
            .map(|stamp| stamp.size)
            .fold(0, u64::saturating_add);
        let newest = members.values().map(|stamp| stamp.newest()).max().unwrap();
        let oldest = members.values().map(|stamp| stamp.oldest()).min().unwrap();
        self.objects.insert(
            path.to_owned(),
            Object {
                group,
                members,
                bytes,
                newest,
                oldest,
            },
        );
        Ok(())
    }

    fn temporaries(&mut self, path: &Path) -> io::Result<()> {
        for entry in self.entries(path)? {
            if temporary(name(&entry)) {
                self.history(&entry, "temporary".to_owned(), Layout::Temporary)?;
            }
        }
        Ok(())
    }

    fn hashes(&mut self, path: &Path, hash: &Value) -> io::Result<()> {
        let hash = hash
            .as_str()
            .filter(|checksum| storage::hash(checksum))
            .ok_or_else(|| storage::recovery("Prepared core files changed"))?;
        let stamp = self
            .observe(path)?
            .ok_or_else(|| storage::recovery("Prepared core files changed"))?;
        let bytes = self.read(path, stamp, false)?;
        if super::digest::sha256(&bytes) != hash {
            return Err(storage::recovery("Prepared core files changed"));
        }
        Ok(())
    }

    fn generation(&mut self, target: &Path) -> io::Result<()> {
        let manifest = self.json(&target.join("manifest.json"))?;
        let version = manifest["version"]
            .as_u64()
            .filter(|version| matches!(version, 1..=3))
            .ok_or_else(|| storage::recovery("Unsupported core generation format"))?;
        let hashes = manifest["catalogs"]
            .as_object()
            .ok_or_else(|| storage::recovery("Unsupported core generation format"))?;
        let config = if version == 3 {
            "launch.json"
        } else {
            "config.json"
        };
        for member in [config, "capture.nft", "policy.json"]
            .into_iter()
            .filter(|member| version >= 2 || *member != "policy.json")
        {
            self.hashes(&target.join(member), &manifest["sha256"][member])?;
        }
        for (id, hash) in hashes {
            if !storage::catalog_id(id) {
                return Err(storage::recovery("Unknown snapshot catalog"));
            }
            let mut count = 0;
            for extension in ["json", "srs"] {
                let path = target.join("rules").join(format!("{id}.{extension}"));
                if self.observe(&path)?.is_some() {
                    count += 1;
                    self.hashes(&path, hash)?;
                    self.exclude.insert(path);
                }
            }
            if count != 1 {
                return Err(storage::recovery(
                    "Prepared catalog snapshot is missing or ambiguous",
                ));
            }
        }
        if version == 1 {
            return Ok(());
        }
        if self.observe(&target.join("live/inflight.json"))?.is_some() {
            return Err(storage::recovery("A catalog generation requires recovery"));
        }
        let head_file = target.join("live/head.json");
        self.observe(&head_file)?;
        let record: slots::Record = serde_json::from_value(manifest)
            .map_err(|_| storage::recovery("Unsupported core generation format"))?;
        let store = slots::Store::open(target, &record)?;
        let head = store.head(false, false)?;
        self.observe(&head_file)?;
        for (id, hash) in &head.hashes {
            let slot = store.slot(id)?;
            self.hashes(&slot, &json!(hash))?;
            self.exclude.insert(slot);
        }
        if let Some(update) = head.update {
            let (journal, _) = store.transaction(&update)?;
            self.pinned.insert(store.transaction_dir(&update)?);
            if let Some(previous) = journal.before.update {
                self.pinned.insert(store.transaction_dir(&previous)?);
            }
        }
        for base in [target.to_owned(), target.join("live"), target.join("rules")] {
            self.temporaries(&base)?;
        }
        let updates = target.join("catalog-updates");
        self.histories(&updates, &format!("journals:{}", name(target)), || {
            Layout::Journal
        })?;
        self.exclude.insert(updates);
        Ok(())
    }

    fn histories(
        &mut self,
        path: &Path,
        group: &str,
        layout: impl Fn() -> Layout,
    ) -> io::Result<()> {
        for entry in self.entries(path)? {
            if temporary(name(&entry)) {
                self.history(&entry, "temporary".to_owned(), Layout::Temporary)?;
            } else if storage::version(name(&entry)) {
                self.history(&entry, group.to_owned(), layout())?;
            } else {
                return Err(storage::recovery("Unknown catalog history entry"));
            }
        }
        Ok(())
    }

    fn inventory(&mut self) -> io::Result<()> {
        let request = self.request;
        for path in [
            &request.root,
            &request.core,
            &request.catalogs,
            &request.catalogs.join("_remote"),
        ] {
            self.temporaries(path)?;
        }
        let proposals = request.root.join("proposals");
        self.observe(&request.root.join("schedule.json"))?;
        for (_, row) in Schedule::read(&request.root)?.catalogs.0 {
            if let Some(id) = row["pending"].as_str() {
                self.pinned.insert(proposals.join(id));
            }
        }
        self.observe(&request.root.join("schedule.json"))?;
        self.histories(&proposals, "proposals", || Layout::Proposal)?;
        for entry in self.entries(&request.core.join("generations"))? {
            if !storage::version(name(&entry)) {
                return Err(storage::recovery("Unknown core generation entry"));
            }
            self.generation(&entry)?;
        }
        for entry in self.entries(&request.catalogs)? {
            let id = name(&entry);
            if id.starts_with('_') || self.objects.contains_key(&entry) {
                continue;
            }
            if !storage::catalog_id(id) {
                return Err(storage::recovery("Unknown catalog history namespace"));
            }
            self.histories(&entry, &format!("versions:{id}"), || Layout::Version)?;
        }
        if request.backups == request.root.join("policy-backups") {
            for entry in self.entries(&request.backups)? {
                let label = name(&entry);
                if !label
                    .strip_prefix("policy-")
                    .and_then(|part| part.strip_suffix(".json"))
                    .is_some_and(|part| {
                        !part.is_empty()
                            && part.bytes().all(|byte| {
                                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
                            })
                    })
                {
                    return Err(storage::recovery("Unknown automatic policy backup"));
                }
                policy::validate_stored(&mut self.json(&entry)?)
                    .map_err(|_| storage::recovery("Invalid automatic policy backup"))?;
                self.history(&entry, "backups".to_owned(), Layout::Temporary)?;
            }
        }
        self.exclude.extend(self.objects.keys().cloned());
        let parent = storage::parent(&request.policy)?;
        self.exclude.extend([
            request.catalogs.clone(),
            parent.join("credentials"),
            parent.join("instances"),
            request.core.join("cache.db"),
        ]);
        for path in self.objects.keys() {
            self.identifiers
                .entry(name(path).to_owned())
                .or_default()
                .push(path.clone());
        }
        Ok(())
    }

    fn references(&mut self, value: &Value) -> io::Result<()> {
        let mut todo = vec![value];
        while let Some(value) = todo.pop() {
            match value {
                Value::Array(values) => todo.extend(values),
                Value::Object(values) => todo.extend(values.values()),
                Value::String(text) => {
                    if let Some(matches) = self.identifiers.get(text) {
                        self.pinned.extend(matches.iter().cloned());
                    }
                    let path = Path::new(text);
                    if path.is_absolute()
                        && !text.contains('\0')
                        && !self.aliases.contains_key(path)
                    {
                        if self.aliases.len() >= self.request.scan_files.saturating_mul(2) {
                            return Err(storage::recovery(
                                "Catalog reference entry budget exceeded",
                            ));
                        }
                        let target = resolved(path)?;
                        self.pinned.extend(
                            target
                                .ancestors()
                                .filter(|path| self.objects.contains_key(*path))
                                .map(Path::to_owned),
                        );
                        self.aliases.insert(path.to_owned(), target);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn scan(&mut self, path: &Path) -> io::Result<()> {
        let mut pending = vec![path.to_owned()];
        while let Some(path) = pending.pop() {
            if self.exclude.contains(&path) {
                continue;
            }
            let Some(stamp) = self.observe(&path)? else {
                continue;
            };
            if stamp.directory() {
                pending.extend(self.entries(&path)?);
                continue;
            }
            let preview = self.read(&path, stamp, true)?;
            let archive = preview.starts_with(&[0x1f, 0x8b])
                || preview.starts_with(b"\xfd7zXZ")
                || preview.starts_with(b"PK\x03\x04")
                || preview.get(257..262) == Some(b"ustar");
            if archive {
                self.opaque_before = self.opaque_before.max(stamp.newest());
                continue;
            }
            let json_file = path.extension().is_some_and(|value| value == "json");
            let initial = preview
                .strip_prefix(b"\xef\xbb\xbf")
                .unwrap_or(&preview)
                .iter()
                .find(|byte| !byte.is_ascii_whitespace());
            if json_file || matches!(initial, Some(b'{' | b'[')) {
                match self.json(&path) {
                    Ok(value) => self.references(&value)?,
                    Err(error) if json_file => return Err(error),
                    Err(_) => self.opaque_before = self.opaque_before.max(stamp.newest()),
                }
            }
        }
        Ok(())
    }

    fn plan(&mut self) -> io::Result<(Vec<PathBuf>, usize, u64)> {
        self.inventory()?;
        let request = self.request;
        let roots = request
            .references
            .iter()
            .chain([
                &request.jobs,
                &request.backups,
                &request.core,
                &request.root,
                &request.policy,
            ])
            .cloned()
            .chain([storage::parent(&request.policy)?.to_owned()])
            .collect::<BTreeSet<_>>();
        for root in &roots {
            if !root
                .ancestors()
                .skip(1)
                .any(|parent| roots.contains(parent))
            {
                self.scan(root)?;
            }
        }
        for pointer in self.entries(&request.catalogs.join("_remote"))? {
            if self.exclude.contains(&pointer) {
                continue;
            }
            if pointer.extension().is_none_or(|suffix| suffix != "json") {
                return Err(storage::recovery("Unknown remote catalog pointer"));
            }
            let value = self.json(&pointer)?;
            self.references(&value)?;
        }
        let cutoff = ((request.now - request.grace) * 1e9) as i128;
        let mut ordered = self.objects.keys().cloned().collect::<Vec<_>>();
        ordered.sort_by_key(|path| (self.objects[path].newest, path.clone()));
        let mut groups = BTreeMap::<String, Vec<PathBuf>>::new();
        for path in &ordered {
            let object = &self.objects[path];
            if object.newest >= cutoff || object.oldest <= self.opaque_before {
                self.pinned.insert(path.clone());
            }
            if object.group != "temporary" {
                groups
                    .entry(object.group.clone())
                    .or_default()
                    .push(path.clone());
            }
        }
        for group in groups.values() {
            self.pinned
                .extend(group.iter().rev().take(request.keep).cloned());
        }
        let mut examined = BTreeSet::new();
        loop {
            let next = self
                .pinned
                .difference(&examined)
                .cloned()
                .collect::<Vec<_>>();
            if next.is_empty() {
                break;
            }
            for path in next {
                examined.insert(path.clone());
                let Some(object) = self.objects.get(&path) else {
                    continue;
                };
                let references = if object.group == "backups" {
                    vec![path]
                } else if object.group.starts_with("journals:") {
                    ["policy-before.json", "policy-after.json"]
                        .into_iter()
                        .map(|member| path.join(member))
                        .filter(|file| object.members.contains_key(file))
                        .collect()
                } else {
                    Vec::new()
                };
                for reference in references {
                    let value = self.json(&reference)?;
                    self.references(&value)?;
                }
            }
        }
        let mut selected = Vec::new();
        let mut removed = 0_u64;
        let mut retained = 0;
        let mut retained_bytes = 0_u64;
        for path in ordered {
            let size = self.objects[&path].bytes;
            if self.pinned.contains(&path) {
                retained += 1;
                retained_bytes = retained_bytes.saturating_add(size);
            } else if selected.len() < request.delete_objects
                && size <= request.delete_bytes - removed
            {
                removed += size;
                selected.push(path);
            }
        }
        Ok((selected, retained, retained_bytes))
    }

    fn validate(&self) -> io::Result<()> {
        for (path, target) in &self.aliases {
            if resolved(path)? != *target {
                return Err(storage::recovery(CHANGED));
            }
        }
        for (path, observed) in &self.observed {
            if Self::stamp(path)? != *observed {
                return Err(storage::recovery(CHANGED));
            }
        }
        Ok(())
    }

    fn erase(&mut self, path: &Path) -> io::Result<u64> {
        self.validate()?;
        let object = &self.objects[path];
        let mut members = object.members.iter().collect::<Vec<_>>();
        members.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
        for (member, expected) in members {
            let parent_path = storage::parent(member)?;
            let parent = storage::dir(parent_path)?;
            let metadata = Stamp::from(&parent.metadata()?);
            if self
                .observed
                .get(parent_path)
                .and_then(|stamp| *stamp)
                .is_some_and(|stamp| !stamp.same_node(metadata))
            {
                return Err(storage::recovery(CHANGED));
            }
            let anchored = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()))
                .join(member.file_name().unwrap());
            let current = Self::stamp(&anchored)?.ok_or_else(|| storage::recovery(CHANGED))?;
            if !current.same_node(*expected) || !expected.directory() && current != *expected {
                return Err(storage::recovery(CHANGED));
            }
            if expected.directory() {
                fs::remove_dir(&anchored)?;
            } else {
                fs::remove_file(&anchored)?;
            }
            parent.sync_all()?;
            self.observed.remove(member);
        }
        let parent = storage::parent(path)?;
        if self.observed.contains_key(parent) {
            self.observed
                .insert(parent.to_owned(), Self::stamp(parent)?);
        }
        Ok(object.bytes)
    }
}

fn name(path: &Path) -> &str {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
}

pub fn collect(mut input: impl Read, output: impl Write) -> io::Result<()> {
    let result = frame::read(&mut input, frame::LIMIT).and_then(execute);
    frame::reply(output, result)
}

pub(super) fn execute(input: Value) -> io::Result<Value> {
    let request: Request = serde_json::from_value(input).map_err(|_| invalid(INVALID))?;
    if request.keep > 16
        || !(0.0..=86400.0).contains(&request.grace)
        || !request.now.is_finite()
        || request.scan_bytes == 0
        || request.scan_files == 0
        || request.delete_bytes == 0
        || request.delete_objects == 0
    {
        return Err(invalid(INVALID));
    }
    let paths = [
        &request.policy,
        &request.root,
        &request.catalogs,
        &request.core,
        &request.jobs,
        &request.backups,
    ];
    if paths.into_iter().chain(&request.references).any(|path| {
        !path.is_absolute()
            || path == Path::new("/")
            || path
                .components()
                .any(|component| matches!(component, Component::ParentDir))
    }) {
        return Err(invalid("Invalid catalog collection root"));
    }
    let _locks = publication::locks(&request.locks)?;
    process::install_stop_handlers()?;
    let mut collector = Collector::new(&request);
    let collection = (|| {
        let (selected, retained, retained_bytes) = collector.plan()?;
        let mut bytes = 0;
        for path in &selected {
            if process::stopping() {
                return Err(storage::recovery("Catalog collection interrupted"));
            }
            bytes += collector.erase(path)?;
        }
        Ok(
            json!({"removed":selected.len(),"bytes":bytes,"retained":retained,"retained_bytes":retained_bytes,"examined":collector.objects.len(),"core_restarted":false}),
        )
    })();
    collection.map_err(|error: io::Error| {
        if error
            .get_ref()
            .is_some_and(|cause| cause.is::<storage::Recovery>())
        {
            error
        } else {
            storage::recovery("Could not verify catalog references")
        }
    })
}
