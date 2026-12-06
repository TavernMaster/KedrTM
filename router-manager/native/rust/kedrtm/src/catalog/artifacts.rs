use super::{SOURCE_LIMIT, digest, editor, frame, json_text, origins, overlay, storage};
use crate::{policy, transport::profiles::invalid};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

const INVALID_READ: &str = "Invalid catalog read request";
const INVALID_STORE: &str = "Invalid catalog artifact request";
const PROPOSAL_FIELDS: [&str; 8] = [
    "version",
    "phase",
    "id",
    "base_revision",
    "source_identity",
    "interval",
    "downloaded_at",
    "effective_changed",
];

pub(super) fn source_revision(item: &Value) -> io::Result<String> {
    Ok(digest::sha256(&storage::encoded(item, frame::LIMIT)?))
}

pub(super) fn remote_pointer(root: &Path, id: &str) -> PathBuf {
    root.join("_remote").join(format!("{id}.json"))
}

fn path(value: &Value, key: &str) -> Option<PathBuf> {
    value[key]
        .as_str()
        .filter(|path| !path.is_empty() && !path.contains('\0'))
        .map(PathBuf::from)
}

fn components(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|part| match part {
            Component::Normal(part) => Some(part.to_owned()),
            Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        })
        .collect()
}

pub(super) fn resolved(path: &Path) -> io::Result<PathBuf> {
    let full = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut pending = components(&full);
    let mut resolved = PathBuf::from("/");
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        if part == ".." {
            resolved.pop();
            continue;
        }
        let next = resolved.join(part);
        let is_link = match fs::symlink_metadata(&next) {
            Ok(metadata) => metadata.is_symlink(),
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
                false
            }
            Err(error) => return Err(error),
        };
        if !is_link {
            resolved = next;
            continue;
        }
        links += 1;
        if links > 40 {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        let target = fs::read_link(next)?;
        if target.is_absolute() {
            resolved = PathBuf::from("/");
        }
        let mut head = components(&target);
        head.append(&mut pending);
        pending = head;
    }
    Ok(resolved)
}

fn fingerprint(value: &Value, name: &str) -> bool {
    value[name].as_str().is_some_and(storage::hash)
}

fn metadata(value: &Value) -> bool {
    value["interval"]
        .as_f64()
        .is_some_and(|seconds| (60.0..=31.0 * 86_400.).contains(&seconds))
        && value["downloaded_at"].as_f64().is_some_and(f64::is_finite)
        && value["effective_changed"].is_boolean()
}

fn union(upstream: &Value, base: &Value, patch: &Value) -> io::Result<()> {
    if upstream["kind"] != "origin_union" {
        return Ok(());
    }
    let merged = origins::assemble(upstream.clone())?;
    let signature = |value| {
        digest::measure(value, None, digest::Style::default(), SOURCE_LIMIT as usize)
            .map(|value| value.0)
    };
    if !origins::exact_fields(patch, &["version", "operations"])
        || patch["version"] != 3
        || !patch["operations"].as_array().is_some_and(Vec::is_empty)
        || signature(base)? != signature(&merged["ruleset"])?
    {
        return Err(invalid("Catalog origins and effective source disagree"));
    }
    Ok(())
}

pub(super) fn store(request: &Value, binary: &[u8]) -> io::Result<Value> {
    let root = path(request, "root").ok_or_else(|| invalid(INVALID_STORE))?;
    let id = request["id"]
        .as_str()
        .filter(|id| storage::catalog_id(id))
        .ok_or_else(|| invalid(INVALID_STORE))?;
    let mut proposal = request["proposal"].clone();
    if !proposal.is_null()
        && (!origins::exact_fields(&proposal, &PROPOSAL_FIELDS)
            || proposal["version"] != 1
            || proposal["phase"] != "prepared"
            || proposal["id"] != id
            || !fingerprint(&proposal, "base_revision")
            || !fingerprint(&proposal, "source_identity")
            || !metadata(&proposal)
            || root.file_name() != Some(OsStr::new("catalogs"))
            || !root
                .parent()
                .and_then(Path::file_name)
                .and_then(OsStr::to_str)
                .is_some_and(storage::version))
    {
        return Err(invalid(INVALID_STORE));
    }
    let remote = &request["remote_item"];
    let remote_revision = if remote.is_null() {
        None
    } else {
        if !proposal.is_null() || !remote.is_object() || remote["id"] != id {
            return Err(invalid("Invalid remote catalog pointer"));
        }
        Some(source_revision(remote)?)
    };
    let checksum = digest::sha256(binary);
    let base = &request["base_ruleset"];
    let patch = &request["overlay"];
    let upstream = &request["upstream"];
    let bundle = json!({"version":1,"id":id,"base_ruleset":base,"overlay":patch,"upstream":upstream,"binary_sha256":checksum});
    let source = storage::encoded(&bundle, SOURCE_LIMIT as usize)
        .map_err(|_| invalid("Catalog edit history is too large or invalid"))?;
    union(upstream, base, patch)?;
    let effective = overlay::apply(base.clone(), patch)?;
    let stats = editor::statistics(effective)?;
    let stats = storage::encoded(
        &json!({"version":1,"binary_sha256":checksum,"statistics":stats}),
        SOURCE_LIMIT as usize,
    )?;
    storage::mkdirs(&root)?;
    let catalog_root = storage::dir(&root)?;
    catalog_root.lock()?;
    catalog_root.set_permissions(fs::Permissions::from_mode(0o700))?;
    let parent = root.join(id);
    storage::mkdirs(&parent)?;
    let uuid = storage::uuid()?;
    let destination = parent.join(&uuid);
    let staged = tempfile::Builder::new()
        .prefix(".kedr-artifact-")
        .tempdir_in(&parent)?;
    for (file, bytes) in [
        ("source.json", source.as_slice()),
        ("rules.srs", binary),
        ("stats.json", stats.as_slice()),
    ] {
        storage::write(&staged.path().join(file), bytes)?;
    }
    storage::publish_dir(staged, &destination)?;
    storage::sync_dir(&root)?;
    storage::sync_dir(storage::parent(&root)?)?;
    let path = destination.join("rules.srs");
    if !proposal.is_null() {
        proposal["bundle"] = json!(format!("catalogs/{id}/{uuid}/rules.srs"));
        proposal["binary_sha256"] = json!(checksum);
        storage::write_json(&storage::parent(&root)?.join("proposal.json"), &proposal)?;
    }
    if let Some(revision) = remote_revision {
        storage::mkdirs(&root.join("_remote"))?;
        let pointer = storage::encoded(
            &json!({"source_revision":revision,"path":path}),
            SOURCE_LIMIT as usize,
        )?;
        storage::write(&remote_pointer(&root, id), &pointer)?;
        storage::sync_dir(&root)?;
    }
    Ok(json!({"path": path}))
}

pub fn store_artifact(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let result = frame::read(&mut input, frame::LIMIT)
        .map_err(|_| invalid(INVALID_STORE))
        .and_then(|request| {
            let binary = policy::read_bounded(input, SOURCE_LIMIT)
                .map_err(|_| invalid("Catalog artifact is too large or unreadable"))?;
            store(&request, &binary)
        });
    match result {
        Ok(header) => frame::write(&mut output, &header, &[]),
        Err(error) => {
            let message = if error.raw_os_error().is_some() {
                "Could not store catalog artifacts".to_owned()
            } else {
                error.to_string()
            };
            frame::write(&mut output, &json!({"error":message}), &[])
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadMode {
    Bundle,
    Document,
    Receipt,
}

pub(super) struct Bundle {
    pub path: PathBuf,
    pub document: Value,
    pub source: Vec<u8>,
    pub binary: Vec<u8>,
    effective: Vec<u8>,
    pub checksum: String,
}

pub(super) fn bundle(
    root: &Path,
    id: &str,
    path: &Path,
    mode: ReadMode,
) -> io::Result<Option<Bundle>> {
    let root = resolved(root)?.join(id);
    let path = resolved(path)?;
    if !path.starts_with(&root) || path.file_name() != Some(OsStr::new("rules.srs")) {
        return Ok(None);
    }
    let source = storage::bytes(&storage::parent(&path)?.join("source.json"))?;
    let document: Value = serde_json::from_str(&json_text(&source)?)
        .map_err(|_| invalid("Invalid owned catalog bundle"))?;
    if !origins::exact_fields(
        &document,
        &[
            "version",
            "id",
            "base_ruleset",
            "overlay",
            "upstream",
            "binary_sha256",
        ],
    ) || document["id"] != id
        || document["version"] != 1
    {
        return Err(invalid("Invalid owned catalog bundle"));
    }
    let mut bundle = Bundle {
        path,
        document,
        source,
        binary: Vec::new(),
        effective: Vec::new(),
        checksum: String::new(),
    };
    if mode == ReadMode::Document {
        return Ok(Some(bundle));
    }
    let content = storage::bytes(&bundle.path)?;
    bundle.checksum = digest::sha256(&content);
    if bundle.document["binary_sha256"] != bundle.checksum {
        return Err(invalid("Catalog bundle and binary disagree"));
    }
    let base = &bundle.document["base_ruleset"];
    let patch = &bundle.document["overlay"];
    union(&bundle.document["upstream"], base, patch)?;
    let operations = patch["operations"]
        .as_array()
        .ok_or_else(|| invalid("Invalid overlay"))?;
    let effective = overlay::apply(base.clone(), patch)?;
    if mode == ReadMode::Bundle {
        bundle.binary = content;
        if !operations.is_empty() {
            bundle.effective = serde_json::to_vec(&effective)?;
        }
    }
    Ok(Some(bundle))
}

pub(super) fn proposal(
    root: &Path,
    id: &str,
    mode: ReadMode,
) -> io::Result<(Bundle, Value, Vec<u8>)> {
    if !storage::version(id) {
        return Err(invalid("Invalid synchronization proposal"));
    }
    let target = root.join("proposals").join(id);
    let raw = policy::read_regular(&target.join("proposal.json"), 131_073)?;
    let value: Value = serde_json::from_str(&json_text(&raw)?)
        .map_err(|_| invalid("Invalid synchronization receipt"))?;
    let mut fields = PROPOSAL_FIELDS.to_vec();
    fields.extend(["bundle", "binary_sha256"]);
    if value.get("accepted_revision").is_some() {
        fields.push("accepted_revision");
    }
    if !origins::exact_fields(&value, &fields)
        || value["version"] != 1
        || !matches!(value["phase"].as_str(), Some("prepared" | "accepted"))
    {
        return Err(invalid("Invalid synchronization receipt"));
    }
    let catalog = value["id"]
        .as_str()
        .filter(|id| storage::catalog_id(id))
        .ok_or_else(|| invalid("Invalid policy identifier"))?;
    if ["base_revision", "source_identity", "binary_sha256"]
        .iter()
        .any(|field| !fingerprint(&value, field))
    {
        return Err(invalid("Invalid synchronization fingerprint"));
    }
    if !metadata(&value) {
        return Err(invalid("Invalid synchronization receipt metadata"));
    }
    let relative = value["bundle"].as_str().unwrap_or_default();
    let words = relative
        .split('/')
        .filter(|word| !word.is_empty() && *word != ".")
        .collect::<Vec<_>>();
    if relative.starts_with('/')
        || !matches!(words.as_slice(),["catalogs", owner, uuid, "rules.srs"] if *owner == catalog && storage::version(uuid))
    {
        return Err(invalid("Invalid proposal bundle path"));
    }
    let loaded = bundle(
        &target.join("catalogs"),
        catalog,
        &target.join(words.join("/")),
        mode,
    )?
    .filter(|loaded| value["binary_sha256"] == loaded.checksum)
    .ok_or_else(|| invalid("Synchronization proposal is incomplete"))?;
    Ok((loaded, value, raw))
}

pub(super) fn remote(root: &Path, id: &str, item: &Value) -> io::Result<Option<Bundle>> {
    if item["id"] != id {
        return Err(invalid(INVALID_READ));
    }
    let attempt = || {
        let pointer: Value = storage::read(&remote_pointer(root, id))?;
        if pointer["source_revision"] != source_revision(item)? {
            return Ok(None);
        }
        let path =
            path(&pointer, "path").ok_or_else(|| invalid("Invalid remote catalog pointer"))?;
        bundle(root, id, &path, ReadMode::Bundle)
    };
    match attempt() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        other => other,
    }
}

fn read(request: &Value) -> io::Result<(Value, Vec<u8>)> {
    let root = path(request, "root").ok_or_else(|| invalid(INVALID_READ))?;
    let id = request["id"]
        .as_str()
        .ok_or_else(|| invalid(INVALID_READ))?;
    let operation = request["operation"].as_str().unwrap_or_default();
    let mut receipt = Vec::new();
    let bundle = match operation {
        "document" | "bundle" if storage::catalog_id(id) => {
            let actual = path(request, "path").ok_or_else(|| invalid(INVALID_READ))?;
            let mode = if operation == "document" {
                ReadMode::Document
            } else {
                ReadMode::Bundle
            };
            bundle(&root, id, &actual, mode)?
        }
        "remote" if storage::catalog_id(id) => remote(&root, id, &request["item"])?,
        "receipt" => {
            return Ok((
                json!({"verified":true}),
                proposal(&root, id, ReadMode::Receipt)?.2,
            ));
        }
        "proposal" => {
            let (bundle, _, bytes) = proposal(&root, id, ReadMode::Bundle)?;
            receipt = bytes;
            Some(bundle)
        }
        _ => return Err(invalid(INVALID_READ)),
    };
    let Some(mut bundle) = bundle else {
        return Ok((json!({"found":false}), Vec::new()));
    };
    let header = json!({"path":bundle.path,"source_size":bundle.source.len(),"binary_size":bundle.binary.len(),"ruleset_size":bundle.effective.len(),"receipt_size":receipt.len()});
    bundle.source.extend_from_slice(&bundle.binary);
    bundle.source.extend_from_slice(&bundle.effective);
    bundle.source.extend_from_slice(&receipt);
    Ok((header, bundle.source))
}

pub fn read_artifact(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let result = frame::read(&mut input, frame::LIMIT)
        .map_err(|_| invalid(INVALID_READ))
        .and_then(|request| read(&request));
    match result {
        Ok((header, body)) => frame::write(&mut output, &header, &body),
        Err(error) => frame::reply(output, Err(error)),
    }
}
