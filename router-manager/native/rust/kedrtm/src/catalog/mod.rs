use crate::policy;
use crate::transport::profiles::invalid;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::Path;

mod artifacts;
mod assets;
pub(crate) mod bootstrap;
pub(crate) mod digest;
mod download;
mod editor;
pub(crate) mod frame;
mod garbage;
mod index;
pub(crate) mod merge;
mod origins;
mod overlap;
mod overlay;
pub(crate) mod projection;
mod publication;
mod refresh;
mod schedule;
mod slots;
mod srs;
pub(crate) mod storage;
mod worker;

pub use artifacts::{read_artifact, store_artifact};
pub use assets::build as build_assets;
pub use download::{download, download_path};
pub(crate) use editor::statistics as source_statistics;
pub use garbage::collect;
pub use index::build_statistics;
pub use index::print as print_index;
pub(crate) use index::{Seeds, seed as seed_catalog};
pub use overlap::{conflicts, overlap, resolution, subtract};
pub use publication::publication;
pub(crate) use refresh::Loaded as PolicySource;
pub use refresh::refresh;
pub use slots::slots;
pub(crate) use slots::{SlotSnapshot, initialize_generation, read_generation_slots};
pub use worker::worker;
pub(crate) use worker::{bootstrap_for, recover_worker, resolve_choice, sync_status};

const SOURCE_LIMIT: u64 = 8 << 20;
const BINARY_LIMIT: u64 = 4 << 20;

pub(crate) fn remote_binary(root: &Path, item: &Value) -> io::Result<Option<Vec<u8>>> {
    let id = item["id"]
        .as_str()
        .ok_or_else(|| invalid("Invalid policy catalog"))?;
    Ok(artifacts::remote(root, id, item)?.map(|bundle| bundle.binary))
}

pub(crate) fn uses_download_method(root: &Path, item: &Value, method: &str) -> io::Result<bool> {
    if let Some(configured) = item["download_method"].as_str() {
        return Ok(configured == method);
    }
    let Some(path) = item["path"].as_str() else {
        return Ok(false);
    };
    let catalog = item["id"]
        .as_str()
        .ok_or_else(|| invalid("Invalid catalog ID"))?;
    let Some(bundle) = artifacts::bundle(
        root,
        catalog,
        Path::new(path),
        artifacts::ReadMode::Document,
    )?
    else {
        return Ok(false);
    };
    let source = &bundle.document["upstream"];
    Ok(source["download_method"] == method
        || source["origins"].as_array().is_some_and(|origins| {
            origins
                .iter()
                .any(|row| row["upstream"]["download_method"] == method)
        }))
}

pub(crate) fn policy_source(
    root: &Path,
    assets: &Path,
    document: &Value,
    item: &Value,
) -> io::Result<PolicySource> {
    let id = item["id"]
        .as_str()
        .ok_or_else(|| invalid("Invalid policy catalog"))?;
    let loader = refresh::Refresh {
        item,
        policy: document,
        id,
        root,
        catalog_root: root,
        revision: "",
        bootstrap: "",
        now: 0.0,
    };
    let mut source = loader.load()?;
    if source.binary.is_empty() {
        let bytes = seed_catalog(assets, item)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Working catalog snapshot is unavailable",
            )
        })?;
        source.base = decode(&bytes, Format::Auto)?;
        source.effective = source.base.clone();
        source.binary = bytes;
    }
    Ok(source)
}

pub(crate) fn refresh_catalog(
    configuration: &Path,
    worker: Option<&Path>,
    document: &Value,
    item: &Value,
    revision: &str,
    seed_cache: bool,
) -> io::Result<Option<Value>> {
    let root = configuration.join("catalog-sync");
    let catalog_root = configuration.join("catalogs");
    storage::mkdirs(&root)?;
    storage::mkdirs(&catalog_root)?;
    let id = item["id"]
        .as_str()
        .ok_or_else(|| invalid("Invalid catalog"))?;
    let bootstrap = bootstrap_for(worker)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs_f64();
    let refresh = refresh::Refresh {
        item,
        policy: document,
        id,
        root: &root,
        catalog_root: &catalog_root,
        revision,
        bootstrap: &bootstrap,
        now,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let prepared = runtime.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(45), refresh.prepare()).await
    })??;
    match prepared["phase"].as_str() {
        Some("unchanged") => Ok(None),
        Some("prepared") => {
            let proposal = prepared["proposal"].as_str().unwrap();
            let (bundle, receipt, _) =
                artifacts::proposal(&root, proposal, artifacts::ReadMode::Bundle)?;
            if receipt["id"] != id
                || receipt["base_revision"] != revision
                || receipt["source_identity"] != refresh.load()?.identity(item)?
            {
                return Err(invalid("Catalog source changed during download"));
            }
            let prepared = refresh::Loaded::from_bundle(bundle)?;
            let stored = artifacts::store(
                &json!({"id":id,"root":catalog_root,
                "base_ruleset":prepared.base,"overlay":prepared.overlay,"upstream":prepared.upstream,
                "remote_item":seed_cache.then_some(item)}),
                &prepared.binary,
            )?;
            Ok(Some(stored))
        }
        Some("local") => Err(invalid("Catalog has no upstream")),
        _ => Err(invalid("Catalog could not be refreshed")),
    }
}

pub(crate) fn edited_source(source: &PolicySource, mut edit: Value) -> io::Result<Value> {
    if source.upstream["kind"] == "origin_union" {
        let (_, candidate) = origins::edit(&source.upstream, edit)?;
        crate::routing::validate_source(&candidate).map_err(invalid)?;
        return Ok(candidate);
    }
    edit["ruleset"] = source.effective.clone();
    let candidate = editor::edit(edit)?;
    crate::routing::validate_source(&candidate).map_err(invalid)?;
    Ok(candidate)
}

pub(crate) fn create_local(root: &Path, id: &str, rules: &Value) -> io::Result<Value> {
    let binary = srs::encode(rules)?;
    artifacts::store(
        &json!({"id":id,"root":root,"base_ruleset":rules,
        "overlay":{"version":2,"operations":[]}}),
        &binary,
    )
}

pub(crate) fn new_local_source(field: &str, text: &str) -> io::Result<Value> {
    let rules = editor::edit(
        json!({"operation":"add_rule_many","field":field,"value":text,
        "ruleset":{"version":3,"rules":[]}}),
    )?;
    crate::routing::validate_source(&rules).map_err(invalid)?;
    Ok(rules)
}

pub(crate) fn edit_overlaps(
    root: &Path,
    assets: &Path,
    document: &Value,
    id: &str,
    before: &Value,
    after: &Value,
) -> io::Result<Vec<Value>> {
    let detector = overlap::Detector::new(
        overlap::optional_list(&before["rules"])?,
        overlap::optional_list(&after["rules"])?,
        overlap::optional_list(&document["network"]["lan_ipv4"])?,
    )?;
    let mut conflicts = Vec::new();
    if detector.changed() {
        for other in document["catalogs"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["id"] != id)
        {
            let Ok(loaded) = policy_source(root, assets, document, other) else {
                continue;
            };
            let linked = detector.inspect(
                other["id"].as_str().unwrap(),
                other.get("label").unwrap_or(&other["id"]),
                overlap::optional_list(&loaded.effective["rules"])?,
            )?;
            conflicts.extend(linked.into_iter().take(24 - conflicts.len()));
            if conflicts.len() == 24 {
                break;
            }
        }
    }
    Ok(conflicts)
}

pub(crate) fn edit_and_store(
    root: &Path,
    id: &str,
    source: &PolicySource,
    mut edit: Value,
    check: impl FnOnce(&Value) -> io::Result<()>,
) -> io::Result<Value> {
    if source.upstream["kind"] == "origin_union" {
        let (upstream, candidate) = origins::edit(&source.upstream, edit)?;
        crate::routing::validate_source(&candidate).map_err(invalid)?;
        check(&candidate)?;
        let binary = srs::encode(&candidate)?;
        return artifacts::store(
            &json!({"id":id,"root":root,"base_ruleset":candidate,
            "overlay":origins::empty_overlay(),"upstream":upstream}),
            &binary,
        );
    }
    let next = edited_source(source, edit.clone())?;
    check(&next)?;
    let binary = srs::encode(&next)?;
    let (base, patch) = if source.upstream.is_null() {
        (next, json!({"version":2,"operations":[]}))
    } else {
        edit["ruleset"] = source.effective.clone();
        edit["overlay"] = source.overlay.clone();
        let patch = overlay::append_request(edit)?;
        if overlay::apply(source.base.clone(), &patch)? != next {
            return Err(invalid("Catalog edit cannot be replayed"));
        }
        (source.base.clone(), patch)
    };
    artifacts::store(
        &json!({"id":id,"root":root,"base_ruleset":base,
        "overlay":patch,"upstream":source.upstream}),
        &binary,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Auto,
    Source,
    Binary,
}

impl Format {
    pub fn parse(value: &OsStr) -> io::Result<Self> {
        match value.to_str() {
            Some("auto") => Ok(Self::Auto),
            Some("source") => Ok(Self::Source),
            Some("binary") => Ok(Self::Binary),
            _ => Err(invalid("Unknown catalog format")),
        }
    }
}

pub fn load(path: &Path, format: Format) -> io::Result<Value> {
    let limit = if matches!(format, Format::Binary) {
        BINARY_LIMIT
    } else {
        SOURCE_LIMIT
    };
    let input = policy::read_regular(path, limit)?;
    decode(&input, format)
}

pub fn print(path: &Path, format: &OsStr, mut output: impl Write) -> io::Result<()> {
    let document = load(path, Format::parse(format)?)?;
    serde_json::to_writer(&mut output, &document)?;
    output.write_all(b"\n")
}

pub fn codec(mut input: impl io::Read, mut output: impl Write) -> io::Result<()> {
    let result = (|| {
        let request = frame::read(&mut input, 64 << 10)
            .map_err(|_| invalid("Invalid catalog codec request"))?;
        let operation = request["operation"].as_str().unwrap_or_default();
        let limit = match operation {
            "source" => SOURCE_LIMIT,
            "compile" => frame::LIMIT as u64,
            "decode" | "check" => BINARY_LIMIT,
            _ => return Err(invalid("Invalid catalog codec operation")),
        };
        let bytes = policy::read_bounded(input, limit)?;
        match operation {
            "source" => {
                let text = json_text(&bytes)?;
                let value: Value =
                    serde_json::from_str(&text).map_err(|_| invalid("Invalid source catalog"))?;
                if !value["rules"].is_array() {
                    return Err(invalid("Invalid source catalog"));
                }
                Ok(bytes)
            }
            "compile" => {
                let source = decode_source(&bytes)?;
                crate::routing::validate_source(&source).map_err(invalid)?;
                let binary = srs::encode(&source)?;
                let decoded = decode_binary(&binary)?;
                crate::routing::validate_source(&decoded).map_err(invalid)?;
                Ok(binary)
            }
            "check" => {
                let source = decode_binary(&bytes)?;
                crate::routing::validate_source(&source).map_err(invalid)?;
                Ok(Vec::new())
            }
            "decode" => {
                let source = decode_binary(&bytes)?;
                let result = serde_json::to_vec(&source)?;
                if result.len() as u64 > BINARY_LIMIT {
                    return Err(invalid("Decoded catalog is too large to display"));
                }
                Ok(result)
            }
            _ => unreachable!(),
        }
    })();
    match result {
        Ok(content) => frame::write(&mut output, &serde_json::json!({"ok":true}), &content),
        Err(error) => frame::write(
            &mut output,
            &serde_json::json!({"error":error.to_string()}),
            &[],
        ),
    }
}

pub fn edit(input: impl io::Read, output: impl Write) -> io::Result<()> {
    reply(input, output, editor::edit, "Invalid catalog edit request")
}

pub fn statistics(input: impl io::Read, output: impl Write) -> io::Result<()> {
    reply(
        input,
        output,
        editor::statistics,
        "Invalid catalog statistics source",
    )
}

pub fn signature(input: impl io::Read, output: impl Write) -> io::Result<()> {
    reply(
        input,
        output,
        |request| {
            let value = request
                .get("value")
                .ok_or_else(|| invalid("Missing catalog signature value"))?;
            let omit = request["omit"].as_str();
            let style = digest::Style {
                ascii: request["ascii"] == true,
                spaces: request["spaces"] == true,
            };
            let (sha256, bytes) = digest::measure(value, omit, style, 20 << 20)?;
            Ok(serde_json::json!({"sha256":sha256,"bytes":bytes}))
        },
        "Invalid catalog signature request",
    )
}

pub fn compose(input: impl io::Read, output: impl Write) -> io::Result<()> {
    reply(
        input,
        output,
        origins::compose_request,
        "Invalid catalog origin request",
    )
}

pub fn assemble(input: impl io::Read, output: impl Write) -> io::Result<()> {
    reply(
        input,
        output,
        origins::assemble,
        "Invalid catalog origins request",
    )
}

pub fn apply_overlay(input: impl io::Read, output: impl Write) -> io::Result<()> {
    reply(
        input,
        output,
        overlay::apply_request,
        "Invalid catalog overlay request",
    )
}

pub fn append_overlay(input: impl io::Read, output: impl Write) -> io::Result<()> {
    reply(
        input,
        output,
        overlay::append_request,
        "Invalid catalog overlay request",
    )
}

fn reply(
    input: impl io::Read,
    output: impl Write,
    operation: impl FnOnce(Value) -> io::Result<Value>,
    invalid_message: &'static str,
) -> io::Result<()> {
    let raw = policy::read_bounded(input, 20 << 20)?;
    let evaluated = serde_json::from_slice(&raw)
        .map_err(|_| invalid(invalid_message))
        .and_then(operation);
    write_reply(output, evaluated)
}

fn write_reply(mut output: impl Write, evaluated: io::Result<Value>) -> io::Result<()> {
    let envelope = match evaluated {
        Ok(result) => serde_json::json!({"result":result}),
        Err(error) => serde_json::json!({"error":error.to_string()}),
    };
    serde_json::to_writer(&mut output, &envelope)?;
    output.write_all(b"\n")
}

fn decode_binary(raw: &[u8]) -> io::Result<Value> {
    if raw.len() as u64 > BINARY_LIMIT {
        return Err(invalid("Binary catalog is too large"));
    }
    srs::decode(raw)
}

pub(super) fn decode(raw: &[u8], format: Format) -> io::Result<Value> {
    match format {
        Format::Auto if raw.starts_with(b"SRS") => decode_binary(raw),
        Format::Auto | Format::Source => decode_source(raw),
        Format::Binary => decode_binary(raw),
    }
}

fn decode_source(raw: &[u8]) -> io::Result<Value> {
    let text = json_text(raw)?;
    let value: Value =
        serde_json::from_str(&text).map_err(|_| invalid("Invalid source catalog JSON"))?;
    if !value["version"]
        .as_u64()
        .is_some_and(|version| (1..=4).contains(&version))
        || !value["rules"].is_array()
    {
        return Err(invalid("Invalid source catalog version or rules"));
    }
    Ok(value)
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

fn json_text(raw: &[u8]) -> io::Result<Cow<'_, str>> {
    use Endian::{Big, Little};
    let (bytes, unit, endian) = match raw {
        [0xff, 0xfe, 0, 0, rest @ ..] => (rest, 4, Little),
        [0, 0, 0xfe, 0xff, rest @ ..] => (rest, 4, Big),
        [0xff, 0xfe, rest @ ..] => (rest, 2, Little),
        [0xfe, 0xff, rest @ ..] => (rest, 2, Big),
        [0xef, 0xbb, 0xbf, rest @ ..] => (rest, 1, Big),
        [0, 0, _, _, ..] => (raw, 4, Big),
        [0, _, ..] => (raw, 2, Big),
        [_, 0, 0, 0, ..] => (raw, 4, Little),
        [_, 0, ..] => (raw, 2, Little),
        _ => (raw, 1, Big),
    };
    if unit == 1 {
        return std::str::from_utf8(bytes)
            .map(Cow::Borrowed)
            .map_err(|_| invalid("Invalid source catalog encoding"));
    }
    if !bytes.len().is_multiple_of(unit) {
        return Err(invalid("Incomplete source catalog encoding"));
    }
    if unit == 2 {
        let words = bytes.chunks_exact(2).map(|word| {
            let word = word.try_into().unwrap();
            match endian {
                Little => u16::from_le_bytes(word),
                Big => u16::from_be_bytes(word),
            }
        });
        let text = char::decode_utf16(words)
            .map(|result| result.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        return Ok(Cow::Owned(text));
    }
    let mut text = String::new();
    for word in bytes.chunks_exact(4) {
        let word = word.try_into().unwrap();
        let value = match endian {
            Little => u32::from_le_bytes(word),
            Big => u32::from_be_bytes(word),
        };
        if value > char::MAX as u32 {
            return Err(invalid("Invalid UTF-32 catalog character"));
        }
        text.push(char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    Ok(Cow::Owned(text))
}
