use super::{BINARY_LIMIT, SOURCE_LIMIT, digest::sha256, index, srs};
use crate::{policy, transport::profiles::invalid};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs::{self, Permissions},
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
};

const INDEX_LIMIT: u64 = 1 << 20;
const EDITOR_LIMIT: u64 = 8 << 20;

pub fn build(root: &Path, mut output: impl Write) -> io::Result<()> {
    let path = root.join("index.json");
    let original = policy::read_regular(&path, INDEX_LIMIT)?;
    let mut index: Value = serde_json::from_slice(&original)?;
    if index["version"] != 1 {
        return Err(invalid("Invalid catalog inventory version"));
    }
    let rows = index["catalogs"]
        .as_array_mut()
        .filter(|rows| !rows.is_empty())
        .ok_or_else(|| invalid("Missing catalog inventory"))?;
    let mut seen = BTreeSet::new();
    for row in &*rows {
        if !seen.insert(id(row)?.to_owned()) {
            return Err(invalid("Duplicate catalog ID"));
        }
    }

    let mut binaries = Vec::new();
    for row in rows.iter_mut().filter(|row| !row["file"].is_null()) {
        let ident = id(row)?;
        let source = format!("local/{ident}.json");
        let target = format!("local/{ident}.srs");
        let compiled_path = root.join(&target);
        if row["format"] != "source" || row["file"] != source {
            return Err(invalid("Invalid catalog local source path"));
        }
        let original = checked(root, &source, &row["sha256"], SOURCE_LIMIT)?;
        let source_hash = &row["sha256"];
        let compiled = &row["compiled"];
        if compiled["file"] == target
            && compiled["source_sha256"] == *source_hash
            && checked(root, &target, &compiled["sha256"], BINARY_LIMIT).is_ok()
        {
            continue;
        }
        let rules = super::decode_source(&original)?;
        let binary = srs::encode(&rules)?;
        let decoded = srs::decode(&binary)?;
        if predicates(rules) != predicates(decoded) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Compiled catalog conditions changed: {ident}"),
            ));
        }
        row["compiled"] = json!({
            "file":target, "sha256":sha256(&binary), "source_sha256":source_hash, "compiler":"kedrtm-rust",
        });
        binaries.push((compiled_path, binary));
    }
    let index_changed = !binaries.is_empty();
    let new_index = if index_changed {
        pretty(&index)?
    } else {
        original
    };
    let editor_files = editor(root, &new_index, &index["catalogs"])?;
    for (path, binary) in &binaries {
        write(path, binary)?;
    }
    if index_changed {
        write(&path, &new_index)?;
    }
    if let Some((sources, manifest)) = &editor_files {
        let destination = root.join("editor");
        fs::create_dir_all(&destination)?;
        write(&destination.join("sources.jsonl"), sources)?;
        write(&destination.join("index.json"), manifest)?;
    }
    index::build_statistics(root, &mut output)?;
    serde_json::to_writer(
        &mut output,
        &json!({
            "compiled":binaries.len(), "editor_updated":editor_files.is_some(), "index_sha256":sha256(&new_index),
        }),
    )?;
    output.write_all(b"\n")
}

fn id(row: &Value) -> io::Result<&str> {
    row["id"]
        .as_str()
        .filter(|id| index::identifier(id))
        .ok_or_else(|| invalid("Invalid catalog ID"))
}

fn checked(root: &Path, relative: &str, expected: &Value, limit: u64) -> io::Result<Vec<u8>> {
    let bytes = policy::read_regular(&root.join(relative), limit)?;
    if expected.as_str() != Some(sha256(&bytes).as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Catalog checksum mismatch: {relative}"),
        ));
    }
    Ok(bytes)
}

fn predicates(mut source: Value) -> Value {
    fn normalize(value: &mut Value) {
        match value {
            Value::Object(fields) => {
                for (key, value) in fields {
                    match key.as_str() {
                        "domain" | "domain_suffix" | "domain_regex" | "ip_cidr" | "network"
                        | "port" | "port_range" => {
                            let mut list = match value.take() {
                                Value::Array(list) => list,
                                item => vec![item],
                            };
                            list.sort_unstable_by_key(Value::to_string);
                            list.dedup();
                            *value = Value::Array(list);
                        }
                        _ => normalize(value),
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(normalize),
            _ => {}
        }
    }
    if let Some(fields) = source.as_object_mut() {
        fields.remove("version");
    }
    normalize(&mut source);
    source
}

fn editor(root: &Path, inventory: &[u8], rows: &Value) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let folder = root.join("editor");
    let manifest_path = folder.join("index.json");
    let archive_path = folder.join("sources.jsonl");
    let expected = sha256(inventory);
    let stored = policy::read_regular(&manifest_path, INDEX_LIMIT)
        .ok()
        .and_then(|data| serde_json::from_slice::<Value>(&data).ok());
    let rows = rows
        .as_array()
        .ok_or_else(|| invalid("Invalid catalog inventory"))?;
    let seeds = rows.iter().filter(|row| !row["seed_file"].is_null());
    if stored
        .as_ref()
        .is_some_and(|manifest| manifest["index_sha256"] == expected)
        && index::editor_count(root).ok() == Some(seeds.clone().count())
    {
        return Ok(None);
    }
    let previous = stored.and_then(|manifest| {
        let archive = policy::read_regular(&archive_path, EDITOR_LIMIT).ok()?;
        (manifest["version"] == 1
            && manifest["bytes"].as_u64() == Some(archive.len() as u64)
            && manifest["sha256"] == sha256(&archive))
        .then_some((manifest, archive))
    });
    let mut output = Vec::new();
    let mut members = serde_json::Map::new();
    for row in seeds {
        let ident = id(row)?;
        let path = format!("seeds/{ident}.srs");
        if row["seed_file"] != path || row["format"] != "binary" {
            return Err(invalid("Invalid catalog seed path"));
        }
        let binary = checked(root, &path, &row["seed_sha256"], BINARY_LIMIT)?;
        let mut source;
        let bytes = if let Some(retained) = previous.as_ref().and_then(|(manifest, archive)| {
            member(&manifest["catalogs"][ident], &row["seed_sha256"], archive)
        }) {
            retained
        } else {
            let rules = srs::decode(&binary)?;
            if !matches!(rules["version"].as_u64(), Some(2 | 3)) || !rules["rules"].is_array() {
                return Err(invalid("Unsupported decoded editor seed"));
            }
            source = serde_json::to_vec(&rules)?;
            source.push(b'\n');
            source.as_slice()
        };
        if output.len() as u64 + bytes.len() as u64 > EDITOR_LIMIT {
            return Err(invalid("Editor source archive exceeds the size limit"));
        }
        members.insert(ident.into(), json!({
            "offset":output.len(), "bytes":bytes.len(), "sha256":sha256(bytes), "seed_sha256":row["seed_sha256"],
        }));
        output.extend_from_slice(bytes);
    }
    let manifest = json!({
        "version":1, "compiler":"kedrtm-rust", "index_sha256":expected,
        "bytes":output.len(), "sha256":sha256(&output), "catalogs":members,
    });
    Ok(Some((output, pretty(&manifest)?)))
}

fn member<'a>(row: &Value, expected: &Value, archive: &'a [u8]) -> Option<&'a [u8]> {
    if row["seed_sha256"] != *expected {
        return None;
    }
    let offset = usize::try_from(row["offset"].as_u64()?).ok()?;
    let count = usize::try_from(row["bytes"].as_u64()?).ok()?;
    let bytes = archive.get(offset..offset.checked_add(count)?)?;
    if row["sha256"] != sha256(bytes) || super::decode_source(bytes).is_err() {
        return None;
    }
    Some(bytes)
}

fn pretty(value: &Value) -> io::Result<Vec<u8>> {
    let mut data = serde_json::to_vec_pretty(value)?;
    data.push(b'\n');
    Ok(data)
}

fn write(path: &Path, contents: &[u8]) -> io::Result<()> {
    let folder = path
        .parent()
        .ok_or_else(|| invalid("Catalog asset has no parent directory"))?;
    let mut file = tempfile::NamedTempFile::new_in(folder)?;
    file.write_all(contents)?;
    let permissions = fs::metadata(path)
        .map(|metadata| metadata.permissions())
        .unwrap_or_else(|_| Permissions::from_mode(0o644));
    file.as_file().set_permissions(permissions)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}
