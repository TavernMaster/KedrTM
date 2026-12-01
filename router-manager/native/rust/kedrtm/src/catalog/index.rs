use super::digest::sha256;
use crate::policy;
use crate::transport::profiles::invalid;
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const INDEX_LIMIT: u64 = 1 << 20;
const ARCHIVE_LIMIT: u64 = 8 << 20;

#[derive(Deserialize)]
struct Inventory {
    version: u32,
    catalogs: Vec<Seed>,
}

#[derive(Deserialize)]
struct Seed {
    id: String,
    url: Option<String>,
    format: Option<String>,
    seed_file: Option<String>,
    seed_sha256: Option<String>,
    file: Option<String>,
    sha256: Option<String>,
}

#[derive(Deserialize)]
struct EditorIndex {
    version: u32,
    index_sha256: String,
    bytes: usize,
    sha256: String,
    catalogs: BTreeMap<String, Member>,
}

#[derive(Deserialize)]
struct Member {
    offset: usize,
    bytes: usize,
    sha256: String,
    seed_sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Statistics {
    patterns: usize,
    domains: usize,
    subnets: usize,
    rules: usize,
}

impl Statistics {
    fn valid(&self) -> bool {
        [self.patterns, self.domains, self.subnets, self.rules]
            .into_iter()
            .all(|count| count <= 10_000_000)
            && self.patterns == self.domains + self.subnets
    }
}

#[derive(Deserialize, Serialize)]
struct AssetStats {
    source_sha256: String,
    statistics: Statistics,
}

#[derive(Deserialize)]
struct StoredStatistics {
    catalogs: BTreeMap<String, Value>,
}

struct OrderedStatistics(Vec<(String, AssetStats)>);

impl Serialize for OrderedStatistics {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (id, stats) in &self.0 {
            map.serialize_entry(id, stats)?;
        }
        map.end()
    }
}

pub fn build_statistics(assets: &Path, mut output: impl Write) -> io::Result<()> {
    use super::Format;
    #[derive(Serialize)]
    struct Report {
        version: u8,
        catalogs: OrderedStatistics,
    }
    let data = policy::read_regular(&assets.join("index.json"), INDEX_LIMIT)?;
    let inventory: Inventory = serde_json::from_slice(&data)?;
    if inventory.version != 1 || inventory.catalogs.is_empty() {
        return Err(invalid("Invalid catalog inventory version"));
    }
    let target = assets.join("stats.json");
    let mut cached = policy::read_regular(&target, INDEX_LIMIT)
        .ok()
        .and_then(|data| serde_json::from_slice::<StoredStatistics>(&data).ok())
        .map(|stored| stored.catalogs)
        .unwrap_or_default();
    let mut known = std::collections::BTreeSet::new();
    let mut records = Vec::new();
    for entry in inventory.catalogs {
        let id = entry.id;
        if !identifier(&id) || !known.insert(id.clone()) {
            return Err(invalid("Invalid or duplicate catalog inventory ID"));
        }
        let (file, hash, expected, format, limit) = if entry.file.is_some() {
            (
                entry.file,
                entry.sha256,
                format!("local/{id}.json"),
                Format::Source,
                super::SOURCE_LIMIT,
            )
        } else {
            (
                entry.seed_file,
                entry.seed_sha256,
                format!("seeds/{id}.srs"),
                Format::Binary,
                super::BINARY_LIMIT,
            )
        };
        if file.as_deref() != Some(&expected) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid catalog asset path: {id}"),
            ));
        }
        let bytes = policy::read_regular(&assets.join(expected), limit)?;
        let digest = sha256(&bytes);
        if hash.as_deref() != Some(&digest) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Catalog asset checksum mismatch: {id}"),
            ));
        }
        let existing = cached
            .remove(&id)
            .and_then(|value| serde_json::from_value::<AssetStats>(value).ok())
            .filter(|row| row.source_sha256 == digest && row.statistics.valid());
        let stats = match existing {
            Some(record) => record,
            None => {
                let rules = super::decode(&bytes, format)?;
                let statistics = serde_json::from_value(super::source_statistics(rules)?)?;
                AssetStats {
                    source_sha256: digest,
                    statistics,
                }
            }
        };
        records.push((id, stats));
    }
    let patterns: usize = records.iter().map(|(_, row)| row.statistics.patterns).sum();
    let count = records.len();
    let report = Report {
        version: 1,
        catalogs: OrderedStatistics(records),
    };
    let mut file = tempfile::NamedTempFile::new_in(assets)?;
    serde_json::to_writer_pretty(file.as_file_mut(), &report)?;
    file.write_all(b"\n")?;
    file.as_file().sync_all()?;
    let permissions = fs::metadata(&target)
        .map(|metadata| metadata.permissions())
        .unwrap_or_else(|_| Permissions::from_mode(0o644));
    file.as_file().set_permissions(permissions)?;
    file.persist(target)?;
    writeln!(
        output,
        "{{\"catalogs\":{count},\"downloaded\":0,\"patterns\":{patterns}}}"
    )
}

pub fn print(assets: &Path, id: Option<&OsStr>, mut output: impl Write) -> io::Result<()> {
    let result = load(assets, id.and_then(OsStr::to_str))?;
    serde_json::to_writer(&mut output, &result)?;
    output.write_all(b"\n")
}

pub(super) fn editor_count(assets: &Path) -> io::Result<usize> {
    load(assets, None)?["editor_catalogs"]
        .as_u64()
        .and_then(|count| usize::try_from(count).ok())
        .ok_or_else(|| invalid("Missing editor catalog count"))
}

pub(crate) fn seed(assets: &Path, item: &Value) -> io::Result<Option<Vec<u8>>> {
    Seeds::new(assets).get(item)
}

pub(crate) struct Seeds<'a> {
    assets: &'a Path,
    inventory: Option<Inventory>,
}

impl<'a> Seeds<'a> {
    pub(crate) fn new(assets: &'a Path) -> Self {
        Self {
            assets,
            inventory: None,
        }
    }

    pub(crate) fn get(&mut self, item: &Value) -> io::Result<Option<Vec<u8>>> {
        let catalog = match &self.inventory {
            Some(catalog) => catalog,
            None => {
                let raw = match policy::read_regular(&self.assets.join("index.json"), INDEX_LIMIT) {
                    Ok(raw) => raw,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(error) => return Err(error),
                };
                self.inventory.insert(
                    serde_json::from_slice(&raw).map_err(|_| invalid("Invalid catalog inventory"))?,
                )
            }
        };
        let id = item["id"]
            .as_str()
            .filter(|id| identifier(id))
            .ok_or_else(|| invalid("Invalid catalog inventory ID"))?;
        let Some(seed) = catalog.catalogs.iter().find(|seed| {
            seed.id == id && seed.url.as_deref() == item["url"].as_str() && seed.url.is_some()
        }) else {
            return Ok(None);
        };
        let path = format!("seeds/{id}.srs");
        if catalog.version != 1 || seed.seed_file.as_deref() != Some(path.as_str()) {
            return Err(invalid("Invalid catalog seed path"));
        }
        let bytes = policy::read_regular(&self.assets.join(path), super::BINARY_LIMIT)?;
        if seed.seed_sha256.as_deref() != Some(&sha256(&bytes)) {
            return Err(invalid("Catalog seed checksum mismatch"));
        }
        Ok(Some(bytes))
    }
}

fn load(assets: &Path, requested: Option<&str>) -> io::Result<Value> {
    let inventory = policy::read_regular(&assets.join("index.json"), INDEX_LIMIT)?;
    let inventory_sha = sha256(&inventory);
    let inventory: Inventory =
        serde_json::from_slice(&inventory).map_err(|_| invalid("Invalid catalog inventory"))?;
    if inventory.version != 1 || inventory.catalogs.is_empty() {
        return Err(invalid("Invalid catalog inventory version"));
    }
    let mut seeds = BTreeMap::new();
    for seed in inventory.catalogs {
        if !identifier(&seed.id) || seeds.contains_key(&seed.id) {
            return Err(invalid("Invalid or duplicate catalog inventory ID"));
        }
        if let Some(path) = &seed.seed_file {
            let expected = format!("seeds/{}.srs", seed.id);
            if *path != expected
                || seed.url.as_deref().unwrap_or_default().is_empty()
                || seed
                    .format
                    .as_deref()
                    .is_some_and(|format| format != "binary")
                || seed
                    .seed_sha256
                    .as_deref()
                    .is_none_or(|hash| !valid_hash(hash))
            {
                return Err(invalid("Invalid catalog seed path or checksum"));
            }
        }
        seeds.insert(seed.id.clone(), seed);
    }

    let editor = assets.join("editor");
    let index = policy::read_regular(&editor.join("index.json"), INDEX_LIMIT)?;
    let index: EditorIndex =
        serde_json::from_slice(&index).map_err(|_| invalid("Invalid editor catalog index"))?;
    let archive = policy::read_regular(&editor.join("sources.jsonl"), ARCHIVE_LIMIT)?;
    if index.version != 1
        || index.index_sha256 != inventory_sha
        || index.bytes != archive.len()
        || index.sha256 != sha256(&archive)
    {
        return Err(invalid("Editor catalog index checksum mismatch"));
    }
    let mut ranges = index.catalogs.iter().collect::<Vec<_>>();
    ranges.sort_by_key(|(_, member)| member.offset);
    let mut cursor = 0;
    let mut found = None;
    for (id, member) in ranges {
        let end = member
            .offset
            .checked_add(member.bytes)
            .ok_or_else(|| invalid("Invalid catalog archive range"))?;
        let raw = archive
            .get(member.offset..end)
            .ok_or_else(|| invalid("Invalid catalog archive range"))?;
        let seed = seeds
            .get(id)
            .ok_or_else(|| invalid("Editor member has no catalog seed"))?;
        if member.offset != cursor
            || member.bytes == 0
            || member.sha256 != sha256(raw)
            || seed.seed_sha256.as_deref() != Some(member.seed_sha256.as_str())
        {
            return Err(invalid("Catalog archive member checksum mismatch"));
        }
        let seed_path = seed
            .seed_file
            .as_deref()
            .ok_or_else(|| invalid("Editor member has no seed file"))?;
        let binary = policy::read_regular(&assets.join(seed_path), super::BINARY_LIMIT)?;
        if sha256(&binary) != member.seed_sha256 {
            return Err(invalid("Catalog seed checksum mismatch"));
        }
        let source = super::decode_source(raw)?;
        if requested == Some(id.as_str()) {
            found = Some(
                json!({"id":id,"source":source,"source_sha256":member.sha256,
                "seed_sha256":member.seed_sha256}),
            );
        }
        cursor = end;
    }
    if cursor != archive.len() {
        return Err(invalid("Unindexed bytes in editor catalog archive"));
    }
    if requested.is_some() {
        return found.ok_or_else(|| invalid("Unknown editor catalog"));
    }
    Ok(
        json!({"editor_catalogs":index.catalogs.len(),"inventory_catalogs":seeds.len(),
        "index_sha256":inventory_sha,"archive_sha256":index.sha256}),
    )
}

pub(super) fn identifier(id: &str) -> bool {
    (1..=120).contains(&id.len())
        && id.as_bytes()[0].is_ascii_alphabetic()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
