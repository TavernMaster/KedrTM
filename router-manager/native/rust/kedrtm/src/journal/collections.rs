use super::{bolt, model::Connection};
use crate::{
    catalog, policy,
    routing::{Attribution, Flow},
};
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const RULE_BYTES: u64 = 8 << 20;

#[derive(Default)]
pub(super) struct Collections {
    pub labels: BTreeMap<String, String>,
    sources: BTreeMap<String, Source>,
    cache: PathBuf,
    cache_id: String,
    entries: BTreeMap<String, Entry>,
    attempted: BTreeSet<String>,
}

struct Source {
    location: Location,
    format: catalog::Format,
}

enum Location {
    Local(PathBuf),
    Cached,
}

struct Entry {
    digest: [u8; 32],
    format: catalog::Format,
    rules: Attribution,
}

impl Collections {
    pub fn configure(&mut self, root: &Path, config: &Value) {
        let cache = &config["experimental"]["cache_file"];
        let default = "/tmp/sing-box/cache.db";
        self.cache = rooted(
            root,
            cache["path"]
                .as_str()
                .filter(|path| !path.is_empty())
                .unwrap_or(default),
        );
        self.cache_id = cache["cache_id"].as_str().unwrap_or_default().to_owned();
        for rule in config["route"]["rule_set"].as_array().into_iter().flatten() {
            let Some(tag) = rule["tag"].as_str().filter(|tag| !tag.is_empty()) else {
                continue;
            };
            let location = if rule["type"] == "local" {
                let Some(path) = rule["path"].as_str().filter(|path| !path.is_empty()) else {
                    continue;
                };
                Location::Local(rooted(root, path))
            } else {
                Location::Cached
            };
            let format = match rule["format"].as_str().unwrap_or_default() {
                "source" => catalog::Format::Source,
                "binary" => catalog::Format::Binary,
                "" => catalog::Format::Auto,
                _ => continue,
            };
            self.sources
                .insert(tag.to_owned(), Source { location, format });
        }
    }

    pub fn reuse(&mut self, previous: Self) {
        self.entries = previous.entries;
        self.entries.retain(|tag, _| self.sources.contains_key(tag));
    }

    pub fn prepare(&mut self, rows: &[Connection]) {
        let wanted: BTreeSet<_> = rows
            .iter()
            .flat_map(|row| {
                let mut tags = tags(&row.rule);
                if tags.len() < 2 {
                    tags.clear();
                }
                tags
            })
            .filter(|tag| self.sources.contains_key(*tag) && !self.attempted.contains(*tag))
            .collect();
        if wanted.is_empty() {
            return;
        }
        let needs_cache = wanted
            .iter()
            .any(|tag| matches!(self.sources[*tag].location, Location::Cached));
        let snapshot = needs_cache
            .then(|| bolt::snapshot(&self.cache).ok())
            .flatten();
        let cache = snapshot
            .as_deref()
            .and_then(|data| bolt::Cache::read(data, &self.cache_id));
        for tag in wanted {
            let source = &self.sources[tag];
            self.attempted.insert(tag.to_owned());
            let local;
            let raw = match &source.location {
                Location::Local(path) => {
                    local = File::open(path).ok().and_then(|file| {
                        if !file.metadata().ok()?.is_file() {
                            return None;
                        }
                        policy::read_bounded(file, RULE_BYTES).ok()
                    });
                    local.as_deref()
                }
                Location::Cached => cache.as_ref().and_then(|cache| cache.content(tag)),
            };
            let raw = raw.filter(|raw| raw.len() as u64 <= RULE_BYTES);
            let format = source.format;
            let entry = match raw {
                Some(raw) => {
                    let digest = Sha256::digest(raw).into();
                    if self
                        .entries
                        .get(tag)
                        .is_some_and(|entry| entry.digest == digest && entry.format == format)
                    {
                        continue;
                    }
                    definition(raw, format).and_then(|source| {
                        Attribution::compile(&source).ok().map(|rules| Entry {
                            digest,
                            format,
                            rules,
                        })
                    })
                }
                None => None,
            };
            if let Some(entry) = entry {
                self.entries.insert(tag.to_owned(), entry);
            } else {
                self.entries.remove(tag);
            }
        }
    }

    pub fn annotate(&self, row: &mut Connection) {
        let tags = tags(&row.rule);
        if tags.is_empty() {
            row.collection_status = if row.rule.is_empty() {
                "unknown"
            } else {
                "none"
            }
            .into();
            return;
        }
        if let [tag] = tags.as_slice() {
            row.collection_status = "api".into();
            row.collection_tags = vec![(*tag).to_owned()];
            row.collection = self.label(tag).into();
            row.collection_names = vec![row.collection.clone()];
            return;
        }
        let flow = Flow {
            network: row.tuple.network.clone(),
            domain: row.host.trim_end_matches('.').to_lowercase(),
            destination: row.tuple.destination_ip.parse().ok(),
            source: row.tuple.source_ip.parse().ok(),
            destination_port: Some(row.tuple.destination_port),
            source_port: Some(row.tuple.source_port),
            resolved_destinations: Vec::new(),
            vpn_proxy: None,
            query_type: None,
            protocol: String::new(),
        };
        let mut matches = Vec::new();
        let mut candidates = Vec::new();
        for &tag in &tags {
            match self
                .entries
                .get(tag)
                .and_then(|entry| entry.rules.matches(&flow))
            {
                Some(true) => matches.push(tag),
                Some(false) => (),
                None => candidates.push(tag),
            }
        }
        row.collection_status = if matches.is_empty() {
            "unknown"
        } else {
            "matched"
        }
        .into();
        if matches.is_empty() && candidates.is_empty() {
            candidates = tags;
        }
        // The tag and label are both carried into the exact-membership filter.
        row.collection_tags = matches.iter().map(|tag| (*tag).to_owned()).collect();
        let mut seen = BTreeSet::new();
        row.collection_names = matches
            .into_iter()
            .map(|tag| self.label(tag))
            .filter(|name| seen.insert(*name))
            .map(str::to_owned)
            .collect();
        row.collection = row.collection_names.join(", ");
        row.collection_candidates = candidates
            .into_iter()
            .map(|tag| self.label(tag).into())
            .collect();
    }

    fn label<'a>(&'a self, tag: &'a str) -> &'a str {
        self.labels.get(tag).map_or(tag, String::as_str)
    }
}

fn definition(raw: &[u8], format: catalog::Format) -> Option<Value> {
    match format {
        catalog::Format::Source => serde_json::from_slice(raw).ok(),
        catalog::Format::Auto if !raw.starts_with(b"SRS") => serde_json::from_slice(raw).ok(),
        _ => catalog::decode(raw, format).ok(),
    }
}

fn rooted(root: &Path, path: &str) -> PathBuf {
    if path.starts_with('/') {
        root.join(path.trim_start_matches('/'))
    } else {
        PathBuf::from(path)
    }
}

fn tags(rule: &str) -> Vec<&str> {
    static TAGS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\brule_set=(?:\[([^\]]*)\]|([^\s]+))").unwrap());
    let Some(found) = TAGS.captures(rule) else {
        return Vec::new();
    };
    let value = found.get(1).or_else(|| found.get(2)).unwrap().as_str();
    let mut seen = BTreeSet::new();
    value
        .split_whitespace()
        .filter(|tag| seen.insert(*tag))
        .collect()
}
