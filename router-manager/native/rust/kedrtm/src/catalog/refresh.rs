use super::{
    SOURCE_LIMIT, artifacts, bootstrap, decode_binary, decode_source, frame, origins, overlay, srs,
    storage,
};
use crate::{routing, transport::profiles::invalid};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder};
use std::io::{self, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const INVALID: &str = "Invalid catalog refresh request";
pub(super) const DEFAULT_INTERVAL: f64 = 86400.0;

pub(crate) struct Loaded {
    pub base: Value,
    pub overlay: Value,
    pub upstream: Value,
    pub effective: Value,
    pub binary: Vec<u8>,
    source: Vec<u8>,
}

impl Loaded {
    pub(super) fn empty(upstream: Value) -> Self {
        Self {
            base: Value::Null,
            overlay: json!({"version":2,"operations":[]}),
            upstream,
            effective: Value::Null,
            binary: Vec::new(),
            source: Vec::new(),
        }
    }

    pub(super) fn from_bundle(mut bundle: artifacts::Bundle) -> io::Result<Self> {
        let doc = &mut bundle.document;
        let base = doc["base_ruleset"].take();
        let overlay = doc["overlay"].take();
        let upstream = doc["upstream"].take();
        let effective = overlay::apply(base.clone(), &overlay)?;
        Ok(Self {
            base,
            overlay,
            upstream,
            effective,
            binary: bundle.binary,
            source: bundle.source,
        })
    }

    pub fn identity(&self, item: &Value) -> io::Result<String> {
        let mut hash = Sha256::new();
        hash.update(storage::encoded(item, frame::LIMIT)?);
        hash.update([0]);
        hash.update(&self.binary);
        hash.update([0]);
        hash.update(&self.source);
        Ok(hex::encode(hash.finalize()))
    }
}

pub(super) struct Refresh<'a> {
    pub item: &'a Value,
    pub policy: &'a Value,
    pub id: &'a str,
    pub root: &'a Path,
    pub catalog_root: &'a Path,
    pub revision: &'a str,
    pub bootstrap: &'a str,
    pub now: f64,
}

fn is_source(entry: &Value) -> bool {
    entry["format"] == "source"
}

fn decode(entry: &Value, raw: &[u8]) -> io::Result<Value> {
    if is_source(entry) {
        decode_source(raw)
    } else {
        decode_binary(raw)
    }
}

fn descriptor(entry: &Value, item: &Value) -> Value {
    let mut entry = entry.clone();
    for key in ["download_method", "update_interval"] {
        if let Some(value) = item.get(key) {
            entry[key] = value.clone();
        }
    }
    entry
}

fn interval(value: &Value) -> io::Result<f64> {
    value
        .get("update_interval")
        .map_or(Ok(DEFAULT_INTERVAL), |value| {
            origins::interval_seconds(value.as_str().unwrap_or(""))
        })
}

fn failure(stage: &str) -> Value {
    json!({"phase":"failed","failure":stage})
}

impl Refresh<'_> {
    pub fn load(&self) -> io::Result<Loaded> {
        let item = self.item;
        if let Some(path) = item["path"].as_str().map(Path::new) {
            if let Some(bundle) = artifacts::bundle(
                self.catalog_root,
                self.id,
                path,
                artifacts::ReadMode::Bundle,
            )? {
                return Loaded::from_bundle(bundle);
            }
            let binary = storage::bytes(path)?;
            if !is_source(item)
                && let Some(bundle) = artifacts::remote(self.catalog_root, self.id, item)?
                && bundle.binary == binary
            {
                return Loaded::from_bundle(bundle);
            }
            let mut value = Loaded::empty(Value::Null);
            value.base = decode(item, &binary)?;
            value.effective = value.base.clone();
            value.binary = binary;
            Ok(value)
        } else if let Some(bundle) = artifacts::remote(self.catalog_root, self.id, item)? {
            Loaded::from_bundle(bundle)
        } else {
            Ok(Loaded::empty(item.clone()))
        }
    }

    pub fn reusable(&self, proposal: &str) -> bool {
        let attempt = || -> io::Result<bool> {
            let (_, receipt, _) =
                artifacts::proposal(self.root, proposal, artifacts::ReadMode::Receipt)?;
            if receipt["phase"] != "prepared" || receipt["id"] != self.id {
                return Ok(false);
            }
            Ok(receipt["source_identity"] == self.load()?.identity(self.item)?)
        };
        attempt().unwrap_or(false)
    }

    async fn origin(&self, entry: &Value) -> Result<(Value, Vec<u8>), &'static str> {
        let raw = bootstrap::fetch(entry, self.policy, self.bootstrap)
            .await
            .map_err(|_| "download")?;
        let source = if raw.starts_with(b"SRS") {
            decode_binary(&raw)
        } else {
            decode_source(&raw).or_else(|_| {
                let text = std::str::from_utf8(&raw).map_err(|_| invalid("Invalid rule text"))?;
                let entries = text
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.starts_with(['#', ';']))
                    .collect::<Vec<_>>()
                    .join("\n");
                super::new_local_source("mixed", &entries)
            })
        }
        .map_err(|_| "decode")?;
        if super::geoip::country(self.id).is_some()
            && (!raw.starts_with(b"SRS") || !super::geoip::valid_source(&source))
        {
            return Err("decode");
        }
        Ok((source, raw))
    }

    async fn combine(&self, source: &Value) -> Result<(Value, Value, f64), &'static str> {
        origins::assemble(source.clone()).map_err(|_| "source")?;
        let mut result = source.clone();
        let mut seconds = f64::INFINITY;
        for origin in result["origins"].as_array_mut().unwrap() {
            if origin["upstream"].is_null() {
                continue;
            }
            let entry = descriptor(&origin["upstream"], self.item);
            seconds = seconds.min(interval(&entry).map_err(|_| "source")?);
            let (base, _) = self.origin(&entry).await?;
            origins::compose_request(json!({"parts":[{"id":origin["id"],"ruleset":base}]}))
                .map_err(|_| "decode")?;
            overlay::apply(base.clone(), &origin["overlay"]).map_err(|_| "overlay")?;
            origin["base_ruleset"] = base;
        }
        let assembled = origins::assemble(result.clone()).map_err(|_| "source")?;
        if !seconds.is_finite() {
            seconds = DEFAULT_INTERVAL;
        }
        Ok((result, assembled["ruleset"].clone(), seconds))
    }

    pub async fn prepare(&self) -> io::Result<Value> {
        let loaded = match self.load() {
            Ok(loaded) => loaded,
            Err(_) => return Ok(failure("source")),
        };
        if loaded.upstream.is_null() {
            return Ok(json!({"phase":"local"}));
        }
        if storage::space([(self.root, 65536)]).is_err() {
            return Ok(failure("storage"));
        }
        let union = loaded.upstream["kind"] == "origin_union";
        let (upstream, base, raw, seconds) = if union {
            match self.combine(&loaded.upstream).await {
                Ok((upstream, base, seconds)) => (upstream, base, Vec::new(), seconds),
                Err(stage) => return Ok(failure(stage)),
            }
        } else {
            let upstream = descriptor(&loaded.upstream, self.item);
            let Ok(seconds) = interval(&upstream) else {
                return Ok(failure("source"));
            };
            match self.origin(&upstream).await {
                Ok((base, raw)) => (upstream, base, raw, seconds),
                Err(stage) => return Ok(failure(stage)),
            }
        };
        let effective = match overlay::apply(base.clone(), &loaded.overlay) {
            Ok(effective) => effective,
            Err(_) => return Ok(failure("overlay")),
        };
        if routing::validate_source(&effective).is_err() {
            return Ok(failure("compile"));
        }
        let binary = if !union
            && raw.starts_with(b"SRS")
            && loaded.overlay["operations"]
                .as_array()
                .is_some_and(Vec::is_empty)
        {
            raw
        } else {
            match srs::encode(&effective) {
                Ok(binary) => binary,
                Err(_) => return Ok(failure("compile")),
            }
        };
        if base == loaded.base && (!union || upstream == loaded.upstream) {
            return Ok(json!({"phase":"unchanged","interval":seconds}));
        }
        let identity = loaded.identity(self.item)?;
        let changed = effective != loaded.effective;
        let proposal = storage::uuid()?;
        let base_dir = self.root.join("proposals");
        storage::mkdirs(&base_dir)?;
        let destination = base_dir.join(&proposal);
        let size = storage::encoded(
            &json!({"base_ruleset":base,"overlay":loaded.overlay,"upstream":upstream}),
            SOURCE_LIMIT as usize,
        )?
        .len()
            + binary.len()
            + 65536;
        if storage::space([(self.root, size as u64), (self.catalog_root, size as u64)]).is_err() {
            return Ok(failure("storage"));
        }
        DirBuilder::new().mode(0o700).create(&destination)?;
        let receipt = json!({"version":1,"phase":"prepared","id":self.id,"base_revision":self.revision,"source_identity":identity,
                             "interval":seconds,"downloaded_at":self.now,"effective_changed":changed});
        let stored = artifacts::store(
            &json!({"id":self.id,"base_ruleset":base,"overlay":loaded.overlay,"upstream":upstream,
                                             "root":destination.join("catalogs"),"proposal":receipt}),
            &binary,
        );
        if let Err(error) = stored {
            let _ = fs::remove_dir(&destination);
            return Err(error);
        }
        storage::sync_dir(&base_dir)?;
        storage::sync_dir(self.root)?;
        Ok(
            json!({"phase":"prepared","proposal":proposal,"interval":seconds,"effective_changed":changed}),
        )
    }
}

pub fn refresh(mut input: impl Read, output: impl Write) -> io::Result<()> {
    let result = (|| {
        let request = frame::read(&mut input, frame::LIMIT).map_err(|_| invalid(INVALID))?;
        let root = |field| {
            request[field]
                .as_str()
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        let root_dir = root("root").ok_or_else(|| invalid(INVALID))?;
        let catalog_root = root("rule_root")
            .or_else(|| root("catalog_root"))
            .ok_or_else(|| invalid(INVALID))?;
        let item = &request["item"];
        let id = item["id"]
            .as_str()
            .filter(|id| storage::catalog_id(id))
            .ok_or_else(|| invalid(INVALID))?;
        let revision = request["revision"].as_str().unwrap_or_default();
        let now = request["now"].as_f64().unwrap_or(f64::NAN);
        let worker = Refresh {
            item,
            policy: &request["policy"],
            root: &root_dir,
            catalog_root: &catalog_root,
            revision,
            now,
            id,
            bootstrap: request["bootstrap"].as_str().unwrap_or_default(),
        };
        if let Some(proposal) = request["proposal"]
            .as_str()
            .filter(|proposal| !proposal.is_empty())
        {
            return Ok(json!({"valid":worker.reusable(proposal)}));
        }
        if !now.is_finite() || !storage::hash(revision) {
            return Err(invalid(INVALID));
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(115), worker.prepare())
                .await
                .unwrap_or_else(|_| Ok(failure("download")))
        })
    })();
    frame::reply(output, result)
}
