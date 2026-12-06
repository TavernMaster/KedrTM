use super::{Settings, modules, transports};
use crate::catalog::{self, Format, SlotSnapshot, storage};
use crate::{
    capture, policy, routing,
    transport::{profiles::invalid, xray_config},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, DirBuilder};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const LIMIT: u64 = 8 << 20;

pub(super) struct Generation {
    pub id: String,
    pub directory: PathBuf,
    pub slots: SlotSnapshot,
    pub record: Value,
}

pub(super) fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(super) fn api_config(directory: &Path, manifest: &Value) -> io::Result<Value> {
    let bytes = policy::read_regular(&directory.join("launch.json"), 1 << 20)?;
    if manifest["sha256"]["launch.json"] != hash(&bytes) {
        return Err(invalid("Invalid active core API configuration"));
    }
    serde_json::from_slice(&bytes).map_err(Into::into)
}

fn read_manifest(settings: &Settings, id: &str) -> io::Result<(PathBuf, Value)> {
    let directory = settings.generation_path(id)?;
    storage::dir(&directory)?;
    let record: Value = storage::read(&directory.join("manifest.json"))?;
    if record["version"] != 3 || record["generation"] != id {
        return Err(invalid("Invalid KedrTM Rust generation"));
    }
    Ok((directory, record))
}

pub(super) fn read_api_config(settings: &Settings, id: &str) -> io::Result<Value> {
    let (directory, record) = read_manifest(settings, id)?;
    api_config(&directory, &record)
}

fn addr(network: &Value, host: &str, default: Ipv4Addr, port: &str, fallback: u16) -> SocketAddrV4 {
    let host = network[host]
        .as_str()
        .and_then(|host| host.parse().ok())
        .unwrap_or(default);
    let port = network[port]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .unwrap_or(fallback);
    SocketAddrV4::new(host, port)
}

pub(super) fn dns_listener(network: &Value) -> SocketAddrV4 {
    addr(
        network,
        "dns_address",
        Ipv4Addr::new(127, 0, 0, 43),
        "dns_port",
        53,
    )
}

pub(super) fn prepare(
    settings: &Settings,
    candidate: &Path,
    previous: Option<&str>,
) -> io::Result<Value> {
    let (raw, mut document) = policy::load_file(candidate)?;
    let disabled = modules::disabled_methods(settings, &document)?;
    policy::mask_module_methods(&mut document, &disabled);
    for method in document["methods"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["enabled"] != false)
    {
        if let Some(module) = modules::for_method(method) {
            modules::require(settings, module)?;
        }
    }
    let revision = hash(&raw);
    let id = storage::uuid()?;
    let directory = settings.generation_path(&id)?;
    let previous = previous
        .map(|id| settings.generation_path(id))
        .transpose()?;
    storage::mkdirs(directory.parent().unwrap())?;
    DirBuilder::new().mode(0o700).create(&directory)?;
    create_generation(
        settings,
        &id,
        &directory,
        &revision,
        &raw,
        document,
        previous.as_deref(),
        &disabled,
    )
}

fn create_generation(
    settings: &Settings,
    id: &str,
    directory: &Path,
    revision: &str,
    raw: &[u8],
    mut document: Value,
    previous: Option<&Path>,
    disabled: &std::collections::BTreeSet<String>,
) -> io::Result<Value> {
    let local_policy = directory.join("policy.json");
    // Readers require the manifest, which is published after these files.
    let mut metadata = storage::StagedFiles::default();
    metadata.write(&local_policy, raw)?;
    let mut compiled = HashMap::new();
    let mut seeds = catalog::Seeds::new(&settings.assets);
    let selected = routing::selected_catalogs(&document);
    let catalogs = document["catalogs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| selected.contains(item["id"].as_str().unwrap()))
        .map(|item| {
            let id = item["id"].as_str().unwrap();
            let bytes = source(settings, item, &mut seeds)?;
            let decoded = catalog::decode(&bytes, Format::Auto)?;
            let ruleset = routing::RuleSet::compile(&decoded).map_err(invalid)?;
            compiled.insert(id, Arc::new(ruleset));
            let binary = if bytes.starts_with(b"SRS") {
                bytes
            } else {
                catalog::encode_rules(&decoded)?
            };
            Ok((id, Format::Binary, binary))
        });
    let slots = catalog::initialize_generation(directory, revision, catalogs, previous)?;
    let routing = routing::Plan::compile_resolved(&document, &BTreeMap::new(), |id| {
        Ok(compiled.get(id).cloned())
    })
    .map_err(invalid)?;
    let probed_catalogs = routing
        .probe_groups()
        .map(|group| group.catalog.to_owned())
        .collect::<std::collections::BTreeSet<_>>();

    let methods = document["methods"].as_array().unwrap();
    let bundled = |method: &Value| {
        method["enabled"] != false
            && !transports::standalone_xray(method)
            && !matches!(
                method["kind"].as_str(),
                Some("warp" | "amnezia" | "zapret" | "telegram_ws")
            )
    };
    let proxied = methods.iter().any(bundled);
    let bundle = directory.join("proxies");
    let mut listeners = BTreeMap::new();
    if proxied {
        let manifest = xray_config::build_selected(
            &document,
            &settings.vault,
            &settings.xray,
            &settings.compatibility,
            &bundle,
            bundled,
        )?;
        listeners = serde_json::from_value(manifest["listeners"].clone())?;
    }
    for method in methods.iter().filter(|method| {
        method["enabled"] != false
            && (transports::standalone_xray(method) || method["kind"] == "telegram_ws")
    }) {
        listeners.insert(
            method["id"].as_str().unwrap().to_owned(),
            method["socks_port"].as_u64().unwrap() as u16,
        );
    }
    let registry = directory.join("listeners.json");
    let registry_bytes = serde_json::to_vec(&json!({"listeners":listeners}))?;
    metadata.write(&registry, &registry_bytes)?;
    let network = &document["network"];
    let dns = dns_listener(network);
    // Older policies address the sing-box API on the LAN. The Rust control API is local.
    let api = addr(network, "", Ipv4Addr::LOCALHOST, "api_port", 9093);
    let socks = addr(network, "", Ipv4Addr::LOCALHOST, "probe_port", 1084);
    let transparent = settings
        .transparent
        .then(|| addr(network, "", Ipv4Addr::LOCALHOST, "tproxy_port", 1604));
    let firewall = if let Some(transparent) = transparent {
        document["network"]["tproxy_port"] = json!(transparent.port());
        capture::firewall(&document).map_err(invalid)?
    } else {
        String::new()
    };
    metadata.write(&directory.join("capture.nft"), firewall.as_bytes())?;
    let token = storage::uuid()?;
    let mut launch = json!({
        "generation":id,
        "transparent":transparent,"control":api,"control_token":token,
        "socks":socks,"dns":dns,"lan_dns":settings.lan_dns,"dns_check_name":settings.dns_check_name,
        "journal":true,
        "fakeip_cache":settings.fakeip_cache,"listeners":registry,
    });
    if modules::modular(settings) {
        launch["journal_on_demand"] = json!(true);
    }
    if !disabled.is_empty() {
        launch["module_disabled_methods"] = json!(disabled);
    }
    let launch_bytes = serde_json::to_vec(&launch)?;
    metadata.write(&directory.join("launch.json"), &launch_bytes)?;
    let mut digests = BTreeMap::from([
        ("policy.json".to_owned(), revision.to_owned()),
        ("launch.json".to_owned(), hash(&launch_bytes)),
        ("capture.nft".to_owned(), hash(firewall.as_bytes())),
        ("listeners.json".to_owned(), hash(&registry_bytes)),
    ]);
    if proxied {
        for item in fs::read_dir(&bundle)? {
            let item = item?;
            let file = policy::read_regular(&item.path(), LIMIT)?;
            digests.insert(
                format!("proxies/{}", item.file_name().to_string_lossy()),
                hash(&file),
            );
        }
    }
    let manifest = json!({
        "version":3,"generation":id,"policy_revision":revision,"sha256":digests,"api":api,
        "catalogs":slots.hashes,"rule_slots":{"formats":slots.formats},"proxies":proxied,
        "probed_catalogs":probed_catalogs,
    });
    metadata.flush()?;
    storage::create_json(&directory.join("manifest.json"), &manifest)?;
    storage::sync_dir(directory.parent().unwrap())?;
    let prepared = Generation::read(settings, id)?;
    crate::runtime::validate_config(prepared.runtime_config()?)?;
    Ok(prepared.summary())
}

pub(super) fn source(
    settings: &Settings,
    item: &Value,
    seeds: &mut catalog::Seeds<'_>,
) -> io::Result<Vec<u8>> {
    if let Some(path) = item["path"].as_str() {
        return policy::read_regular(&Path::new(path).canonicalize()?, LIMIT);
    }
    if let Some(bytes) = catalog::remote_binary(&settings.policy.with_file_name("catalogs"), item)?
    {
        return Ok(bytes);
    }
    seeds
        .get(item)?
        .ok_or_else(|| invalid("A remote catalog requires a working snapshot"))
}

impl Generation {
    fn adapter_config(&self, name: &str) -> io::Result<Value> {
        let mut config: Value = storage::read(&self.directory.join(name))?;
        // SSH sidecars store the private key beside their settings, under the generation path.
        if let Some(key) = config.pointer_mut("/proxies/0/private-key")
            && let Some(path) = key.as_str().map(Path::new)
            && let Ok(relative) = path.strip_prefix(&self.directory)
            && let Some(relative) = relative.to_str()
            && self.record["sha256"].get(relative).is_some()
        {
            *key = json!(relative);
        }
        Ok(config)
    }

    pub fn hot_compatible(&self, previous: &Self, dns_policy_apply: bool) -> io::Result<bool> {
        let left = self.record["sha256"].as_object().unwrap();
        let right = previous.record["sha256"].as_object().unwrap();
        let is_proxy = |name: &&String| name.starts_with("proxies/");
        if left
            .keys()
            .filter(is_proxy)
            .ne(right.keys().filter(is_proxy))
            || left.get("capture.nft") != right.get("capture.nft")
            || left.get("listeners.json") != right.get("listeners.json")
        {
            return Ok(false);
        }
        for name in left.keys().filter(is_proxy) {
            if left[name] != right[name]
                && !(name.starts_with("proxies/compat-")
                    && name.ends_with(".json")
                    && self.adapter_config(name)? == previous.adapter_config(name)?)
            {
                return Ok(false);
            }
        }
        let (_, next) = policy::load_file(&self.slots.policy)?;
        let (_, before) = policy::load_file(&previous.slots.policy)?;
        let next_launch = api_config(&self.directory, &self.record)?;
        let before_launch = api_config(&previous.directory, &previous.record)?;
        Ok(
            policy::network::same_except_dns(&next["network"], &before["network"])
                && (dns_policy_apply || next["network"]["dns"] == before["network"]["dns"])
                && next["methods"] == before["methods"]
                && [
                    "control",
                    "transparent",
                    "socks",
                    "dns",
                    "lan_dns",
                    "dns_check_name",
                    "journal",
                    "journal_on_demand",
                    "fakeip_cache",
                    "module_disabled_methods",
                ]
                .iter()
                .all(|key| next_launch[*key] == before_launch[*key]),
        )
    }

    pub fn runtime_config(&self) -> io::Result<Value> {
        let mut config = api_config(&self.directory, &self.record)?;
        config["policy"] = json!(self.slots.policy);
        config["slots"] = json!(self.slots.sources);
        config["hashes"] = json!(self.slots.hashes);
        Ok(config)
    }

    pub fn read(settings: &Settings, id: &str) -> io::Result<Self> {
        let (directory, record) = read_manifest(settings, id)?;
        let digests = record["sha256"]
            .as_object()
            .ok_or_else(|| invalid("Missing prepared generation checksums"))?;
        for key in ["policy.json", "launch.json", "capture.nft"] {
            if !digests.contains_key(key) {
                return Err(invalid("Missing prepared generation file"));
            }
        }
        for (name, expected) in digests {
            let valid = matches!(
                name.as_str(),
                "policy.json" | "launch.json" | "capture.nft" | "listeners.json"
            ) || name.strip_prefix("proxies/").is_some_and(|part| {
                !part.is_empty() && !part.starts_with('.') && !part.contains(['/', '\\'])
            });
            if !valid
                || expected.as_str().is_none_or(|hash| !storage::hash(hash))
                || hash(&policy::read_regular(&directory.join(name), LIMIT)?) != *expected
            {
                return Err(invalid("Prepared generation checksum mismatch"));
            }
        }
        let slots = catalog::read_generation_slots(&directory, &record)?;
        Ok(Self {
            id: id.to_owned(),
            directory,
            slots,
            record,
        })
    }

    pub fn summary(&self) -> Value {
        json!({
            "generation":self.id,"directory":self.directory,"revision":self.slots.revision,
            "catalogs":self.slots.hashes,"api":self.record["api"],
            "slots":self.slots.sources,"policy":self.slots.policy,
        })
    }
}
