use super::{Settings, modules, transports};
use crate::catalog::{self, Format, SlotSnapshot, storage};
use crate::{capture, policy, profiles::invalid, routing, xray_config};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, DirBuilder};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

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

pub(super) fn prepare(settings: &Settings, candidate: &Path) -> io::Result<Value> {
    let (raw, document) = policy::load_file(candidate)?;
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
    storage::mkdirs(directory.parent().unwrap())?;
    DirBuilder::new().mode(0o700).create(&directory)?;
    create_generation(settings, &id, &directory, &revision, &raw, document)
}

fn create_generation(
    settings: &Settings,
    id: &str,
    directory: &Path,
    revision: &str,
    raw: &[u8],
    mut document: Value,
) -> io::Result<Value> {
    let rules = directory.join("rules");
    storage::mkdirs(&rules)?;
    let mut formats = BTreeMap::new();
    let mut hashes = BTreeMap::new();
    let mut definitions = HashMap::new();
    for ident in routing::selected_catalogs(&document) {
        let item = document["catalogs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == ident)
            .unwrap();
        let bytes = source(settings, item)?;
        let (extension, format, kind) = if bytes.starts_with(b"SRS") {
            ("srs", "binary", Format::Binary)
        } else {
            ("json", "source", Format::Source)
        };
        let decoded = catalog::decode(&bytes, kind)?;
        routing::validate_source(&decoded).map_err(invalid)?;
        storage::write(&rules.join(format!("{ident}.{extension}")), &bytes)?;
        formats.insert(ident.to_owned(), format.to_owned());
        hashes.insert(ident.to_owned(), hash(&bytes));
        definitions.insert(ident.to_owned(), decoded);
    }
    let routing = routing::Plan::compile(&document, &definitions).map_err(invalid)?;
    let probed_catalogs = routing
        .probe_groups()
        .map(|group| group.catalog.to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let local_policy = directory.join("policy.json");
    storage::write(&local_policy, raw)?;
    catalog::initialize_generation(directory, revision, hashes.clone(), formats.clone())?;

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
    storage::write(&registry, &registry_bytes)?;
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
    storage::write(&directory.join("capture.nft"), firewall.as_bytes())?;
    let token = storage::uuid()?;
    let launch = json!({
        "generation":id,
        "transparent":transparent,"control":api,"control_token":token,
        "socks":socks,"dns":dns,"lan_dns":settings.lan_dns,"dns_check_name":settings.dns_check_name,
        "journal":true,
        "fakeip_cache":settings.fakeip_cache,"listeners":registry,
    });
    let launch_bytes = serde_json::to_vec(&launch)?;
    storage::write(&directory.join("launch.json"), &launch_bytes)?;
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
        "catalogs":hashes,"rule_slots":{"formats":formats},"proxies":proxied,
        "probed_catalogs":probed_catalogs,
    });
    storage::create_json(&directory.join("manifest.json"), &manifest)?;
    storage::sync_dir(directory.parent().unwrap())?;
    let prepared = Generation::read(settings, id)?;
    crate::runtime::validate_config(prepared.runtime_config()?)?;
    Ok(prepared.summary())
}

pub(super) fn source(settings: &Settings, item: &Value) -> io::Result<Vec<u8>> {
    if let Some(path) = item["path"].as_str() {
        return policy::read_regular(&Path::new(path).canonicalize()?, LIMIT);
    }
    if let Some(bytes) = catalog::remote_binary(&settings.policy.with_file_name("catalogs"), item)?
    {
        return Ok(bytes);
    }
    catalog::seed_catalog(&settings.assets, item)?
        .ok_or_else(|| invalid("A remote catalog requires a working snapshot"))
}

impl Generation {
    pub fn runtime_config(&self) -> io::Result<Value> {
        let mut config = api_config(&self.directory, &self.record)?;
        config["policy"] = json!(self.slots.policy);
        config["slots"] = json!(self.slots.sources);
        config["hashes"] = json!(self.slots.hashes);
        Ok(config)
    }

    pub fn read(settings: &Settings, id: &str) -> io::Result<Self> {
        let directory = settings.generation_path(id)?;
        storage::dir(&directory)?;
        let record: Value = storage::read(&directory.join("manifest.json"))?;
        if record["version"] != 3 || record["generation"] != id {
            return Err(invalid("Invalid KedrTM Rust generation"));
        }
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
