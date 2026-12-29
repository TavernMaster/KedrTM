use super::{PROXY_KINDS, field, json_argument, routing::pick};
use crate::{
    catalog::{self, storage},
    controller::{Settings, generation, modules, subscriptions, transports},
    policy,
    transport::{
        compat,
        profiles::{
            SavedProfile, awg, credential, invalid,
            subscription::{self, Subscription},
        },
        xray_config,
    },
};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::path::PathBuf;

const SECRET_FIELDS: [&str; 15] = [
    "uuid",
    "password",
    "private_key",
    "private_key_passphrase",
    "shadow_password",
    "reality_public_key",
    "reality_short_id",
    "reality_mldsa65_verify",
    "reality_spider_x",
    "tls_pinned_peer_cert_sha256",
    "tls_ech_config_list",
    "tls_verify_peer_cert_by_name",
    "finalmask",
    "vless_encryption",
    "xhttp_extra",
];
const SETTINGS_MAX: usize = 70_000;

pub(super) fn load_order(settings: &Settings) -> io::Result<Option<Vec<String>>> {
    match storage::read(&settings.policy.with_file_name("proxy-order.json")) {
        Ok(order) => Ok(Some(order)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn save_order(
    settings: &Settings,
    document: &Value,
    order: Vec<String>,
    initialize: bool,
) -> io::Result<Value> {
    let path = settings.policy.with_file_name("proxy-order.json");
    let _lock = policy::acquire_lock_with_interval(
        &path.with_extension("lock"),
        std::time::Duration::from_secs(2),
        std::time::Duration::from_millis(40),
    )?;
    let saved = load_order(settings)?;
    if initialize && let Some(saved) = saved {
        return Ok(json!({"proxy_order":saved}));
    }
    let methods: BTreeSet<_> = document["methods"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["id"].as_str())
        .collect();
    if order.len() != methods.len()
        || order.iter().map(String::as_str).collect::<BTreeSet<_>>() != methods
    {
        return Err(invalid("Invalid proxy order; reload the proxy list"));
    }
    if saved.as_ref() != Some(&order) {
        storage::write_json(&path, &order)?;
    }
    Ok(json!({"proxy_order":order}))
}

pub(super) fn rpc(
    settings: &Settings,
    document: &Value,
    revision: &str,
    method: &str,
    arguments: &Map<String, Value>,
) -> io::Result<Value> {
    let id = field(arguments, "id")?;
    if !id.is_empty() && !policy::valid_id(id) {
        return Err(invalid("Invalid proxy identifier"));
    }
    let existing = document["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id);
    if !id.is_empty() && existing.is_none() {
        return Err(invalid("Proxy not found"));
    }
    match method {
        "method_remove_preview" if arguments.len() == 1 => {
            let method = existing.ok_or_else(|| invalid("Proxy not found"))?;
            let plan = removal_plan(settings, document, method)?;
            Ok(json!({"revision":revision,"cascade":plan}))
        }
        "method_profile_read" if arguments.len() == 1 => {
            let method = existing.ok_or_else(|| invalid("Proxy not found"))?;
            if method["kind"] == subscription::KIND {
                let profile = Subscription::open(&settings.vault, method)?;
                return Ok(json!({"subscription":profile.public(),"revision":revision}));
            }
            if method["kind"] == "amnezia" {
                return Ok(
                    json!({"profile":open_awg(settings,method)?.public()?,"revision":revision}),
                );
            }
            let profile = open_proxy(settings, method)?;
            let mut safe = profile.fields().clone();
            let mut saved = Vec::new();
            for key in SECRET_FIELDS {
                if safe.remove(key).is_some_and(|value| {
                    value.is_object() || value.as_str().is_some_and(|text| !text.is_empty())
                }) {
                    saved.push(key);
                }
            }
            Ok(json!({"proxy":safe,"saved_secrets":saved,"revision":revision}))
        }
        "method_preview" | "method_save" => {
            let preview = method == "method_preview";
            if arguments.len() != if preview { 2 } else { 3 }
                || field(arguments, "settings")?.len() > SETTINGS_MAX
            {
                return Err(invalid("Invalid proxy settings request"));
            }
            if !preview && field(arguments, "revision")? != revision {
                return Err(invalid("Policy changed; reload before saving"));
            }
            let input = json_argument::<Map<String, Value>>(arguments, "settings")?;
            let mut candidate = document.clone();
            let proposal = build(settings, document, existing, input)?;
            policy::apply_edit(
                &mut candidate,
                &json!({"operation":"upsert_method","method":proposal.method}),
            )?;
            if let Some(credential) = &proposal.credential
                && PROXY_KINDS.contains(&proposal.method["kind"].as_str().unwrap_or_default())
            {
                check_proxy(settings, document, &proposal.method, credential)?;
            }
            let id = proposal.method["id"].as_str().unwrap();
            if preview {
                let public = policy::public_policy(&candidate);
                let row = public["methods"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["id"] == id)
                    .unwrap();
                return Ok(
                    json!({"method":row,"base_revision":revision,"saved":false,"activated":false}),
                );
            }
            let lock = policy::acquire_lock(&settings.policy_lock, None)?;
            let (observed, _) = policy::load_file(&settings.policy)?;
            if generation::hash(&observed) != revision {
                return Err(invalid("Policy changed; reload before saving"));
            }
            if existing.is_none() {
                let kind = proposal.method["kind"].as_str().unwrap();
                if let Some(module) = modules::for_kind(kind) {
                    modules::require(settings, module)?;
                }
                if let Some(fields) = proposal
                    .credential
                    .as_ref()
                    .and_then(|row| row["proxy"].as_object())
                    && compat::profile_requires_module(kind, fields)
                {
                    modules::require(settings, "compat")?;
                }
            }
            if let Some(credential) = &proposal.credential {
                storage::mkdirs(&settings.vault)?;
                let name = proposal.method["credential_ref"].as_str().unwrap();
                storage::create_json(&settings.vault.join(format!("{name}.json")), credential)?;
            }
            let mut response = save(settings, &lock, revision, &candidate)?;
            response["id"] = json!(id);
            response["activated"] = json!(false);
            Ok(response)
        }
        _ => Err(invalid("Invalid proxy settings request")),
    }
}

pub(in crate::controller) fn remove(
    settings: &Settings,
    document: &mut Value,
    id: &str,
) -> io::Result<Value> {
    let method = document["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .cloned()
        .ok_or_else(|| invalid("Proxy not found"))?;
    if removal_plan(settings, document, &method)?["blockers"]
        .as_array()
        .is_none_or(|rows| !rows.is_empty())
    {
        return Err(invalid("Proxy has another owner or dependency"));
    }
    let assignments = document["assignments"].as_array_mut().unwrap();
    assignments.retain_mut(|row| {
        if let Some(chain) = row["failover"].as_array()
            && chain.iter().any(|entry| entry == id)
        {
            let kept = chain
                .iter()
                .filter(|entry| *entry != id)
                .cloned()
                .collect::<Vec<_>>();
            row["method"] = kept.first().cloned().unwrap_or_else(|| json!("direct"));
            row["failover"] = json!(kept);
            policy::prune_disabled(row);
            policy::prune_zapret(row);
            return true;
        }
        if row["method"] != id {
            return true;
        }
        if row["exclude_devices"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
            || crate::policy::quic_mode(row) != "auto"
            || row.get("dns").is_some()
        {
            row["method"] = json!("direct");
            row["failover"] = json!([]);
            row["kill_switch"] = json!(false);
            policy::prune_disabled(row);
            policy::prune_zapret(row);
            return true;
        }
        false
    });
    policy::apply_edit(document, &json!({"operation":"remove_method","id":id}))?;
    Ok(method)
}

fn removal_plan(settings: &Settings, document: &Value, method: &Value) -> io::Result<Value> {
    let id = method["id"].as_str().unwrap();
    let mut blockers = Vec::new();
    if document["system_exceptions"]
        .as_object()
        .is_some_and(|entries| entries.values().any(|entry| entry["method"] == id))
        || super::vpn::uses_proxy(settings, id)?
    {
        blockers.push("system_exception");
    }
    for (field, label) in [
        ("fallback", "fallback"),
        ("bootstrap_method", "bootstrap"),
        ("underlay", "underlay"),
    ] {
        if document["methods"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row[field] == id)
        {
            blockers.push(label);
        }
    }
    for catalog in document["catalogs"].as_array().unwrap() {
        if catalog::uses_download_method(&settings.policy.with_file_name("catalogs"), catalog, id)?
        {
            blockers.push("catalog_download");
            break;
        }
    }
    let managed = transports::supported(method);
    let mut running = false;
    if managed {
        let status = transports::status(settings, method)?;
        running = status["running"] == true;
        if status["job_running"] == true {
            blockers.push("runtime_active");
        }
    }
    if !running
        && let Some(interface) = method["interface"].as_str()
        && std::path::Path::new("/sys/class/net")
            .join(interface)
            .exists()
    {
        blockers.push("interface_exists");
    }
    if !running
        && ["socks_port", "mtproto_port"]
            .into_iter()
            .filter_map(|key| method[key].as_u64())
            .any(|port| {
                TcpListener::bind((Ipv4Addr::LOCALHOST, port as u16))
                    .is_err_and(|error| error.kind() == io::ErrorKind::AddrInUse)
            })
    {
        blockers.push("listener_exists");
    }
    let rules = document["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| {
            row["method"] == id
                || row["failover"]
                    .as_array()
                    .is_some_and(|chain| chain.iter().any(|entry| entry == id))
        })
        .filter_map(|row| row["catalog"].as_str())
        .collect::<BTreeSet<_>>()
        .len();
    Ok(json!({"blockers":blockers,"rules":rules,"stop":managed}))
}

fn save(settings: &Settings, lock: &File, revision: &str, document: &Value) -> io::Result<Value> {
    let mut bytes = serde_json::to_vec_pretty(document)?;
    bytes.push(b'\n');
    policy::commit_policy(
        &settings.policy,
        &settings.policy_lock,
        &settings.backup_root,
        lock,
        revision,
        &bytes,
    )
}

fn open_proxy(settings: &Settings, method: &Value) -> io::Result<SavedProfile> {
    SavedProfile::open(
        &settings.vault,
        method["credential_ref"].as_str().unwrap_or_default(),
        method["kind"].as_str().unwrap_or_default(),
    )
}

fn open_awg(settings: &Settings, method: &Value) -> io::Result<awg::Profile> {
    let saved = credential(&settings.vault, method)?;
    let text = saved["profile"]
        .as_str()
        .ok_or_else(|| invalid("Missing AmneziaWG profile"))?;
    awg::Profile::parse(text, None)
}

pub(in crate::controller) fn refresh_subscription(
    settings: &Settings,
    document: &mut Value,
    id: &str,
) -> io::Result<Option<(PathBuf, Value)>> {
    modules::require(settings, "xray-rust")?;
    let method = document["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|method| method["id"] == id && method["kind"] == subscription::KIND)
        .ok_or_else(|| invalid("VLESS subscription not found"))?;
    subscriptions::record(settings, document, id, false)?;
    let previous = Subscription::open(&settings.vault, method)?;
    let updated = Subscription::download(None, Some(&previous), &settings.xray)?;
    updated.validate()?;
    if updated == previous {
        return Ok(None);
    }
    let mut method = method.clone();
    let reference = format!("c_{}", storage::uuid()?);
    method["credential_ref"] = json!(reference);
    let profile = serde_json::to_value(updated)?;
    check_proxy(settings, document, &method, &profile)?;
    policy::apply_edit(
        document,
        &json!({"operation":"upsert_method","method":method}),
    )?;
    Ok(Some((
        settings.vault.join(format!("{reference}.json")),
        profile,
    )))
}

struct Proposal {
    method: Value,
    credential: Option<Value>,
}

fn build(
    settings: &Settings,
    document: &Value,
    existing: Option<&Value>,
    mut input: Map<String, Value>,
) -> io::Result<Proposal> {
    let bad = || invalid("Settings do not belong to this proxy kind");
    let label = field(&input, "label")?.trim().to_owned();
    if label.is_empty() || label.chars().count() > 128 || label.chars().any(char::is_control) {
        return Err(invalid("Enter a proxy name"));
    }
    let kind = field(&input, "kind")?.to_owned();
    if existing.is_some_and(|item| item["kind"] != kind) {
        return Err(invalid("Create a new instance to change its proxy kind"));
    }
    if existing.is_none()
        && let Some(module) = modules::for_kind(&kind)
    {
        modules::require(settings, module)?;
    }
    let per_kind = match kind.as_str() {
        subscription::KIND => "url refresh servers dns",
        name if PROXY_KINDS.contains(&name) => "proxy dns",
        "amnezia" => "profile dns",
        "warp" => "license mtu sni bootstrap_method dns",
        "zapret" => "strategy dns",
        "telegram_ws" => "fallback underlay dc_ips",
        _ => return Err(invalid("Unknown proxy kind")),
    };
    if !input.keys().all(|key| {
        "label kind autostart"
            .split_ascii_whitespace()
            .chain(per_kind.split_ascii_whitespace())
            .any(|name| name == key)
    }) {
        return Err(bad());
    }
    let mut view = match existing {
        Some(method) => method.clone(),
        None => {
            let token = storage::uuid()?;
            json!({"id":format!("m_{}", &token[..12]),"enabled":false,"managed":true,"autostart":false})
        }
    };
    view["label"] = json!(label);
    view["kind"] = json!(kind);
    if let Some(boot) = input.remove("autostart") {
        if !boot.is_boolean() {
            return Err(bad());
        }
        view["autostart"] = boot;
    }
    if let Some(dns) = input.remove("dns") {
        if dns.is_null() {
            view.as_object_mut().unwrap().remove("dns");
        } else {
            view["dns"] = dns;
        }
    }
    let methods = document["methods"].as_array().unwrap();
    let credential = match kind.as_str() {
        subscription::KIND => {
            let old = existing
                .map(|method| Subscription::open(&settings.vault, method))
                .transpose()?;
            let mut next = old.clone();
            if let Some(edits) = input.remove("servers") {
                next.as_mut()
                    .ok_or_else(bad)?
                    .edit(serde_json::from_value(edits).map_err(|_| bad())?)?;
            }
            let refresh = input
                .get("refresh")
                .map_or(Some(false), Value::as_bool)
                .ok_or_else(bad)?;
            let address = input
                .get("url")
                .map(|url| url.as_str().ok_or_else(bad))
                .transpose()?;
            if address.is_some() || refresh || next.is_none() {
                next = Some(Subscription::download(
                    address,
                    next.as_ref(),
                    &settings.xray,
                )?);
            }
            let next = next.unwrap();
            next.validate()?;
            view["enabled"] = json!(true);
            view["autostart"] = json!(false);
            (old.as_ref() != Some(&next)).then(|| json!(next))
        }
        name if PROXY_KINDS.contains(&name) => {
            let old = existing.map(|old| open_proxy(settings, old)).transpose()?;
            let mut fields = input
                .remove("proxy")
                .and_then(|value| value.as_object().cloned())
                .ok_or_else(|| invalid("Missing proxy settings"))?;
            if let Some(old) = &old {
                for key in SECRET_FIELDS {
                    let keep = match key {
                        "xhttp_extra" => fields.get("transport").is_some_and(|t| t == "xhttp"),
                        _ if key.starts_with("reality_") => fields
                            .get("transport_security")
                            .is_some_and(|s| s == "reality"),
                        _ if key.starts_with("tls_") => {
                            fields.get("transport_security").is_some_and(|s| s == "tls")
                        }
                        _ => true,
                    };
                    if keep
                        && !fields.contains_key(key)
                        && let Some(value) = old.value(key)
                    {
                        fields.insert(key.to_owned(), value.clone());
                    }
                }
            }
            for key in ["finalmask", "xhttp_extra"] {
                if fields.get(key).is_some_and(|value| value == "") {
                    fields.remove(key);
                }
            }
            SavedProfile::validate_value(&kind, fields.clone())?;
            if existing.is_none() && compat::profile_requires_module(&kind, &fields) {
                modules::require(settings, "compat")?;
            }
            if kind == "vless"
                && (view["socks_port"].is_u64()
                    || fields
                        .get("transport")
                        .is_some_and(|value| value == "xhttp")
                    || fields
                        .get("transport_security")
                        .is_some_and(|value| value == "reality"))
            {
                if !view["socks_port"].is_u64() {
                    view["socks_port"] = json!(port(document, 30000..32768, false)?);
                }
            } else {
                view["enabled"] = json!(true);
                view["autostart"] = json!(false);
            }
            old.is_none_or(|source| source.fields() != &fields)
                .then(|| json!({"kind":kind,"proxy":fields}))
        }
        "amnezia" => {
            if !view["interface"].is_string() {
                view["interface"] = json!(interface(document, "awg")?);
            }
            if let Some(supplied) = input.remove("profile") {
                let previous = existing
                    .filter(|method| method["credential_ref"].is_string())
                    .map(|method| open_awg(settings, method))
                    .transpose()?;
                let raw = supplied.as_str().ok_or_else(bad)?;
                let profile = awg::Profile::parse(raw, previous.as_ref())?;
                previous
                    .is_none_or(|old| old.raw() != profile.raw())
                    .then(|| json!({"kind":"amnezia","profile":profile.raw()}))
            } else if existing.is_some_and(|method| method["credential_ref"].is_string()) {
                None
            } else {
                return Err(invalid("Choose an AmneziaWG profile"));
            }
        }
        "zapret" => {
            if !view["queue_num"].is_u64() {
                let used: BTreeSet<_> = methods
                    .iter()
                    .filter_map(|row| row["queue_num"].as_u64())
                    .collect();
                let queue = (211..=241)
                    .find(|queue| !used.contains(queue))
                    .ok_or_else(|| invalid("No free zapret queue"))?;
                view["queue_num"] = json!(queue);
            }
            view["strategy"] = input.remove("strategy").unwrap_or_else(|| {
                view.get("strategy")
                    .cloned()
                    .unwrap_or_else(|| json!("hostfakesplit"))
            });
            None
        }
        "warp" => {
            if !view["interface"].is_string() {
                view["interface"] = json!(interface(document, "kwp")?);
            }
            default(&mut view, &mut input, "mtu", json!(1280));
            default(&mut view, &mut input, "bootstrap_method", json!("direct"));
            if let Some(sni) = input.remove("sni") {
                if sni == "" {
                    view.as_object_mut().unwrap().remove("sni");
                } else {
                    view["sni"] = sni;
                }
            }
            let credential = match input.remove("license") {
                Some(value) => Some(value.as_str().ok_or_else(bad)?.trim().to_owned()),
                None if existing.is_none() => Some(String::new()),
                None => None,
            };
            if let Some(license) = credential {
                if !license.is_empty()
                    && (license.split('-').count() != 3
                        || license.split('-').any(|part| {
                            part.len() != 8 || !part.bytes().all(|b| b.is_ascii_alphanumeric())
                        }))
                {
                    return Err(invalid("Invalid WARP license key"));
                }
                view["license_configured"] = json!(!license.is_empty());
                Some(json!({"kind":"warp","license":license}))
            } else {
                None
            }
        }
        "telegram_ws" => {
            if !view["socks_port"].is_u64() {
                let first = port(document, (12000..30000).step_by(2), true)?;
                view["socks_port"] = json!(first);
                view["mtproto_port"] = json!(first + 1);
            }
            default(&mut view, &mut input, "fallback", json!("direct"));
            for key in ["underlay", "dc_ips"] {
                if let Some(value) = input.remove(key) {
                    view[key] = value;
                }
            }
            None
        }
        _ => return Err(bad()),
    };
    if credential.is_some() {
        view["credential_ref"] = json!(format!("c_{}", storage::uuid()?));
    }
    Ok(Proposal {
        method: view,
        credential,
    })
}

fn default(view: &mut Value, input: &mut Map<String, Value>, name: &str, value: Value) {
    if let Some(supplied) = input.remove(name) {
        view[name] = supplied;
    } else if view.get(name).is_none() {
        view[name] = value;
    }
}

fn port(document: &Value, candidates: impl Iterator<Item = u16>, pair: bool) -> io::Result<u16> {
    let methods = document["methods"].as_array().unwrap();
    let (network_ports, _) =
        policy::network::validate(document["network"].as_object().unwrap()).map_err(invalid)?;
    let mut used = network_ports;
    used.extend(
        methods
            .iter()
            .flat_map(|method| ["socks_port", "mtproto_port"].map(|key| method[key].as_u64()))
            .flatten()
            .filter_map(|number| u16::try_from(number).ok()),
    );
    let free = |port| {
        !used.contains(&port)
            && TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
            && UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
    };
    candidates
        .into_iter()
        .find(|&port| free(port) && (!pair || free(port + 1)))
        .ok_or_else(|| invalid("No free proxy listener port"))
}

fn interface(document: &Value, prefix: &str) -> io::Result<String> {
    let mut used = fs::read_dir("/sys/class/net")?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect::<BTreeSet<_>>();
    let methods = document["methods"].as_array().unwrap();
    used.extend(
        methods
            .iter()
            .filter_map(|row| row["interface"].as_str().map(str::to_owned)),
    );
    (0..4096)
        .map(|number| format!("{prefix}{number}"))
        .find(|id| !used.contains(id))
        .ok_or_else(|| invalid("No free proxy interface"))
}

fn check_proxy(
    settings: &Settings,
    document: &Value,
    method: &Value,
    credential: &Value,
) -> io::Result<()> {
    let temporary = tempfile::tempdir()?;
    let vault = temporary.path().join("vault");
    storage::mkdirs(&vault)?;
    let mut method = method.clone();
    method["enabled"] = json!(true);
    let name = method["credential_ref"].as_str().unwrap();
    storage::create_json(&vault.join(format!("{name}.json")), credential)?;
    let policy = temporary.path().join("policy.json");
    let network = pick(document, &["network"]);
    storage::create_json(
        &policy,
        &json!({"version":1,"network":network["network"],
        "methods":[method],"catalogs":[],"assignments":[]}),
    )?;
    xray_config::build_bundle(
        &policy,
        &vault,
        &settings.xray,
        &settings.compatibility,
        &temporary.path().join("proxy-check"),
    )
    .map(drop)
}
