pub(super) mod geoip;
mod icons;
mod initial;
pub(super) mod methods;
mod routing;
mod rule_details;
pub(super) use rule_details::journal_inventory;
pub(super) mod rules;

use super::{
    Settings, activation, benchmark, core_settings, generation, jobs, modules, operating,
    peer_ping, probes, service, transports, update, vpn,
};
use crate::{
    catalog::{self, storage},
    policy,
    transport::profiles::{invalid, subscription},
};
use serde_json::{Map, Value, json};
use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::Path;

const MAX_REQUEST: u64 = 6 << 20;
const PROXY_KINDS: [&str; 10] = [
    "anytls",
    "http",
    "shadowtls",
    "shadowsocks",
    "socks",
    "ssh",
    "trojan",
    "vless",
    subscription::KIND,
    "vmess",
];

pub(super) fn list() -> Value {
    let mut schema = json!({
        "read":{}, "initialize":{}, "routing_read":{}, "routing_preview":{"operations":"String"},
        "dns_read":{}, "dns_preview":{"settings":"String","block_quic":"Boolean"},
        "policy_preview":{"operation":"String"}, "policy_save":{"operation":"String","revision":"String"},
        "method_preview":{"id":"String","settings":"String"},
        "method_save":{"id":"String","settings":"String","revision":"String"},
        "method_profile_read":{"id":"String"},
        "method_remove_preview":{"id":"String"},
        "method_action":{"id":"String","action":"String","revision":"String"},
        "rule_read":{"id":"String"}, "rule_icon":{"id":"String"},
        "rule_merge_preview":{},
        "rule_sync_status":{},"rule_sync_resolve":{"proposal":"String","stamp":"String","choices":"String"},
        "rule_preview":{"id":"String","revision":"String","operation":"String","field":"String","value":"String","rule_index":"Integer"},
        "rule_path_preview":{"id":"String","revision":"String","operation":"String","field":"String","value":"String","rule_path":"String"},
        "job_submit":{"action":"String","revision":"String","arguments":"String","apply":"Boolean","token":"String"},
        "job_status":{"job":"String","phase":"String"},"job_lookup":{"token":"String"},"job_recover":{"job":"String"},
        "rule_fetch":{"id":"String","revision":"String","token":"String"},
        "route_probe_status":{"catalog":"String"},
        "benchmark_preview":{"request":"String"},"benchmark_submit":{"request":"String"},
        "benchmark_status":{"job":"String"},"benchmark_cancel":{"job":"String"},
        "benchmark_current":{},"benchmark_lookup":{"token":"String"},
        "activation_current":{},"activation_preview":{},
        "activation_submit":{"revision":"String","fingerprint":"String","token":"String"},
        "activation_lookup":{"token":"String"},"activation_status":{"operation":"String"},
        "activation_decide":{"operation":"String","decision":"String"},
        "power_status":{},"power_set":{"enabled":"Boolean"},
    });
    schema["vpn_read"] = json!({});
    schema["vpn_share"] = json!({"id":"String"});
    schema["vpn_action"] = json!({"action":"String","value":"String"});
    schema["methods_read"] = json!({});
    schema["proxy_order_save"] = json!({"order":"String","initialize":"Boolean"});
    schema["modules_read"] = json!({});
    schema["module_features"] = json!({});
    schema["module_action"] = json!({"module":"String","action":"String","version":"String"});
    schema["update_status"] = json!({"refresh":"Boolean"});
    schema["update_install"] = json!({"version":"String","modules":"String"});
    schema["core_limits_read"] = json!({});
    schema["core_limits_set"] = json!({"nofile":"Integer"});
    schema["proxy_ping"] = json!({"ids":"String"});
    schema["proxy_icon"] = json!({"id":"String"});
    schema["icon_favicon"] = json!({"url":"String"});
    schema["icon_save"] =
        json!({"target":"String","id":"String","sha256":"String","data":"String"});
    schema["rule_details_save"] = json!({"id":"String","revision":"String","label":"String",
        "collection":"String","icon":"String"});
    schema
}

pub(super) fn rpc(
    settings: &Settings,
    config: &Path,
    method: &str,
    input: impl Read,
    mut output: impl Write,
) -> io::Result<()> {
    let raw = policy::read_bounded(input, MAX_REQUEST)?;
    if settings.package_fenced()
        && matches!(
            method,
            "initialize"
                | "policy_save"
                | "method_save"
                | "icon_save"
                | "rule_details_save"
                | "method_action"
                | "module_action"
                | "update_install"
                | "vpn_action"
                | "core_limits_set"
                | "job_submit"
                | "job_recover"
                | "rule_fetch"
                | "rule_sync_resolve"
                | "power_set"
                | "activation_submit"
                | "activation_decide"
                | "benchmark_submit"
                | "benchmark_cancel"
        )
    {
        return writeln!(
            output,
            "{}",
            json!({"error":"KedrTM package maintenance is active"})
        );
    }
    match method {
        "job_submit" | "job_status" | "job_lookup" | "job_recover" | "rule_fetch" => {
            return jobs::rpc(settings, config, method, raw.as_slice(), output);
        }
        "route_probe_status" => return probes::rpc(settings, config, raw.as_slice(), output),
        "benchmark_preview" | "benchmark_submit" | "benchmark_status" | "benchmark_cancel"
        | "benchmark_current" | "benchmark_lookup" => {
            return benchmark::rpc(settings, config, method, raw.as_slice(), output);
        }
        _ => (),
    }
    let reply = request(settings, config, method, &raw)
        .unwrap_or_else(|error| json!({"error":error.to_string()}));
    serde_json::to_writer(&mut output, &reply)?;
    writeln!(output)
}

fn request(settings: &Settings, config: &Path, method: &str, raw: &[u8]) -> io::Result<Value> {
    let mut arguments: Map<String, Value> =
        serde_json::from_slice(raw).map_err(|_| invalid("Invalid KedrTM RPC request"))?;
    arguments.remove("ubus_rpc_session");
    if !list().as_object().unwrap().contains_key(method) {
        return Err(invalid("Unknown method"));
    }
    if method == "initialize" && arguments.is_empty() {
        return initial::initialize(settings);
    }
    if method.starts_with("activation_") || method.starts_with("power_") {
        return operating::rpc(settings, config, method, &arguments);
    }
    if matches!(method, "vpn_read" | "vpn_share" | "vpn_action") {
        return vpn::rpc(settings, method, &arguments);
    }
    if matches!(method, "modules_read" | "module_action") {
        return modules::rpc(settings, config, method, &arguments);
    }
    match method {
        "rule_details_save" => return rule_details::save(settings, &arguments),
        "icon_favicon" if arguments.len() == 1 => {
            return icons::favicon::read(settings, field(&arguments, "url")?);
        }
        "module_features" if arguments.is_empty() => return modules::availability(settings),
        "update_status" if arguments.is_empty() => {
            return update::rpc(settings, config, None, false);
        }
        "update_status" if arguments.len() == 1 => {
            let refresh = arguments
                .get("refresh")
                .and_then(Value::as_bool)
                .ok_or_else(|| invalid("Invalid KedrTM update status request"))?;
            return update::rpc(settings, config, None, refresh);
        }
        "update_install"
            if arguments.len() == 1
                || arguments.len() == 2 && arguments.contains_key("modules") =>
        {
            let modules = if arguments.contains_key("modules") {
                json_argument(&arguments, "modules")?
            } else {
                Default::default()
            };
            return update::rpc(
                settings,
                config,
                Some((field(&arguments, "version")?, modules)),
                false,
            );
        }
        "core_limits_read" if arguments.is_empty() => return core_settings::read(settings, config),
        "core_limits_set" if arguments.len() == 1 && arguments.contains_key("nofile") => {
            return core_settings::save(settings, config, &arguments["nofile"]);
        }
        _ => (),
    }
    if method == "rule_sync_status" && arguments.is_empty() {
        return catalog::sync_status(settings.policy.parent().unwrap());
    }
    if method == "rule_sync_resolve" && arguments.len() == 3 {
        let _job = policy::acquire_lock(&settings.job_lock, None)?;
        let _policy = policy::acquire_lock(&settings.policy_lock, None)?;
        let (raw, _) = policy::load_file(&settings.policy)?;
        return catalog::resolve_choice(
            settings.policy.parent().unwrap(),
            &generation::hash(&raw),
            field(&arguments, "proposal")?,
            field(&arguments, "stamp")?,
            json_argument(&arguments, "choices")?,
        );
    }
    let requested = policy::load_file(&settings.policy);
    let (raw, document) = match requested {
        Ok(policy) => policy,
        Err(error) if error.kind() == io::ErrorKind::NotFound && arguments.is_empty() => {
            return uninitialized(settings, config, method);
        }
        Err(error) => return Err(error),
    };
    let revision = generation::hash(&raw);
    match method {
        "read" if arguments.is_empty() => read_policy(settings, config, &document, &revision),
        "methods_read" if arguments.is_empty() => {
            methods_snapshot(settings, config, &document, &revision)
        }
        "proxy_order_save" if arguments.len() == 2 => methods::save_order(
            settings,
            &document,
            json_argument(&arguments, "order")?,
            arguments["initialize"]
                .as_bool()
                .ok_or_else(|| invalid("Invalid proxy order request"))?,
        ),
        "rule_merge_preview" if arguments.is_empty() => {
            let mut result = catalog::merge::preview(&document);
            result["revision"] = json!(revision);
            Ok(result)
        }
        "rule_read" | "rule_preview" | "rule_path_preview" => {
            rules::rpc(settings, &document, &revision, method, &arguments)
        }
        "rule_icon" | "proxy_icon" if arguments.len() == 1 => {
            let target = if method == "rule_icon" {
                icons::Target::Rule
            } else {
                icons::Target::Proxy
            };
            icons::read(settings, target, &document, field(&arguments, "id")?)
        }
        "icon_save" if arguments.len() == 4 => icons::save(settings, &arguments),
        "proxy_ping" if arguments.len() == 1 => {
            peer_ping::read(settings, &document, json_argument(&arguments, "ids")?)
        }
        "method_preview" | "method_save" | "method_profile_read" | "method_remove_preview" => {
            methods::rpc(settings, &document, &revision, method, &arguments)
        }
        "method_action" if arguments.len() == 3 => {
            let id = field(&arguments, "id")?;
            let action = field(&arguments, "action")?;
            if action != "stop" && modules::disabled_methods(settings, &document)?.contains(id) {
                return Err(invalid("The KedrTM module is switched off"));
            }
            let method = document["methods"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == id)
                .ok_or_else(|| invalid("Proxy not found"))?;
            transports::submit(
                settings,
                config,
                method,
                field(&arguments, "revision")?,
                action,
            )
        }
        "routing_read" if arguments.is_empty() => {
            let icons = icons::Icons::load(settings).unwrap_or_default();
            Ok(routing_snapshot(
                settings,
                &document,
                &revision,
                core_snapshot(settings, config, Some(&revision))?.status,
                &icons,
            ))
        }
        "routing_preview" if arguments.len() == 1 => {
            let edits: Vec<Value> = json_argument(&arguments, "operations")?;
            let mut candidate = document.clone();
            if edits.len() > 4096 {
                return Err(invalid("Invalid routing draft"));
            }
            policy::apply_routing_edits(&mut candidate, &edits)?;
            let mut reply = routing::project(settings, &candidate);
            reply["base_revision"] = json!(revision);
            reply["changed"] = json!(candidate != document);
            reply["saved"] = json!(false);
            reply["applied"] = json!(false);
            Ok(reply)
        }
        "dns_read" if arguments.is_empty() => Ok(json!({
            "settings":dns_settings(&document), "block_quic":quic(&document),
            "revision":revision,"backend_mode":"own","core":core_snapshot(settings, config, Some(&revision))?.status,
        })),
        "dns_preview"
            if arguments
                .keys()
                .all(|key| matches!(key.as_str(), "settings" | "block_quic")) =>
        {
            let text = field(&arguments, "settings")?;
            if text.len() > 8192 {
                return Err(invalid("Invalid DNS preview"));
            }
            let mut next = document.clone();
            let mut operation =
                json!({"operation":"dns","settings":serde_json::from_str::<Value>(text)?});
            if let Some(flag) = arguments.get("block_quic") {
                operation["block_quic"] = flag.clone();
            }
            policy::apply_edit(&mut next, &operation)?;
            Ok(json!({
                "settings":dns_settings(&next),"block_quic":quic(&next),"base_revision":revision,
                "changed":next!=document,"saved":false,"applied":false,
            }))
        }
        "policy_preview" | "policy_save" => {
            let preview = method == "policy_preview";
            if arguments.len() != if preview { 1 } else { 2 } {
                return Err(invalid("Invalid policy edit"));
            }
            let operation = json_argument::<Value>(&arguments, "operation")?;
            if matches!(
                operation["operation"].as_str(),
                Some("upsert_method" | "remove_method" | "enable_method")
            ) {
                return Err(invalid("Use the method lifecycle API"));
            }
            let mut candidate = document.clone();
            policy::apply_edit(&mut candidate, &operation)?;
            if preview {
                let mut reply = policy::public_policy(&candidate);
                reply["base_revision"] = json!(revision);
                reply["saved"] = json!(false);
                return Ok(reply);
            }
            commit(settings, field(&arguments, "revision")?, &candidate)
        }
        _ => Err(invalid("Invalid KedrTM RPC request")),
    }
}

fn core_snapshot(
    settings: &Settings,
    config: &Path,
    revision: Option<&str>,
) -> io::Result<activation::StatusSnapshot> {
    let mut snapshot = activation::status_snapshot(settings, config, revision)?;
    if let Some(generation) = &snapshot.generation {
        snapshot.status["policy_revision"] = json!(generation.slots.revision);
    } else if let Some(id) = snapshot.status["generation"].as_str() {
        let directory = settings.generation_path(id)?;
        if let Ok(manifest) = storage::read::<Value>(&directory.join("manifest.json"))
            && let Ok(slots) = catalog::read_generation_slots(&directory, &manifest)
        {
            snapshot.status["policy_revision"] = json!(slots.revision);
        }
    }
    Ok(snapshot)
}

fn routing_snapshot(
    settings: &Settings,
    document: &Value,
    revision: &str,
    core: Value,
    icons: &icons::Icons,
) -> Value {
    let mut reply = routing::project_with_icons(settings, document, icons);
    reply["backend_mode"] = json!("own");
    reply["revision"] = json!(revision);
    reply["core"] = core;
    reply["devices"] = json!(routing::devices(settings, document));
    reply["vpn_users"] = vpn::routing_users(settings).unwrap_or_default();
    reply
}

fn load_applied_policy(slots: &catalog::SlotSnapshot) -> io::Result<Value> {
    let (bytes, applied) = policy::load_file(&slots.policy)?;
    if slots.revision != generation::hash(&bytes) {
        return Err(invalid("Invalid applied proxy policy"));
    }
    Ok(applied)
}

fn methods_snapshot(
    settings: &Settings,
    config: &Path,
    document: &Value,
    revision: &str,
) -> io::Result<Value> {
    let snapshot = core_snapshot(settings, config, Some(revision))?;
    let applied = match snapshot
        .generation
        .as_ref()
        .filter(|_| snapshot.worker_ready)
    {
        Some(generation) if generation.slots.revision == revision => Some(Cow::Borrowed(document)),
        Some(generation) => Some(Cow::Owned(load_applied_policy(&generation.slots)?)),
        None => None,
    };
    let icons = icons::Icons::load(settings).unwrap_or_default();
    let mut methods = policy::public_methods(document);
    let runtime = method_states(settings, document, applied.as_deref(), &icons, &mut methods)?;
    Ok(json!({
        "policy":{"revision":revision,"methods":methods,"runtime":runtime,
            "core_proxy_kinds":PROXY_KINDS,"modules":modules::availability(settings)?},
        "routing":routing_snapshot(settings, document, revision, snapshot.status, &icons),
        "proxy_order":methods::load_order(settings)?,
    }))
}

fn read_policy(
    settings: &Settings,
    config: &Path,
    document: &Value,
    revision: &str,
) -> io::Result<Value> {
    let mut result = policy::public_policy(document);
    let generation = activation::active_generation(settings, config)?;
    let core_ready = activation::worker_generation(settings, config)?
        .as_ref()
        .and_then(|id| service::owner(settings, id).ok().flatten())
        .is_some_and(|owner| owner.ready());
    let applied = generation
        .as_deref()
        .filter(|_| core_ready)
        .map(|id| {
            let dir = settings.generation_path(id)?;
            let manifest: Value = storage::read(&dir.join("manifest.json"))?;
            let slots = catalog::read_generation_slots(&dir, &manifest)?;
            if manifest["generation"] != id {
                return Err(invalid("Invalid applied proxy policy"));
            }
            let applied = load_applied_policy(&slots)?;
            Ok::<_, io::Error>((slots.revision, applied))
        })
        .transpose()?;
    let icons = icons::Icons::load(settings).unwrap_or_default();
    for (row, view) in document["catalogs"]
        .as_array()
        .unwrap()
        .iter()
        .zip(result["catalogs"].as_array_mut().unwrap())
    {
        icons.details.project(row, view);
    }
    let runtime = method_states(
        settings,
        document,
        applied.as_ref().map(|(_, policy)| policy),
        &icons,
        result["methods"].as_array_mut().unwrap(),
    )?;
    result["initialized"] = json!(true);
    result["revision"] = json!(revision);
    result["runtime_applied"] = json!(applied.is_some_and(|(observed, _)| observed == revision));
    result["runtime"] = Value::Object(runtime);
    result["core_proxy_kinds"] = json!(PROXY_KINDS);
    result["modules"] = modules::availability(settings)?;
    Ok(result)
}

fn method_states(
    settings: &Settings,
    document: &Value,
    applied: Option<&Value>,
    icons: &icons::Icons,
    safe: &mut [Value],
) -> io::Result<Map<String, Value>> {
    let previous_methods = applied
        .and_then(|policy| policy["methods"].as_array())
        .into_iter()
        .flatten()
        .map(|method| (method["id"].as_str().unwrap(), method))
        .collect::<HashMap<_, _>>();
    let blocked = modules::disabled_methods(settings, document)?;
    document["methods"]
        .as_array()
        .unwrap()
        .iter()
        .zip(safe)
        .map(|(method, safe)| {
            icons.project(icons::Target::Proxy, method, safe);
            if method["kind"] == subscription::KIND
                && let Ok(profile) = subscription::Subscription::open(&settings.vault, method)
            {
                safe["subscription"] = profile.public();
            }
            let id = method["id"].as_str().unwrap();
            let kind = method["kind"].as_str().unwrap();
            if blocked.contains(id) {
                safe["module_disabled"] = json!(true);
                return Ok((
                    id.to_owned(),
                    json!({"phase":"stopped","running":false,"job_running":false}),
                ));
            }
            if transports::supported(method) {
                return Ok((id.to_owned(), transports::status(settings, method)?));
            }
            let previous = previous_methods.get(id).copied();
            let running =
                PROXY_KINDS.contains(&kind) && previous.is_some_and(|old| old["enabled"] != false);
            Ok((
                id.to_owned(),
                json!({"phase":if running { "running" } else { "stopped" },
            "running":running,"job_running":false,
            "settings_changed":previous.is_some_and(|old| old != method)}),
            ))
        })
        .collect()
}

fn uninitialized(settings: &Settings, config: &Path, method: &str) -> io::Result<Value> {
    match method {
        "read" => Ok(
            json!({"initialized":false,"revision":"","runtime_applied":false,
            "methods":[],"catalogs":[],"assignments":[],"runtime":{},"core_proxy_kinds":PROXY_KINDS,
            "modules":modules::availability(settings)?}),
        ),
        "routing_read" => Ok(
            json!({"backend_mode":"own","core":core_snapshot(settings,config,None)?.status,
            "revision":"","methods":[],"categories":[],"default_method":"direct","devices":[],"system_exceptions":{},"vpn_users":[],
            "geoip_countries":crate::catalog::geoip::countries().collect::<Vec<_>>(),"geoip_rules":[]}),
        ),
        "methods_read" => Ok(json!({
            "policy":{"revision":"","methods":[],"runtime":{},"core_proxy_kinds":PROXY_KINDS,
                "modules":modules::availability(settings)?},
            "routing":uninitialized(settings, config, "routing_read")?,
        })),
        _ => Err(invalid("KedrTM policy is not initialized")),
    }
}

fn field<'a>(arguments: &'a Map<String, Value>, key: &str) -> io::Result<&'a str> {
    arguments
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Invalid KedrTM RPC field"))
}

fn json_argument<T: serde::de::DeserializeOwned>(
    arguments: &Map<String, Value>,
    key: &str,
) -> io::Result<T> {
    serde_json::from_str(field(arguments, key)?)
        .map_err(|_| invalid("Invalid KedrTM JSON argument"))
}

fn quic(document: &Value) -> bool {
    document["network"]["block_quic"] == true
}

fn dns_settings(document: &Value) -> Value {
    document["network"]
        .get("dns")
        .cloned()
        .unwrap_or_else(|| json!({}))
}

fn commit(settings: &Settings, revision: &str, document: &Value) -> io::Result<Value> {
    policy::validate(document).map_err(invalid)?;
    let mut content = serde_json::to_vec_pretty(document)?;
    content.push(b'\n');
    let lock = policy::acquire_lock(&settings.policy_lock, None)?;
    policy::commit_policy(
        &settings.policy,
        &settings.policy_lock,
        &settings.backup_root,
        &lock,
        revision,
        &content,
    )
}
