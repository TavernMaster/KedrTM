mod initial;
pub(super) mod methods;
mod routing;
pub(super) mod rules;

use super::{
    Settings, activation, benchmark, core_settings, generation, jobs, modules, operating,
    peer_ping, probes, service, transports,
};
use crate::{
    catalog::{self, storage},
    policy,
    profiles::invalid,
};
use serde_json::{Map, Value, json};
use std::io::{self, Read, Write};
use std::path::Path;

const MAX_REQUEST: u64 = 6 << 20;
const PROXY_KINDS: [&str; 9] = [
    "anytls",
    "http",
    "shadowtls",
    "shadowsocks",
    "socks",
    "ssh",
    "trojan",
    "vless",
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
        "job_status":{"job":"String"},"job_lookup":{"token":"String"},"job_recover":{"job":"String"},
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
    schema["modules_read"] = json!({});
    schema["module_action"] = json!({"module":"String","action":"String","version":"String"});
    schema["core_limits_read"] = json!({});
    schema["core_limits_set"] = json!({"nofile":"Integer"});
    schema["proxy_ping"] = json!({"ids":"String"});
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
                | "method_action"
                | "module_action"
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
    if matches!(method, "modules_read" | "module_action") {
        return modules::rpc(settings, config, method, &arguments);
    }
    match method {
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
        "rule_merge_preview" if arguments.is_empty() => {
            let mut result = catalog::merge::preview(&document);
            result["revision"] = json!(revision);
            Ok(result)
        }
        "rule_read" | "rule_preview" | "rule_path_preview" => {
            rules::rpc(settings, &document, &revision, method, &arguments)
        }
        "rule_icon" if arguments.len() == 1 => rules::icon(&document, field(&arguments, "id")?),
        "proxy_ping" if arguments.len() == 1 => {
            peer_ping::read(settings, &document, json_argument(&arguments, "ids")?)
        }
        "method_preview" | "method_save" | "method_profile_read" | "method_remove_preview" => {
            methods::rpc(settings, &document, &revision, method, &arguments)
        }
        "method_action" if arguments.len() == 3 => {
            let id = field(&arguments, "id")?;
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
                field(&arguments, "action")?,
            )
        }
        "routing_read" if arguments.is_empty() => {
            let mut reply = routing::project(settings, &document);
            reply["backend_mode"] = json!("own");
            reply["revision"] = json!(revision);
            reply["core"] = core_status(settings, config)?;
            reply["devices"] = json!(routing::devices(settings, &document));
            Ok(reply)
        }
        "routing_preview" if arguments.len() == 1 => {
            let edits: Vec<Value> = json_argument(&arguments, "operations")?;
            let mut candidate = document.clone();
            if edits.len() > 4096
                || !edits.iter().all(|item| {
                    matches!(item["operation"].as_str(), Some("assign" | "unassign_rule"))
                })
            {
                return Err(invalid("Invalid routing draft"));
            }
            for edit in &edits {
                policy::apply_edit(&mut candidate, edit)?;
            }
            let mut reply = routing::project(settings, &candidate);
            reply["base_revision"] = json!(revision);
            reply["changed"] = json!(candidate != document);
            reply["saved"] = json!(false);
            reply["applied"] = json!(false);
            Ok(reply)
        }
        "dns_read" if arguments.is_empty() => Ok(json!({
            "settings":dns_settings(&document), "block_quic":quic(&document),
            "revision":revision,"backend_mode":"own","core":core_status(settings, config)?,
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

fn core_status(settings: &Settings, config: &Path) -> io::Result<Value> {
    let mut result = activation::dispatch(settings, config, "status", None, None)?;
    if let Some(id) = result["generation"].as_str() {
        let id = id.to_owned();
        let directory = settings.generation_path(&id)?;
        if let Ok(manifest) = storage::read::<Value>(&directory.join("manifest.json"))
            && let Ok(slots) = catalog::read_generation_slots(&directory, &manifest)
        {
            result["policy_revision"] = json!(slots.revision);
        }
    }
    Ok(result)
}

fn read_policy(
    settings: &Settings,
    config: &Path,
    document: &Value,
    revision: &str,
) -> io::Result<Value> {
    let mut result = policy::public_policy(document);
    let generation = activation::active_generation(settings, config)?;
    let core_ready = generation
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
            let (bytes, applied) = policy::load_file(&slots.policy)?;
            let revision = generation::hash(&bytes);
            if manifest["generation"] != id || slots.revision != revision {
                return Err(invalid("Invalid applied proxy policy"));
            }
            Ok::<_, io::Error>((revision, applied))
        })
        .transpose()?;
    let runtime = document["methods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|method| {
            let id = method["id"].as_str().unwrap();
            let kind = method["kind"].as_str().unwrap();
            if transports::supported(method) {
                return Ok((id.to_owned(), transports::status(settings, method)?));
            }
            let previous = applied
                .as_ref()
                .and_then(|(_, policy)| policy["methods"].as_array())
                .and_then(|methods| methods.iter().find(|method| method["id"] == id));
            let running =
                PROXY_KINDS.contains(&kind) && previous.is_some_and(|old| old["enabled"] != false);
            Ok((
                id.to_owned(),
                json!({"phase":if running { "running" } else { "stopped" },
            "running":running,"job_running":false,
            "settings_changed":previous.is_some_and(|old| old != method)}),
            ))
        })
        .collect::<io::Result<Map<_, _>>>()?;
    result["initialized"] = json!(true);
    result["revision"] = json!(revision);
    result["runtime_applied"] = json!(applied.is_some_and(|(observed, _)| observed == revision));
    result["runtime"] = Value::Object(runtime);
    result["core_proxy_kinds"] = json!(PROXY_KINDS);
    Ok(result)
}

fn uninitialized(settings: &Settings, config: &Path, method: &str) -> io::Result<Value> {
    match method {
        "read" => Ok(
            json!({"initialized":false,"revision":"","runtime_applied":false,
            "methods":[],"catalogs":[],"assignments":[],"runtime":{},"core_proxy_kinds":PROXY_KINDS}),
        ),
        "routing_read" => Ok(
            json!({"backend_mode":"own","core":core_status(settings,config)?,
            "revision":"","methods":[],"categories":[],"default_method":"direct","devices":[]}),
        ),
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
