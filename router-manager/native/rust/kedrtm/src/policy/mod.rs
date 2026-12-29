mod catalogs;
pub(crate) use catalogs::{
    valid_journal_address, valid_url as valid_catalog_url, validate_icon as validate_rule_icon,
};
mod edit;
mod methods;
pub(super) mod network;
mod store;
pub(super) use edit::serve as serve_edit;
pub(crate) use edit::{
    apply as apply_edit, apply_routing_edits, is_routing_edit, routing_revision, routing_revisions,
};
pub(crate) use edit::{prune_disabled, prune_zapret};
pub(crate) use edit::{public as public_policy, public_methods};
pub(crate) use store::commit as commit_policy;
pub(crate) use store::initialize as initialize_policy;
pub(crate) use store::{acquire_lock, acquire_lock_with_interval, wait_for_lock};
pub(super) use store::{serve_draft, serve_store};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const MAX_REQUEST: u64 = 20 * 1024 * 1024;
const MAX_FILE: u64 = 8 * 1024 * 1024;
const MAX_COLLECTION: usize = 4096;
type Row = Map<String, Value>;
type Validation = Result<(), &'static str>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BalanceMode {
    #[serde(skip_deserializing)]
    Auto,
    Priority,
    Distribution,
}

pub(crate) fn quic_mode(row: &Value) -> &str {
    row["quic_mode"]
        .as_str()
        .unwrap_or(if row["force_tcp"] == true {
            "off"
        } else {
            "auto"
        })
}

impl BalanceMode {
    pub fn from_assignment(row: &Value) -> Self {
        row.get("balance_mode")
            .and_then(|mode| serde_json::from_value(mode.clone()).ok())
            .unwrap_or(Self::Auto)
    }
}

pub fn serve_validation(input: impl Read, mut output: impl Write) -> io::Result<()> {
    let result = read_bounded(input, MAX_REQUEST)
        .map_err(|_| "Invalid KedrTM policy")
        .and_then(|raw| decode(&raw))
        .and_then(|value| validate(&value));
    let envelope = match result {
        Ok(()) => json!({"result": {"valid": true}}),
        Err(error) => json!({"error": error}),
    };
    serde_json::to_writer(&mut output, &envelope)?;
    writeln!(output)
}

pub fn revision(path: &Path, mut output: impl Write) -> io::Result<()> {
    let (raw, _) = load_file(path)?;
    writeln!(output, "{}", hex::encode(Sha256::digest(&raw)))
}

pub(super) fn load_file(path: &Path) -> io::Result<(Vec<u8>, Value)> {
    let raw = read_regular(path, MAX_FILE)?;
    let mut value = decode(&raw).map_err(invalid_data)?;
    validate_stored(&mut value).map_err(invalid_data)?;
    Ok((raw, value))
}

// Keep the original bytes for revision checks and rollback. The next policy
// edit persists the converted assignments. New writes always use strict validation.
pub(crate) fn validate_stored(value: &mut Value) -> Validation {
    if let Some(rows) = value.get_mut("assignments").and_then(Value::as_array_mut) {
        for row in rows.iter_mut().filter_map(Value::as_object_mut) {
            match row.get("balance_mode").and_then(Value::as_str) {
                Some("latency" | "stability") => {
                    row.remove("balance_mode");
                }
                Some("round_robin") => row["balance_mode"] = json!("distribution"),
                _ => {}
            }
        }
    }
    validate(value)
}

pub(super) fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid policy file",
        ));
    }
    read_bounded(file, limit)
}

fn invalid_data(error: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

pub(super) fn read_bounded(input: impl Read, max_bytes: u64) -> io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    input.take(max_bytes + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > max_bytes {
        return Err(invalid_data("Policy is too large"));
    }
    Ok(raw)
}

fn decode(raw: &[u8]) -> Result<Value, &'static str> {
    serde_json::from_slice(raw).map_err(|_| "Invalid KedrTM policy")
}

pub(crate) fn order_catalogs(value: &mut Value, order: &Value) -> io::Result<()> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, "Invalid rule order");
    let entries = value["catalogs"].as_array_mut().ok_or_else(bad)?;
    let ids = entries
        .iter()
        .filter_map(|row| row["id"].as_str())
        .collect::<HashSet<_>>();
    let requested = order
        .as_array()
        .filter(|rows| rows.len() <= ids.len())
        .ok_or_else(bad)?;
    let mut positions = HashMap::new();
    for (index, id) in requested.iter().enumerate() {
        let id = id.as_str().filter(|id| ids.contains(id)).ok_or_else(bad)?;
        if positions.insert(id, index).is_some() {
            return Err(bad());
        }
    }
    entries.sort_by_key(|row| {
        positions
            .get(row["id"].as_str().unwrap())
            .copied()
            .unwrap_or(usize::MAX)
    });
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SystemProxy {
    pub method: String,
    pub ignore_rules: bool,
}

pub(crate) fn system_proxy_kind(kind: &str) -> bool {
    !matches!(kind, "direct" | "telegram_ws" | "zapret")
}

pub fn validate(value: &Value) -> Validation {
    let policy = value
        .as_object()
        .filter(|row| {
            fields(
                row,
                "version network methods catalogs assignments system_exceptions",
            )
        })
        .filter(|row| row.get("version").and_then(Value::as_i64) == Some(1))
        .ok_or("Invalid KedrTM policy")?;
    let network = policy
        .get("network")
        .and_then(Value::as_object)
        .ok_or("Invalid network settings")?;
    let (mut reserved_ports, subnets) = network::validate(network)?;
    let [methods, catalogs, assignments] = ["methods", "catalogs", "assignments"].map(|key| {
        policy
            .get(key)
            .and_then(Value::as_array)
            .filter(|rows| rows.len() <= MAX_COLLECTION)
    });
    let (Some(methods), Some(catalogs), Some(assignments)) = (methods, catalogs, assignments)
    else {
        return Err("Invalid policy collections");
    };
    let methods = methods::validate(methods, &mut reserved_ports)?;
    if let Some(exceptions) = policy.get("system_exceptions") {
        let entries = exceptions.as_object().ok_or("Invalid system exceptions")?;
        network::validate_excluded(&json!(entries.keys().collect::<Vec<_>>()), &subnets)?;
        for entry in entries.values() {
            let proxy: SystemProxy =
                serde_json::from_value(entry.clone()).map_err(|_| "Invalid system exception")?;
            if !methods
                .get(proxy.method.as_str())
                .is_some_and(|kind| system_proxy_kind(kind))
            {
                return Err("Invalid system proxy");
            }
        }
    }
    let catalogs = catalogs::validate(catalogs)?;
    validate_assignments(assignments, &methods, &catalogs, &subnets)
}

pub(crate) fn mask_module_methods(
    document: &mut Value,
    blocked: &std::collections::BTreeSet<String>,
) {
    if blocked.is_empty() {
        return;
    }
    for method in document["methods"].as_array_mut().unwrap() {
        if method["id"].as_str().is_some_and(|id| blocked.contains(id)) {
            method["enabled"] = Value::Bool(false);
        }
    }
    for row in document["assignments"].as_array_mut().unwrap() {
        let members = row["failover"]
            .as_array()
            .map_or_else(|| std::slice::from_ref(&row["method"]), Vec::as_slice);
        let mut removed = members
            .iter()
            .filter(|id| id.as_str().is_some_and(|id| blocked.contains(id)))
            .cloned()
            .collect::<Vec<_>>();
        if removed.is_empty() {
            continue;
        }
        let total = members.len();
        if let Some(paused) = row["disabled_methods"].as_array() {
            for id in paused {
                if !removed.contains(id) {
                    removed.push(id.clone());
                }
            }
        }
        if removed.len() == total && quic_mode(row) == "off" {
            row.as_object_mut().unwrap().remove("quic_mode");
            row["force_tcp"] = Value::Bool(false);
        }
        row["disabled_methods"] = Value::Array(removed);
    }
}

fn validate_assignments(
    assignments: &[Value],
    methods: &HashMap<&str, &str>,
    catalogs: &HashSet<&str>,
    subnets: &[network::Subnet],
) -> Validation {
    let mut seen = HashMap::new();
    for entry in assignments {
        let row = entry
            .as_object()
            .filter(|row| {
                fields(
                    row,
                    "catalog method network exclude_devices force_tcp quic_mode dns failover kill_switch balance_mode disabled_methods zapret_strategies",
                )
            })
            .ok_or("Invalid assignment")?;
        let catalog = text(row, "catalog");
        if !catalogs.contains(catalog) {
            return Err("Assignment refers to an unknown catalog");
        }
        let method = row
            .get("method")
            .map_or(Some("direct"), Value::as_str)
            .ok_or("Assignment refers to an unknown method")?;
        let mask = match row.get("network") {
            None | Some(Value::Null) => 3,
            Some(value) if value == "tcp" => 1,
            Some(value) if value == "udp" => 2,
            _ => return Err("Duplicate catalog/protocol assignment"),
        };
        let seen_mask = seen.entry(catalog).or_insert(0);
        if *seen_mask & mask != 0 {
            return Err("Duplicate catalog/protocol assignment");
        }
        *seen_mask |= mask;
        check_flag(row, "force_tcp", "Invalid force-TCP flag")?;
        if let Some(mode) = row.get("quic_mode")
            && (row.contains_key("force_tcp")
                || !matches!(mode.as_str(), Some("auto" | "on" | "off")))
        {
            return Err("Invalid QUIC mode");
        }
        if let Some(mode) = row.get("balance_mode") {
            serde_json::from_value::<BalanceMode>(mode.clone())
                .map_err(|_| "Invalid proxy balancing mode")?;
        }
        if let Some(devices) = row.get("exclude_devices") {
            network::validate_excluded(devices, subnets)?;
        }
        if let Some(dns) = row.get("dns") {
            network::validate_dns_resolver(dns, false)?;
        }
        if let Some(chain) = row.get("failover") {
            let chain = chain
                .as_array()
                .filter(|chain| chain.len() <= 8)
                .filter(|chain| {
                    chain
                        .first()
                        .map_or(method == "direct", |first| first == method)
                })
                .filter(|_| row.get("kill_switch").is_some_and(Value::is_boolean))
                .ok_or("Invalid proxy priority list or KillSwitch")?;
            let mut unique = HashSet::new();
            for candidate in chain {
                let candidate = candidate.as_str().unwrap_or_default();
                if methods
                    .get(candidate)
                    .is_none_or(|kind| *kind == "telegram_ws")
                    || !unique.insert(candidate)
                {
                    return Err("Invalid or duplicate failover method");
                }
            }
        } else {
            if row.contains_key("kill_switch") {
                return Err("KillSwitch requires a proxy priority list");
            }
            if method != "direct" && !methods.contains_key(method) {
                return Err("Assignment refers to an unknown method");
            }
        }
        if let Some(disabled) = row.get("disabled_methods") {
            let disabled = disabled
                .as_array()
                .filter(|methods| methods.len() <= 8)
                .ok_or("Invalid disabled proxies for rule")?;
            let mut unique = HashSet::new();
            for id in disabled {
                let id = id.as_str().ok_or("Invalid disabled proxy for rule")?;
                let assigned = row.get("failover").map_or(method == id, |chain| {
                    chain
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|candidate| candidate == id)
                });
                if id == "direct" || !assigned || !unique.insert(id) {
                    return Err("Disabled proxies must be distinct members of the rule");
                }
            }
        }
        if let Some(strategies) = row.get("zapret_strategies") {
            let strategies = strategies
                .as_object()
                .filter(|entries| entries.len() <= 8 && mask != 2)
                .ok_or("Invalid Zapret strategies for rule")?;
            for (id, value) in strategies {
                let assigned = row.get("failover").map_or(method == id, |chain| {
                    chain
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|candidate| candidate == id)
                });
                if !assigned
                    || methods.get(id.as_str()) != Some(&"zapret")
                    || value
                        .as_str()
                        .and_then(crate::transport::zapret::mark)
                        .is_none()
                {
                    return Err("Invalid Zapret strategy or unassigned method");
                }
            }
        }
    }
    Ok(())
}

fn fields(row: &Row, names: &str) -> bool {
    row.keys().all(|name| {
        names
            .split_ascii_whitespace()
            .any(|allowed| name == allowed)
    })
}

fn text<'a>(row: &'a Row, key: &str) -> &'a str {
    row.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn check_flag(row: &Row, key: &str, error: &'static str) -> Validation {
    if row.get(key).is_some_and(|value| !value.is_boolean()) {
        return Err(error);
    }
    Ok(())
}

pub(crate) fn valid_id(id: &str) -> bool {
    id.len() <= 101
        && id.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}
