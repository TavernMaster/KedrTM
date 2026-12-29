use super::{Row, fields, network, valid_id, validate};
use crate::{
    catalog::{digest, frame},
    transport::profiles::invalid,
};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::io::{self, Read, Write};

pub fn serve(mut input: impl Read, output: impl Write) -> io::Result<()> {
    let result = (|| {
        let request = frame::read(&mut input, super::MAX_REQUEST as usize)?;
        let row = request
            .as_object()
            .filter(|row| fields(row, "policy operation") && row.len() == 2)
            .ok_or_else(|| invalid("Invalid policy operation"))?;
        let mut policy = row["policy"].clone();
        validate(&policy).map_err(invalid)?;
        if row["operation"] == json!({"operation":"public"}) {
            return Ok(public(&policy));
        }
        apply(&mut policy, &row["operation"])?;
        Ok(json!({"policy":policy}))
    })();
    frame::reply(output, result)
}

pub(crate) fn apply(policy: &mut Value, edit: &Value) -> io::Result<()> {
    edit_policy(policy, edit)?;
    validate(policy).map_err(invalid)
}

pub(crate) fn apply_routing_edits(policy: &mut Value, edits: &[Value]) -> io::Result<()> {
    for edit in edits {
        if !is_routing_edit(edit) {
            return Err(invalid("Invalid routing draft"));
        }
        edit_policy(policy, edit)?;
    }
    validate(policy).map_err(invalid)
}

pub(crate) fn is_routing_edit(edit: &Value) -> bool {
    matches!(
        edit["operation"].as_str(),
        Some("assign" | "unassign_rule" | "set_catalog_fakeip" | "system_exceptions")
    )
}

pub(crate) fn routing_revisions(policy: &Value) -> HashMap<&str, String> {
    let mut by_catalog = HashMap::<_, Vec<_>>::new();
    for row in policy["assignments"].as_array().unwrap() {
        by_catalog
            .entry(row["catalog"].as_str().unwrap())
            .or_default()
            .push(row);
    }
    policy["catalogs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|catalog| {
            let id = catalog["id"].as_str().unwrap();
            let assigned = by_catalog.get(id).map_or(&[][..], Vec::as_slice);
            (id, routing_fingerprint(catalog, assigned))
        })
        .collect()
}

pub(crate) fn routing_revision(policy: &Value, catalog: &Value) -> String {
    let assigned = policy["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["catalog"] == catalog["id"])
        .collect::<Vec<_>>();
    routing_fingerprint(catalog, &assigned)
}

fn routing_fingerprint(catalog: &Value, assigned: &[&Value]) -> String {
    let hidden = catalog["distribution_hidden"] == true;
    let fakeip = catalog["fakeip"] != false;
    let scope = serde_json::to_vec(&(hidden, fakeip, assigned)).expect("a routing scope is JSON");
    digest::sha256(&scope)
}

fn edit_policy(policy: &mut Value, edit: &Value) -> io::Result<()> {
    let operation = edit
        .as_object()
        .ok_or_else(|| invalid("Invalid policy operation"))?;
    match operation.get("operation").and_then(Value::as_str) {
        Some("assign") => assign(policy, operation)?,
        Some("system_exceptions") if operation.len() == 2 && operation.contains_key("devices") => {
            if operation["devices"] == json!({}) {
                policy.as_object_mut().unwrap().remove("system_exceptions");
            } else {
                policy["system_exceptions"] = operation["devices"].clone();
            }
        }
        Some("set_catalog_fakeip") => set_catalog_fakeip(policy, operation)?,
        Some("upsert_method" | "enable_method" | "remove_method" | "telegram_fallback") => {
            edit_method(policy, operation)?;
        }
        Some("dns") => edit_dns(policy, operation)?,
        Some("unassign_rule") if operation.len() == 2 => {
            let id = operation
                .get("catalog")
                .and_then(Value::as_str)
                .filter(|id| valid_id(id))
                .ok_or_else(|| invalid("Invalid rule removal"))?;
            unassign(policy, std::slice::from_ref(&id))?;
        }
        _ => return Err(invalid("Unknown policy operation")),
    }
    Ok(())
}

fn set_catalog_fakeip(policy: &mut Value, operation: &Row) -> io::Result<()> {
    let bad = || invalid("Invalid catalog FakeIP operation");
    if !fields(operation, "operation catalog enabled") {
        return Err(bad());
    }
    let id = operation
        .get("catalog")
        .and_then(Value::as_str)
        .filter(|id| valid_id(id))
        .ok_or_else(bad)?;
    let enabled = operation
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(bad)?;
    let catalog = policy["catalogs"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["id"] == id)
        .ok_or_else(|| invalid("Unknown rule in distribution"))?;
    if (catalog["fakeip"] != false) != enabled {
        catalog["fakeip"] = json!(enabled);
    }
    Ok(())
}

fn assign(policy: &mut Value, operation: &Row) -> io::Result<()> {
    let bad = || invalid("Invalid assignment operation");
    if !fields(
        operation,
        "operation catalog method network exclude_devices force_tcp quic_mode dns failover kill_switch balance_mode disabled_methods zapret_strategies",
    ) {
        return Err(bad());
    }
    let id = operation
        .get("catalog")
        .and_then(Value::as_str)
        .ok_or_else(bad)?;
    let method = operation.get("method").ok_or_else(bad)?;
    let protocol = match operation.get("network") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .filter(|name| matches!(*name, "tcp" | "udp"))
                .ok_or_else(|| invalid("Invalid assignment protocol"))?,
        ),
    };
    if method.is_null()
        && (!fields(operation, "operation catalog method network")
            || !policy["catalogs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["id"] == id))
    {
        return Err(invalid("Invalid assignment removal"));
    }
    let rows = policy["assignments"].as_array_mut().unwrap();
    if protocol.is_some()
        && let Some(index) = rows
            .iter()
            .position(|entry| entry["catalog"] == id && entry["network"].is_null())
    {
        let mut tcp = rows[index].clone();
        let mut udp = tcp.clone();
        tcp["network"] = json!("tcp");
        udp["network"] = json!("udp");
        let tcp_fields = tcp.as_object_mut().unwrap();
        tcp_fields.remove("quic_mode");
        tcp_fields.remove("force_tcp");
        udp.as_object_mut().unwrap().remove("zapret_strategies");
        rows.splice(index..=index, [tcp, udp]);
    }
    let selected = |entry: &Value| {
        entry["catalog"] == id && protocol.is_none_or(|proto| entry["network"] == proto)
    };
    if method.is_null() {
        rows.retain(|entry| !selected(entry));
        return Ok(());
    }
    if !rows.iter().any(selected) {
        let mut row = json!({"catalog":id,"method":method});
        if let Some(protocol) = protocol {
            row["network"] = json!(protocol);
        }
        rows.push(row);
    }
    for entry in rows.iter_mut().filter(|entry| selected(entry)) {
        let row = entry.as_object_mut().unwrap();
        row.insert("method".to_owned(), method.clone());
        if let Some(mode) = operation.get("quic_mode") {
            if operation.contains_key("force_tcp") {
                return Err(bad());
            }
            row.remove("force_tcp");
            row.remove("quic_mode");
            match mode.as_str() {
                Some("auto") => (),
                // Keep manual blocking readable by earlier releases.
                Some("off") => {
                    row.insert("force_tcp".into(), json!(true));
                }
                Some("on") => {
                    row.insert("quic_mode".into(), mode.clone());
                }
                _ => return Err(invalid("Invalid QUIC mode")),
            }
        } else if operation.contains_key("force_tcp") {
            row.remove("quic_mode");
        }
        for key in [
            "exclude_devices",
            "force_tcp",
            "failover",
            "kill_switch",
            "balance_mode",
            "dns",
            "disabled_methods",
            "zapret_strategies",
        ] {
            if let Some(value) = operation.get(key) {
                if matches!(
                    key,
                    "dns" | "disabled_methods" | "zapret_strategies" | "balance_mode"
                ) && value.is_null()
                    || key == "disabled_methods" && value.as_array().is_some_and(Vec::is_empty)
                    || key == "zapret_strategies" && value.as_object().is_some_and(Map::is_empty)
                {
                    row.remove(key);
                } else {
                    row.insert(key.to_owned(), value.clone());
                }
            }
        }
        if !operation.contains_key("disabled_methods") {
            prune_disabled(entry);
        }
        if !operation.contains_key("zapret_strategies") {
            prune_zapret(entry);
        }
    }
    Ok(())
}

pub(crate) fn prune_zapret(assignment: &mut Value) {
    let row = assignment.as_object_mut().unwrap();
    if let Some(mut strategies) = row.remove("zapret_strategies") {
        let entries = strategies.as_object_mut().unwrap();
        entries.retain(|id, _| {
            row.get("failover").map_or(row["method"] == *id, |chain| {
                chain
                    .as_array()
                    .is_some_and(|members| members.iter().any(|member| member == id.as_str()))
            })
        });
        if !entries.is_empty() {
            row.insert("zapret_strategies".into(), strategies);
        }
    }
}

pub(crate) fn prune_disabled(assignment: &mut Value) {
    let row = assignment.as_object_mut().unwrap();
    if let Some(mut disabled) = row.remove("disabled_methods") {
        let list = disabled.as_array_mut().unwrap();
        list.retain(|id| {
            row.get("failover").map_or(row["method"] == *id, |chain| {
                chain.as_array().is_some_and(|members| members.contains(id))
            })
        });
        if !list.is_empty() {
            row.insert("disabled_methods".into(), disabled);
        }
    }
}

fn edit_method(policy: &mut Value, operation: &Row) -> io::Result<()> {
    let bad = || invalid("Invalid method operation");
    let action = operation["operation"].as_str().unwrap();
    if action == "upsert_method" {
        let method = operation
            .get("method")
            .filter(|method| method.is_object() && operation.len() == 2)
            .ok_or_else(bad)?;
        let id = method["id"]
            .as_str()
            .filter(|id| valid_id(id))
            .ok_or_else(|| invalid("Invalid policy identifier"))?;
        let methods = policy["methods"].as_array_mut().unwrap();
        if let Some(old) = methods.iter_mut().find(|old| old["id"] == id) {
            *old = method.clone();
        } else {
            methods.push(method.clone());
        }
        return Ok(());
    }
    let id = operation
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(bad)?;
    let methods = policy["methods"].as_array().unwrap();
    let index = methods
        .iter()
        .position(|item| item["id"] == id)
        .ok_or_else(|| invalid("Method not found"))?;
    match action {
        "enable_method" if operation.len() == 3 && operation.get("enabled").is_some() => {
            policy["methods"][index]["enabled"] = operation["enabled"].clone();
        }
        "telegram_fallback" if operation.len() == 3 && operation.get("fallback").is_some() => {
            if methods[index]["kind"] != "telegram_ws" {
                return Err(invalid("Only Telegram WS has a fallback setting"));
            }
            policy["methods"][index]["fallback"] = operation["fallback"].clone();
        }
        "remove_method" if operation.len() == 2 => {
            let assigned = policy["assignments"].as_array().unwrap().iter().any(|row| {
                row["method"] == id
                    || row["failover"]
                        .as_array()
                        .is_some_and(|chain| chain.iter().any(|method| method == id))
            });
            if assigned || methods.iter().any(|item| item["fallback"] == id) {
                return Err(invalid("Method is used by categories or another method"));
            }
            policy["methods"].as_array_mut().unwrap().remove(index);
        }
        _ => return Err(bad()),
    }
    Ok(())
}

fn edit_dns(policy: &mut Value, operation: &Row) -> io::Result<()> {
    if !fields(operation, "operation settings block_quic") {
        return Err(invalid("Invalid DNS operation"));
    }
    let settings = operation
        .get("settings")
        .ok_or_else(|| invalid("Invalid DNS operation"))?;
    network::validate_dns(settings).map_err(invalid)?;
    let mut settings = settings.as_object().unwrap().clone();
    for key in ["upstream", "bootstrap"] {
        if let Some(resolver) = settings.get_mut(key) {
            let kind = resolver["type"].as_str().unwrap();
            let mut expanded = json!({
                "type":kind,
                "server":network::dns_name(resolver["server"].as_str().unwrap()).map_err(invalid)?,
                "server_port":resolver["server_port"].as_u64().unwrap_or(match kind {
                    "https" => 443, "tls" => 853, _ => 53,
                }),
            });
            if kind == "https" {
                expanded["path"] = json!(resolver["path"].as_str().unwrap_or("/dns-query"));
            }
            if let Some(name) = resolver["tls"]["server_name"].as_str() {
                expanded["tls"] = json!({"server_name":network::dns_name(name).map_err(invalid)?});
            }
            *resolver = expanded;
        }
    }
    let net = policy["network"].as_object_mut().unwrap();
    if !settings.is_empty() || net.contains_key("dns") || !operation.contains_key("block_quic") {
        net.insert("dns".to_owned(), Value::Object(settings));
    }
    match operation.get("block_quic") {
        Some(Value::Bool(true)) => {
            net.insert("block_quic".to_owned(), json!(true));
        }
        Some(Value::Bool(false)) => {
            net.remove("block_quic");
        }
        None => (),
        _ => return Err(invalid("Invalid QUIC flag")),
    }
    Ok(())
}

pub(super) fn unassign(policy: &mut Value, ids: &[&str]) -> io::Result<()> {
    let catalogs = policy["catalogs"].as_array_mut().unwrap();
    if ids
        .iter()
        .any(|id| !catalogs.iter().any(|row| row["id"] == *id))
    {
        return Err(invalid("Unknown rule in distribution"));
    }
    for row in catalogs {
        if ids.contains(&row["id"].as_str().unwrap()) && row.get("path").is_some() {
            row["distribution_hidden"] = json!(true);
        }
    }
    policy["assignments"]
        .as_array_mut()
        .unwrap()
        .retain(|row| !ids.contains(&row["catalog"].as_str().unwrap()));
    Ok(())
}

pub(crate) fn public_methods(policy: &Value) -> Vec<Value> {
    policy["methods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|option| {
            let source = option.as_object().unwrap();
            let mut safe = source.clone();
            safe.remove("credential_ref");
            safe.insert(
                "credential_configured".to_owned(),
                json!(source.contains_key("credential_ref")),
            );
            Value::Object(safe)
        })
        .collect()
}

pub(crate) fn public(policy: &Value) -> Value {
    let catalogs = policy["catalogs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let safe = entry
                .as_object()
                .unwrap()
                .iter()
                .filter(|(key, _)| {
                    matches!(
                        key.as_str(),
                        "id" | "label"
                            | "collection"
                            | "distribution_hidden"
                            | "fakeip"
                            | "format"
                            | "ownership_scope"
                    )
                })
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect::<Row>();
            Value::Object(safe)
        })
        .collect::<Vec<_>>();
    let mut result = json!({"methods":public_methods(policy),"catalogs":catalogs,"assignments":policy["assignments"]});
    if let Some(devices) = policy.get("system_exceptions") {
        result["system_exceptions"] = devices.clone();
    }
    result
}
