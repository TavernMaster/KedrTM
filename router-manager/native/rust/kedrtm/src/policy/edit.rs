use super::{Row, fields, network, valid_id, validate};
use crate::{catalog::frame, profiles::invalid};
use serde_json::{Value, json};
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
    let operation = edit
        .as_object()
        .ok_or_else(|| invalid("Invalid policy operation"))?;
    match operation.get("operation").and_then(Value::as_str) {
        Some("assign") => assign(policy, operation)?,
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
    validate(policy).map_err(invalid)
}

fn assign(policy: &mut Value, operation: &Row) -> io::Result<()> {
    let bad = || invalid("Invalid assignment operation");
    if !fields(
        operation,
        "operation catalog method network exclude_devices force_tcp dns failover kill_switch disabled_methods",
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
        for key in [
            "exclude_devices",
            "force_tcp",
            "failover",
            "kill_switch",
            "dns",
            "disabled_methods",
        ] {
            if let Some(value) = operation.get(key) {
                if (key == "dns" || key == "disabled_methods") && value.is_null()
                    || key == "disabled_methods" && value.as_array().is_some_and(Vec::is_empty)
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
    }
    Ok(())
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

pub(crate) fn public(policy: &Value) -> Value {
    let methods = policy["methods"]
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
        .collect::<Vec<_>>();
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
    json!({"methods":methods,"catalogs":catalogs,"assignments":policy["assignments"]})
}
