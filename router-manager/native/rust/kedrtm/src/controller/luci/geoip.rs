use crate::{catalog, catalog::geoip, policy, transport::profiles::invalid};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io;

use super::super::{Settings, modules};

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Block { country: String },
    Route { country: String, method: String },
    Remove { country: String },
}

fn request(arguments: &Value) -> io::Result<(Value, Action)> {
    let action: Action = serde_json::from_value(arguments.clone())?;
    let code = match &action {
        Action::Block { country } | Action::Remove { country } => country,
        Action::Route { country, method } => {
            if method == "direct" || !policy::valid_id(method) {
                return Err(invalid("Invalid GeoIP proxy"));
            }
            country
        }
    };
    if !geoip::countries().any(|known| known == code) {
        return Err(invalid("Unknown GeoIP country"));
    }
    Ok((geoip::descriptor(code), action))
}

pub(in crate::controller) fn verify(arguments: &Value) -> io::Result<()> {
    request(arguments).map(drop)
}

pub(in crate::controller) fn change(
    settings: &Settings,
    document: &mut Value,
    revision: &str,
    arguments: &Value,
) -> io::Result<()> {
    let (descriptor, action) = request(arguments)?;
    let id = &descriptor["id"];
    if matches!(action, Action::Remove { .. }) {
        document["assignments"]
            .as_array_mut()
            .unwrap()
            .retain(|row| row["catalog"] != *id);
        document["catalogs"]
            .as_array_mut()
            .unwrap()
            .retain(|row| row["id"] != *id);
        return Ok(());
    }
    let row = match action {
        Action::Block { .. } => json!({
            "catalog":id,"method":"direct","failover":[],"kill_switch":true
        }),
        Action::Route { method, .. } => {
            if !document["methods"].as_array().unwrap().iter().any(|row| {
                row["id"] == method && row["enabled"] != false && row["kind"] != "telegram_ws"
            }) || modules::disabled_methods(settings, document)?.contains(method.as_str())
            {
                return Err(invalid("geoip_proxy_unavailable"));
            }
            json!({"catalog":id,"method":method})
        }
        Action::Remove { .. } => unreachable!(),
    };
    if !document["catalogs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["id"] == *id)
    {
        let configuration = settings.policy.parent().unwrap();
        let root = configuration.join("catalogs");
        let load = || catalog::remote_binary(&root, &descriptor);
        if load()?.is_none() {
            catalog::refresh_catalog(
                configuration,
                settings.catalog_worker.as_deref(),
                document,
                &descriptor,
                revision,
                true,
            )
            .map_err(|error| {
                eprintln!("GeoIP {}: {error}", id.as_str().unwrap());
                invalid("geoip_source_unavailable")
            })?;
            if load()?.is_none() {
                return Err(invalid("geoip_source_unavailable"));
            }
        }
        document["catalogs"]
            .as_array_mut()
            .unwrap()
            .push(descriptor);
    }
    let assignments = document["assignments"].as_array_mut().unwrap();
    assignments.retain(|assignment| assignment["catalog"] != row["catalog"]);
    assignments.push(row);
    Ok(())
}

pub(super) fn project(document: &Value) -> Vec<Value> {
    document["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| {
            let country = geoip::country(row["catalog"].as_str()?)?;
            Some(if geoip::blocked(row) {
                json!({"country":country,"action":"block"})
            } else {
                json!({"country":country,"action":"route","method":row["method"]})
            })
        })
        .collect()
}
