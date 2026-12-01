use super::super::{Settings, generation, openwrt};
use crate::{catalog::storage, policy, transport::profiles::invalid};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io;
use std::net::Ipv4Addr;

pub(super) fn initialize(settings: &Settings) -> io::Result<Value> {
    let _lock = policy::acquire_lock(&settings.policy_lock, None)?;
    match policy::load_file(&settings.policy) {
        Ok((data, _)) => {
            Ok(json!({"initialized":true,"revision":generation::hash(&data),"changed":false}))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let candidate = draft(settings)?;
            let mut bytes = serde_json::to_vec_pretty(&candidate)?;
            bytes.push(b'\n');
            let mut response = policy::initialize_policy(
                &settings.policy,
                &settings.policy_lock,
                &settings.backup_root,
                &_lock,
                &bytes,
            )?;
            response["initialized"] = json!(true);
            Ok(response)
        }
        Err(error) => Err(error),
    }
}

fn draft(settings: &Settings) -> io::Result<Value> {
    let network = if let Some(network) = &settings.initial_network {
        network.clone()
    } else {
        discover()?
    };
    let mut candidates = Vec::new();
    let mut ids = BTreeSet::new();
    let inventory_file = settings.assets.join("index.json");
    let inventory = match policy::read_regular(&inventory_file, 1 << 20) {
        Ok(raw) => serde_json::from_slice::<Value>(&raw)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => json!({"version":1,"catalogs":[]}),
        Err(error) => return Err(error),
    };
    if inventory["version"] != 1 {
        return Err(invalid("Invalid initial catalog inventory"));
    }
    let lists = inventory["catalogs"]
        .as_array()
        .filter(|items| items.len() <= 4096)
        .ok_or_else(|| invalid("Invalid initial catalog inventory"))?;
    for row in lists {
        let id = row["id"]
            .as_str()
            .filter(|id| policy::valid_id(id) && ids.insert(*id))
            .ok_or_else(|| invalid("Invalid initial catalog ID"))?;
        if !row["label"].is_string()
            || !row["fakeip"].is_boolean()
            || row["url"].is_string() == row["file"].is_string()
        {
            return Err(invalid("Invalid initial catalog descriptor"));
        }
        let mut catalog = super::routing::pick(row, &["id", "label", "fakeip", "format", "url"]);
        if let Some(path) = row["file"].as_str() {
            if path != format!("local/{id}.json") || catalog["format"] != "source" {
                return Err(invalid("Invalid local initial catalog"));
            }
            let bytes = policy::read_regular(&settings.assets.join(path), 8 << 20)?;
            let checksum = generation::hash(&bytes);
            if row["sha256"] != checksum {
                return Err(invalid("Initial catalog checksum mismatch"));
            }
            let root = settings
                .policy
                .with_file_name("catalogs")
                .join("_defaults")
                .join(id);
            storage::mkdirs(&root)?;
            let final_path = root.join(format!("{checksum}.json"));
            match policy::read_regular(&final_path, 8 << 20) {
                Ok(existing) if existing == bytes => (),
                Ok(_) => return Err(invalid("Initial catalog snapshot changed")),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    storage::write(&final_path, &bytes)?
                }
                Err(error) => return Err(error),
            }
            catalog["path"] = json!(final_path);
        }
        candidates.push(catalog);
    }
    let result =
        json!({"version":1,"network":network,"methods":[],"assignments":[],"catalogs":candidates});
    policy::validate(&result).map_err(invalid)?;
    Ok(result)
}

fn discover() -> io::Result<Value> {
    let status = |net| {
        let raw = openwrt::command("ifstatus", &[net])?;
        serde_json::from_slice::<Value>(&raw).map_err(io::Error::from)
    };
    let wan = status("wan")?;
    let lan = status("lan")?;
    let subnets = lan["ipv4-address"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let address = row["address"].as_str()?.parse::<Ipv4Addr>().ok()?;
            let length = row["mask"].as_u64().filter(|n| (8..=32).contains(n))? as u32;
            let network = Ipv4Addr::from(u32::from(address) & (u32::MAX << (32 - length)));
            Some(format!("{network}/{length}"))
        })
        .collect::<Vec<_>>();
    let wan = wan["l3_device"]
        .as_str()
        .ok_or_else(|| invalid("OpenWrt WAN interface is not ready"))?;
    let lan = lan["l3_device"]
        .as_str()
        .ok_or_else(|| invalid("OpenWrt LAN interface is not ready"))?;
    Ok(
        json!({"wan":wan,"lan_devices":[lan],"lan_ipv4":subnets,"dns_address":"127.0.0.43",
        "dns_port":53,"tproxy_port":1604,"api_address":"127.0.0.1","api_port":9093,"probe_port":1084}),
    )
}
