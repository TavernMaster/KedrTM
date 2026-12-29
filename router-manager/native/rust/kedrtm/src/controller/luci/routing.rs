use super::super::{Settings, modules, openwrt};
use super::icons::{Icons, Target};
use crate::{
    catalog::{self, Format, storage},
    policy, routing,
};
use serde_json::{Map, Value, json};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::Path;

const SCOPES: [&str; 5] = ["aggregate", "category", "ecosystem", "provider", "service"];

pub(super) fn pick(value: &Value, keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .filter_map(|key| value.get(key).map(|row| ((*key).to_owned(), row.clone())))
            .collect(),
    )
}

pub(super) fn project(settings: &Settings, document: &Value) -> Value {
    let icons = Icons::load(settings).unwrap_or_default();
    project_with_icons(settings, document, &icons)
}

pub(super) fn project_with_icons(settings: &Settings, document: &Value, icons: &Icons) -> Value {
    let mut methods = vec![json!({"id":"direct","label":"DIRECT","kind":"direct","enabled":true})];
    let blocked = modules::disabled_methods(settings, document).unwrap_or_default();
    methods.extend(document["methods"].as_array().unwrap().iter().map(|row| {
        let mut view = pick(
            row,
            &["id", "label", "kind", "managed", "enabled", "strategy"],
        );
        icons.project(Target::Proxy, row, &mut view);
        if row["id"].as_str().is_some_and(|id| blocked.contains(id)) {
            view["module_disabled"] = json!(true);
        }
        view
    }));
    let mut selected = HashMap::new();
    for (index, row) in document["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        for network in ["tcp", "udp"] {
            if row["network"].is_null() || row["network"] == network {
                selected.insert((row["catalog"].as_str().unwrap(), network), (index, row));
            }
        }
    }
    let metadata = Metadata::load(settings);
    let revisions = policy::routing_revisions(document);
    let mut items = Vec::new();
    for row in document["catalogs"].as_array().unwrap() {
        let id = row["id"].as_str().unwrap();
        if catalog::geoip::country(id).is_some() {
            continue;
        }
        let mut view = pick(
            row,
            &[
                "id",
                "label",
                "collection",
                "journal_addresses",
                "distribution_hidden",
                "fakeip",
                "format",
                "ownership_scope",
            ],
        );
        let counts = metadata.statistics(row).unwrap_or(Value::Null);
        let patterns = counts["patterns"].as_i64().unwrap_or(-1);
        let rank = routing::scope(id, row.as_object().unwrap()) as usize;
        let custom = super::rule_details::custom(row);
        super::rule_details::project(icons, row, &mut view);
        let title = view["label"].as_str().unwrap_or(id).to_lowercase();
        let display_rank = if row.get("ownership_scope").is_none()
            && (rank > 0 && title.starts_with("categories /")
                || rank == 4 && !id.starts_with("catalog_") && patterns >= 5000)
        {
            1
        } else {
            rank
        };
        if metadata.retired.contains(id)
            && row.get("journal_addresses").is_none()
            && !selected.contains_key(&(id, "tcp"))
            && !selected.contains_key(&(id, "udp"))
            && view["icon_sha256"].is_null()
        {
            continue;
        }
        let descriptor = view.as_object_mut().unwrap();
        descriptor.extend(Map::from_iter([
            ("routing_revision".to_owned(), json!(revisions[id])),
            ("scope".to_owned(), json!(SCOPES[display_rank])),
            ("ownership_scope".to_owned(), json!(SCOPES[rank])),
            ("address_stats".to_owned(), counts),
            ("custom_rule".to_owned(), json!(custom)),
            (
                "customized".to_owned(),
                json!(
                    custom
                        || !metadata.index.is_empty() && !metadata.index.contains_key(id)
                        || row.get("ownership_scope").is_some()
                        || row.get("download_method").is_some()
                ),
            ),
        ]));
        for network in ["tcp", "udp"] {
            let mut route =
                json!({"method":"direct","explicit":false,"exclude_devices":[],"force_tcp":false});
            if let Some(&(index, row)) = selected.get(&(id, network)) {
                let values = pick(
                    row,
                    &[
                        "method",
                        "exclude_devices",
                        "force_tcp",
                        "quic_mode",
                        "dns",
                        "failover",
                        "kill_switch",
                        "balance_mode",
                        "disabled_methods",
                        "zapret_strategies",
                    ],
                );
                route
                    .as_object_mut()
                    .unwrap()
                    .extend(values.as_object().unwrap().clone());
                route["order"] = json!(index);
                if network == "udp" {
                    route.as_object_mut().unwrap().remove("zapret_strategies");
                }
                route["explicit"] = json!(true);
                if row.get("failover").is_some() && row.get("kill_switch").is_none() {
                    route["kill_switch"] = json!(false);
                }
            }
            view[network] = route;
        }
        items.push((display_rank, Reverse(patterns), title, id, view));
    }
    items.sort_by(|left, right| {
        (&left.0, &left.1, &left.2, &left.3).cmp(&(&right.0, &right.1, &right.2, &right.3))
    });
    let categories = items
        .into_iter()
        .enumerate()
        .map(|(order, (_, _, _, _, mut item))| {
            item["display_order"] = json!(order);
            item
        })
        .collect::<Vec<_>>();
    json!({"default_method":"direct","methods":methods,"categories":categories,
        "system_exceptions":document.get("system_exceptions").cloned().unwrap_or_else(|| json!({})),
        "rule_order":routing::catalog_order(document).into_iter()
            .filter(|id| catalog::geoip::country(id).is_none()).collect::<Vec<_>>(),
        "geoip_countries":catalog::geoip::countries().collect::<Vec<_>>(),
        "geoip_rules":super::geoip::project(document)})
}

struct Metadata {
    index: HashMap<String, Value>,
    stats: Value,
    retired: HashSet<String>,
}

impl Metadata {
    fn load(settings: &Settings) -> Self {
        let source: Value = storage::read(&settings.assets.join("index.json")).unwrap_or_default();
        let index = source["catalogs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| Some((row["id"].as_str()?.to_owned(), row.clone())))
            .collect();
        let stats: Value = storage::read(&settings.assets.join("stats.json")).unwrap_or_default();
        let retired = source["retired"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        Self {
            index,
            stats: stats["catalogs"].clone(),
            retired,
        }
    }

    fn statistics(&self, row: &Value) -> Option<Value> {
        let id = row["id"].as_str()?;
        if let Some(seed) = self.index.get(id) {
            let format = |value: &Value| {
                value
                    .get("format")
                    .cloned()
                    .unwrap_or_else(|| json!("binary"))
            };
            let stats = &self.stats[id];
            if row["url"].is_string()
                && row["url"] == seed["url"]
                && format(row) == format(seed)
                && stats["source_sha256"] == seed["seed_sha256"]
                && stats["statistics"]["patterns"].is_u64()
            {
                return Some(stats["statistics"].clone());
            }
        }
        let path = Path::new(row["path"].as_str()?).canonicalize().ok()?;
        catalog::source_statistics(catalog::load(&path, Format::Auto).ok()?).ok()
    }
}

pub(super) fn devices(settings: &Settings, document: &Value) -> Vec<Value> {
    let network = document["network"].as_object().unwrap();
    let Ok((_, subnets)) = policy::network::validate(network) else {
        return Vec::new();
    };
    if settings.openwrt.is_none() {
        return Vec::new();
    }
    let mut names = BTreeMap::<Ipv4Addr, String>::new();
    let mut remember = |ip: &str, label: &str, replace| {
        if let Ok(ip) = ip.parse::<Ipv4Addr>()
            && subnets.iter().any(|subnet| subnet.contains(ip))
            && (replace || !names.contains_key(&ip))
        {
            let label = if label.is_empty() || label == "*" {
                ip.to_string()
            } else {
                label.to_owned()
            };
            names.insert(ip, label);
        }
    };
    let leases = policy::read_regular(Path::new("/tmp/dhcp.leases"), 1 << 20).unwrap_or_default();
    if let Ok(content) = std::str::from_utf8(&leases) {
        for line in content.lines() {
            let mut words = line.split_ascii_whitespace().skip(2);
            if let (Some(ip), Some(label)) = (words.next(), words.next()) {
                remember(ip, label, false);
            }
        }
    }
    let uci = openwrt::command(
        "ubus",
        &["-t", "2", "call", "uci", "get", r#"{"config":"dhcp"}"#],
    )
    .ok()
    .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
    .unwrap_or_default();
    for (_, section) in uci["values"].as_object().into_iter().flatten() {
        if section[".type"] == "host"
            && let Some(ip) = section["ip"].as_str()
        {
            remember(ip, section["name"].as_str().unwrap_or_default(), true);
        }
    }
    names
        .into_iter()
        .map(|(ip, label)| json!({"ip":ip,"label":label}))
        .collect()
}
