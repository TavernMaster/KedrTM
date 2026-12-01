use super::{digest, editor, policy_source};
use crate::{routing, transport::profiles::invalid};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::IpAddr,
    path::Path,
};

const SOURCE_BUDGET: usize = 8 << 20;
const COMPARISONS: usize = 2_000_000;

pub(crate) struct Projection {
    pub rules: Value,
    pub public: Value,
    pub dependency: String,
    retained: Vec<Retained>,
}

#[derive(serde::Serialize)]
struct Retained {
    path: Vec<usize>,
    field: &'static str,
    values: Vec<String>,
}

struct Leaf<'a> {
    path: Vec<usize>,
    node: &'a Value,
    guards: Vec<&'a Value>,
    opaque: bool,
}

#[derive(Default)]
struct Field {
    hidden: BTreeMap<String, BTreeSet<String>>,
    conditional: BTreeMap<String, BTreeSet<String>>,
}

pub(crate) fn project(
    root: &Path,
    assets: &Path,
    document: &Value,
    item: &Value,
    source: &Value,
) -> io::Result<Projection> {
    let mut fields = BTreeMap::<(Vec<usize>, &str), Field>::new();
    let mut issues = Vec::new();
    let mut dependencies = Vec::new();
    let mut targets = Vec::new();
    collect(&source["rules"], &[], &[], false, &mut targets);
    let id = item["id"].as_str().unwrap();
    let mut bytes = 0;
    let mut remaining = COMPARISONS;
    for owner in document["catalogs"].as_array().unwrap() {
        let name = owner["id"].as_str().unwrap();
        if name == id {
            continue;
        }
        let transports = precedence(document, item, owner);
        if transports.is_empty() {
            continue;
        }
        let Ok(own) = policy_source(root, assets, document, owner) else {
            issues.push(json!({"catalog":name,"reason":"source_unavailable_or_too_complex"}));
            dependencies.push(json!([name, "unavailable"]));
            continue;
        };
        dependencies.push(json!([name, own.identity(owner)?]));
        bytes = usize::saturating_add(bytes, own.binary.len());
        if bytes > SOURCE_BUDGET || remaining == 0 {
            issues.push(json!({"catalog":name,"reason":"projection_budget_or_complexity"}));
            break;
        }
        let mut leaves = Vec::new();
        collect(&own.effective["rules"], &[], &[], false, &mut leaves);
        if leaves.iter().any(|leaf| leaf.opaque) {
            issues.push(json!({"catalog":name,"reason":"opaque_owner_predicate"}));
        }
        'comparisons: for leaf in &leaves {
            let mut constraints: Vec<_> = leaf.guards.clone();
            constraints.push(leaf.node);
            for target in &targets {
                let qualified = network_relation(target, &transports);
                if qualified == Some(false)
                    || constraints
                        .iter()
                        .any(|node| network_disjoint(target, node))
                {
                    continue;
                }
                let complete = qualified == Some(true)
                    && !target.opaque
                    && !leaf.opaque
                    && implies(target, leaf.node, true)
                    && leaf.guards.iter().all(|node| implies(target, node, false));
                for selector in editor::SELECTORS {
                    for address in values(&target.node[selector]) {
                        if remaining == 0 {
                            break 'comparisons;
                        }
                        for other in editor::SELECTORS {
                            for candidate in values(&leaf.node[other]) {
                                if remaining == 0 {
                                    break 'comparisons;
                                }
                                remaining -= 1;
                                let full = covers(selector, address, other, candidate);
                                if full || covers(other, candidate, selector, address) {
                                    let field =
                                        fields.entry((target.path.clone(), selector)).or_default();
                                    let addresses = if full && complete {
                                        &mut field.hidden
                                    } else {
                                        &mut field.conditional
                                    };
                                    addresses
                                        .entry(address.to_owned())
                                        .or_default()
                                        .insert(name.to_owned());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let mut rules = source.clone();
    let mut published = Vec::new();
    let mut retained = Vec::new();
    let mut owner_ids = BTreeSet::new();
    let mut hidden_count = 0;
    let mut conditional_count = 0;
    for ((path, selector), mut item) in fields {
        for value in item.hidden.keys() {
            item.conditional.remove(value);
        }
        let owners = item.hidden.values().flatten().collect::<BTreeSet<_>>();
        let conditional = item.conditional.values().flatten().collect::<BTreeSet<_>>();
        owner_ids.extend(owners.iter().chain(&conditional).map(|id| (**id).clone()));
        hidden_count += item.hidden.len();
        conditional_count += usize::from(!conditional.is_empty());
        published.push(json!({"path":path,"field":selector,"hidden":item.hidden.len(),
            "conditional":!conditional.is_empty(),"owners":owners,"conditional_owners":conditional}));
        if !item.hidden.is_empty() {
            let node = node_mut(&mut rules, &path);
            let hidden = values(&node[selector])
                .filter(|value| item.hidden.contains_key(*value))
                .map(str::to_owned)
                .collect();
            node[selector] = json!(
                values(&node[selector])
                    .filter(|value| !item.hidden.contains_key(*value))
                    .collect::<Vec<_>>()
            );
            retained.push(Retained {
                path,
                field: selector,
                values: hidden,
            });
        }
    }
    let owners: Vec<_> = document["catalogs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| {
            let id = item["id"].as_str().unwrap();
            owner_ids
                .contains(id)
                .then(|| json!({"id":id,"label":item["label"].as_str().unwrap_or(id)}))
        })
        .collect();
    let public = json!({"version":1,"fields":published,"owners":owners,"hidden":hidden_count,
        "conditional_fields":conditional_count,"complete":issues.is_empty() && conditional_count==0,
        "issues":issues});
    let dependency = digest::sha256(&serde_json::to_vec(&dependencies)?);
    Ok(Projection {
        rules,
        public,
        retained,
        dependency,
    })
}

impl Projection {
    pub fn edit_dependency(&self) -> io::Result<String> {
        Ok(digest::sha256(&serde_json::to_vec(&(
            &self.retained,
            &self.public,
        ))?))
    }

    pub fn restore(&self, edit: &mut Value) -> io::Result<()> {
        let path = if let Some(path) = edit.get("rule_path") {
            serde_json::from_value::<Vec<usize>>(path.clone())?
        } else {
            editor::entry_index(&edit["rule_index"])
                .into_iter()
                .collect()
        };
        if path.is_empty() {
            return Ok(());
        }
        if edit["operation"] == "remove_rule"
            && self.retained.iter().any(|row| row.path.starts_with(&path))
        {
            return Err(invalid(
                "Condition contains delegated addresses; edit its visible list instead",
            ));
        }
        let Some(retained) = self
            .retained
            .iter()
            .find(|row| row.path == path && edit["field"] == row.field)
        else {
            return Ok(());
        };
        if edit["operation"] == "replace" {
            let mut values = if edit["value"]
                .as_str()
                .is_some_and(|value| value.trim().is_empty())
            {
                Vec::new()
            } else {
                editor::normalize_lines(retained.field, &edit["value"])?
            };
            for value in &retained.values {
                if !values.contains(value) {
                    values.push(value.clone());
                }
            }
            edit["value"] = json!(values.join("\n"));
        } else if edit["operation"] == "remove"
            && retained
                .values
                .contains(&editor::normalize(retained.field, &edit["value"])?)
        {
            return Err(invalid("Edit delegated addresses in their owning catalog"));
        }
        Ok(())
    }
}

fn precedence(document: &Value, target: &Value, owner: &Value) -> Vec<&'static str> {
    let rank = |row: &Value| routing::scope(row["id"].as_str().unwrap(), row.as_object().unwrap());
    let target_rank = rank(target);
    let owner_rank = rank(owner);
    if owner_rank < target_rank {
        return Vec::new();
    }
    let priority = |item: &Value, protocol: &str, exception: bool| {
        document["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                row["catalog"] == item["id"]
                    && (row["network"].is_null() || row["network"] == protocol)
            })
            .map(|(index, row)| {
                (
                    if row["method"] == "direct" {
                        0
                    } else if exception
                        && row["exclude_devices"]
                            .as_array()
                            .is_some_and(|devices| !devices.is_empty())
                    {
                        1
                    } else {
                        2
                    },
                    index,
                )
            })
            .min()
    };
    ["tcp", "udp"]
        .into_iter()
        .filter(|protocol| {
            let a = priority(target, protocol, true);
            let b = priority(owner, protocol, false);
            owner_rank > target_rank
                || b.is_some_and(|b| a.is_none_or(|a| b < a))
                || a.is_none() && b.is_none() && owner["id"].as_str() < target["id"].as_str()
        })
        .collect()
}

fn collect<'a>(
    rules: &'a Value,
    path: &[usize],
    guards: &[&'a Value],
    opaque: bool,
    output: &mut Vec<Leaf<'a>>,
) {
    let Some(rows) = rules.as_array() else {
        return;
    };
    for (index, node) in rows.iter().enumerate() {
        let mut next = path.to_vec();
        next.push(index);
        collect_node(node, next, guards.to_vec(), opaque, output);
    }
}

fn collect_node<'a>(
    node: &'a Value,
    path: Vec<usize>,
    guards: Vec<&'a Value>,
    opaque: bool,
    output: &mut Vec<Leaf<'a>>,
) {
    let opaque = opaque || node["invert"] == true;
    if node["type"] != "logical" {
        output.push(Leaf {
            path,
            node,
            guards,
            opaque,
        });
        return;
    }
    let children = node["rules"].as_array().unwrap();
    for (index, entry) in children.iter().enumerate() {
        let mut next = path.clone();
        next.push(index);
        let mut conditions = guards.clone();
        if node["mode"] == "and" {
            conditions.extend(
                children
                    .iter()
                    .enumerate()
                    .filter(|(child, _)| *child != index)
                    .map(|(_, node)| node),
            );
        }
        collect_node(entry, next, conditions, opaque, output);
    }
}

fn node_mut<'a>(source: &'a mut Value, path: &[usize]) -> &'a mut Value {
    let mut node = source;
    for &index in path {
        node = &mut node["rules"][index];
    }
    node
}

fn values(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_array()
        .map_or(std::slice::from_ref(value), Vec::as_slice)
        .iter()
        .filter_map(Value::as_str)
}

fn network_relation(leaf: &Leaf<'_>, transports: &[&str]) -> Option<bool> {
    let any = leaf
        .guards
        .iter()
        .copied()
        .chain([leaf.node])
        .filter_map(|row| row.get("network"))
        .map(|network| {
            values(network)
                .filter(|n| *n == "tcp" || *n == "udp")
                .collect::<BTreeSet<_>>()
        })
        .reduce(|left, right| left.intersection(&right).copied().collect())
        .unwrap_or_else(|| BTreeSet::from(["tcp", "udp"]));
    if any.is_empty() || any.iter().all(|network| !transports.contains(network)) {
        Some(false)
    } else if any.iter().all(|network| transports.contains(network)) {
        Some(true)
    } else {
        None
    }
}

fn network_disjoint(target: &Leaf<'_>, owner: &Value) -> bool {
    let network: Vec<_> = values(&owner["network"]).collect();
    !network.is_empty() && network_relation(target, &network) == Some(false)
}

fn implies(target: &Leaf<'_>, owner: &Value, matched_address: bool) -> bool {
    if target.guards.contains(&owner) {
        return true;
    }
    let Some(fields) = owner.as_object() else {
        return false;
    };
    fields.iter().all(|(field, value)| match field.as_str() {
        "invert" => *value == false,
        "type" => *value != "logical",
        "network" => network_relation(target, &values(value).collect::<Vec<_>>()) == Some(true),
        selector if editor::SELECTORS.contains(&selector) => matched_address,
        _ => target
            .guards
            .iter()
            .copied()
            .chain([target.node])
            .any(|node| node.get(field) == Some(value)),
    })
}

fn covers(field: &str, value: &str, other: &str, pattern: &str) -> bool {
    if field == other && value == pattern {
        return true;
    }
    match (field, other) {
        ("domain" | "domain_suffix", "domain_suffix") => {
            let domain = value.trim_start_matches('.');
            let suffix = pattern.trim_start_matches('.');
            (domain == suffix && (!pattern.starts_with('.') || value.starts_with('.')))
                || domain
                    .strip_suffix(suffix)
                    .is_some_and(|part| part.ends_with('.'))
        }
        ("domain" | "domain_suffix" | "domain_keyword", "domain_keyword") => {
            value.contains(pattern)
        }
        ("ip_cidr", "ip_cidr") => prefix_contains(value, pattern),
        _ => false,
    }
}

fn prefix_contains(value: &str, pattern: &str) -> bool {
    fn parse(value: &str) -> Option<(u128, u32, bool)> {
        let (address, length) = value
            .split_once('/')
            .map_or((value, None), |(ip, n)| (ip, Some(n)));
        let address = address.parse::<IpAddr>().ok()?;
        let ipv6 = address.is_ipv6();
        let max = if ipv6 { 128 } else { 32 };
        let length = length.map_or(Some(max), |value| value.parse::<u32>().ok())?;
        let digits = match address {
            IpAddr::V4(ip) => u128::from(u32::from(ip)),
            IpAddr::V6(ip) => u128::from(ip),
        };
        (length <= max).then_some((digits, length + 128 - max, ipv6))
    }
    match (parse(value), parse(pattern)) {
        (Some((address, size, ipv6)), Some((address2, size2, ipv62)))
            if ipv6 == ipv62 && size >= size2 =>
        {
            address.checked_shr(128 - size2).unwrap_or(0)
                == address2.checked_shr(128 - size2).unwrap_or(0)
        }
        _ => false,
    }
}
