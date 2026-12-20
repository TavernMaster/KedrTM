use super::{artifacts, digest, origins, policy_source, srs};
use crate::{routing, transport::profiles::invalid};
use serde_json::{Value, json};
use std::{collections::BTreeSet, io, path::Path};

const VALORANT: &str = "catalog_riot";

const FAMILIES: &[(&str, &[&str])] = &[
    ("twitter", &["twitter", "catalog_twitter"]),
    ("tiktok", &["tiktok", "catalog_tiktok"]),
    ("telegram", &["telegram", "catalog_telegram"]),
    ("roblox", &["roblox", "catalog_roblox"]),
    ("cloudflare", &["cloudflare", "catalog_cloudflare"]),
    ("digitalocean", &["digitalocean", "catalog_digitalocean"]),
    ("hetzner", &["hetzner", "catalog_hetzner"]),
    ("meta", &["meta", "catalog_meta"]),
    (
        "youtube",
        &[
            "youtube",
            "youtube_zapret_local_domains_ruleset",
            "youtube_zapret_user_domains_ruleset",
        ],
    ),
    (
        "discord",
        &[
            "discord",
            "discord_zapret_local_domains_ruleset",
            "discord_zapret_user_domains_ruleset",
        ],
    ),
    (
        "catalog_category_ai_not_cn",
        &["catalog_category_ai_not_cn", "google_ai"],
    ),
    (
        VALORANT,
        &[VALORANT, "list_valorant_game", "catalog_valorant_voice"],
    ),
];

struct Plan<'a> {
    canonical: &'a str,
    members: Vec<&'a Value>,
    assignments: Vec<Value>,
    conflicts: Vec<Value>,
}

impl<'a> Plan<'a> {
    fn new(document: &'a Value, canonical: &'a str, family: &[&str]) -> Option<Self> {
        let catalog = document["catalogs"].as_array().unwrap();
        let members: Vec<_> = family
            .iter()
            .filter_map(|id| catalog.iter().find(|row| row["id"] == *id))
            .collect();
        if members.len() < 2 {
            return None;
        }
        let ids: Vec<_> = members
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        let assignments = document["assignments"].as_array().unwrap();
        let positions: Vec<_> = assignments
            .iter()
            .enumerate()
            .filter_map(|(index, row)| {
                ids.contains(&row["catalog"].as_str().unwrap())
                    .then_some(index)
            })
            .collect();
        let mut conflicts = Vec::new();
        let mut routes = [Value::Null, Value::Null];
        for (network, route) in ["tcp", "udp"].into_iter().zip(&mut routes) {
            let applicable: Vec<_> = positions
                .iter()
                .map(|&index| &assignments[index])
                .filter(|row| row["network"].is_null() || row["network"] == network)
                .collect();
            let Some(first) = applicable.first() else {
                continue;
            };
            let mut fields: BTreeSet<_> = applicable
                .iter()
                .flat_map(|row| row.as_object().unwrap().keys())
                .filter(|key| !matches!(key.as_str(), "catalog" | "network"))
                .filter(|key| {
                    applicable
                        .iter()
                        .any(|row| row[key.as_str()] != first[key.as_str()])
                })
                .map(String::as_str)
                .collect();
            // The Valorant merge can extend a paused Riot chain to unassigned sources.
            // Only a chain that routes directly without additional options can do this.
            if !(canonical == VALORANT && applicable.iter().all(|row| paused_chain(row)))
                && ids
                    .iter()
                    .any(|id| !applicable.iter().any(|row| row["catalog"] == *id))
            {
                fields.insert("assignment_presence");
            }
            if fields.is_empty() {
                *route = (*first).clone();
                let fields = route.as_object_mut().unwrap();
                fields.remove("network");
                fields.insert("catalog".to_owned(), json!(canonical));
            } else {
                conflicts.push(json!({"catalog":canonical,"network":network,"origins":ids,
                    "different_options":fields}));
            }
        }
        let mut compare = |field| {
            conflicts.push(json!({"catalog":canonical,"origins":ids,"different_options":[field]}))
        };
        if members
            .iter()
            .any(|row| (row["fakeip"] != false) != (members[0]["fakeip"] != false))
        {
            compare("fakeip");
        }
        let scope =
            |row: &Value| routing::scope(row["id"].as_str().unwrap(), row.as_object().unwrap());
        if members.iter().any(|row| scope(row) != scope(members[0])) {
            compare("ownership_scope");
        }
        if let (Some(first), Some(last)) = (positions.first(), positions.last())
            && last - first + 1 != positions.len()
        {
            compare("routing_priority");
        }
        let assignments = if routes[0] == routes[1] {
            routes
                .into_iter()
                .take(1)
                .filter(|row| !row.is_null())
                .collect()
        } else {
            ["tcp", "udp"]
                .into_iter()
                .zip(routes)
                .filter(|(_, row)| !row.is_null())
                .map(|(network, mut row)| {
                    row["network"] = json!(network);
                    row
                })
                .collect()
        };
        Some(Self {
            canonical,
            members,
            assignments,
            conflicts,
        })
    }

    fn public(&self) -> Value {
        let ids: Vec<_> = self.members.iter().map(|row| &row["id"]).collect();
        json!({"id":self.canonical,"members":ids,"compatible":self.conflicts.is_empty(),
            "conflicts":self.conflicts,"revision":self.revision(),"routed":!self.assignments.is_empty()})
    }

    fn revision(&self) -> String {
        let plan = (
            &self.canonical,
            &self.members,
            &self.assignments,
            &self.conflicts,
        );
        digest::sha256(&serde_json::to_vec(&plan).expect("a catalog merge plan is JSON"))
    }
}

fn paused_chain(row: &Value) -> bool {
    row["dns"].is_null()
        && crate::policy::quic_mode(row) == "auto"
        && row["kill_switch"] != true
        && row["exclude_devices"].as_array().is_none_or(Vec::is_empty)
        && row["failover"].as_array().is_some_and(|chain| {
            !chain.is_empty()
                && row["disabled_methods"]
                    .as_array()
                    .is_some_and(|disabled| chain.iter().all(|method| disabled.contains(method)))
        })
}

pub(crate) fn preview(document: &Value) -> Value {
    let families: Vec<_> = FAMILIES
        .iter()
        .filter_map(|(id, family)| Plan::new(document, id, family))
        .map(|plan| plan.public())
        .collect();
    json!({"families":families,"saved":false,"applied":false})
}

pub(crate) fn merge(
    root: &Path,
    assets: &Path,
    document: &mut Value,
    id: &str,
    expected: Option<&str>,
) -> io::Result<()> {
    let plan = FAMILIES
        .iter()
        .find(|(canonical, _)| *canonical == id)
        .and_then(|(canonical, family)| Plan::new(document, canonical, family))
        .ok_or_else(|| {
            invalid(if expected.is_some() {
                "policy_changed"
            } else {
                "This service has no duplicate catalogs"
            })
        })?;
    if expected.is_some_and(|revision| revision != plan.revision()) {
        return Err(invalid("policy_changed"));
    }
    if !plan.conflicts.is_empty() {
        return Err(invalid(
            "Resolve conflicting catalog assignments before merging",
        ));
    }
    let mut rows = Vec::new();
    let mut ids = BTreeSet::new();
    for item in &plan.members {
        let origin = item["id"].as_str().unwrap();
        let loaded = policy_source(root, assets, document, item)?;
        if loaded.upstream["kind"] == "origin_union" || origin == origins::LOCAL_ADDITIONS {
            return Err(invalid("Nested or reserved catalog origin"));
        }
        rows.push(
            json!({"id":origin,"base_ruleset":loaded.base,"overlay":loaded.overlay,
            "upstream":origins::source_descriptor(&loaded.upstream)}),
        );
        ids.insert(origin.to_owned());
    }
    let upstream = json!({"kind":"origin_union","version":1,"origins":rows});
    let assembled = origins::assemble(upstream.clone())?["ruleset"].take();
    routing::validate_source(&assembled).map_err(invalid)?;
    let binary = srs::encode(&assembled)?;
    let artifact = artifacts::store(
        &json!({"root":root,"id":id,"base_ruleset":assembled,
        "overlay":origins::empty_overlay(),"upstream":upstream}),
        &binary,
    )?;
    let original = plan.members.iter().find(|row| row["id"] == id);
    let inherited = original.unwrap_or(&plan.members[0]);
    let mut replacement = json!({"id":id,"path":artifact["path"],"format":"binary"});
    for key in ["fakeip", "ownership_scope", "label", "collection"] {
        if let Some(value) = inherited.get(key) {
            replacement[key] = value.clone();
        }
    }
    let pins: Vec<_> = plan
        .members
        .iter()
        .flat_map(|row| row["journal_addresses"].as_array().into_iter().flatten())
        .collect();
    if !pins.is_empty() {
        replacement["journal_addresses"] = json!(pins);
    }
    if id == VALORANT {
        replacement["label"] = json!("Gaming / VALORANT и Riot Games");
    }
    let routes = plan.assignments;
    let mut new_rows = Vec::from([replacement]);
    replace_family(
        document["catalogs"].as_array_mut().unwrap(),
        "id",
        &ids,
        &mut new_rows,
    );
    let mut routes = routes;
    replace_family(
        document["assignments"].as_array_mut().unwrap(),
        "catalog",
        &ids,
        &mut routes,
    );
    Ok(())
}

fn replace_family(
    rows: &mut Vec<Value>,
    key: &str,
    ids: &BTreeSet<String>,
    inserted: &mut Vec<Value>,
) {
    *rows = std::mem::take(rows)
        .into_iter()
        .flat_map(|row| {
            if row[key].as_str().is_some_and(|id| ids.contains(id)) {
                std::mem::take(inserted)
            } else {
                vec![row]
            }
        })
        .collect();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valorant_keeps_a_paused_chain_when_including_unassigned_lists() {
        let mut document = json!({
            "catalogs": [
                {"id":VALORANT,"fakeip":false},
                {"id":"list_valorant_game","fakeip":false},
                {"id":"catalog_valorant_voice","fakeip":false}
            ],
            "assignments": [
                {"catalog":VALORANT,"method":"warp","network":"tcp",
                 "failover":["warp","vless"],"disabled_methods":["warp","vless"]}
            ]
        });
        let preview = |document: &Value| preview(document)["families"][0].clone();
        assert_eq!(preview(&document)["compatible"], true);
        document["assignments"][0]["disabled_methods"] = json!(["warp"]);
        assert_eq!(preview(&document)["compatible"], false);
        document["assignments"][0]["disabled_methods"] = json!(["warp", "vless"]);
        document["assignments"][0]["force_tcp"] = json!(true);
        assert_eq!(preview(&document)["compatible"], false);
    }
}
