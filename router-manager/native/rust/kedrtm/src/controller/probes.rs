use super::{Settings, activation, generation, service};
use crate::{catalog::storage, policy, transport::profiles::invalid};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Duration;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    catalog: Option<String>,
}

#[derive(Deserialize)]
struct Snapshot {
    generation: String,
    groups: BTreeMap<String, Group>,
}

#[derive(Deserialize)]
struct Group {
    catalog: String,
    methods: BTreeSet<String>,
    waiting_for_targets: bool,
    selected: Option<String>,
    #[serde(default)]
    balanced: bool,
    measurements: Vec<Measurement>,
    #[serde(default)]
    traffic: Vec<Measurement>,
}

#[derive(Deserialize)]
struct Measurement {
    method: String,
    attempts: u32,
    failed: u32,
    #[serde(default)]
    unconfirmed: u32,
    latency_ms: Option<u32>,
    #[serde(default)]
    unavailable: bool,
    #[serde(default)]
    stale: bool,
    #[serde(default)]
    failures: Vec<Value>,
}

#[derive(Default, Serialize)]
struct Summary {
    attempts: u64,
    failed: u64,
    #[serde(skip_serializing_if = "zero")]
    unconfirmed: u64,
    active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failures: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    waiting_for_targets: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    stale: bool,
    #[serde(skip)]
    latency_total: u128,
    #[serde(skip)]
    confirmed: u64,
}

fn zero(value: &u64) -> bool {
    *value == 0
}

impl Summary {
    fn finish(&mut self, filtered: bool) {
        if self.confirmed != 0 {
            let confirmed = u128::from(self.confirmed);
            let integer = self.latency_total / confirmed;
            let fraction = 2 * (self.latency_total % confirmed);
            self.latency_ms = Some(
                (integer
                    + u128::from(fraction > confirmed || fraction == confirmed && integer % 2 == 1))
                    as u64,
            );
        }
        if filtered {
            let rows = self.failures.get_or_insert_default();
            rows.sort_by_key(|row| std::cmp::Reverse(row["time"].as_i64().unwrap_or_default()));
            rows.truncate(8);
        }
    }

    fn merge(&mut self, row: &Measurement, filtered: bool) {
        if self.attempts > 0 && !self.stale && row.stale {
            return;
        }
        if self.stale && !row.stale {
            *self = Self {
                active: self.active,
                ..Self::default()
            };
        }
        self.stale = row.stale;
        self.attempts += u64::from(row.attempts);
        self.failed += u64::from(row.failed);
        self.unconfirmed += u64::from(row.unconfirmed);
        if let Some(latency) = row.latency_ms {
            let passed = row.attempts - row.failed;
            self.latency_total += u128::from(latency) * u128::from(passed);
            self.confirmed += u64::from(passed);
        }
        if filtered {
            self.failures.get_or_insert_default().extend(
                row.failures
                    .iter()
                    .filter(|failure| failure["time"].is_i64())
                    .cloned(),
            );
        }
    }
}

fn reported_ids(method: &str) -> impl Iterator<Item = &str> {
    let parent = crate::transport::profiles::subscription::parent(method);
    std::iter::once(method).chain((parent != method).then_some(parent))
}

fn aggregate(
    snapshot: &Snapshot,
    filter: Option<&str>,
    traffic: bool,
) -> BTreeMap<String, BTreeMap<String, Summary>> {
    let mut totals = BTreeMap::<_, BTreeMap<_, Summary>>::new();
    let detailed = filter.is_some();
    for group in snapshot.groups.values() {
        if !policy::valid_id(&group.catalog)
            || filter.is_some_and(|id| group.catalog != id)
            || group.methods.is_empty()
        {
            continue;
        }
        let rows = if traffic {
            &group.traffic
        } else {
            &group.measurements
        };
        if traffic && rows.is_empty() {
            continue;
        }
        let rule = totals.entry(group.catalog.clone()).or_default();
        if !traffic && group.waiting_for_targets {
            for method in &group.methods {
                if method == "direct" {
                    continue;
                }
                for id in reported_ids(method) {
                    let summary = rule.entry(id.to_owned()).or_default();
                    summary.waiting_for_targets = true;
                    summary.active |= group.balanced || Some(method) == group.selected.as_ref();
                }
            }
        }
        for row in rows {
            if !group.methods.contains(&row.method)
                || row.method == "direct"
                || row.failed > row.attempts
            {
                continue;
            }
            for id in reported_ids(&row.method) {
                let summary = rule.entry(id.to_owned()).or_default();
                summary.active |= (group.balanced && !row.unavailable)
                    || Some(&row.method) == group.selected.as_ref();
                summary.merge(row, detailed && !traffic);
            }
        }
    }
    for rule in totals.values_mut() {
        for summary in rule.values_mut() {
            summary.finish(detailed && !traffic);
        }
    }
    totals
}

fn read(settings: &Settings, file: &Path, selected: Option<&str>) -> io::Result<Value> {
    let empty = || json!({"catalogs":{},"traffic":{}});
    let Some(id) = activation::active_generation(settings, file)? else {
        return Ok(empty());
    };
    let directory = settings.generation_path(&id)?;
    let manifest: Value = storage::read(&directory.join("manifest.json"))?;
    if manifest["version"] != 3 || manifest["generation"] != id {
        return Err(invalid("Invalid active generation"));
    }
    if manifest["probed_catalogs"]
        .as_array()
        .is_some_and(|catalogs| {
            catalogs.is_empty()
                || selected.is_some_and(|id| !catalogs.iter().any(|value| value == id))
        })
    {
        return Ok(empty());
    }
    let config = generation::api_config(&directory, &manifest)?;
    let path = selected.map_or_else(
        || "/kedrtm/probes".to_owned(),
        |id| format!("/kedrtm/probes/{id}"),
    );
    let reply = service::request(&config, &path, Duration::from_secs(1));
    if activation::active_generation(settings, file)?.as_deref() != Some(&id) {
        return Ok(empty());
    }
    let snapshot: Snapshot = serde_json::from_value(reply?)?;
    if snapshot.generation != id {
        return Ok(empty());
    }
    Ok(json!({
        "catalogs":aggregate(&snapshot, selected, false),
        "traffic":aggregate(&snapshot, selected, true),
    }))
}

pub(super) fn rpc(
    settings: &Settings,
    file: &Path,
    input: impl Read,
    mut output: impl Write,
) -> io::Result<()> {
    let result = (|| {
        let mut input: Value = serde_json::from_slice(&policy::read_bounded(input, 16 << 10)?)?;
        if let Some(row) = input.as_object_mut() {
            row.remove("ubus_rpc_session");
        }
        let request: Request = serde_json::from_value(input)?;
        let filter = request.catalog.as_deref().filter(|id| !id.is_empty());
        if filter.is_some_and(|id| !policy::valid_id(id)) {
            return Err(invalid("Invalid catalog probe request"));
        }
        read(settings, file, filter)
    })();
    let result = result.unwrap_or_else(|error| json!({"error":error.to_string()}));
    serde_json::to_writer(&mut output, &result)?;
    writeln!(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weights_confirmed_latency_and_caps_filtered_failures() {
        let recent = (0..10).map(|time| json!({"time":time})).collect::<Vec<_>>();
        let snapshot = || {
            serde_json::from_value::<Snapshot>(json!({
            "generation":"demo","groups":{
                "tcp":{"catalog":"test","methods":["primary","reserve"],"selected":"primary",
                    "waiting_for_targets":false,"measurements":[
                        {"method":"primary","attempts":4,"failed":2,"latency_ms":120,"failures":recent},
                        {"method":"unlisted","attempts":1,"failed":0,"latency_ms":10},
                    ]},
                "udp":{"catalog":"test","methods":["primary","reserve"],"selected":"reserve",
                    "waiting_for_targets":true,"measurements":[
                        {"method":"primary","attempts":2,"failed":1,"unconfirmed":1,"latency_ms":90},
                        {"method":"reserve","attempts":1,"failed":2,"latency_ms":50},
                    ]},
            },
        })).unwrap()
        };
        let reply = json!(aggregate(&snapshot(), Some("test"), false));
        assert_eq!(reply["test"]["primary"]["latency_ms"], 110);
        assert_eq!(reply["test"]["primary"]["unconfirmed"], 1);
        assert_eq!(reply["test"]["primary"]["attempts"], 6);
        assert_eq!(reply["test"]["primary"]["failed"], 3);
        assert_eq!(reply["test"]["primary"]["active"], true);
        assert_eq!(
            reply["test"]["primary"]["failures"]
                .as_array()
                .unwrap()
                .len(),
            8
        );
        assert_eq!(reply["test"]["primary"]["failures"][0]["time"], 9);
        assert_eq!(reply["test"]["reserve"]["attempts"], 0);
        assert_eq!(reply["test"]["reserve"]["active"], true);
        assert_eq!(reply["test"]["reserve"]["waiting_for_targets"], true);
        assert!(reply["test"].get("unlisted").is_none());
        assert!(
            json!(aggregate(&snapshot(), None, false))["test"]["primary"]
                .get("failures")
                .is_none()
        );
    }

    #[test]
    fn reports_client_outcomes_separately_from_synthetic_checks() {
        let snapshot: Snapshot = serde_json::from_value(json!({
            "generation":"demo",
            "groups":{"tcp":{
                "catalog":"test","methods":["primary","backup"],"selected":"primary",
                "waiting_for_targets":false,
                "measurements":[{"method":"backup","attempts":2,"failed":2}],
                "traffic":[{"method":"primary","attempts":2,"failed":1,"latency_ms":70}]
            }}
        }))
        .unwrap();
        let live = json!(aggregate(&snapshot, None, true));
        assert_eq!(live["test"]["primary"]["attempts"], 2);
        assert_eq!(live["test"]["primary"]["failed"], 1);
        assert_eq!(live["test"]["primary"]["latency_ms"], 70);
        assert!(live["test"].get("backup").is_none());
        assert_eq!(
            json!(aggregate(&snapshot, None, false))["test"]["backup"]["failed"],
            2
        );
    }

    #[test]
    fn prefers_current_client_outcomes_across_protocols() {
        let snapshot: Snapshot = serde_json::from_value(json!({
            "generation":"demo",
            "groups":{
                "before":{"catalog":"test","methods":["primary","backup"],"selected":"primary",
                    "waiting_for_targets":false,"measurements":[],"traffic":[
                        {"method":"primary","attempts":2,"failed":2,"stale":true},
                        {"method":"backup","attempts":1,"failed":0,"stale":true}
                    ]},
                "live":{"catalog":"test","methods":["primary"],"waiting_for_targets":false,
                    "measurements":[],"traffic":[{"method":"primary","attempts":1,"failed":0,"latency_ms":55}]},
                "over":{"catalog":"test","methods":["primary"],"waiting_for_targets":false,
                    "measurements":[],"traffic":[{"method":"primary","attempts":3,"failed":3,"stale":true}]}
            }
        })).unwrap();
        let rows = json!(aggregate(&snapshot, None, true));
        assert_eq!(
            rows["test"]["primary"],
            json!({"attempts":1,"failed":0,"active":true,"latency_ms":55})
        );
        assert_eq!(
            rows["test"]["backup"],
            json!({"attempts":1,"failed":0,"active":false,"stale":true})
        );
    }
}
