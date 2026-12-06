use super::model::{Connection, Dns, Health};
use crate::{policy, transport::profiles::invalid};
use kedrtm_panel::valid_parameter;
use serde::Deserialize;
use serde_json::{Value, json};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};

const OPTIONS_LIMIT: u64 = 128 << 10;
const NUMERIC: &str = "time first_seen last_seen source_port destination_port download upload download_rate upload_rate latency";
const TEXT: &str =
    "device source_ip host destination_ip route collection network state status qtype resolver";
pub(super) const RETENTION: f64 = 6.0 * 3600.0;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    tab: String,
    params: String,
    #[serde(default, rename = "ubus_rpc_session")]
    _session: Option<String>,
}

pub(super) struct Options {
    dns: bool,
    params: BTreeMap<String, String>,
    search: Vec<String>,
    since: f64,
    limit: usize,
    offset: usize,
    order: String,
    asc: bool,
    export: bool,
}

impl Options {
    pub fn read(input: impl Read) -> io::Result<Self> {
        let request: Request =
            serde_json::from_slice(&policy::read_bounded(input, OPTIONS_LIMIT)?)?;
        let params: BTreeMap<String, String> = serde_json::from_str(&request.params)?;
        let dns = request.tab == "dns";
        if !matches!(request.tab.as_str(), "connections" | "dns")
            || params
                .iter()
                .any(|(key, value)| !valid_parameter(key, value))
        {
            return Err(invalid("Invalid journal query parameters"));
        }
        let get = |key: &str| params.get(key).map(String::as_str).unwrap_or_default();
        let number = |key: &str, default| {
            params
                .get(key)
                .map_or(Ok(default), |raw| raw.trim().parse::<i64>())
                .map_err(|_| invalid("Invalid journal query number"))
        };
        let mut order = params
            .get("sort")
            .map_or(if dns { "time" } else { "first_seen" }, String::as_str);
        if !NUMERIC
            .split_ascii_whitespace()
            .chain(TEXT.split_ascii_whitespace())
            .any(|name| name == order)
        {
            order = "first_seen";
        }
        let export = get("export") == "csv";
        let limit = if get("export").is_empty() { 250 } else { 6000 };
        Ok(Self {
            dns,
            search: get("q")
                .to_lowercase()
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
            since: number("since", RETENTION as i64)?.clamp(0, RETENTION as i64) as f64,
            offset: number("offset", 0)?.max(0) as usize,
            limit: number("limit", 100)?.clamp(1, limit) as usize,
            order: order.to_owned(),
            asc: get("order") == "asc",
            export,
            params,
        })
    }

    fn param(&self, name: &str) -> &str {
        self.params.get(name).map_or("", String::as_str)
    }

    fn connection(&self, row: &Connection, now: f64) -> bool {
        if row.last_seen < now - self.since
            || [
                ("device", &row.device),
                ("route", &row.route),
                ("protocol", &row.tuple.network),
            ]
            .iter()
            .any(|(field, value)| !self.param(field).is_empty() && self.param(field) != *value)
        {
            return false;
        }
        let method = self.param("method_tag");
        if !method.is_empty()
            && !row
                .chains
                .iter()
                .any(|chain| chain.split("--dns-").next() == Some(method))
        {
            return false;
        }
        let rule = self
            .params
            .get("rule_tag")
            .map_or_else(|| self.param("catalog_tag"), String::as_str);
        let ident = rule.strip_prefix("catalog-").unwrap_or(rule);
        if !rule.is_empty()
            && !row.collection_tags.iter().any(|tag| tag == rule)
            && !row.chains.iter().any(|chain| {
                [
                    "kedrtm-chain-all-",
                    "kedrtm-chain-tcp-",
                    "kedrtm-chain-udp-",
                ]
                .iter()
                .any(|prefix| chain.strip_prefix(prefix) == Some(ident))
            })
        {
            return false;
        }
        let collection = self.param("collection");
        match collection {
            "__defined__" if row.collection.is_empty() => return false,
            "__undefined__" if !row.collection.is_empty() => return false,
            "__defined__" | "__undefined__" | "" => (),
            name if !row.collection_names.iter().any(|entry| entry == name) => return false,
            _ => (),
        }
        let state = self.param("connection_state");
        let row_state = if row.failed {
            &row.failure_code
        } else if row.active {
            "active"
        } else {
            "closed"
        };
        if !(state.is_empty() || state == row_state || state == "failed" && row.failed) {
            return false;
        }
        match self.params.get("scope").map_or(
            if state.is_empty() { "active" } else { "all" },
            String::as_str,
        ) {
            "active" => row.active,
            "closed" => !row.active,
            "failed" => row.failed,
            _ => true,
        }
    }

    fn lookup(&self, row: &Value) -> bool {
        if self.search.is_empty() {
            return true;
        }
        let searchable = row
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(name, _)| *name != "key")
            .flat_map(|(_, item)| {
                item.as_array()
                    .map_or_else(|| vec![item], |items| items.iter().collect())
            })
            .map(scalar)
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        self.search.iter().all(|word| searchable.contains(word))
    }

    pub fn response<'a>(
        &self,
        connections: impl Iterator<Item = &'a Connection>,
        dns: impl Iterator<Item = &'a Dns>,
        names: impl Iterator<Item = &'a String>,
        health: &Health,
        now: f64,
    ) -> Value {
        let mut rows = Vec::new();
        let mut routes = BTreeSet::new();
        let mut collections = BTreeSet::new();
        let mut devices = names.cloned().collect::<BTreeSet<_>>();
        let (mut active, mut direct, mut vpn, mut zapret, mut stored, mut dns_rows) =
            (0, 0, 0, 0, 0, 0);
        let (mut received, mut sent) = (0.0, 0.0);
        for row in connections {
            stored += 1;
            if !row.route.is_empty() {
                routes.insert(row.route.clone());
            }
            if !row.device.is_empty() {
                devices.insert(row.device.clone());
            }
            collections.extend(row.collection_names.iter().cloned());
            if row.active {
                active += 1;
                match row.kind.as_str() {
                    "direct" | "lan" => direct += 1,
                    "vpn" => vpn += 1,
                    "zapret" => zapret += 1,
                    _ => (),
                }
                received += row.download_rate;
                sent += row.upload_rate;
            }
            if !self.dns && self.connection(row, now) {
                let data = json!(row);
                if self.lookup(&data) {
                    rows.push(data);
                }
            }
        }
        for row in dns {
            dns_rows += 1;
            if !self.dns
                || !self.param("route").is_empty()
                || !self.param("protocol").is_empty()
                || row.time < now - self.since
                || !self.param("device").is_empty() && self.param("device") != row.device
            {
                continue;
            }
            let mut data = json!(row);
            if row.status == "Ожидание" && now - row.time > 10.0 {
                data["status"] = json!("Нет ответа");
            }
            if self.lookup(&data) {
                rows.push(data);
            }
        }
        let total = rows.len();
        let numeric = NUMERIC
            .split_ascii_whitespace()
            .any(|name| name == self.order);
        rows.sort_by(|a, b| {
            let a_value = &a[&self.order];
            let b_value = &b[&self.order];
            let ordering = if numeric {
                a_value
                    .as_f64()
                    .partial_cmp(&b_value.as_f64())
                    .unwrap_or(Ordering::Equal)
            } else {
                a_value
                    .as_str()
                    .unwrap_or("")
                    .to_lowercase()
                    .cmp(&b_value.as_str().unwrap_or("").to_lowercase())
            };
            let ordering = if self.asc {
                ordering
            } else {
                ordering.reverse()
            };
            ordering.then_with(|| a["key"].as_str().cmp(&b["key"].as_str()))
        });
        let rows = rows
            .into_iter()
            .skip(self.offset)
            .take(self.limit)
            .collect::<Vec<_>>();
        if self.export {
            return json!({"csv":csv(&rows)});
        }
        json!({
            "rows":rows,"total":total,"health":health,"routes":routes,"collections":collections,"devices":devices,"now":now,
            "stats":{"active":active,"direct":direct,"vpn":vpn,"zapret":zapret,"stored":stored,"dns":dns_rows,
                "download_rate":received,"upload_rate":sent}
        })
    }
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn csv(rows: &[Value]) -> String {
    let columns = rows
        .iter()
        .filter_map(Value::as_object)
        .flat_map(|row| row.keys())
        .collect::<BTreeSet<_>>();
    let mut output = String::from("\u{feff}");
    if columns.is_empty() {
        output.push_str("time,device,host\r\n");
        return output;
    }
    output.push_str(
        &columns
            .iter()
            .map(|name| name.as_str())
            .collect::<Vec<_>>()
            .join(","),
    );
    output.push_str("\r\n");
    for row in rows {
        for (index, &column) in columns.iter().enumerate() {
            if index != 0 {
                output.push(',');
            }
            let value = &row[column];
            let mut text = scalar(value);
            if value.is_string() && text.starts_with(['=', '+', '-', '@']) {
                text.insert(0, '\'');
            }
            if text.contains([',', '"', '\r', '\n']) {
                output.push('"');
                output.push_str(&text.replace('"', "\"\""));
                output.push('"');
            } else {
                output.push_str(&text);
            }
        }
        output.push_str("\r\n");
    }
    output
}
