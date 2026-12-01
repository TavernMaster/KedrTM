use super::{
    collections::Collections,
    model::{Connection, Tuple},
};
use crate::{policy, transport::profiles::invalid};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub(super) const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const REFRESH: Duration = Duration::from_secs(30);
const STATE: &str = "etc/kedrtm/core/state.json";

#[derive(Clone, Debug, Eq, PartialEq)]
enum Owner {
    Managed(String),
    Legacy,
}

impl Owner {
    fn read(root: &Path) -> io::Result<Self> {
        let state = match json_file(&root.join(STATE), 128 << 10) {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::Legacy),
            Err(error) => return Err(error),
        };
        if state["phase"] != "active" || state["routes_owned"] != true {
            return Ok(Self::Legacy);
        }
        let generation = state["generation"]
            .as_str()
            .filter(|name| {
                name.len() == 32
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
            .ok_or_else(|| invalid("Invalid active telemetry generation"))?;
        Ok(Self::Managed(generation.to_owned()))
    }
}

pub(super) struct Backend {
    root: PathBuf,
    owner: Option<Owner>,
    refresh_at: Instant,
    pub routing: Routing,
}

pub(super) struct Sample {
    pub rows: Vec<Connection>,
    pub api: bool,
    pub telegram: Option<bool>,
}

impl Backend {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            owner: None,
            refresh_at: Instant::now(),
            routing: Routing::default(),
        }
    }

    pub fn sample(&mut self, eligible: impl Fn(IpAddr) -> bool) -> Sample {
        let owner = Owner::read(&self.root);
        if let Ok(owner) = &owner {
            if self.owner.as_ref() != Some(owner) || Instant::now() >= self.refresh_at {
                let own = matches!(owner, Owner::Managed(_));
                self.routing = match Routing::discover(&self.root, owner) {
                    Ok(mut next) => {
                        if self.owner.as_ref() == Some(owner) {
                            next.catalogs
                                .reuse(std::mem::take(&mut self.routing.catalogs));
                        }
                        next
                    }
                    Err(_) => Routing {
                        own: self.routing.own || own,
                        ..Routing::default()
                    },
                };
                self.owner = Some(owner.clone());
                self.refresh_at = Instant::now() + REFRESH;
            }
        } else {
            self.routing = Routing {
                own: true,
                ..Routing::default()
            };
            self.owner = None;
        }

        let primary = self.routing.endpoint.as_ref().and_then(|endpoint| {
            let raw = kedrtm_panel::clash_connections(
                endpoint.address,
                &endpoint.secret,
                Duration::from_millis(1500),
            )
            .ok()?;
            decode(&raw, &self.routing, &eligible, false).ok()
        });
        let api = primary.is_some();
        let mut rows = primary.unwrap_or_default();
        let telegram = if matches!(owner, Ok(Owner::Legacy))
            && !self.routing.own
            && matches!(Owner::read(&self.root), Ok(Owner::Legacy))
            && self
                .root
                .join("etc/telegram-proxy/capture-policy.json")
                .is_file()
        {
            let result = kedrtm_panel::clash_connections(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 9092)),
                "",
                Duration::from_millis(800),
            )
            .and_then(|raw| decode(&raw, &self.routing, &eligible, true));
            let ready = result.is_ok();
            if let Ok(extra) = result {
                rows.extend(extra);
            }
            Some(ready)
        } else {
            None
        };
        self.routing.catalogs.prepare(&rows);
        // The generation can change while HTTP requests or catalog reads are in progress.
        if self.owner.is_none() || Owner::read(&self.root).ok().as_ref() != self.owner.as_ref() {
            return Sample {
                rows: Vec::new(),
                api: false,
                telegram: None,
            };
        }
        Sample {
            rows,
            api,
            telegram,
        }
    }
}

struct Endpoint {
    address: SocketAddr,
    secret: String,
}

#[derive(Default)]
pub(super) struct Routing {
    pub own: bool,
    endpoint: Option<Endpoint>,
    methods: BTreeMap<String, (String, String)>,
    interfaces: BTreeMap<String, String>,
    pub catalogs: Collections,
    capture: Vec<IpNet>,
    ranges: Vec<(IpAddr, IpAddr)>,
    zapret: bool,
}

impl Routing {
    fn discover(root: &Path, owner: &Owner) -> io::Result<Self> {
        let mut routing = Routing::default();
        let (config, default) = match owner {
            Owner::Managed(generation) => {
                routing.own = true;
                let document = json_file(&root.join("etc/kedrtm/policy.json"), 8 << 20)?;
                for (tag, label, kind) in labels(&document["methods"], "method-") {
                    routing.methods.insert(tag, (label, kind));
                }
                for (tag, label, _) in labels(&document["catalogs"], "catalog-") {
                    routing.catalogs.labels.insert(tag, label);
                }
                (
                    root.join("etc/kedrtm/core/generations")
                        .join(generation)
                        .join("config.json"),
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 9093)),
                )
            }
            Owner::Legacy => (
                root.join("etc/sing-box/config.json"),
                SocketAddr::from((GATEWAY, 9090)),
            ),
        };
        let config = json_file(&config, 8 << 20)?;
        let api = &config["experimental"]["clash_api"];
        let mut address = api["external_controller"]
            .as_str()
            .filter(|value| !value.is_empty())
            .map_or(Ok(default), str::parse)
            .map_err(|_| invalid("Invalid telemetry address"))?;
        if address.ip().is_unspecified() {
            address = SocketAddr::from((Ipv4Addr::LOCALHOST, address.port()));
        }
        if address.port() == 0 || !(address.ip().is_loopback() || address.ip() == GATEWAY) {
            return Err(invalid("Telemetry API must have a local address"));
        }
        routing.endpoint = Some(Endpoint {
            address,
            secret: api["secret"].as_str().unwrap_or_default().to_owned(),
        });
        for outbound in config["outbounds"].as_array().into_iter().flatten() {
            if let Some(tag) = outbound["tag"].as_str() {
                routing.interfaces.insert(
                    tag.to_owned(),
                    outbound["bind_interface"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                );
            }
        }
        routing.load_catalog_labels(root, &config);
        routing.catalogs.configure(root, &config);
        if !routing.own {
            let (zapret, capture) = crate::controller::journal_capture_state();
            routing.zapret = zapret;
            if let Some(value) = capture {
                routing.capture_sets(&value);
            }
        }
        Ok(routing)
    }

    fn load_catalog_labels(&mut self, root: &Path, config: &Value) {
        let mut labels = BTreeMap::from([
            ("google_ai".to_owned(), "Google AI".to_owned()),
            ("telegram".to_owned(), "Telegram".to_owned()),
            ("telegram-capture-policy".to_owned(), "Telegram".to_owned()),
            ("discord".to_owned(), "Discord".to_owned()),
            ("youtube".to_owned(), "YouTube".to_owned()),
        ]);
        if let Ok(inventory) = json_file(&root.join("etc/podkop-catalog/catalog.json"), 1 << 20) {
            for row in inventory["lists"].as_array().into_iter().flatten() {
                if let (Some(id), Some(name)) = (row["id"].as_str(), row["name"].as_str())
                    && !name.is_empty()
                {
                    labels
                        .entry(id.to_owned())
                        .or_insert_with(|| name.to_owned());
                }
            }
        }
        self.catalogs
            .labels
            .entry("telegram-capture-policy".into())
            .or_insert_with(|| "Telegram".into());
        for rule in config["route"]["rule_set"].as_array().into_iter().flatten() {
            if let Some(tag) = rule["tag"].as_str() {
                let identity = tag.strip_suffix("-community-ruleset").unwrap_or(tag);
                let identity = self
                    .interfaces
                    .keys()
                    .filter_map(|outbound| {
                        let outbound = outbound.strip_suffix("-out").unwrap_or(outbound);
                        identity.strip_prefix(outbound)?.strip_prefix('-')
                    })
                    .min_by_key(|suffix| suffix.len())
                    .unwrap_or(identity);
                let service = tag
                    .strip_suffix("-local-domains-ruleset")
                    .and_then(|section| section.split_once('_'))
                    .map(|(service, _)| service);
                let label = labels
                    .get(tag)
                    .or_else(|| labels.get(identity))
                    .or_else(|| service.and_then(|service| labels.get(service)))
                    .map_or(identity, String::as_str);
                self.catalogs
                    .labels
                    .entry(tag.to_owned())
                    .or_insert_with(|| label.to_owned());
            }
        }
    }

    fn capture_sets(&mut self, value: &Value) {
        for entry in value["nftables"].as_array().into_iter().flatten() {
            for item in entry["set"]["elem"].as_array().into_iter().flatten() {
                let net = if let Some(literal) = item.as_str() {
                    literal
                        .parse::<IpNet>()
                        .ok()
                        .or_else(|| literal.parse::<IpAddr>().ok().map(IpNet::from))
                } else {
                    item["prefix"]["addr"]
                        .as_str()
                        .and_then(|address| address.parse().ok())
                        .zip(
                            item["prefix"]["len"]
                                .as_u64()
                                .and_then(|len| u8::try_from(len).ok()),
                        )
                        .and_then(|(address, len)| IpNet::new(address, len).ok())
                };
                if let Some(net) = net {
                    self.capture.push(net);
                }
                if let Some([left, right]) = item["range"].as_array().map(Vec::as_slice)
                    && let (Some(left), Some(right)) = (ip(left), ip(right))
                    && left.is_ipv4() == right.is_ipv4()
                    && left <= right
                {
                    self.ranges.push((left, right));
                }
            }
        }
    }

    pub fn kernel(&self, tuple: &Tuple) -> (&'static str, &'static str) {
        let address = tuple.destination_ip.parse::<IpAddr>().ok();
        let udp = tuple.network == "udp";
        let port = tuple.destination_port;
        if address.is_some_and(|ip| FAKE_IP.contains(&ip.to_canonical())) {
            return (if self.own { "KedrTM" } else { "PODKOP" }, "unknown");
        }
        if address.is_some_and(local_address) {
            return ("LAN", "lan");
        }
        if self.own && address.is_some() {
            return ("KedrTM", "unknown");
        }
        if address.is_some_and(|ip| {
            udp && port == 19364
                || self.capture.iter().any(|range| range.contains(&ip))
                || self.ranges.iter().any(|(left, right)| {
                    ip.is_ipv4() == left.is_ipv4() && *left <= ip && ip <= *right
                })
        }) {
            return ("PODKOP", "unknown");
        }
        if udp && self.zapret && ((19294..=19344).contains(&port) || port >= 50000) {
            return ("zapret_udp", "zapret");
        }
        ("DIRECT", "direct")
    }

    fn route(&self, chains: &[String]) -> (String, &'static str) {
        if !self.own {
            if chains.is_empty() {
                return ("PODKOP".into(), "other");
            }
            let kind = if chains.iter().any(|tag| tag.starts_with("warp_")) {
                "vpn"
            } else if chains.iter().any(|tag| tag.contains("zapret")) {
                "zapret"
            } else {
                "other"
            };
            return (
                chains
                    .iter()
                    .rev()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(" → "),
                kind,
            );
        }
        if chains.is_empty() {
            return ("KedrTM".into(), "unknown");
        }
        let (mut direct, mut vpn, mut zapret) = (true, false, false);
        let mut names = Vec::with_capacity(chains.len());
        for name in chains.iter().rev() {
            let tag = name
                .split_once("--dns-")
                .map_or(name.as_str(), |(tag, _)| tag);
            if tag == "manager-direct" {
                names.push("DIRECT");
                continue;
            }
            direct = false;
            if let Some((name, kind)) = self.methods.get(tag) {
                vpn |= matches!(kind.as_str(), "amnezia" | "warp" | "telegram_ws");
                zapret |= kind == "zapret";
                names.push(name);
            } else {
                names.push(tag);
            }
        }
        let kind = if direct {
            "direct"
        } else if zapret {
            "zapret"
        } else if vpn {
            "vpn"
        } else {
            "unknown"
        };
        (names.join(" → "), kind)
    }
}

fn json_file(path: &Path, limit: u64) -> io::Result<Value> {
    let bytes = policy::read_bounded(File::open(path)?, limit)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn ip(value: &Value) -> Option<IpAddr> {
    value.as_str()?.parse().ok()
}

fn labels<'a>(
    value: &'a Value,
    prefix: &'a str,
) -> impl Iterator<Item = (String, String, String)> + 'a {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(move |row| {
            let id = row["id"].as_str()?;
            let label = row["label"]
                .as_str()
                .filter(|name| !name.is_empty())
                .unwrap_or(id);
            Some((
                format!("{prefix}{id}"),
                label.to_owned(),
                row["kind"].as_str().unwrap_or_default().to_owned(),
            ))
        })
}

static FAKE_IP: LazyLock<IpNet> = LazyLock::new(|| "198.18.0.0/15".parse().unwrap());
static PRIVATE: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    [
        "0.0.0.0/8",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "240.0.0.0/4",
        "192.88.99.0/24",
        "100::/64",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
        "64:ff9b:1::/48",
    ]
    .into_iter()
    .map(|network| network.parse().unwrap())
    .collect()
});

fn local_address(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if [
        "192.0.0.9",
        "192.0.0.10",
        "2001:1::1",
        "2001:1::2",
        "2001:3::",
        "2001:4:112::",
    ]
    .into_iter()
    .any(|address| address.parse::<IpAddr>().ok() == Some(ip))
    {
        return false;
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || match ip {
            IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
        }
        || PRIVATE.iter().any(|network| network.contains(&ip))
}

#[derive(Deserialize)]
struct Response {
    #[serde(deserialize_with = "connections")]
    connections: Vec<Flow>,
}

fn connections<'de, D: Deserializer<'de>>(value: D) -> Result<Vec<Flow>, D::Error> {
    Ok(Option::<Vec<Flow>>::deserialize(value)?.unwrap_or_default())
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Flow {
    id: String,
    rule: String,
    start: String,
    chains: Vec<String>,
    upload: u64,
    download: u64,
    metadata: Metadata,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Metadata {
    network: String,
    #[serde(rename = "type")]
    kind: String,
    host: String,
    #[serde(rename = "sourceIP", alias = "sourceIp")]
    source_ip: String,
    #[serde(rename = "destinationIP", alias = "destinationIp")]
    destination_ip: String,
    #[serde(deserialize_with = "port")]
    source_port: u16,
    #[serde(deserialize_with = "port")]
    destination_port: u16,
}

fn port<'de, D: Deserializer<'de>>(value: D) -> Result<u16, D::Error> {
    let value = Value::deserialize(value)?;
    match value {
        Value::Null => Ok(0),
        Value::String(text) if text.is_empty() => Ok(0),
        Value::String(text) => text.parse().map_err(serde::de::Error::custom),
        value => value
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .ok_or_else(|| serde::de::Error::custom("Invalid telemetry port")),
    }
}

fn decode(
    raw: &[u8],
    routing: &Routing,
    eligible: &impl Fn(IpAddr) -> bool,
    telegram: bool,
) -> io::Result<Vec<Connection>> {
    let value: Response = serde_json::from_slice(raw)?;
    Ok(value
        .connections
        .into_iter()
        .filter_map(|flow| {
            let data = flow.metadata;
            let source = data.source_ip.parse::<IpAddr>().ok()?;
            if flow.id.is_empty() || !eligible(source) {
                return None;
            }
            let (route, kind) = routing.route(&flow.chains);
            let interface = flow
                .chains
                .last()
                .and_then(|tag| routing.interfaces.get(tag))
                .cloned()
                .unwrap_or_default();
            Some(Connection {
                key: format!("sb|{}", flow.id),
                tuple: Tuple {
                    network: if data.network.is_empty() {
                        "tcp".into()
                    } else {
                        data.network
                    },
                    source_ip: source.to_string(),
                    source_port: data.source_port,
                    destination_ip: data.destination_ip,
                    destination_port: data.destination_port,
                },
                host_source: if data.host.is_empty() {
                    String::new()
                } else {
                    "sing-box".into()
                },
                host: data.host,
                route,
                kind: kind.into(),
                interface,
                origin: "sing-box".into(),
                chains: flow.chains,
                rule: if telegram && data.kind.ends_with("/telegram-capture") {
                    format!("rule_set=telegram-capture-policy {}", flow.rule)
                } else {
                    flow.rule
                },
                state: "ESTABLISHED".into(),
                first_seen: OffsetDateTime::parse(&flow.start, &Rfc3339)
                    .ok()
                    .map_or(0.0, |time| {
                        time.unix_timestamp() as f64 + f64::from(time.nanosecond()) / 1e9
                    }),
                time_source: "sing-box".into(),
                upload: flow.upload,
                download: flow.download,
                payload_upload: Some(flow.upload),
                payload_download: Some(flow.download),
                counters_known: true,
                known_route: true,
                active: true,
                ..Connection::default()
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn classifies_legacy_kernel_routes_without_guessing_a_proxy() {
        let mut routing = Routing {
            zapret: true,
            ..Routing::default()
        };
        routing.capture_sets(&json!({"nftables":[{"set":{"elem":[
            "5.5.5.5", "8.8.4.0/24",
            {"prefix":{"addr":"9.9.9.0","len":24}},
            {"range":["11.0.0.11","11.0.0.13"]},
        ]}}]}));
        for (address, port, expected) in [
            ("198.18.0.2", 61000, ("PODKOP", "unknown")),
            ("192.168.1.2", 61000, ("LAN", "lan")),
            ("5.5.5.5", 443, ("PODKOP", "unknown")),
            ("8.8.4.4", 443, ("PODKOP", "unknown")),
            ("9.9.9.9", 443, ("PODKOP", "unknown")),
            ("11.0.0.13", 443, ("PODKOP", "unknown")),
            ("11.0.0.14", 443, ("DIRECT", "direct")),
            ("1.1.1.1", 19000, ("DIRECT", "direct")),
            ("1.1.1.1", 19364, ("PODKOP", "unknown")),
            ("1.1.1.1", 19294, ("zapret_udp", "zapret")),
            ("1.1.1.1", 50000, ("zapret_udp", "zapret")),
        ] {
            let destination = Tuple {
                network: "udp".into(),
                destination_ip: address.into(),
                destination_port: port,
                ..Tuple::default()
            };
            assert_eq!(routing.kernel(&destination), expected);
        }
    }
}
