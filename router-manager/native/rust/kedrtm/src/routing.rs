mod matching;

use crate::{catalog, policy};
pub(crate) use matching::Attribution;
pub(crate) use matching::RuleSet;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::Path;

pub(crate) use matching::{ProbeHost, ProbeTarget, TARGET_LIMIT, query_type};

type Result<T> = std::result::Result<T, &'static str>;

pub(crate) fn validate_source(value: &Value) -> Result<()> {
    RuleSet::compile(value).map(drop)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    policy: Value,
    #[serde(default)]
    sources: HashMap<String, Value>,
    flows: Vec<Flow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Flow {
    pub network: String,
    #[serde(default)]
    pub domain: String,
    pub destination: Option<IpAddr>,
    #[serde(default)]
    pub resolved_destinations: Vec<IpAddr>,
    pub source: Option<IpAddr>,
    pub destination_port: Option<u16>,
    pub source_port: Option<u16>,
    pub query_type: Option<u16>,
    #[serde(default)]
    pub protocol: String,
}

#[derive(Serialize)]
pub(super) struct Decision<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog: Option<&'a str>,
    #[serde(flatten)]
    pub action: &'a Action,
    #[serde(skip)]
    pub resolver: Option<&'a Value>,
    #[serde(skip)]
    pub probe_group: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(super) enum Action {
    Direct,
    Dns,
    Reject,
    Proxy {
        method: String,
    },
    Chain {
        group: String,
        candidates: Vec<String>,
        kill_switch: bool,
        passive_tcp: bool,
    },
}

pub(super) struct Plan {
    global_quic_block: bool,
    sources: Vec<RuleSet>,
    rules: Vec<RouteRule>,
    dns_rules: Vec<DnsRule>,
}

struct DnsRule {
    catalog: String,
    source: usize,
    rank: u8,
    fake: bool,
}

struct RouteRule {
    catalog: String,
    source: usize,
    rank: u8,
    order: u8,
    network: Option<Network>,
    filter: Filter,
    action: Action,
    resolver: Option<Value>,
    probe_group: Option<String>,
}

pub(super) struct ProbeGroup<'a> {
    pub id: &'a str,
    pub catalog: &'a str,
    pub methods: &'a [String],
    pub resolver: Option<&'a Value>,
    pub passive: bool,
    pub single: bool,
    pub kill_switch: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Network {
    Tcp,
    Udp,
}

impl Network {
    fn from_name(value: &str) -> Option<Self> {
        match value {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

enum Filter {
    Any,
    Devices(HashSet<IpAddr>),
    Port443,
    TelegramFallbackProtocols,
}

impl Filter {
    fn permits(&self, flow: &Flow) -> bool {
        match self {
            Self::Any => true,
            Self::Devices(devices) => flow
                .source
                .is_some_and(|address| devices.contains(&address)),
            Self::Port443 => flow.destination_port == Some(443),
            Self::TelegramFallbackProtocols => matches!(
                flow.protocol.as_str(),
                "tls" | "http" | "quic" | "stun" | "ssh"
            ),
        }
    }
}

struct Method<'a> {
    enabled: bool,
    kind: &'a str,
    fallback: &'a str,
}

impl Method<'_> {
    fn tcp_only(&self) -> bool {
        matches!(self.kind, "http" | "ssh" | "shadowtls")
    }
}

struct Assignment<'a> {
    catalog: &'a str,
    source: usize,
    rank: u8,
    network: Option<Network>,
    id: &'a str,
    row: &'a Value,
}

impl Assignment<'_> {
    fn rule(
        &self,
        order: u8,
        network: Option<Network>,
        filter: Filter,
        action: Action,
    ) -> RouteRule {
        let resolver = matches!(filter, Filter::Any)
            .then(|| self.row.get("dns").cloned())
            .flatten();
        let probe_group = match &action {
            Action::Chain {
                group, candidates, ..
            } if !candidates.is_empty() => Some(group.clone()),
            Action::Proxy { method } if method == self.id && matches!(filter, Filter::Any) => {
                Some(format!("kedrtm-probe-{}--method-{method}", self.catalog))
            }
            _ => None,
        };
        RouteRule {
            catalog: self.catalog.to_owned(),
            source: self.source,
            rank: self.rank,
            order,
            network,
            filter,
            action,
            resolver,
            probe_group,
        }
    }

    fn render(&self, rules: &mut Vec<RouteRule>, methods: &HashMap<&str, Method<'_>>) {
        if let Some(devices) = self.row["exclude_devices"]
            .as_array()
            .filter(|devices| !devices.is_empty())
        {
            let devices = devices
                .iter()
                .map(|device| device.as_str().unwrap().parse().unwrap())
                .collect();
            rules.push(self.rule(1, self.network, Filter::Devices(devices), Action::Direct));
        }
        let chain = self.row["failover"].as_array();
        let disabled = self.row["disabled_methods"]
            .as_array()
            .filter(|ids| !ids.is_empty());
        let paused = |id: &str| disabled.is_some_and(|ids| ids.iter().any(|value| value == id));
        if self.row["force_tcp"] == true
            && self.network != Some(Network::Tcp)
            && (self.id != "direct" || chain.is_some())
        {
            rules.push(self.rule(2, Some(Network::Udp), Filter::Port443, Action::Reject));
        }
        if let Some(chain) = chain {
            let split = self.network.is_none()
                && chain
                    .iter()
                    .any(|item| methods[item.as_str().unwrap()].tcp_only());
            let protocols = if split {
                vec![Some(Network::Tcp), Some(Network::Udp)]
            } else {
                vec![self.network]
            };
            for network in protocols {
                let candidates = chain
                    .iter()
                    .map(|item| item.as_str().unwrap())
                    .filter(|id| {
                        let method = &methods[id];
                        !paused(id)
                            && method.enabled
                            && (network != Some(Network::Udp) || !method.tcp_only())
                    })
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                if candidates.is_empty() && disabled.is_some() {
                    rules.push(self.rule(2, network, Filter::Any, Action::Direct));
                    continue;
                }
                let group = format!(
                    "kedrtm-chain-{}-{}",
                    network.map_or("all", Network::name),
                    self.catalog
                );
                let passive_tcp = network == Some(Network::Tcp) && !candidates.is_empty();
                rules.push(self.rule(
                    2,
                    network,
                    Filter::Any,
                    Action::Chain {
                        group,
                        candidates,
                        kill_switch: self.row["kill_switch"] == true,
                        passive_tcp,
                    },
                ));
            }
            return;
        }
        if self.id == "direct" || paused(self.id) {
            let order = if self.id == "direct" { 0 } else { 2 };
            rules.push(self.rule(order, self.network, Filter::Any, Action::Direct));
            return;
        }
        let method = &methods[self.id];
        if method.kind == "telegram_ws" && method.enabled {
            if self.network != Some(Network::Tcp) {
                rules.push(self.rule(
                    2,
                    Some(Network::Udp),
                    Filter::Any,
                    select(method.fallback, Some(Network::Udp), methods),
                ));
            }
            if self.network != Some(Network::Udp) {
                rules.push(self.rule(
                    2,
                    Some(Network::Tcp),
                    Filter::TelegramFallbackProtocols,
                    select(method.fallback, Some(Network::Tcp), methods),
                ));
                rules.push(self.rule(
                    2,
                    Some(Network::Tcp),
                    Filter::Any,
                    select(self.id, Some(Network::Tcp), methods),
                ));
            }
        } else if method.enabled && self.network.is_none() && method.tcp_only() {
            rules.push(self.rule(2, Some(Network::Udp), Filter::Any, Action::Reject));
            rules.push(self.rule(
                2,
                Some(Network::Tcp),
                Filter::Any,
                select(self.id, Some(Network::Tcp), methods),
            ));
        } else {
            rules.push(self.rule(
                2,
                self.network,
                Filter::Any,
                select(self.id, self.network, methods),
            ));
        }
    }
}

fn select(id: &str, network: Option<Network>, methods: &HashMap<&str, Method<'_>>) -> Action {
    if id == "direct" {
        return Action::Direct;
    }
    let method = &methods[id];
    if !method.enabled || (network == Some(Network::Udp) && method.tcp_only()) {
        return Action::Reject;
    }
    Action::Proxy {
        method: id.to_owned(),
    }
}

impl Plan {
    pub fn compile(document: &Value, sources: &HashMap<String, Value>) -> Result<Self> {
        policy::validate(document)?;
        let methods = document["methods"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    row["id"].as_str().unwrap(),
                    Method {
                        enabled: row["enabled"].as_bool().unwrap_or(true),
                        kind: row["kind"].as_str().unwrap(),
                        fallback: row["fallback"].as_str().unwrap_or("direct"),
                    },
                )
            })
            .collect::<HashMap<_, _>>();
        let catalogs = document["catalogs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                let row = row.as_object().unwrap();
                (row["id"].as_str().unwrap(), row)
            })
            .collect::<HashMap<_, _>>();
        let mut plan = Self {
            global_quic_block: document["network"]["block_quic"] == true,
            sources: Vec::new(),
            rules: Vec::new(),
            dns_rules: Vec::new(),
        };
        let mut loaded = HashMap::new();
        for row in document["assignments"].as_array().unwrap() {
            let catalog = row["catalog"].as_str().unwrap();
            let catalog_entry = catalogs[catalog];
            let source = if let Some(&index) = loaded.get(catalog) {
                index
            } else {
                let index = plan.sources.len();
                let local;
                let definition = if let Some(definition) = sources.get(catalog) {
                    definition
                } else {
                    let path = catalog_entry
                        .get("path")
                        .and_then(Value::as_str)
                        .ok_or("Missing assigned source rule-set")?;
                    let format = catalog::Format::parse(OsStr::new(
                        catalog_entry
                            .get("format")
                            .and_then(Value::as_str)
                            .unwrap_or("auto"),
                    ))
                    .map_err(|_| "Invalid assigned catalog format")?;
                    local = catalog::load(Path::new(path), format)
                        .map_err(|_| "Could not read assigned source rule-set")?;
                    &local
                };
                plan.sources.push(RuleSet::compile(definition)?);
                loaded.insert(catalog, index);
                plan.dns_rules.push(DnsRule {
                    catalog: catalog.to_owned(),
                    source: index,
                    rank: scope(catalog, catalog_entry),
                    fake: catalog_entry
                        .get("fakeip")
                        .and_then(Value::as_bool)
                        .unwrap_or(true),
                });
                index
            };
            let assignment = Assignment {
                catalog,
                source,
                rank: scope(catalog, catalog_entry),
                network: row["network"].as_str().and_then(Network::from_name),
                id: row["method"].as_str().unwrap_or("direct"),
                row,
            };
            assignment.render(&mut plan.rules, &methods);
        }
        for catalog in selected_catalogs(document) {
            if !loaded.contains_key(catalog)
                && let Some(definition) = sources.get(catalog)
            {
                let source = plan.sources.len();
                plan.sources.push(RuleSet::compile(definition)?);
                plan.dns_rules.push(DnsRule {
                    catalog: catalog.to_owned(),
                    source,
                    rank: scope(catalog, catalogs[catalog]),
                    fake: false,
                });
            }
        }
        plan.rules
            .sort_by_key(|rule| (Reverse(rule.rank), rule.order));
        plan.dns_rules
            .sort_by_key(|rule| (Reverse(rule.rank), rule.fake));
        Ok(plan)
    }

    pub fn dns_owner(&self, flow: &Flow) -> Option<(&str, bool)> {
        let domain = flow.domain.to_ascii_lowercase();
        self.dns_rules
            .iter()
            .find(|rule| self.sources[rule.source].matches(flow, &domain))
            .map(|rule| (rule.catalog.as_str(), rule.fake))
    }

    pub fn probe_groups(&self) -> impl Iterator<Item = ProbeGroup<'_>> {
        self.rules.iter().filter_map(|rule| {
            let id = rule.probe_group.as_deref()?;
            let (methods, passive, single, kill_switch) = match &rule.action {
                Action::Chain {
                    candidates,
                    passive_tcp,
                    kill_switch,
                    ..
                } => (candidates.as_slice(), *passive_tcp, false, *kill_switch),
                Action::Proxy { method } => (std::slice::from_ref(method), false, true, true),
                _ => unreachable!(),
            };
            Some(ProbeGroup {
                id,
                catalog: &rule.catalog,
                methods,
                resolver: rule.resolver.as_ref(),
                passive,
                single,
                kill_switch,
            })
        })
    }

    pub fn configured_tcp_targets(
        &self,
        catalog: &str,
        definition: &Value,
        expand_domains: bool,
    ) -> Vec<ProbeTarget> {
        self.rules
            .iter()
            .find(|rule| rule.catalog == catalog)
            .map_or_else(Vec::new, |rule| {
                self.sources[rule.source].tcp_targets(catalog, definition, expand_domains)
            })
    }

    pub fn decide(&self, flow: &Flow) -> Decision<'_> {
        let Some(network) = Network::from_name(&flow.network) else {
            return Decision {
                catalog: None,
                action: &Action::Direct,
                resolver: None,
                probe_group: None,
            };
        };
        if flow.protocol == "dns" {
            return Decision {
                catalog: None,
                action: &Action::Dns,
                resolver: None,
                probe_group: None,
            };
        }
        if self.global_quic_block
            && network == Network::Udp
            && (flow.destination_port == Some(443) || flow.protocol == "quic")
        {
            return Decision {
                catalog: None,
                action: &Action::Reject,
                resolver: None,
                probe_group: None,
            };
        }
        let domain = flow.domain.to_lowercase();
        let rule = self.rules.iter().find(|rule| {
            rule.network.is_none_or(|required| required == network)
                && rule.filter.permits(flow)
                && self.sources[rule.source].matches(flow, &domain)
        });
        rule.map_or(
            Decision {
                catalog: None,
                action: &Action::Direct,
                resolver: None,
                probe_group: None,
            },
            |rule| Decision {
                catalog: Some(&rule.catalog),
                action: &rule.action,
                resolver: rule.resolver.as_ref(),
                probe_group: rule.probe_group.as_deref(),
            },
        )
    }
}

pub(crate) fn selected_catalogs(document: &Value) -> std::collections::BTreeSet<&str> {
    let mut selected = document["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["catalog"].as_str().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    let catalogs = document["catalogs"].as_array().unwrap();
    let minimum = catalogs
        .iter()
        .filter_map(|entry| {
            let id = entry["id"].as_str().unwrap();
            (selected.contains(id) && entry["fakeip"] != false)
                .then(|| scope(id, entry.as_object().unwrap()))
        })
        .min();
    if let Some(minimum) = minimum {
        for entry in catalogs {
            let id = entry["id"].as_str().unwrap();
            if entry["fakeip"] == false && scope(id, entry.as_object().unwrap()) >= minimum {
                selected.insert(id);
            }
        }
    }
    selected
}

pub(crate) fn scope(id: &str, catalog: &Map<String, Value>) -> u8 {
    match catalog.get("ownership_scope").and_then(Value::as_str) {
        Some("aggregate") => 0,
        Some("category") => 1,
        Some("ecosystem") => 2,
        Some("provider") => 3,
        Some("service") => 4,
        _ => match id {
            "russia_inside" | "russia_outside" | "ukraine_inside" | "geoblock" | "block" => 0,
            "porn" | "news" | "anime" | "google_ai" | "hodca" | "catalog_vpn_websites" => 1,
            "meta" | "catalog_google" | "catalog_microsoft" | "catalog_apple"
            | "catalog_samsung" | "catalog_huawei" | "catalog_meta" => 2,
            "cloudflare"
            | "cloudfront"
            | "digitalocean"
            | "hetzner"
            | "ovh"
            | "catalog_cloudflare"
            | "catalog_amazon"
            | "catalog_digitalocean"
            | "catalog_hetzner"
            | "catalog_oracle"
            | "catalog_vultr"
            | "catalog_fastly"
            | "catalog_akamai" => 3,
            _ if id.starts_with("catalog_category_") => 1,
            _ => 4,
        },
    }
}

pub fn serve(input: impl Read, mut output: impl Write) -> io::Result<()> {
    let raw = policy::read_bounded(input, 20 * 1024 * 1024)?;
    let response = match serde_json::from_slice::<Request>(&raw) {
        Ok(request) => match Plan::compile(&request.policy, &request.sources) {
            Ok(plan) => {
                json!({"result": request.flows.iter().map(|flow| plan.decide(flow)).collect::<Vec<_>>()})
            }
            Err(error) => json!({"error": error}),
        },
        Err(_) => json!({"error": "Invalid route match request"}),
    };
    serde_json::to_writer(&mut output, &response)?;
    writeln!(output)
}
