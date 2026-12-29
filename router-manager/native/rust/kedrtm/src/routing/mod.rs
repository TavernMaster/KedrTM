mod matching;

use crate::policy::BalanceMode;
use crate::transport::profiles::subscription;
use crate::{catalog, policy};
pub(crate) use matching::Attribution;
pub(crate) use matching::RuleSet;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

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
    #[serde(skip)]
    pub vpn_proxy: Option<policy::SystemProxy>,
    pub destination_port: Option<u16>,
    pub source_port: Option<u16>,
    pub query_type: Option<u16>,
    #[serde(default)]
    pub protocol: String,
}

#[derive(PartialEq, Eq, Serialize)]
pub(super) struct Decision<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog: Option<&'a str>,
    #[serde(flatten)]
    pub action: &'a Action,
    #[serde(skip)]
    pub resolver: Option<&'a Value>,
    #[serde(skip)]
    pub probe_group: Option<&'a str>,
    #[serde(skip)]
    pub auto_quic: bool,
    #[serde(skip)]
    direct_override: Option<&'a Action>,
    #[serde(skip)]
    zapret_marks: Option<&'a ZapretMarks>,
}

pub(super) type ZapretMarks = BTreeMap<String, u32>;

impl Decision<'_> {
    // A chain can choose DIRECT later, after probing or a failed dial.
    pub fn direct_method(&self) -> Option<&str> {
        match self.direct_override {
            Some(Action::Proxy { method }) => Some(method),
            Some(_) => None,
            None => Some("direct"),
        }
    }

    pub fn resolve_method<'a>(&'a self, method: &'a str) -> Option<&'a str> {
        if method == "direct" {
            self.direct_method()
        } else {
            Some(method)
        }
    }

    pub fn zapret_mark(&self, method: &str) -> Option<u32> {
        self.zapret_marks?.get(method).copied()
    }
}

#[derive(PartialEq, Eq, Serialize)]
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
        #[serde(skip)]
        balance: BalanceMode,
    },
}

pub(super) struct Plan {
    devices: HashMap<IpAddr, policy::SystemProxy>,
    system_proxies: HashMap<String, [Action; 2]>,
    global_quic_block: bool,
    geoip: bool,
    geoip_blocks: bool,
    journal: JournalAddresses,
    sources: Vec<Arc<RuleSet>>,
    rules: Vec<RouteRule>,
    udp_rules: Vec<usize>,
    dns_rules: Vec<DnsRule>,
}

#[derive(Default, PartialEq, Eq)]
struct JournalAddresses {
    hosts: HashMap<String, String>,
    suffixes: HashMap<String, String>,
    ips: HashMap<IpAddr, String>,
}

impl JournalAddresses {
    fn add(&mut self, catalog: &str, address: &str) {
        if let Some(host) = address.strip_prefix('=') {
            self.hosts.insert(host.into(), catalog.into());
        } else if let Ok(ip) = address.parse() {
            self.ips.insert(ip, catalog.into());
        } else {
            self.suffixes.insert(address.into(), catalog.into());
        }
    }

    fn owner(&self, flow: &Flow, domain: &str) -> Option<&str> {
        let host = domain.trim_end_matches('.');
        if let Some(catalog) = self.hosts.get(host) {
            return Some(catalog);
        }
        if !self.suffixes.is_empty() {
            let mut suffix = host;
            loop {
                if let Some(catalog) = self.suffixes.get(suffix) {
                    return Some(catalog);
                }
                let Some((_, rest)) = suffix.split_once('.') else {
                    break;
                };
                suffix = rest;
            }
        }
        if self.ips.is_empty() {
            return None;
        }
        match flow.destination {
            Some(ip) => self.ips.get(&ip),
            None => flow
                .resolved_destinations
                .iter()
                .find_map(|ip| self.ips.get(ip)),
        }
        .map(String::as_str)
    }
}

pub(super) enum UdpMatcherChange {
    Unchanged,
    Incremental(UdpMatcherDelta),
    Reordered,
}

pub(super) struct UdpMatcherDelta {
    retained: Vec<Option<usize>>,
    added: Vec<usize>,
}

struct DnsRule {
    catalog: String,
    source: usize,
    fake: bool,
}

struct RouteRule {
    catalog: String,
    source: usize,
    order: u8,
    network: Option<Network>,
    filter: Filter,
    action: Action,
    resolver: Option<Value>,
    probe_group: Option<String>,
    auto_quic: bool,
    zapret_marks: ZapretMarks,
}

pub(super) struct ProbeGroup<'a> {
    pub id: &'a str,
    pub catalog: &'a str,
    pub methods: &'a [String],
    pub resolver: Option<&'a Value>,
    pub zapret_marks: &'a ZapretMarks,
    pub passive: bool,
    pub single: bool,
    pub kill_switch: bool,
    pub balance: BalanceMode,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Network {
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

#[derive(PartialEq, Eq)]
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
        let zapret_marks = if network != Some(Network::Udp) && matches!(filter, Filter::Any) {
            self.row["zapret_strategies"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(id, preset)| {
                    let mark = crate::transport::zapret::mark(preset.as_str()?)?;
                    Some((id.clone(), mark))
                })
                .collect()
        } else {
            ZapretMarks::new()
        };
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
            order,
            network,
            filter,
            action,
            resolver,
            probe_group,
            auto_quic: network != Some(Network::Tcp)
                && crate::policy::quic_mode(self.row) == "auto",
            zapret_marks,
        }
    }

    fn render(
        &self,
        rules: &mut Vec<RouteRule>,
        methods: &HashMap<&str, Method<'_>>,
        subscriptions: &HashMap<&str, Vec<String>>,
    ) {
        if catalog::geoip::country(self.catalog).is_some() && catalog::geoip::blocked(self.row) {
            rules.push(self.rule(0, self.network, Filter::Any, Action::Reject));
            return;
        }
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
        if crate::policy::quic_mode(self.row) == "off"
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
                let subscription = candidates
                    .iter()
                    .any(|id| subscriptions.contains_key(id.as_str()));
                let balance = BalanceMode::from_assignment(self.row);
                // Ordinary TCP-only chains verify failures on client traffic.
                let passive_tcp = (balance == BalanceMode::Priority
                    || balance == BalanceMode::Auto && !subscription)
                    && network == Some(Network::Tcp)
                    && !candidates.is_empty();
                let candidates = candidates
                    .into_iter()
                    .flat_map(|id| {
                        subscriptions
                            .get(id.as_str())
                            .cloned()
                            .unwrap_or_else(|| vec![id])
                    })
                    .collect();
                rules.push(self.rule(
                    2,
                    network,
                    Filter::Any,
                    Action::Chain {
                        group,
                        candidates,
                        kill_switch: self.row["kill_switch"] == true,
                        passive_tcp,
                        balance,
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
        if method.enabled
            && let Some(servers) = subscriptions.get(self.id)
        {
            let group = format!(
                "kedrtm-chain-{}-{}",
                self.network.map_or("all", Network::name),
                self.catalog
            );
            rules.push(self.rule(
                2,
                self.network,
                Filter::Any,
                Action::Chain {
                    group,
                    candidates: servers.clone(),
                    kill_switch: true,
                    passive_tcp: false,
                    balance: BalanceMode::from_assignment(self.row),
                },
            ));
            return;
        }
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
        Self::compile_with_listeners(document, sources, &BTreeMap::new())
    }

    pub fn compile_with_listeners(
        document: &Value,
        sources: &HashMap<String, Value>,
        listeners: &BTreeMap<String, u16>,
    ) -> Result<Self> {
        Self::compile_resolved(document, listeners, |id| {
            sources
                .get(id)
                .map(|value| RuleSet::compile(value).map(Arc::new))
                .transpose()
        })
    }

    pub fn compile_resolved(
        document: &Value,
        listeners: &BTreeMap<String, u16>,
        resolve: impl Fn(&str) -> Result<Option<Arc<RuleSet>>>,
    ) -> Result<Self> {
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
        let mut subscriptions = HashMap::<&str, Vec<String>>::new();
        for id in listeners.keys() {
            let parent = subscription::parent(id);
            if parent != id
                && methods
                    .get(parent)
                    .is_some_and(|row| row.kind == subscription::KIND)
            {
                subscriptions.entry(parent).or_default().push(id.clone());
            }
        }
        let catalogs = document["catalogs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                let row = row.as_object().unwrap();
                (row["id"].as_str().unwrap(), row)
            })
            .collect::<HashMap<_, _>>();
        let devices = document["system_exceptions"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(ip, entry)| {
                (
                    ip.parse().unwrap(),
                    serde_json::from_value(entry.clone()).unwrap(),
                )
            })
            .collect();
        let system_proxies = methods
            .iter()
            .filter(|(_, method)| policy::system_proxy_kind(method.kind))
            .map(|(&id, method)| {
                let actions = [Network::Tcp, Network::Udp].map(|network| {
                    if method.kind == subscription::KIND {
                        // One stable server per subscription, never the direct path.
                        return subscriptions
                            .get(id)
                            .and_then(|servers| servers.first())
                            .filter(|_| method.enabled)
                            .map_or(Action::Reject, |server| Action::Proxy {
                                method: server.clone(),
                            });
                    }
                    select(id, Some(network), &methods)
                });
                (id.to_owned(), actions)
            })
            .collect();
        let mut plan = Self {
            devices,
            system_proxies,
            global_quic_block: document["network"]["block_quic"] == true,
            geoip: false,
            geoip_blocks: false,
            journal: JournalAddresses::default(),
            sources: Vec::new(),
            rules: Vec::new(),
            udp_rules: Vec::new(),
            dns_rules: Vec::new(),
        };
        let mut loaded = HashMap::new();
        let mut geoip_blocks = HashSet::new();
        for row in document["assignments"].as_array().unwrap() {
            let catalog = row["catalog"].as_str().unwrap();
            let catalog_entry = catalogs[catalog];
            if catalog::geoip::country(catalog).is_some() {
                plan.geoip = true;
                if catalog::geoip::blocked(row) {
                    geoip_blocks.insert(catalog);
                }
            }
            let source = if let Some(&index) = loaded.get(catalog) {
                index
            } else {
                let index = plan.sources.len();
                let resolved = if let Some(rules) = resolve(catalog)? {
                    rules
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
                    let local = catalog::load(Path::new(path), format)
                        .map_err(|_| "Could not read assigned source rule-set")?;
                    Arc::new(RuleSet::compile(&local)?)
                };
                plan.sources.push(resolved);
                loaded.insert(catalog, index);
                for address in catalog_entry
                    .get("journal_addresses")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    plan.journal.add(catalog, address.as_str().unwrap());
                }
                plan.dns_rules.push(DnsRule {
                    catalog: catalog.to_owned(),
                    source: index,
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
                network: row["network"].as_str().and_then(Network::from_name),
                id: row["method"].as_str().unwrap_or("direct"),
                row,
            };
            assignment.render(&mut plan.rules, &methods, &subscriptions);
        }
        for catalog in selected_catalogs(document) {
            if !loaded.contains_key(catalog)
                && let Some(rules) = resolve(catalog)?
            {
                let source = plan.sources.len();
                plan.sources.push(rules);
                plan.dns_rules.push(DnsRule {
                    catalog: catalog.to_owned(),
                    source,
                    fake: false,
                });
            }
        }
        let order = catalog_order(document);
        let position = order
            .into_iter()
            .enumerate()
            .map(|(index, id)| (id, index))
            .collect::<HashMap<_, _>>();
        plan.geoip_blocks = !geoip_blocks.is_empty();
        plan.rules.sort_by_key(|rule| {
            let id = rule.catalog.as_str();
            let priority = if geoip_blocks.contains(id) {
                0
            } else if catalog::geoip::country(id).is_some() {
                2
            } else {
                1
            };
            (priority, position[id], rule.order)
        });
        plan.udp_rules = plan
            .rules
            .iter()
            .enumerate()
            .filter_map(|(index, rule)| (rule.network != Some(Network::Tcp)).then_some(index))
            .collect();
        plan.dns_rules.sort_by_key(|rule| {
            (
                !loaded.contains_key(rule.catalog.as_str()),
                position[rule.catalog.as_str()],
            )
        });
        Ok(plan)
    }

    pub fn has_geoip(&self) -> bool {
        self.geoip
    }

    pub fn has_geoip_blocks(&self) -> bool {
        self.geoip_blocks
    }

    pub fn dns_owner(&self, flow: &Flow) -> Option<(&str, bool)> {
        let domain = flow.domain.to_ascii_lowercase();
        if let Some(owner) = self.journal.owner(flow, &domain)
            && let Some(rule) = self.dns_rules.iter().find(|rule| rule.catalog == owner)
        {
            return Some((owner, rule.fake));
        }
        self.dns_rules
            .iter()
            .find(|rule| self.sources[rule.source].matches(flow, &domain))
            .map(|rule| (rule.catalog.as_str(), rule.fake))
    }

    pub fn probe_groups(&self) -> impl Iterator<Item = ProbeGroup<'_>> {
        self.rules.iter().filter_map(|rule| {
            let id = rule.probe_group.as_deref()?;
            let (methods, passive, single, kill_switch, balance) = match &rule.action {
                Action::Chain {
                    candidates,
                    passive_tcp,
                    kill_switch,
                    balance,
                    ..
                } => (
                    candidates.as_slice(),
                    *passive_tcp,
                    false,
                    *kill_switch,
                    *balance,
                ),
                Action::Proxy { method } => (
                    std::slice::from_ref(method),
                    false,
                    true,
                    true,
                    BalanceMode::Priority,
                ),
                _ => unreachable!(),
            };
            Some(ProbeGroup {
                id,
                catalog: &rule.catalog,
                methods,
                resolver: rule.resolver.as_ref(),
                zapret_marks: &rule.zapret_marks,
                passive,
                single,
                kill_switch,
                balance,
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

    pub fn same_routes(
        &self,
        other: &Self,
        network: Network,
        same_probe: impl Fn(&str) -> bool,
    ) -> bool {
        if self.devices != other.devices
            || self.system_proxies != other.system_proxies
            || self.journal != other.journal
            || network == Network::Udp && self.global_quic_block != other.global_quic_block
        {
            return false;
        }
        let matching = |rule: &&RouteRule| rule.network.is_none_or(|value| value == network);
        let ours = self.rules.iter().filter(matching);
        let theirs = other.rules.iter().filter(matching);
        ours.clone().count() == theirs.clone().count()
            && ours.zip(theirs).all(|(left, right)| {
                left.catalog == right.catalog
                    && left.filter == right.filter
                    && left.action == right.action
                    && (network == Network::Tcp || left.auto_quic == right.auto_quic)
                    && left.resolver == right.resolver
                    && (network == Network::Udp || left.zapret_marks == right.zapret_marks)
                    && left.probe_group == right.probe_group
                    && Arc::ptr_eq(&self.sources[left.source], &other.sources[right.source])
                    && (!matches!(left.action, Action::Chain { .. })
                        || left.probe_group.as_deref().is_none_or(&same_probe))
            })
    }

    pub fn decide(&self, flow: &Flow) -> Decision<'_> {
        let Some(network) = Network::from_name(&flow.network) else {
            return default_decision(&Action::Direct);
        };
        self.with_system_proxy(flow, network, || self.match_rules(flow, network))
    }

    fn with_system_proxy<'a>(
        &'a self,
        flow: &Flow,
        network: Network,
        rules: impl FnOnce() -> Decision<'a>,
    ) -> Decision<'a> {
        if let Some(action) = self.special_action(flow, network) {
            return default_decision(action);
        }
        let Some(proxy) = flow
            .vpn_proxy
            .as_ref()
            .or_else(|| self.devices.get(&flow.source?))
        else {
            return rules();
        };
        let action = self
            .system_proxies
            .get(&proxy.method)
            .map_or(&Action::Reject, |pair| {
                &pair[usize::from(network == Network::Udp)]
            });
        if proxy.ignore_rules {
            return default_decision(action);
        }
        let mut decision = rules();
        match decision.action {
            Action::Direct => decision.action = action,
            Action::Chain {
                candidates,
                kill_switch,
                ..
            } if candidates.is_empty() && !kill_switch => decision.action = action,
            Action::Chain { .. } => decision.direct_override = Some(action),
            _ => {}
        }
        decision
    }

    fn match_rules(&self, flow: &Flow, network: Network) -> Decision<'_> {
        let domain = flow.domain.to_lowercase();
        if let Some(owner) = self.journal.owner(flow, &domain)
            && let Some(rule) = self.rules.iter().find(|rule| {
                rule.network.is_none_or(|required| required == network)
                    && self.preferred(rule, owner, flow, &domain)
            })
        {
            return rule_decision(Some(rule), network);
        }
        let rule = self.rules.iter().find(|rule| {
            rule.network.is_none_or(|required| required == network)
                && rule.filter.permits(flow)
                && self.sources[rule.source].matches(flow, &domain)
        });
        rule_decision(rule, network)
    }

    // GeoIP blocks precede services. A pin selects the existing service chain,
    // including its protocol, device exclusions, failover and QUIC policy.
    fn preferred(&self, rule: &RouteRule, owner: &str, flow: &Flow, domain: &str) -> bool {
        (rule.catalog == owner
            || self.geoip_blocks
                && catalog::geoip::country(&rule.catalog).is_some()
                && matches!(rule.action, Action::Reject)
                && self.sources[rule.source].matches(flow, domain))
            && rule.filter.permits(flow)
    }

    fn special_action(&self, flow: &Flow, network: Network) -> Option<&'static Action> {
        if flow.protocol == "dns" {
            return Some(&Action::Dns);
        }
        (self.global_quic_block
            && network == Network::Udp
            && (flow.destination_port == Some(443) || flow.protocol == "quic"))
            .then_some(&Action::Reject)
    }

    fn udp_rule(&self, position: usize) -> &RouteRule {
        &self.rules[self.udp_rules[position]]
    }

    pub fn udp_matcher_change(&self, next: &Self) -> UdpMatcherChange {
        if self.journal != next.journal {
            return UdpMatcherChange::Reordered;
        }
        if self.udp_rules.len() == next.udp_rules.len()
            && (0..self.udp_rules.len()).all(|position| {
                let (before, after) = (self.udp_rule(position), next.udp_rule(position));
                before.filter == after.filter
                    && Arc::ptr_eq(&self.sources[before.source], &next.sources[after.source])
            })
        {
            return UdpMatcherChange::Unchanged;
        }

        let mut by_source = HashMap::<_, Vec<_>>::new();
        for position in 0..next.udp_rules.len() {
            let rule = next.udp_rule(position);
            by_source
                .entry(Arc::as_ptr(&next.sources[rule.source]))
                .or_default()
                .push(position);
        }
        let mut added = vec![true; next.udp_rules.len()];
        let mut retained = Vec::with_capacity(self.udp_rules.len());
        let mut last = None;
        for position in 0..self.udp_rules.len() {
            let rule = self.udp_rule(position);
            let matching = by_source
                .get(&Arc::as_ptr(&self.sources[rule.source]))
                .and_then(|positions| {
                    positions.iter().copied().find(|&candidate| {
                        added[candidate] && next.udp_rule(candidate).filter == rule.filter
                    })
                });
            if let Some(candidate) = matching {
                if last.is_some_and(|previous| previous >= candidate) {
                    return UdpMatcherChange::Reordered;
                }
                added[candidate] = false;
                last = Some(candidate);
            }
            retained.push(matching);
        }
        UdpMatcherChange::Incremental(UdpMatcherDelta {
            retained,
            added: added
                .iter()
                .enumerate()
                .filter_map(|(index, &was_added)| was_added.then_some(index))
                .collect(),
        })
    }

    pub fn udp_match(&self, flow: &Flow) -> Option<usize> {
        let domain = flow.domain.to_lowercase();
        if let Some(owner) = self.journal.owner(flow, &domain)
            && let Some(position) = self
                .udp_rules
                .iter()
                .position(|&i| self.preferred(&self.rules[i], owner, flow, &domain))
        {
            return Some(position);
        }
        self.find_udp_match(flow, &domain, 0..self.udp_rules.len())
    }

    pub fn rematch_udp(
        &self,
        flow: &Flow,
        winner: Option<usize>,
        delta: &UdpMatcherDelta,
    ) -> Option<usize> {
        let domain = flow.domain.to_lowercase();
        if self.journal.owner(flow, &domain).is_some() {
            return self.udp_match(flow);
        }
        let retained_winner = match winner {
            Some(position) => {
                let Some(mapped) = delta.retained[position] else {
                    return self.udp_match(flow);
                };
                Some(mapped)
            }
            None => None,
        };
        // Retained predicates before the previous winner already failed for this flow.
        let inserted = delta
            .added
            .iter()
            .copied()
            .take_while(|&position| retained_winner.is_none_or(|winner| position < winner));
        self.find_udp_match(flow, &domain, inserted)
            .or(retained_winner)
    }

    fn find_udp_match(
        &self,
        flow: &Flow,
        domain: &str,
        rules: impl Iterator<Item = usize>,
    ) -> Option<usize> {
        let mut rules = rules.peekable();
        rules.peek()?;
        rules.find(|&position| {
            let rule = self.udp_rule(position);
            rule.filter.permits(flow) && self.sources[rule.source].matches(flow, domain)
        })
    }

    pub fn decide_udp(
        &self,
        flow: &Flow,
        matching: impl FnOnce() -> Option<usize>,
    ) -> Decision<'_> {
        self.with_system_proxy(flow, Network::Udp, || {
            rule_decision(
                matching().map(|position| self.udp_rule(position)),
                Network::Udp,
            )
        })
    }
}

fn default_decision(action: &Action) -> Decision<'_> {
    Decision {
        direct_override: None,
        catalog: None,
        action,
        resolver: None,
        probe_group: None,
        auto_quic: false,
        zapret_marks: None,
    }
}

fn rule_decision(rule: Option<&RouteRule>, network: Network) -> Decision<'_> {
    rule.map_or_else(
        || default_decision(&Action::Direct),
        |rule| Decision {
            direct_override: None,
            catalog: Some(&rule.catalog),
            action: &rule.action,
            resolver: rule.resolver.as_ref(),
            probe_group: rule.probe_group.as_deref(),
            auto_quic: network == Network::Udp && rule.auto_quic,
            zapret_marks: (network == Network::Tcp).then_some(&rule.zapret_marks),
        },
    )
}

pub(crate) fn catalog_order(document: &Value) -> Vec<&str> {
    document["catalogs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect()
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

#[cfg(test)]
mod journal_tests {
    use super::*;

    #[test]
    fn system_proxy_priority_is_the_same_for_lan_vpn_and_cached_udp() {
        let sources = HashMap::from([(
            "sites".into(),
            json!({"version":3,"rules":[{"domain":["matched.test"]}]}),
        )]);
        let mut policy = json!({
            "version":1,"network":{"wan":"wan0","lan_ipv4":["192.168.47.0/24"]},
            "methods":[{"id":"a","kind":"warp","interface":"warp0"},{"id":"b","kind":"warp","interface":"warp1"}],
            "catalogs":[{"id":"sites","path":"/tmp/sites.srs"}],
            "assignments":[{"catalog":"sites","method":"a","exclude_devices":["192.168.47.4"]}],
            "system_exceptions":{
                "192.168.47.2":{"method":"b","ignore_rules":true},
                "192.168.47.3":{"method":"b","ignore_rules":false},
                "192.168.47.4":{"method":"b","ignore_rules":false}
            }
        });
        let plan = Plan::compile(&policy, &sources).unwrap();
        for network in ["tcp", "udp"] {
            for (host, matched, unmatched) in [
                (2, "b", "b"),
                (3, "a", "b"),
                (4, "b", "b"),
                (5, "a", "direct"),
            ] {
                let mut flow: Flow = serde_json::from_value(json!({
                    "network":network,"source":format!("192.168.47.{host}")
                }))
                .unwrap();
                for (domain, expected) in [("matched.test", matched), ("other.test", unmatched)] {
                    flow.domain = domain.into();
                    let decision = plan.decide(&flow);
                    let actual = match decision.action {
                        Action::Direct => "direct",
                        Action::Proxy { method } => method,
                        _ => panic!("unexpected route"),
                    };
                    assert_eq!(actual, expected);
                    if network == "udp" {
                        assert!(decision == plan.decide_udp(&flow, || plan.udp_match(&flow)));
                    }
                }
            }
            let mut flow: Flow = serde_json::from_value(json!({
                "network":network,"source":"127.0.0.2","domain":"matched.test"
            }))
            .unwrap();
            for (ignore_rules, expected) in [(false, "a"), (true, "b")] {
                flow.vpn_proxy = Some(policy::SystemProxy {
                    method: "b".into(),
                    ignore_rules,
                });
                assert!(
                    matches!(plan.decide(&flow).action, Action::Proxy{method} if method==expected)
                );
                assert!(
                    matches!(plan.decide_udp(&flow, || plan.udp_match(&flow)).action, Action::Proxy{method} if method==expected)
                );
            }
        }
        let flow: Flow = serde_json::from_value(json!({
            "network":"udp","source":"192.168.47.3","domain":"matched.test"
        }))
        .unwrap();
        policy["assignments"][0]["failover"] = json!(["a"]);
        policy["assignments"][0]["kill_switch"] = json!(false);
        let chain = Plan::compile(&policy, &sources).unwrap();
        assert_eq!(chain.decide(&flow).direct_method(), Some("b"));
        policy["methods"][1]["enabled"] = json!(false);
        let disabled = Plan::compile(&policy, &sources).unwrap();
        assert_eq!(disabled.decide(&flow).direct_method(), None);
        assert!(matches!(
            disabled.decide_udp(&flow, || None).action,
            Action::Reject
        ));
        assert!(!disabled.same_routes(&chain, Network::Udp, |_| true));
    }

    #[test]
    fn pins_override_lists_but_keep_geoip_guards_and_restore_normal_matching() {
        let sources = HashMap::from([
            (
                "wide".into(),
                json!({"version":3,"rules":[{"domain_suffix":["example.test"]},{"ip_cidr":["192.0.2.0/24"]}]}),
            ),
            (
                "selected".into(),
                json!({"version":3,"rules":[{"domain":["unchanged.test"]}]}),
            ),
            (
                "geoip_us".into(),
                json!({"version":3,"rules":[{"ip_cidr":["198.51.100.0/24"]}]}),
            ),
        ]);
        let mut policy = json!({
            "version":1,"network":{"wan":"wan0","lan_ipv4":["192.168.47.0/24"]},
            "methods":[{"id":"a","kind":"warp","interface":"warp0"},{"id":"b","kind":"warp","interface":"warp1"}],
            "catalogs":[{"id":"wide","path":"/tmp/wide.srs","journal_addresses":["=keep.sub.example.test"]},
                {"id":"selected","path":"/tmp/selected.srs","fakeip":false,
                  "journal_addresses":["=www.example.test","sub.example.test","192.0.2.2","2001:db8::1"]},
                {"id":"geoip_us","path":"/tmp/us.srs","fakeip":false}],
            "assignments":[{"catalog":"wide","method":"a"},{"catalog":"selected","method":"b"},
                {"catalog":"geoip_us","method":"direct","failover":[],"kill_switch":true}]
        });
        let plan = Plan::compile(&policy, &sources).unwrap();
        let mut flow: Flow =
            serde_json::from_value(json!({"network":"udp","domain":"www.example.test"})).unwrap();
        assert_eq!(plan.dns_owner(&flow), Some(("selected", false)));
        for (domain, ip, expected) in [
            ("WWW.EXAMPLE.TEST", None, "selected"),
            ("notwww.example.test", None, "wide"),
            ("www.sub.example.test", None, "selected"),
            ("keep.sub.example.test", None, "wide"),
            ("", Some("192.0.2.2"), "selected"),
            ("", Some("192.0.2.3"), "wide"),
            ("", Some("2001:db8::1"), "selected"),
            ("www.example.test", Some("198.51.100.1"), "geoip_us"),
        ] {
            flow.domain = domain.into();
            flow.destination = ip.map(|value| value.parse().unwrap());
            for network in ["tcp", "udp"] {
                flow.network = network.into();
                assert_eq!(
                    plan.decide(&flow).catalog,
                    Some(expected),
                    "{network} {domain}"
                );
            }
            assert_eq!(
                plan.decide_udp(&flow, || plan.udp_match(&flow)).catalog,
                Some(expected)
            );
        }
        flow.destination = None;
        policy["catalogs"][1]
            .as_object_mut()
            .unwrap()
            .remove("journal_addresses");
        let restored = Plan::compile(&policy, &sources).unwrap();
        assert_eq!(restored.decide(&flow).catalog, Some("wide"));
        assert_eq!(restored.dns_owner(&flow), Some(("wide", true)));
        assert!(matches!(
            plan.udp_matcher_change(&restored),
            UdpMatcherChange::Reordered
        ));
        for invalid in [
            "=keep.sub.example.test",
            "198.18.5.6",
            "192.0.2.0/24",
            "=.",
            "=bad name",
            "=127.0.0.1",
        ] {
            policy["catalogs"][1]["journal_addresses"] = json!([invalid]);
            assert!(Plan::compile(&policy, &sources).is_err(), "{invalid}");
        }
    }
}

#[cfg(test)]
mod subscription_tests {
    use super::*;

    #[test]
    fn expands_subscriptions_into_the_same_pool_as_other_proxies() {
        let mut document = json!({
            "version":1,"network":{"wan":"wan0","lan_ipv4":["192.168.47.0/24"]},
            "methods":[
                {"id":"sub","kind":subscription::KIND,"managed":true,
                    "credential_ref":"c_12345678901234567890123456789012"},
                {"id":"tunnel","kind":"warp","interface":"warp0"}
            ],
            "catalogs":[{"id":"rule","path":"/tmp/rule.json"}],
            "assignments":[{"catalog":"rule","method":"sub","failover":["sub","tunnel"],"kill_switch":false}]
        });
        let sources = HashMap::from([(
            "rule".to_owned(),
            json!({"version":2,"rules":[{"domain":["example.test"]}]}),
        )]);
        let listeners = BTreeMap::from([
            ("sub".into(), 31000),
            ("sub--a".into(), 31001),
            ("sub--b".into(), 31002),
        ]);
        let plan = Plan::compile_with_listeners(&document, &sources, &listeners).unwrap();
        let group = plan.probe_groups().next().unwrap();
        assert_eq!(group.balance, BalanceMode::Auto);
        assert_eq!(group.methods, ["sub--a", "sub--b", "tunnel"]);

        document["assignments"][0] = json!({"catalog":"rule","method":"sub"});
        let plan = Plan::compile_with_listeners(&document, &sources, &listeners).unwrap();
        let group = plan.probe_groups().next().unwrap();
        assert_eq!(group.balance, BalanceMode::Auto);
        assert!(group.kill_switch);
        assert_eq!(group.methods, ["sub--a", "sub--b"]);

        document["assignments"][0]["balance_mode"] = json!("distribution");
        let plan = Plan::compile_with_listeners(&document, &sources, &listeners).unwrap();
        let group = plan.probe_groups().next().unwrap();
        assert_eq!(group.balance, BalanceMode::Distribution);
        assert!(group.kill_switch && !group.passive);
        assert_eq!(group.methods, ["sub--a", "sub--b"]);

        document["assignments"][0] = json!({"catalog":"rule","method":"sub",
            "failover":["sub","tunnel"],"kill_switch":false,"disabled_methods":["sub"]});
        let plan = Plan::compile_with_listeners(&document, &sources, &listeners).unwrap();
        let group = plan.probe_groups().next().unwrap();
        assert_eq!(group.balance, BalanceMode::Auto);
        assert_eq!(group.methods, ["tunnel"]);
    }
}

#[cfg(test)]
mod zapret_tests {
    use super::*;
    use crate::transport::zapret;

    #[test]
    fn two_rules_keep_different_tcp_presets_for_the_same_zapret_method() {
        let document = json!({
            "version":1,"network":{"wan":"wan0","lan_ipv4":["192.168.47.0/24"]},
            "methods":[{"id":"zapret","kind":"zapret","managed":true,"queue_num":211}],
            "catalogs":[{"id":"first","path":"/tmp/first.json"},{"id":"second","path":"/tmp/second.json"}],
            "assignments":[
                {"catalog":"first","method":"zapret","zapret_strategies":{"zapret":"split-start"}},
                {"catalog":"second","method":"zapret","failover":["zapret"],"kill_switch":true,
                    "zapret_strategies":{"zapret":"tcpseg-name"}}
            ]
        });
        let sources = HashMap::from([
            (
                "first".into(),
                json!({"version":3,"rules":[{"domain":"first.example.com"}]}),
            ),
            (
                "second".into(),
                json!({"version":3,"rules":[{"domain":"second.example.com"}]}),
            ),
        ]);
        let plan = Plan::compile(&document, &sources).unwrap();
        let flow = |domain: &str, network: &str| {
            serde_json::from_value::<Flow>(json!({
                "domain": domain, "network": network, "destination_port":443
            }))
            .unwrap()
        };
        for (domain, preset) in [
            ("first.example.com", "split-start"),
            ("second.example.com", "tcpseg-name"),
        ] {
            assert_eq!(
                plan.decide(&flow(domain, "tcp")).zapret_mark("zapret"),
                zapret::mark(preset)
            );
            let udp = plan.decide(&flow(domain, "udp"));
            assert_eq!(udp.catalog, Some(domain.split('.').next().unwrap()));
            assert_eq!(udp.zapret_mark("zapret"), None);
        }
        assert_eq!(
            plan.decide(&flow("elsewhere.example.com", "tcp"))
                .zapret_mark("zapret"),
            None
        );
        assert_eq!(zapret::PRESETS.len(), 70);
        let marks = zapret::PRESETS
            .iter()
            .map(|preset| zapret::mark(&preset.id).unwrap())
            .collect::<HashSet<_>>();
        assert_eq!(marks.len(), zapret::PRESETS.len());
        assert!(marks.iter().all(|mark| mark & !zapret::PROFILE_MASK == 0));
    }
}

#[cfg(test)]
mod udp_tests {
    use super::*;

    #[test]
    fn incremental_udp_matches_agree_with_fresh_matches_for_inserts_removals_and_reordering() {
        let ids = ["a", "b", "c", "d"];
        let mut orderings = vec![vec![]];
        for length in 0..ids.len() {
            let prefixes = orderings
                .iter()
                .filter(|row| row.len() == length)
                .cloned()
                .collect::<Vec<_>>();
            for prefix in prefixes {
                for id in ids.into_iter().filter(|id| !prefix.contains(id)) {
                    let mut expanded = prefix.clone();
                    expanded.push(id);
                    orderings.push(expanded);
                }
            }
        }
        let sources = HashMap::from([
            ("a", json!(["one.test", "two.test"])),
            ("b", json!(["one.test", "three.test"])),
            ("c", json!(["two.test"])),
            ("d", json!(["three.test"])),
        ])
        .into_iter()
        .map(|(id, names)| {
            (
                id,
                Arc::new(
                    RuleSet::compile(&json!({"version":3,"rules":[{"domain":names}]})).unwrap(),
                ),
            )
        })
        .collect::<HashMap<_, _>>();
        let plans = orderings
            .iter()
            .map(|order| {
                let catalogs = order
                    .iter()
                    .copied()
                    .chain(ids.into_iter().filter(|id| !order.contains(id)))
                    .map(|id| json!({"id":id,"path":format!("/tmp/{id}.json")}))
                    .collect::<Vec<_>>();
                let assignments = order
                    .iter()
                    .map(|id| {
                        let mut row = json!({"catalog":id,"method":"tunnel","network":"udp"});
                        if *id == "a" {
                            row["exclude_devices"] = json!(["192.168.47.3"]);
                        }
                        row
                    })
                    .collect::<Vec<_>>();
                let policy = json!({
                    "version":1,"network":{"wan":"lo","lan_ipv4":["192.168.47.0/24"]},
                    "methods":[{"id":"tunnel","kind":"warp","interface":"warp0"}],
                    "catalogs":catalogs,"assignments":assignments
                });
                Plan::compile_resolved(&policy, &BTreeMap::new(), |id| Ok(sources.get(id).cloned()))
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let flows = ["one.test", "two.test", "three.test", "unmatched.test"]
            .into_iter()
            .flat_map(|domain| {
                ["192.168.47.3", "192.168.47.4"]
                    .into_iter()
                    .map(move |source| {
                        serde_json::from_value::<Flow>(
                            json!({"network":"udp","domain":domain,"source":source}),
                        )
                        .unwrap()
                    })
            })
            .collect::<Vec<_>>();
        let mut increments = 0;
        let mut reorders = 0;
        for old in &plans {
            for new in &plans {
                let change = old.udp_matcher_change(new);
                increments += usize::from(matches!(change, UdpMatcherChange::Incremental(_)));
                reorders += usize::from(matches!(change, UdpMatcherChange::Reordered));
                for flow in &flows {
                    let winner = old.udp_match(flow);
                    let observed = match &change {
                        UdpMatcherChange::Unchanged => winner,
                        UdpMatcherChange::Incremental(delta) => {
                            new.rematch_udp(flow, winner, delta)
                        }
                        UdpMatcherChange::Reordered => new.udp_match(flow),
                    };
                    assert_eq!(observed, new.udp_match(flow));
                    let (cached, fresh) = (new.decide_udp(flow, || observed), new.decide(flow));
                    assert_eq!(cached.catalog, fresh.catalog);
                    assert!(cached.action == fresh.action);
                    assert_eq!(cached.resolver, fresh.resolver);
                    assert_eq!(cached.probe_group, fresh.probe_group);
                }
            }
        }
        assert!(increments > 0 && reorders > 0);
    }

    #[test]
    fn compares_routes_by_transport_even_when_source_indices_change() {
        let mut policy = json!({
            "version":1,"network":{"wan":"wan0","lan_ipv4":["192.168.47.0/24"]},
            "methods":[{"id":"tunnel","kind":"warp","interface":"warp0"}],
            "catalogs":[{"id":"tcp","path":"/tmp/tcp.json"},{"id":"udp","path":"/tmp/udp.json"}],
            "assignments":[{"catalog":"udp","network":"udp","method":"direct"}]
        });
        let source = |domain| {
            Arc::new(RuleSet::compile(&json!({"version":2,"rules":[{"domain":domain}]})).unwrap())
        };
        let mut sources = HashMap::from([("tcp", source("tcp.test")), ("udp", source("udp.test"))]);
        let compile = |policy: &Value, sources: &HashMap<&str, Arc<RuleSet>>| {
            Plan::compile_resolved(policy, &BTreeMap::new(), |id| Ok(sources.get(id).cloned()))
                .unwrap()
        };
        let before = compile(&policy, &sources);
        policy["assignments"].as_array_mut().unwrap().insert(
            0,
            json!({"catalog":"tcp","network":"tcp","method":"tunnel"}),
        );
        let tcp_edit = compile(&policy, &sources);
        assert!(before.same_routes(&tcp_edit, Network::Udp, |_| true));
        assert!(!before.same_routes(&tcp_edit, Network::Tcp, |_| true));
        let original = policy["assignments"][1].clone();
        policy["assignments"][1]["method"] = json!("tunnel");
        let udp_edit = compile(&policy, &sources);
        assert!(tcp_edit.same_routes(&udp_edit, Network::Tcp, |_| true));
        assert!(!tcp_edit.same_routes(&udp_edit, Network::Udp, |_| true));
        policy["assignments"][1] = original;
        sources.insert("udp", source("changed.test"));
        assert!(!before.same_routes(&compile(&policy, &sources), Network::Udp, |_| true));
        policy["network"]["block_quic"] = json!(true);
        let guarded = compile(&policy, &sources);
        let quic: Flow = serde_json::from_value(json!({
            "network":"udp","domain":"changed.test","destination_port":443
        }))
        .unwrap();
        assert!(matches!(
            guarded
                .decide_udp(&quic, || panic!(
                    "QUIC must be rejected before matching rules"
                ))
                .action,
            Action::Reject
        ));
    }
}
