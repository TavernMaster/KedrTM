use super::Flow;
use regex::RegexSet;
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::net::IpAddr;

mod attribution;
mod targets;
pub(crate) use attribution::Attribution;
pub(crate) use targets::{ProbeHost, ProbeTarget, TARGET_LIMIT};

type Object = Map<String, Value>;
type Result<T> = std::result::Result<T, &'static str>;

pub(crate) struct RuleSet(Vec<Predicate>);

impl RuleSet {
    pub(crate) fn compile(source: &Value) -> Result<Self> {
        let source = source.as_object().ok_or("Invalid source rule-set")?;
        if !source
            .get("version")
            .and_then(Value::as_u64)
            .is_some_and(|version| (1..=4).contains(&version))
        {
            return Err("Unsupported source rule-set version");
        }
        let rules = source
            .get("rules")
            .and_then(Value::as_array)
            .ok_or("Invalid source rule-set rules")?;
        Ok(Self(
            rules
                .iter()
                .map(Predicate::compile)
                .collect::<Result<_>>()?,
        ))
    }

    pub(super) fn matches(&self, flow: &Flow, domain: &str) -> bool {
        self.0
            .iter()
            .any(|predicate| predicate.matches(flow, domain))
    }

    pub(crate) fn benchmark_match(&self, flow: &Flow) -> Option<bool> {
        combine(false, self.0.iter().map(|rule| rule.benchmark_match(flow)))
    }
}

fn combine(all: bool, results: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut unknown = false;
    for item in results {
        match item {
            Some(value) if value != all => return Some(value),
            None => unknown = true,
            Some(_) => {}
        }
    }
    (!unknown).then_some(all)
}

struct Predicate {
    invert: bool,
    condition: Condition,
}

enum Condition {
    All(Vec<Predicate>),
    Any(Vec<Predicate>),
    Default(Box<DefaultCondition>),
}

impl Predicate {
    fn compile(value: &Value) -> Result<Self> {
        let row = value.as_object().ok_or("Invalid source rule")?;
        let invert = row
            .get("invert")
            .map_or(Some(false), Value::as_bool)
            .ok_or("Invalid rule inversion")?;
        let condition = match row.get("type").map_or(Some("default"), Value::as_str) {
            Some("" | "default") => Condition::Default(Box::new(DefaultCondition::compile(row)?)),
            Some("logical") => {
                if row
                    .keys()
                    .any(|field| !matches!(field.as_str(), "type" | "mode" | "rules" | "invert"))
                {
                    return Err("Unknown logical rule field");
                }
                let children = row
                    .get("rules")
                    .and_then(Value::as_array)
                    .filter(|rules| !rules.is_empty())
                    .ok_or("Invalid logical rule children")?
                    .iter()
                    .map(Self::compile)
                    .collect::<Result<_>>()?;
                match row.get("mode").and_then(Value::as_str) {
                    Some("and") => Condition::All(children),
                    Some("or") => Condition::Any(children),
                    _ => return Err("Invalid logical rule mode"),
                }
            }
            _ => return Err("Unknown source rule type"),
        };
        Ok(Self { invert, condition })
    }

    fn matches(&self, flow: &Flow, domain: &str) -> bool {
        let result = match &self.condition {
            Condition::All(rules) => rules.iter().all(|rule| rule.matches(flow, domain)),
            Condition::Any(rules) => rules.iter().any(|rule| rule.matches(flow, domain)),
            Condition::Default(rule) => rule.matches(flow, domain),
        };
        result ^ self.invert
    }

    fn benchmark_match(&self, flow: &Flow) -> Option<bool> {
        match &self.condition {
            Condition::All(rules) => {
                combine(true, rules.iter().map(|rule| rule.benchmark_match(flow)))
            }
            Condition::Any(rules) => {
                combine(false, rules.iter().map(|rule| rule.benchmark_match(flow)))
            }
            Condition::Default(rule) => rule.benchmark_match(flow),
        }
        .map(|result| result ^ self.invert)
    }
}

struct DefaultCondition {
    domains: Domains,
    source_ips: IpRanges,
    destination_ips: IpRanges,
    source_ports: Ports,
    destination_ports: Ports,
    networks: HashSet<String>,
    query_types: HashSet<u16>,
}

impl DefaultCondition {
    fn compile(row: &Object) -> Result<Self> {
        const FIELDS: &str = "type invert query_type network domain domain_suffix domain_keyword domain_regex source_ip_cidr ip_cidr source_port source_port_range port port_range";
        if row
            .keys()
            .any(|field| !FIELDS.split_ascii_whitespace().any(|key| field == key))
        {
            return Err("Unsupported source rule field");
        }
        let rule = Self {
            domains: Domains::compile(row)?,
            source_ips: IpRanges::compile(row, "source_ip_cidr")?,
            destination_ips: IpRanges::compile(row, "ip_cidr")?,
            source_ports: Ports::compile(row, "source_port", "source_port_range")?,
            destination_ports: Ports::compile(row, "port", "port_range")?,
            networks: strings(row, "network")?
                .into_iter()
                .map(str::to_owned)
                .collect(),
            query_types: items(row, "query_type")
                .iter()
                .map(query_type)
                .collect::<Result<_>>()?,
        };
        if rule.domains.is_empty()
            && rule.source_ips.is_empty()
            && rule.destination_ips.is_empty()
            && rule.source_ports.is_empty()
            && rule.destination_ports.is_empty()
            && rule.networks.is_empty()
            && rule.query_types.is_empty()
        {
            return Err("Empty source rule");
        }
        Ok(rule)
    }

    fn matches(&self, flow: &Flow, domain: &str) -> bool {
        (self.networks.is_empty() || self.networks.contains(&flow.network))
            && (self.query_types.is_empty()
                || flow
                    .query_type
                    .is_some_and(|query| self.query_types.contains(&query)))
            && (self.source_ips.is_empty()
                || flow
                    .source
                    .is_some_and(|address| self.source_ips.contains(address)))
            && (self.domains.is_empty() && self.destination_ips.is_empty()
                || self.domains.matches(domain)
                || flow.destination.map_or_else(
                    || {
                        flow.resolved_destinations
                            .iter()
                            .any(|&address| self.destination_ips.contains(address))
                    },
                    |address| self.destination_ips.contains(address),
                ))
            && (self.source_ports.is_empty()
                || self.source_ports.contains(flow.source_port.unwrap_or(0)))
            && (self.destination_ports.is_empty()
                || self
                    .destination_ports
                    .contains(flow.destination_port.unwrap_or(0)))
    }

    fn benchmark_match(&self, flow: &Flow) -> Option<bool> {
        let check = |unrestricted, condition| if unrestricted { Some(true) } else { condition };
        let destination = if self.domains.matches(&flow.domain)
            || self.domains.is_empty() && self.destination_ips.is_empty()
        {
            Some(true)
        } else {
            match (self.destination_ips.is_empty(), flow.destination) {
                (true, _) => Some(false),
                (false, Some(address)) => Some(self.destination_ips.contains(address)),
                (false, None) => None,
            }
        };
        combine(
            true,
            [
                Some(self.networks.is_empty() || self.networks.contains(&flow.network)),
                Some(self.query_types.is_empty()),
                check(
                    self.source_ips.is_empty(),
                    flow.source.map(|address| self.source_ips.contains(address)),
                ),
                check(
                    self.source_ports.is_empty(),
                    flow.source_port
                        .map(|port| self.source_ports.contains(port)),
                ),
                check(
                    self.destination_ports.is_empty(),
                    flow.destination_port
                        .map(|port| self.destination_ports.contains(port)),
                ),
                destination,
            ]
            .into_iter(),
        )
    }
}

fn items<'a>(row: &'a Object, key: &str) -> &'a [Value] {
    match row.get(key) {
        None | Some(Value::Null) => &[],
        Some(Value::Array(values)) => values,
        Some(value) => std::slice::from_ref(value),
    }
}

fn strings<'a>(row: &'a Object, key: &str) -> Result<Vec<&'a str>> {
    items(row, key)
        .iter()
        .map(|value| value.as_str().ok_or("Invalid rule string"))
        .collect()
}

struct Domains {
    exact: HashSet<String>,
    suffix: HashSet<String>,
    subdomains: HashSet<String>,
    keywords: Vec<String>,
    regex: RegexSet,
}

impl Domains {
    fn compile(row: &Object) -> Result<Self> {
        let regex = RegexSet::new(strings(row, "domain_regex")?)
            .map_err(|_| "Invalid domain regular expression")?;
        Self::compile_with_regex(row, regex)
    }

    fn compile_with_regex(row: &Object, regex: RegexSet) -> Result<Self> {
        let names = strings(row, "domain")?;
        let suffixes = strings(row, "domain_suffix")?;
        if names
            .iter()
            .chain(&suffixes)
            .any(|domain| domain.is_empty())
        {
            return Err("Empty rule domain");
        }
        let mut suffix = HashSet::new();
        let mut subdomains = HashSet::new();
        for name in suffixes {
            if let Some(name) = name.strip_prefix('.') {
                subdomains.insert(name.to_owned());
            } else {
                suffix.insert(name.to_owned());
            }
        }
        Ok(Self {
            exact: names.into_iter().map(str::to_owned).collect(),
            suffix,
            subdomains,
            keywords: strings(row, "domain_keyword")?
                .into_iter()
                .map(str::to_owned)
                .collect(),
            regex,
        })
    }

    fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.suffix.is_empty()
            && self.subdomains.is_empty()
            && self.keywords.is_empty()
            && self.regex.is_empty()
    }

    fn matches(&self, domain: &str) -> bool {
        if domain.is_empty() {
            return false;
        }
        self.exact.contains(domain)
            || self.suffix.contains(domain)
            || domain.match_indices('.').any(|(index, _)| {
                let suffix = &domain[index + 1..];
                self.suffix.contains(suffix) || self.subdomains.contains(suffix)
            })
            || self.keywords.iter().any(|keyword| domain.contains(keyword))
            || self.regex.is_match(domain)
    }
}

struct IpRanges {
    v4: Vec<(u128, u128)>,
    v6: Vec<(u128, u128)>,
}

impl IpRanges {
    fn compile(row: &Object, key: &str) -> Result<Self> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for prefix in strings(row, key)? {
            let (address, width) = match prefix.split_once('/') {
                Some((address, width)) => (
                    address,
                    Some(width.parse::<u8>().map_err(|_| "Invalid IP prefix")?),
                ),
                None => (prefix, None),
            };
            let (address, bits, ranges) =
                match address.parse::<IpAddr>().map_err(|_| "Invalid IP prefix")? {
                    IpAddr::V4(address) => (u128::from(u32::from(address)), 32, &mut v4),
                    IpAddr::V6(address) => (u128::from(address), 128, &mut v6),
                };
            let width = width.unwrap_or(bits);
            if width > bits {
                return Err("Invalid IP prefix");
            }
            let host_bits = u128::MAX
                .checked_shr(u32::from(128 - (bits - width)))
                .unwrap_or(0);
            ranges.push((address & !host_bits, address | host_bits));
        }
        Ok(Self {
            v4: merge_ranges(v4),
            v6: merge_ranges(v6),
        })
    }

    fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    fn contains(&self, address: IpAddr) -> bool {
        let (address, ranges) = match address {
            IpAddr::V4(address) => (u128::from(u32::from(address)), &self.v4),
            IpAddr::V6(address) => (u128::from(address), &self.v6),
        };
        let end = ranges.partition_point(|&(start, _)| start <= address);
        end != 0 && address <= ranges[end - 1].1
    }
}

fn merge_ranges(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::new();
    for (start, end) in ranges {
        if let Some(previous) = merged.last_mut()
            && start <= previous.1.saturating_add(1)
        {
            previous.1 = previous.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

struct Ports(Vec<(u16, u16)>);

impl Ports {
    fn compile(row: &Object, discrete: &str, ranges: &str) -> Result<Self> {
        let mut ports = Vec::new();
        for item in items(row, discrete) {
            let port = number(item).ok_or("Invalid rule port")?;
            ports.push((port, port));
        }
        for item in strings(row, ranges)? {
            let (start, end) = item.split_once(':').ok_or("Invalid rule port range")?;
            let parse = |value: &str, default| {
                if value.is_empty() {
                    Ok(default)
                } else {
                    value.parse().map_err(|_| "Invalid rule port range")
                }
            };
            ports.push((parse(start, 0)?, parse(end, u16::MAX)?));
        }
        Ok(Self(ports))
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn contains(&self, port: u16) -> bool {
        self.0
            .iter()
            .any(|&(start, end)| start <= port && port <= end)
    }
}

fn number(value: &Value) -> Option<u16> {
    value.as_u64().and_then(|value| u16::try_from(value).ok())
}

pub(crate) fn query_type(value: &Value) -> Result<u16> {
    if let Some(number) = number(value) {
        return Ok(number);
    }
    match value.as_str() {
        Some("A") => Ok(1),
        Some("NS") => Ok(2),
        Some("CNAME") => Ok(5),
        Some("SOA") => Ok(6),
        Some("PTR") => Ok(12),
        Some("MX") => Ok(15),
        Some("TXT") => Ok(16),
        Some("AAAA") => Ok(28),
        Some("SRV") => Ok(33),
        Some("DS") => Ok(43),
        Some("DNSKEY") => Ok(48),
        Some("TLSA") => Ok(52),
        Some("SVCB") => Ok(64),
        Some("HTTPS") => Ok(65),
        Some("ANY") => Ok(255),
        Some("CAA") => Ok(257),
        _ => Err("Unknown DNS query type"),
    }
}
