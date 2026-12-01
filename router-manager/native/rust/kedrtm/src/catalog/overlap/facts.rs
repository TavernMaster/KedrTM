use super::{
    Address, ERROR, NETWORKS, Prefix, domain, has, payloads, prefix, strings, suffix_match,
};
use crate::catalog::editor;
use crate::transport::profiles::invalid;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;

#[derive(Default)]
pub(super) struct Facts {
    pub ports: BTreeSet<i64>,
    pub source_ports: BTreeSet<i64>,
    pub sources: BTreeSet<IpAddr>,
    pub atoms: BTreeSet<Address>,
    pub protocols: BTreeSet<String>,
    pub uncertain: bool,
    matchers: Vec<Predicate>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Evidence {
    Yes,
    No,
    Unknown,
}

impl Evidence {
    fn invert(self) -> Self {
        match self {
            Self::Yes => Self::No,
            Self::No => Self::Yes,
            Self::Unknown => Self::Unknown,
        }
    }
}

pub(super) struct Probe<'a> {
    pub host: &'a str,
    pub ip: Option<IpAddr>,
    pub source: IpAddr,
    pub network: &'a str,
    pub protocol: &'a str,
    pub port: i64,
    pub source_port: i64,
}

enum Condition {
    Logical { all: bool, children: Vec<Predicate> },
    Leaf(Box<Leaf>),
}

struct Predicate {
    inverted: bool,
    condition: Condition,
}

impl Predicate {
    fn evaluate(&self, probe: &Probe) -> Evidence {
        let result = match &self.condition {
            Condition::Logical { all, children } => combine(children, probe, *all),
            Condition::Leaf(leaf) => leaf.evaluate(probe),
        };
        if self.inverted {
            result.invert()
        } else {
            result
        }
    }
}

fn combine(children: &[Predicate], probe: &Probe, all: bool) -> Evidence {
    let (decisive, fallback) = if all {
        (Evidence::No, Evidence::Yes)
    } else {
        (Evidence::Yes, Evidence::No)
    };
    let mut result = fallback;
    for predicate in children {
        let evidence = predicate.evaluate(probe);
        if evidence == decisive {
            return decisive;
        }
        if evidence == Evidence::Unknown {
            result = evidence;
        }
    }
    result
}

struct Ports {
    exact: BTreeSet<i64>,
    ranges: Vec<(i64, i64)>,
}

impl Ports {
    fn compile(
        row: &Map<String, Value>,
        field: &str,
        samples: &mut BTreeSet<i64>,
    ) -> io::Result<Option<Self>> {
        let range_field = format!("{field}_range");
        if !row.contains_key(field) && !row.contains_key(&range_field) {
            return Ok(None);
        }
        let mut exact = BTreeSet::new();
        if let Some(value) = row.get(field) {
            let values = value
                .as_array()
                .map_or_else(|| std::slice::from_ref(value), Vec::as_slice);
            for value in values {
                let port = value
                    .as_i64()
                    .filter(|port| *port >= 0)
                    .ok_or_else(|| invalid(ERROR))?;
                exact.insert(port);
                samples.insert(port);
            }
        }
        let mut ranges = Vec::new();
        for range in strings(row, &range_field)? {
            let (left, right) = range.split_once(':').ok_or_else(|| invalid(ERROR))?;
            let left = left.trim().parse().map_err(|_| invalid(ERROR))?;
            let right = right.trim().parse().map_err(|_| invalid(ERROR))?;
            ranges.push((left, right));
            samples.insert(left);
        }
        Ok(Some(Self { exact, ranges }))
    }

    fn matches(&self, port: i64) -> bool {
        self.exact.contains(&port)
            || self
                .ranges
                .iter()
                .any(|&(low, high)| (low..=high).contains(&port))
    }
}

#[derive(Default)]
struct Leaf {
    exact: BTreeSet<String>,
    suffixes: BTreeSet<String>,
    keywords: Vec<String>,
    destinations: Vec<Prefix>,
    sources: Vec<Prefix>,
    port: Option<Ports>,
    source_port: Option<Ports>,
    networks: Option<Vec<String>>,
    protocols: Option<Vec<String>>,
    has_address: bool,
    regex: bool,
    unknown: bool,
}

impl Leaf {
    fn evaluate(&self, probe: &Probe) -> Evidence {
        let known = !self.has_address
            || probe
                .ip
                .is_some_and(|ip| self.destinations.iter().any(|&prefix| has(prefix, ip)))
            || !probe.host.is_empty()
                && (self.exact.contains(probe.host)
                    || suffix_match(probe.host, &self.suffixes, false)
                    || self
                        .keywords
                        .iter()
                        .any(|keyword| probe.host.contains(keyword)));
        if (!known && !self.regex)
            || (!self.sources.is_empty()
                && !self.sources.iter().any(|&prefix| has(prefix, probe.source)))
            || self
                .port
                .as_ref()
                .is_some_and(|ports| !ports.matches(probe.port))
            || self
                .source_port
                .as_ref()
                .is_some_and(|ports| !ports.matches(probe.source_port))
            || self
                .networks
                .as_ref()
                .is_some_and(|networks| !networks.iter().any(|network| network == probe.network))
            || self.protocols.as_ref().is_some_and(|protocols| {
                !protocols.iter().any(|protocol| protocol == probe.protocol)
            })
        {
            return Evidence::No;
        }
        if !known || self.unknown {
            Evidence::Unknown
        } else {
            Evidence::Yes
        }
    }
}

impl Facts {
    pub fn compile(rules: &[Value]) -> io::Result<Self> {
        let mut facts = Self {
            ports: BTreeSet::from([443]),
            source_ports: BTreeSet::from([49152]),
            ..Self::default()
        };
        for rule in rules {
            let predicate = facts.predicate(rule, 0)?;
            facts.matchers.push(predicate);
        }
        Ok(facts)
    }

    fn predicate(&mut self, rule: &Value, depth: u8) -> io::Result<Predicate> {
        let row = rule
            .as_object()
            .filter(|_| depth <= 64)
            .ok_or_else(|| invalid(ERROR))?;
        let inverted = editor::truthy(&rule["invert"]);
        self.uncertain |= inverted;
        let condition = if rule["type"] == "logical" {
            let children = rule["rules"].as_array().map_or(Ok(Vec::new()), |rules| {
                rules
                    .iter()
                    .map(|child| self.predicate(child, depth + 1))
                    .collect::<io::Result<_>>()
            })?;
            Condition::Logical {
                all: !rule["mode"].is_null() && rule["mode"] != "or",
                children,
            }
        } else {
            Condition::Leaf(Box::new(self.leaf(row)?))
        };
        Ok(Predicate {
            inverted,
            condition,
        })
    }

    fn leaf(&mut self, row: &Map<String, Value>) -> io::Result<Leaf> {
        let exact = strings(row, "domain")?
            .into_iter()
            .map(domain)
            .collect::<BTreeSet<_>>();
        let suffixes = strings(row, "domain_suffix")?
            .into_iter()
            .map(domain)
            .collect::<BTreeSet<_>>();
        self.atoms
            .extend(exact.iter().cloned().map(|value| ("domain", value)));
        self.atoms.extend(
            suffixes
                .iter()
                .cloned()
                .map(|value| ("domain_suffix", value)),
        );
        let parse_prefixes = |field| {
            strings(row, field)?
                .into_iter()
                .map(prefix)
                .collect::<io::Result<Vec<_>>>()
        };
        let destinations = parse_prefixes("ip_cidr")?;
        let sources = parse_prefixes("source_ip_cidr")?;
        self.atoms.extend(
            destinations
                .iter()
                .map(|(ip, bits)| ("ip", format!("{ip}/{bits}"))),
        );
        self.sources.extend(sources.iter().map(|&(ip, _)| ip));
        let selectors = |field| -> io::Result<Option<Vec<String>>> {
            row.get(field)
                .map(|value| {
                    Ok(editor::selector_values(value)
                        .ok_or_else(|| invalid(ERROR))?
                        .into_iter()
                        .map(str::to_owned)
                        .collect())
                })
                .transpose()
        };
        let keywords = selectors("domain_keyword")?.unwrap_or_default();
        let networks = selectors("network")?;
        let protocols = selectors("protocol")?;
        if let Some(protocols) = &protocols {
            self.protocols.extend(protocols.iter().cloned());
            self.uncertain |= protocols.iter().any(|protocol| {
                !matches!(
                    protocol.as_str(),
                    "tls" | "http" | "ssh" | "stun" | "quic" | "dns" | "dtls"
                )
            });
        }
        let regex = row.contains_key("domain_regex");
        let unknown = row.keys().any(|field| {
            !matches!(
                field.as_str(),
                "type"
                    | "invert"
                    | "domain"
                    | "domain_suffix"
                    | "domain_keyword"
                    | "domain_regex"
                    | "ip_cidr"
                    | "source_ip_cidr"
                    | "network"
                    | "protocol"
                    | "port"
                    | "port_range"
                    | "source_port"
                    | "source_port_range"
            )
        });
        self.uncertain |= unknown || regex || row.contains_key("domain_keyword");
        let has_address = regex
            || !(exact.is_empty()
                && suffixes.is_empty()
                && destinations.is_empty()
                && keywords.is_empty());
        Ok(Leaf {
            exact,
            suffixes,
            keywords,
            destinations,
            sources,
            networks,
            protocols,
            has_address,
            regex,
            unknown,
            port: Ports::compile(row, "port", &mut self.ports)?,
            source_port: Ports::compile(row, "source_port", &mut self.source_ports)?,
        })
    }

    pub fn evaluate(&self, probe: &Probe) -> Evidence {
        combine(&self.matchers, probe, false)
    }
}

pub(super) struct Witnesses {
    pub sources: Vec<IpAddr>,
    pub ports: Vec<i64>,
    pub source_ports: Vec<i64>,
}

impl Witnesses {
    pub fn new<'a>(
        facts: impl IntoIterator<Item = &'a Facts>,
        sources: impl IntoIterator<Item = IpAddr>,
    ) -> Self {
        let mut sources = sources.into_iter().collect::<BTreeSet<_>>();
        let mut ports = BTreeSet::new();
        let mut source_ports = BTreeSet::new();
        for fact in facts {
            sources.extend(fact.sources.iter().copied());
            ports.extend(fact.ports.iter().copied());
            source_ports.extend(fact.source_ports.iter().copied());
        }
        Self {
            sources: sources.into_iter().collect(),
            ports: ports.into_iter().collect(),
            source_ports: source_ports.into_iter().collect(),
        }
    }

    pub fn confirms(
        &self,
        address: &Address,
        before: &Facts,
        after: &Facts,
        other: &Facts,
    ) -> bool {
        let value = &address.1;
        let mut hosts = vec![value.clone()];
        let mut ip = None;
        if address.0 == "ip_cidr" {
            ip = prefix(value).ok().map(|entry| entry.0);
            hosts = vec![String::new()];
        } else if address.0 == "domain_suffix" {
            if value.starts_with('.') {
                hosts.clear();
            }
            hosts.insert(0, format!("kedrtm-probe.{}", value.trim_start_matches('.')));
        }
        for host in &hosts {
            for &source in &self.sources {
                for &port in &self.ports {
                    for &source_port in &self.source_ports {
                        for network in NETWORKS {
                            for protocol in payloads(network) {
                                let probe = Probe {
                                    host,
                                    ip,
                                    source,
                                    network,
                                    protocol,
                                    port,
                                    source_port,
                                };
                                if before.evaluate(&probe) != Evidence::Yes
                                    && after.evaluate(&probe) == Evidence::Yes
                                    && other.evaluate(&probe) == Evidence::Yes
                                {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }
        false
    }
}
