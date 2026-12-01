use crate::{
    catalog::digest,
    routing::{Flow, RuleSet},
    transport::profiles::invalid,
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

pub(super) const STRATEGIES: [&str; 3] = ["direct", "hostfakesplit", "multisplit"];
const MAX_PROPOSED: usize = 64;
const MAX_RULES: usize = 20_000;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub method: String,
    pub catalog: String,
    manual: Vec<String>,
    pub timeout: u64,
    pub repeats: u8,
    pub budget: u64,
}

impl Request {
    pub fn validate(&self) -> io::Result<Vec<Target>> {
        if self.method.len() != 14
            || !self.method.starts_with("m_")
            || !self.method[2..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || !crate::policy::valid_id(&self.catalog)
            || self.manual.len() > 16
            || !(2..=8).contains(&self.timeout)
            || !(1..=2).contains(&self.repeats)
            || !(30..=180).contains(&self.budget)
        {
            return Err(invalid("Invalid benchmark request"));
        }
        self.manual
            .iter()
            .map(|value| Target::parse(value))
            .collect()
    }
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct Target {
    pub host: String,
    pub port: u16,
    pub protocol: &'static str,
    network: &'static str,
    membership: Option<bool>,
}

impl Target {
    fn parse(value: &str) -> io::Result<Self> {
        let bad =
            || invalid("Use an HTTP(S) host on port 80, 443 or 8443 without credentials or a path");
        if value.is_empty()
            || value.len() > 300
            || value.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(bad());
        }
        let url = if value.contains("://") {
            value.to_owned()
        } else {
            format!("https://{value}")
        };
        let raw = url.split_once("://").unwrap().1;
        let (authority, path) = raw.split_once('/').unwrap_or((raw, ""));
        if !path.is_empty() || authority.contains(['@', '?', '#', '\\']) {
            return Err(bad());
        }
        let url = Url::parse(&url).map_err(|_| bad())?;
        if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
            return Err(bad());
        }
        let host = url.host_str().ok_or_else(bad)?.trim_end_matches('.');
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            if !public(ip) {
                return Err(invalid(
                    "Benchmark targets must be public IPv4 addresses or hostnames",
                ));
            }
        } else if !host.contains('.')
            || host.len() > 253
            || host.split('.').any(|part| {
                part.is_empty()
                    || part.len() > 63
                    || part.starts_with('-')
                    || part.ends_with('-')
                    || !part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return Err(bad());
        }
        let (protocol, port) = match (url.scheme(), url.port_or_known_default()) {
            ("http", Some(port @ 80)) => ("http", port),
            ("https", Some(port @ (443 | 8443))) => ("tls", port),
            _ => return Err(bad()),
        };
        Ok(Self {
            host: host.to_owned(),
            port,
            protocol,
            network: "tcp",
            membership: None,
        })
    }

    pub fn flow(&self, destination: Option<Ipv4Addr>, source: Option<SocketAddrV4>) -> Flow {
        Flow {
            network: "tcp".to_owned(),
            protocol: self.protocol.to_owned(),
            domain: self.host.clone(),
            source: source.map(|source| (*source.ip()).into()),
            source_port: source.map(|source| source.port()),
            destination: destination
                .or_else(|| self.host.parse().ok())
                .map(Into::into),
            destination_port: Some(self.port),
            query_type: None,
            resolved_destinations: Vec::new(),
        }
    }
}

pub(super) fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    !(a == 0
        || a >= 224
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || a == 100 && (64..128).contains(&b)
        || a == 198 && matches!(b, 18 | 19)
        || (a, b, c) == (192, 0, 0) && !matches!(d, 9 | 10)
        || (a, b, c) == (192, 88, 99))
}

#[derive(Serialize)]
pub(super) struct Plan {
    pub targets: Vec<Target>,
    strategies: [&'static str; 3],
    timeout: u64,
    repeats: u8,
    budget: u64,
    estimated_max_seconds: u64,
    workers: u8,
    issues: BTreeSet<&'static str>,
    coverage_complete: bool,
    app_protocols_measured: [&'static str; 2],
    auto_apply: bool,
    rule_sha256: String,
}

impl Plan {
    pub fn build(request: &Request, source: &Value, matcher: &RuleSet) -> io::Result<Self> {
        let mut proposed = request.validate()?;
        let mut stack = source["rules"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .collect::<Vec<_>>();
        let mut issues = BTreeSet::new();
        let mut walked = 0;
        while let Some(rule) = stack.pop() {
            walked += 1;
            if walked > MAX_RULES {
                return Err(invalid("Benchmark catalog analysis limit exceeded"));
            }
            if rule["type"] == "logical" {
                stack.extend(rule["rules"].as_array().unwrap().iter().rev());
                continue;
            }
            for (present, issue) in [
                (
                    rule.get("domain_keyword").is_some(),
                    "keyword_requires_concrete_hostname",
                ),
                (
                    ["source_ip_cidr", "source_port", "source_port_range"]
                        .iter()
                        .any(|key| rule.get(key).is_some()),
                    "source_predicate_checked_against_actual_router_socket",
                ),
                (
                    strings(rule, "network").any(|network| network == "udp"),
                    "udp_application_not_measured_by_http_tls",
                ),
            ] {
                if present {
                    issues.insert(issue);
                }
            }
            for field in ["domain", "domain_suffix", "ip_cidr"] {
                for value in strings(rule, field) {
                    if proposed.len() >= MAX_PROPOSED {
                        issues.insert("target_sampling_limited");
                        break;
                    }
                    let value = match (field, value) {
                        ("domain_suffix", value) if value.starts_with('.') => {
                            issues.insert("leading_dot_suffix_requires_concrete_subdomain");
                            continue;
                        }
                        ("ip_cidr", value) => match value.strip_suffix("/32") {
                            Some(ip) if ip.parse::<Ipv4Addr>().is_ok_and(public) => ip,
                            Some(_) => {
                                issues.insert("nonpublic_ip_not_probed");
                                continue;
                            }
                            None => {
                                issues.insert("cidr_requires_explicit_service_host");
                                continue;
                            }
                        },
                        _ => value,
                    };
                    match Target::parse(value) {
                        Ok(target) => proposed.push(target),
                        Err(_) => {
                            issues.insert("unusable_hostname");
                        }
                    }
                }
            }
        }
        let total = proposed.len();
        let mut seen = HashSet::new();
        let mut targets = Vec::new();
        for mut target in proposed {
            if !seen.insert((target.host.clone(), target.port, target.protocol)) {
                continue;
            }
            target.membership = matcher.benchmark_match(&target.flow(None, None));
            match target.membership {
                Some(false) => {
                    issues.insert("proposed_target_does_not_match_full_predicate");
                    continue;
                }
                None => {
                    issues.insert("target_membership_requires_runtime_verification");
                }
                Some(true) => {}
            }
            targets.push(target);
            if targets.len() == 3 {
                if total > targets.len() {
                    issues.insert("target_sampling_limited");
                }
                break;
            }
        }
        let estimated_max_seconds =
            targets.len() as u64 * (12 + 3 * request.timeout * u64::from(request.repeats)) + 15;
        if estimated_max_seconds > request.budget {
            return Err(invalid(
                "Targets/repeats/timeouts exceed the total benchmark budget",
            ));
        }
        let rule_sha256 = digest::measure(
            source,
            None,
            digest::Style {
                ascii: true,
                spaces: false,
            },
            8 << 20,
        )?
        .0;
        Ok(Self {
            targets,
            strategies: STRATEGIES,
            timeout: request.timeout,
            repeats: request.repeats,
            budget: request.budget,
            estimated_max_seconds,
            workers: 1,
            issues,
            coverage_complete: false,
            app_protocols_measured: ["http", "tls"],
            auto_apply: false,
            rule_sha256,
        })
    }
}

fn strings<'a>(rule: &'a Value, name: &str) -> impl Iterator<Item = &'a str> {
    let values = rule.get(name).map_or(&[][..], |value| {
        value
            .as_array()
            .map_or_else(|| std::slice::from_ref(value), Vec::as_slice)
    });
    values.iter().filter_map(Value::as_str)
}
