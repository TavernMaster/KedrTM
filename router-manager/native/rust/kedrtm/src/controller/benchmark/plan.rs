use crate::{
    catalog::digest,
    routing::{Flow, RuleSet},
    transport::{profiles::invalid, zapret},
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

const LEGACY_STRATEGIES: [&str; 3] = ["direct", "hostfakesplit", "multisplit"];
const MAX_RULES: usize = 20_000;
pub(super) const DETAIL_LIMIT: usize = 20;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub method: String,
    pub catalog: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_catalogs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    count: Option<usize>,
    #[serde(default)]
    manual: Vec<String>,
    pub timeout: u64,
    pub repeats: u8,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quick: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preferred_strategy: Option<String>,
    #[serde(default)]
    pub budget: u64,
}

impl Request {
    pub fn catalogs(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.catalog.as_str())
            .chain(self.related_catalogs.iter().map(String::as_str))
    }

    pub fn validate(&self) -> io::Result<Vec<Target>> {
        if self.method.len() != 14
            || !self.method.starts_with("m_")
            || !self.method[2..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || !crate::policy::valid_id(&self.catalog)
            || self
                .related_catalogs
                .iter()
                .any(|id| !crate::policy::valid_id(id))
            || self.catalogs().collect::<HashSet<_>>().len() != 1 + self.related_catalogs.len()
            || self.manual.len() > 16
            || self
                .count
                .is_some_and(|count| count == 0 || !self.manual.is_empty())
            || !(2..=8).contains(&self.timeout)
            || !(1..=2).contains(&self.repeats)
            || self.quick && (self.count.is_none() || self.repeats != 2)
            || self.preferred_strategy.as_deref().is_some_and(|id| {
                !self.quick || !zapret::benchmark_order().any(|preset| preset == id)
            })
            || self.count.is_none() && !(30..=180).contains(&self.budget)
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
    fn for_service_suffix(suffix: &str, matcher: &RuleSet) -> Option<Self> {
        let host = match suffix.trim_matches('.').to_ascii_lowercase().as_str() {
            "ggpht.com" => "yt3.ggpht.com",
            "googlevideo.com" => "redirector.googlevideo.com",
            "youtube.com" => "www.youtube.com",
            "youtube-nocookie.com" => "www.youtube-nocookie.com",
            "ytimg.com" => "i.ytimg.com",
            _ => return None,
        };
        let target = Self::parse(host).ok()?.for_rule(matcher, false);
        (matcher.benchmark_match(&target.flow(None, None)) != Some(false)).then_some(target)
    }

    fn for_rule(mut self, matcher: &RuleSet, prefer_http: bool) -> Self {
        let ports = if prefer_http {
            [80, 443, 8443]
        } else {
            [443, 8443, 80]
        };
        let mut fallback = None;
        for port in ports {
            self.port = port;
            self.protocol = if port == 80 { "http" } else { "tls" };
            match matcher.benchmark_match(&self.flow(None, None)) {
                Some(true) => return self,
                None if fallback.is_none() => fallback = Some(self.clone()),
                _ => {}
            }
        }
        fallback.unwrap_or(self)
    }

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
            vpn_proxy: None,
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
    #[serde(skip)]
    pub targets: Vec<Target>,
    target_count: usize,
    total_targets: usize,
    pub strategies: Vec<&'static str>,
    timeout: u64,
    repeats: u8,
    quick: bool,
    pub budget: u64,
    estimated_max_seconds: u64,
    workers: u8,
    issues: BTreeSet<&'static str>,
    coverage_complete: bool,
    app_protocols_measured: [&'static str; 2],
    auto_apply: bool,
    rule_sha256: String,
}

impl Plan {
    pub fn public(&self) -> io::Result<Value> {
        let mut plan = serde_json::to_value(self)?;
        plan["targets"] = serde_json::json!(&self.targets[..self.targets.len().min(DETAIL_LIMIT)]);
        Ok(plan)
    }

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
                    if field == "domain_suffix"
                        && request.count.is_some()
                        && let Some(target) = Target::for_service_suffix(value, matcher)
                    {
                        proposed.push(target);
                        continue;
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
                        Ok(target) if request.count.is_some() => {
                            let prefer_http = target.host.parse::<Ipv4Addr>().is_ok();
                            proposed.push(target.for_rule(matcher, prefer_http));
                        }
                        Ok(target) => proposed.push(target),
                        Err(_) => {
                            issues.insert("unusable_hostname");
                        }
                    }
                }
            }
        }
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
        }
        let total_targets = targets.len();
        let limit = request.count.unwrap_or(3);
        if limit > total_targets && request.count.is_some() && (total_targets != 0 || limit != 1) {
            return Err(invalid(
                "Requested target count exceeds the addresses available in the rule",
            ));
        }
        if targets.len() > limit {
            issues.insert("target_sampling_limited");
            targets.truncate(limit);
        }
        let mut strategies: Vec<_> = if request.count.is_some() {
            std::iter::once("direct")
                .chain(zapret::benchmark_order())
                .collect()
        } else {
            LEGACY_STRATEGIES.to_vec()
        };
        if let Some(position) = request
            .preferred_strategy
            .as_ref()
            .and_then(|preferred| strategies.iter().position(|preset| *preset == preferred))
        {
            strategies[1..=position].rotate_right(1);
        }
        let estimated_max_seconds = targets.len() as u64
            * (12 + strategies.len() as u64 * request.timeout * u64::from(request.repeats))
            + 15;
        let budget = if request.count.is_some() {
            // Reserve time for queue setup, teardown and rule checks.
            estimated_max_seconds + targets.len() as u64 + 8 * strategies.len() as u64
        } else {
            request.budget
        };
        if estimated_max_seconds > budget {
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
            target_count: targets.len(),
            total_targets,
            targets,
            strategies,
            timeout: request.timeout,
            repeats: request.repeats,
            quick: request.quick,
            budget,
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn quick_check_retries_the_selected_preset_after_direct() {
        let rule = json!({"version":3,"rules":[{"domain":"example.test","port":443}]});
        let matcher = RuleSet::compile(&rule).unwrap();
        let mut request: Request = serde_json::from_value(json!({
            "method":"m_0123456789ab","catalog":"local","count":1,"timeout":2,"repeats":2,"quick":true
        }))
        .unwrap();
        let original = Plan::build(&request, &rule, &matcher).unwrap().strategies;
        request.preferred_strategy = Some("tcpseg-name".into());
        let ordered = Plan::build(&request, &rule, &matcher).unwrap().strategies;
        assert_eq!(&ordered[..2], &["direct", "tcpseg-name"]);
        assert!(
            ordered[2..]
                .iter()
                .eq(original[1..].iter().filter(|&&id| id != "tcpseg-name"))
        );
        request.quick = false;
        assert!(request.validate().is_err());
        request.quick = true;
        for invalid in ["direct", "", "unknown"] {
            request.preferred_strategy = Some(invalid.into());
            assert!(request.validate().is_err());
        }
    }

    #[test]
    fn probes_real_hosts_for_youtube_suffixes_without_overriding_exact_addresses() {
        let rule = json!({"version":3,"rules":[{"domain_suffix":["youtube-nocookie.com",
            ".ytimg.com","ggpht.com","googlevideo.com"]},{"domain":"youtube.com"}]});
        let matcher = RuleSet::compile(&rule).unwrap();
        let request: Request = serde_json::from_value(json!({
            "method":"m_0123456789ab","catalog":"youtube","count":5,"timeout":4,"repeats":1
        }))
        .unwrap();
        let plan = Plan::build(&request, &rule, &matcher).unwrap();
        assert_eq!(
            plan.targets
                .iter()
                .map(|target| target.host.as_str())
                .collect::<Vec<_>>(),
            [
                "www.youtube-nocookie.com",
                "i.ytimg.com",
                "yt3.ggpht.com",
                "redirector.googlevideo.com",
                "youtube.com"
            ]
        );
        let restricted =
            RuleSet::compile(&json!({"version":3,"rules":[{"type":"logical","mode":"and",
            "rules":[{"domain_suffix":"youtube-nocookie.com"},
                {"domain":"www.youtube-nocookie.com","invert":true}]}]}))
            .unwrap();
        assert!(Target::for_service_suffix("youtube-nocookie.com", &restricted).is_none());
    }

    #[test]
    fn counts_all_unique_eligible_addresses_and_accepts_the_maximum() {
        let mut domains: Vec<_> = (0..56).map(|id| format!("host{id}.example.com")).collect();
        domains.push(domains[0].to_uppercase());
        let rule = json!({"version":3,"rules":[{"domain":domains,"port":8443},
            {"ip_cidr":["10.1.1.2/32","93.184.216.0/24"]}]});
        let matcher = RuleSet::compile(&rule).unwrap();
        let mut request: Request = serde_json::from_value(json!({
            "method":"m_0123456789ab","catalog":"local","count":1,"timeout":5,"repeats":2
        }))
        .unwrap();
        let first = Plan::build(&request, &rule, &matcher).unwrap();
        assert_eq!(first.targets.len(), 1);
        assert_eq!(first.total_targets, 56);
        assert_eq!(first.targets[0].port, 8443);
        request.count = Some(56);
        let all = Plan::build(&request, &rule, &matcher).unwrap();
        assert_eq!(all.targets.len(), 56);
        assert_eq!(
            all.public().unwrap()["targets"].as_array().unwrap().len(),
            DETAIL_LIMIT
        );
        request.count = Some(57);
        assert!(Plan::build(&request, &rule, &matcher).is_err());
    }
}
