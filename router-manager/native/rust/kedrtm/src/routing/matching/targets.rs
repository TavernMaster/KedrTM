use super::{Condition, DefaultCondition, Flow, Ports, Predicate, RuleSet, items};
use serde::Serialize;
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) const TARGET_LIMIT: usize = 3;
const WORK_LIMIT: usize = 64;
const PORT_LIMIT: usize = 16;
const HTTPS: u16 = 443;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct ProbeTarget {
    pub host: ProbeHost,
    pub port: u16,
    pub tls: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub(crate) enum ProbeHost {
    Domain(String),
    Address(IpAddr),
}

impl ProbeTarget {
    pub fn new(domain: &str, address: Option<IpAddr>, port: u16) -> Option<Self> {
        if port == 0 {
            return None;
        }
        if let Some(address) = address {
            let address = address.to_canonical();
            return public_address(address).then_some(Self {
                host: ProbeHost::Address(address),
                port,
                tls: false,
            });
        }
        let domain = crate::policy::network::dns_name(domain).ok()?;
        domain.contains('.').then_some(Self {
            host: ProbeHost::Domain(domain),
            port,
            tls: port == HTTPS,
        })
    }

    fn flow(&self) -> Flow {
        let (domain, destination) = match &self.host {
            ProbeHost::Domain(domain) => (domain.clone(), None),
            ProbeHost::Address(address) => (String::new(), Some(*address)),
        };
        Flow {
            network: "tcp".to_owned(),
            domain,
            destination,
            resolved_destinations: Vec::new(),
            source: None,
            destination_port: Some(self.port),
            source_port: None,
            vpn_proxy: None,
            query_type: None,
            protocol: String::new(),
        }
    }
}

fn public_address(address: IpAddr) -> bool {
    if address.is_unspecified() || address.is_loopback() || address.is_multicast() {
        return false;
    }
    match address {
        IpAddr::V4(ip) => {
            let [first, second, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_link_local()
                || ip.is_broadcast()
                || first == 198 && (18..=19).contains(&second))
        }
        IpAddr::V6(ip) => !ip.is_unique_local() && !ip.is_unicast_link_local(),
    }
}

impl RuleSet {
    pub(in crate::routing) fn tcp_targets(
        &self,
        catalog: &str,
        source: &Value,
        expand_domains: bool,
    ) -> Vec<ProbeTarget> {
        let mut picker = Picker {
            targets: Vec::new(),
            remaining: WORK_LIMIT,
            expand_domains,
        };
        if catalog == "meta" {
            for domain in ["www.facebook.com", "www.instagram.com", "www.whatsapp.com"] {
                let target = ProbeTarget::new(domain, None, HTTPS).unwrap();
                if self.matches(&target.flow(), domain) {
                    picker.targets.push(target);
                }
            }
        }
        let definitions = source["rules"].as_array().unwrap();
        for explicit in [true, false] {
            picker.remaining = WORK_LIMIT;
            for (rule, definition) in self.0.iter().zip(definitions) {
                if picker.finished() {
                    return picker.targets;
                }
                picker.collect(rule, rule, definition, explicit, &[]);
            }
        }
        picker.targets
    }
}

struct Picker {
    targets: Vec<ProbeTarget>,
    remaining: usize,
    expand_domains: bool,
}

impl Picker {
    fn finished(&self) -> bool {
        self.targets.len() == TARGET_LIMIT || self.remaining == 0
    }

    fn collect(
        &mut self,
        whole: &Predicate,
        current: &Predicate,
        definition: &Value,
        explicit: bool,
        inherited_ports: &[u16],
    ) {
        if self.finished() {
            return;
        }
        self.remaining -= 1;
        if current.invert {
            return;
        }
        match &current.condition {
            Condition::All(children) | Condition::Any(children) => {
                let mut sibling_ports = Vec::new();
                if explicit
                    && inherited_ports.is_empty()
                    && matches!(current.condition, Condition::All(_))
                {
                    let mut work = WORK_LIMIT;
                    collect_ports(current, &mut sibling_ports, &mut work);
                }
                let ports = if inherited_ports.is_empty() {
                    &sibling_ports
                } else {
                    inherited_ports
                };
                for (rule, node) in children.iter().zip(definition["rules"].as_array().unwrap()) {
                    if self.finished() {
                        break;
                    }
                    self.collect(whole, rule, node, explicit, ports);
                }
            }
            Condition::Default(rule) => {
                if !permits_tcp(rule) {
                    return;
                }
                let own_ports = &rule.destination_ports;
                let has_ports = !own_ports.is_empty() || !inherited_ports.is_empty();
                if explicit != has_ports {
                    return;
                }
                let row = definition.as_object().unwrap();
                let mut ports = Vec::with_capacity(1 + inherited_ports.len());
                if !own_ports.is_empty() || inherited_ports.is_empty() {
                    let discrete = items(row, "port").len();
                    ports.extend(primary_port(own_ports, discrete));
                }
                ports.extend_from_slice(inherited_ports);
                if self.expand_domains {
                    for key in ["domain", "domain_suffix"] {
                        for name in items(row, key) {
                            let name = name.as_str().unwrap().trim_end_matches('.');
                            let subdomain;
                            let name = if key == "domain_suffix" && name.starts_with('.') {
                                subdomain = format!("www{name}");
                                &subdomain
                            } else {
                                name
                            };
                            self.add(whole, name, None, &ports);
                            if self.finished() {
                                return;
                            }
                        }
                    }
                }
                if has_ports {
                    self.collect_ips(whole, rule, items(row, "ip_cidr"), &ports);
                }
            }
        }
    }

    fn collect_ips(
        &mut self,
        whole: &Predicate,
        row: &DefaultCondition,
        prefixes: &[Value],
        ports: &[u16],
    ) {
        let mut large_range = false;
        for (ranges, ipv4) in [
            (&row.destination_ips.v4, true),
            (&row.destination_ips.v6, false),
        ] {
            for &(first, last) in ranges {
                if self.finished() {
                    return;
                }
                self.remaining -= 1;
                if last - first >= TARGET_LIMIT as u128 {
                    large_range = true;
                    continue;
                }
                for address in first..=last {
                    let address = if ipv4 {
                        IpAddr::from(Ipv4Addr::from(address as u32))
                    } else {
                        IpAddr::from(Ipv6Addr::from(address))
                    };
                    self.add(whole, "", Some(address), ports);
                }
            }
        }
        if large_range {
            for prefix in prefixes {
                if self.finished() {
                    return;
                }
                self.remaining -= 1;
                let raw = prefix.as_str().unwrap();
                let (raw, width) = raw
                    .split_once('/')
                    .map_or((raw, None), |(ip, width)| (ip, Some(width)));
                if let Ok(address) = raw.parse::<IpAddr>()
                    && width.is_none_or(|width| {
                        width.parse::<u8>() == Ok(if address.is_ipv4() { 32 } else { 128 })
                    })
                {
                    self.add(whole, "", Some(address), ports);
                }
            }
        }
    }

    fn add(&mut self, whole: &Predicate, domain: &str, address: Option<IpAddr>, ports: &[u16]) {
        if self.finished() {
            return;
        }
        self.remaining -= 1;
        for &port in ports {
            if let Some(target) = ProbeTarget::new(domain, address, port) {
                let flow = target.flow();
                if whole.matches(&flow, &flow.domain) {
                    if !self.targets.contains(&target) {
                        self.targets.push(target);
                    }
                    return;
                }
            }
        }
    }
}

fn permits_tcp(rule: &DefaultCondition) -> bool {
    rule.networks.is_empty() || rule.networks.contains("tcp")
}

fn primary_port(ports: &Ports, discrete: usize) -> Option<u16> {
    let (explicit, ranges) = ports.0.split_at(discrete);
    if ports.is_empty() || explicit.contains(&(HTTPS, HTTPS)) {
        return Some(HTTPS);
    }
    explicit
        .iter()
        .map(|&(port, _)| port)
        .find(|&port| port != 0)
        .or_else(|| {
            if ranges
                .iter()
                .any(|&(start, end)| (start..=end).contains(&HTTPS))
            {
                return Some(HTTPS);
            }
            ranges.iter().find_map(|&(start, end)| {
                let start = start.max(1);
                (start <= end).then_some(start)
            })
        })
}

fn collect_ports(rule: &Predicate, ports: &mut Vec<u16>, work: &mut usize) {
    if rule.invert || *work == 0 || ports.len() == PORT_LIMIT {
        return;
    }
    *work -= 1;
    match &rule.condition {
        Condition::All(children) | Condition::Any(children) => {
            for child in children {
                if *work == 0 || ports.len() == PORT_LIMIT {
                    break;
                }
                collect_ports(child, ports, work);
            }
        }
        Condition::Default(rule) if permits_tcp(rule) => {
            for &(start, end) in &rule.destination_ports.0 {
                for port in [
                    ((start..=end).contains(&HTTPS)).then_some(HTTPS),
                    (start.max(1) <= end).then_some(start.max(1)),
                ]
                .into_iter()
                .flatten()
                {
                    if ports.len() == PORT_LIMIT {
                        return;
                    }
                    if !ports.contains(&port) {
                        ports.push(port);
                    }
                }
            }
        }
        Condition::Default(_) => {}
    }
}
