use super::{Domains, Flow, IpRanges, Object, Ports, Result, combine, items, strings};
use regex::{Regex, RegexSet};
use serde_json::Value;
use std::collections::HashSet;

pub(crate) struct Attribution(Vec<Predicate>);

impl Attribution {
    pub(crate) fn compile(source: &Value) -> Result<Self> {
        let rules = source["rules"].as_array().ok_or("Missing catalog rules")?;
        Ok(Self(
            rules
                .iter()
                .map(|rule| Predicate::compile(rule, 0))
                .collect::<Result<_>>()?,
        ))
    }

    pub(crate) fn matches(&self, flow: &Flow) -> Option<bool> {
        combine(false, self.0.iter().map(|rule| rule.matches(flow)))
    }
}

struct Predicate {
    condition: Condition,
    invert: bool,
}

enum Condition {
    Logical { all: bool, children: Vec<Predicate> },
    Fields(Box<Fields>),
}

impl Predicate {
    fn compile(value: &Value, depth: u8) -> Result<Self> {
        let row = value
            .as_object()
            .filter(|_| depth <= 64)
            .ok_or("Invalid catalog rule")?;
        let condition = if row.get("type").and_then(Value::as_str) == Some("logical") {
            let children = items(row, "rules")
                .iter()
                .map(|rule| Self::compile(rule, depth + 1))
                .collect::<Result<_>>()?;
            Condition::Logical {
                all: row.get("mode").and_then(Value::as_str) == Some("and"),
                children,
            }
        } else {
            Condition::Fields(Box::new(Fields::compile(row)?))
        };
        Ok(Self {
            condition,
            invert: row.get("invert").and_then(Value::as_bool) == Some(true),
        })
    }

    fn matches(&self, flow: &Flow) -> Option<bool> {
        let result = match &self.condition {
            Condition::Logical { all, children } => {
                combine(*all, children.iter().map(|child| child.matches(flow)))
            }
            Condition::Fields(fields) => fields.matches(flow),
        };
        result.map(|result| result ^ self.invert)
    }
}

struct Fields {
    domains: Domains,
    address_condition: bool,
    unsupported_regex: bool,
    unsupported_fields: bool,
    source_ips: IpRanges,
    destination_ips: IpRanges,
    source_ports: Option<Ports>,
    destination_ports: Option<Ports>,
    networks: Option<HashSet<String>>,
}

impl Fields {
    fn compile(row: &Object) -> Result<Self> {
        const ADDRESS: [&str; 5] = [
            "domain",
            "domain_suffix",
            "domain_keyword",
            "domain_regex",
            "ip_cidr",
        ];
        const OTHER: [&str; 8] = [
            "type",
            "invert",
            "source_ip_cidr",
            "port",
            "port_range",
            "source_port",
            "source_port_range",
            "network",
        ];
        let patterns = strings(row, "domain_regex")?;
        let (regex, unsupported_regex) = match RegexSet::new(&patterns) {
            Ok(regex) => (regex, false),
            Err(_) => {
                let valid = patterns
                    .into_iter()
                    .filter(|pattern| Regex::new(pattern).is_ok());
                (
                    RegexSet::new(valid).map_err(|_| "Oversized catalog regex set")?,
                    true,
                )
            }
        };
        let ports = |field, range| -> Result<_> {
            (row.contains_key(field) || row.contains_key(range))
                .then(|| Ports::compile(row, field, range))
                .transpose()
        };
        Ok(Self {
            domains: Domains::compile_with_regex(row, regex)?,
            address_condition: ADDRESS.iter().any(|field| row.contains_key(*field)),
            unsupported_regex,
            unsupported_fields: row.keys().any(|field| {
                !ADDRESS.contains(&field.as_str()) && !OTHER.contains(&field.as_str())
            }),
            source_ips: IpRanges::compile(row, "source_ip_cidr")?,
            destination_ips: IpRanges::compile(row, "ip_cidr")?,
            source_ports: ports("source_port", "source_port_range")?,
            destination_ports: ports("port", "port_range")?,
            networks: row
                .contains_key("network")
                .then(|| {
                    strings(row, "network")
                        .map(|values| values.into_iter().map(str::to_owned).collect())
                })
                .transpose()?,
        })
    }

    fn matches(&self, flow: &Flow) -> Option<bool> {
        if !self.source_ips.is_empty()
            && !flow.source.is_some_and(|ip| self.source_ips.contains(ip))
            || self
                .source_ports
                .as_ref()
                .is_some_and(|ports| !ports.contains(flow.source_port.unwrap_or(0)))
            || self
                .destination_ports
                .as_ref()
                .is_some_and(|ports| !ports.contains(flow.destination_port.unwrap_or(0)))
            || self
                .networks
                .as_ref()
                .is_some_and(|networks| !networks.contains(&flow.network))
        {
            return Some(false);
        }
        let destination = !self.address_condition
            || self.domains.matches(&flow.domain)
            || flow
                .destination
                .is_some_and(|ip| self.destination_ips.contains(ip));
        if !destination && !(self.unsupported_regex && !flow.domain.is_empty()) {
            return Some(false);
        }
        (destination && !self.unsupported_fields).then_some(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn retains_uncertainty_without_claiming_matches_for_unobserved_fields() {
        let mut flow: Flow = serde_json::from_value(json!({
            "network":"tcp", "domain":"chat.example", "destination_port":443,
        }))
        .unwrap();
        let condition = Attribution::compile(&json!({"rules":[
            {"type":"logical","mode":"and","invert":true,"rules":[
                {"domain_suffix":"example"},
                {"query_type":"HTTPS","port":443}
            ]}
        ]}))
        .unwrap();
        assert_eq!(condition.matches(&flow), None);
        flow.destination_port = Some(80);
        assert_eq!(condition.matches(&flow), Some(true));

        let regex = Attribution::compile(&json!({"rules":[
            {"domain_regex":["^chat\\.", "(?<=unsupported)example"]}
        ]}))
        .unwrap();
        assert_eq!(regex.matches(&flow), Some(true));
        flow.domain = "other.example".into();
        assert_eq!(regex.matches(&flow), None);
    }
}
