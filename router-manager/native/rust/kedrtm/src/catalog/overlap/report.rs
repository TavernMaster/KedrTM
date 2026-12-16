use super::facts::{Evidence, Facts, Probe, Witnesses};
use super::{
    Address, ERROR, NETWORKS, Prefix, array_strings, by_id, has, label, line, next_ip,
    optional_list, payloads, prefix, rank, write_reply,
};
use crate::{catalog::editor, transport::profiles::invalid};
use serde_json::{Map, Value, json};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, BufRead, Write};
use std::net::IpAddr;

const MAX_ATOMS: usize = 180_000;
const MAX_PAIRS: usize = 1000;
const MAX_REPORT: usize = 150;
const MAX_EXAMPLES: usize = 3;
type Pair<'a> = (&'a str, &'a str);

struct Assignment<'a> {
    catalog: &'a str,
    method: &'a str,
    network: &'a str,
    excludes: BTreeSet<&'a str>,
    force_tcp: bool,
    rank: u8,
    order: usize,
}

impl Assignment<'_> {
    fn priority(&self, source: &str, own: bool) -> (Reverse<u8>, u8, usize) {
        let priority = if self.method == "direct" {
            0
        } else if self.excludes.contains(source) {
            1
        } else {
            2
        };
        if own {
            (Reverse(self.rank), priority, self.order)
        } else {
            (Reverse(0), 0, self.order)
        }
    }

    fn serves(&self, network: &str) -> bool {
        self.network.is_empty() || self.network == network
    }
}

#[derive(Default)]
struct Pairs<'a> {
    witnesses: BTreeMap<Pair<'a>, BTreeSet<Address>>,
    limited: bool,
}

impl<'a> Pairs<'a> {
    fn add(
        &mut self,
        a: &'a str,
        b: &'a str,
        address: Address,
        methods: &BTreeMap<&str, BTreeSet<&str>>,
    ) {
        if a == b || (methods[a].len() == 1 && methods[a] == methods[b]) {
            return;
        }
        let key = if a < b { (a, b) } else { (b, a) };
        if self.witnesses.len() >= MAX_PAIRS && !self.witnesses.contains_key(&key) {
            self.limited = true;
            return;
        }
        let witnesses = self.witnesses.entry(key).or_default();
        if witnesses.len() >= 16 {
            self.limited = true;
        } else {
            witnesses.insert(address);
        }
    }
}

struct Analysis<'a> {
    own: bool,
    catalogs: BTreeMap<&'a str, &'a Map<String, Value>>,
    methods: BTreeMap<&'a str, &'a Map<String, Value>>,
    lan: Vec<Prefix>,
    assignments: Vec<Assignment<'a>>,
    by_catalog: BTreeMap<&'a str, Vec<usize>>,
    method_sets: BTreeMap<&'a str, BTreeSet<&'a str>>,
    facts: BTreeMap<&'a str, Facts>,
    issues: Vec<Value>,
    atoms: usize,
}

impl<'a> Analysis<'a> {
    fn new(request: &'a Value) -> io::Result<Self> {
        let catalogs = by_id(optional_list(&request["catalogs"])?);
        let methods = by_id(optional_list(&request["methods"])?);
        let lan = optional_list(&request["lan"])?
            .iter()
            .map(|value| prefix(value.as_str().ok_or_else(|| invalid(ERROR))?))
            .collect::<io::Result<_>>()?;
        let mut assignments = Vec::new();
        let mut by_catalog = BTreeMap::<_, Vec<_>>::new();
        let mut method_sets = BTreeMap::<_, BTreeSet<_>>::new();
        for row in optional_list(&request["assignments"])? {
            let catalog = row["catalog"].as_str().unwrap_or("");
            let entry = catalogs.get(catalog).ok_or_else(|| invalid(ERROR))?;
            let method = row["method"].as_str().unwrap_or("");
            let network = row["network"].as_str().unwrap_or("");
            let excludes = array_strings(&row["exclude_devices"])
                .unwrap_or_default()
                .into_iter()
                .collect();
            let force_tcp = crate::policy::quic_mode(row) == "off";
            let rank = rank(catalog, entry).map_err(|_| invalid(ERROR))?;
            by_catalog
                .entry(catalog)
                .or_default()
                .push(assignments.len());
            method_sets.entry(catalog).or_default().insert(method);
            assignments.push(Assignment {
                catalog,
                method,
                network,
                excludes,
                force_tcp,
                rank,
                order: assignments.len() + 1,
            });
        }
        Ok(Self {
            own: request["own"] == true,
            catalogs,
            methods,
            lan,
            assignments,
            by_catalog,
            method_sets,
            facts: BTreeMap::new(),
            issues: Vec::new(),
            atoms: 0,
        })
    }

    fn load(&mut self, id: &'a str, source: &Value) {
        let available = source["rules"]
            .as_array()
            .and_then(|rules| Facts::compile(rules).ok())
            .filter(|facts| self.atoms + facts.atoms.len() <= MAX_ATOMS);
        let Some(facts) = available else {
            self.issues
                .push(json!({"catalog":id,"reason":"source_unavailable_or_too_complex"}));
            return;
        };
        if facts.uncertain || facts.atoms.is_empty() {
            self.issues
                .push(json!({"catalog":id,"reason":"conditional_or_regex_coverage"}));
        }
        self.atoms += facts.atoms.len();
        self.facts.insert(id, facts);
    }

    fn candidate_pairs(&self) -> Pairs<'a> {
        struct Domain<'a> {
            id: &'a str,
            field: &'static str,
            strict: bool,
        }
        let mut domains = HashMap::<&str, Vec<Domain>>::new();
        let mut hosts = Vec::new();
        let mut networks = Vec::new();
        for (&id, facts) in &self.facts {
            for (field, value) in &facts.atoms {
                if *field == "ip" {
                    if let Ok(address) = prefix(value) {
                        networks.push((id, address));
                    }
                } else {
                    let host = value.trim_start_matches('.');
                    let owners = domains.entry(host).or_default();
                    if owners.is_empty() {
                        hosts.push(host);
                    }
                    owners.push(Domain {
                        id,
                        field,
                        strict: value.starts_with('.'),
                    });
                }
            }
        }

        let mut pairs = Pairs::default();
        for host in hosts {
            let parents = std::iter::once(host).chain(
                host.match_indices('.')
                    .map(|(offset, _)| &host[offset + 1..]),
            );
            for (offset, parent) in parents.enumerate() {
                let Some(others) = domains.get(parent) else {
                    continue;
                };
                for left in &domains[host] {
                    for right in others {
                        if (offset > 0 && right.field != "domain_suffix")
                            || (offset == 0
                                && left.field != right.field
                                && (left.strict || right.strict))
                        {
                            continue;
                        }
                        let sample =
                            if left.field == "domain_suffix" && (left.strict || right.strict) {
                                format!("kedrtm-probe.{host}")
                            } else {
                                host.to_owned()
                            };
                        pairs.add(left.id, right.id, ("domain", sample), &self.method_sets);
                    }
                }
            }
        }
        networks.sort_by_key(|(_, (ip, bits))| (*ip, Reverse(*bits)));
        let mut active = Vec::<(&str, Prefix)>::new();
        for (id, network) in networks {
            let start = network.0;
            active.retain(|&(_, old)| has(old, start));
            for &(other, old) in &active {
                let ip = next_ip(start)
                    .filter(|&ip| has(old, ip) && has(network, ip))
                    .unwrap_or(start);
                pairs.add(id, other, ("ip", ip.to_string()), &self.method_sets);
            }
            active.push((id, network));
        }
        pairs
    }

    fn decision(&self, probe: &Probe) -> Value {
        let source = probe.source.to_string();
        let priority = |assignment: &Assignment<'_>| assignment.priority(&source, self.own);
        let mut matches = HashMap::new();
        let mut best: Option<&Assignment> = None;
        let mut unknown: Option<&Assignment> = None;
        let mut lowest = u8::MAX;
        for assignment in self
            .assignments
            .iter()
            .filter(|row| row.serves(probe.network))
        {
            let evidence = matches.entry(assignment.catalog).or_insert_with(|| {
                self.facts
                    .get(assignment.catalog)
                    .map_or(Evidence::Unknown, |facts| facts.evaluate(probe))
            });
            let candidate = match evidence {
                Evidence::Yes => {
                    lowest = lowest.min(assignment.rank);
                    &mut best
                }
                Evidence::Unknown => &mut unknown,
                Evidence::No => continue,
            };
            if candidate.is_none_or(|chosen| priority(assignment) < priority(chosen)) {
                *candidate = Some(assignment);
            }
        }
        if unknown.is_some_and(|unknown| best.is_none_or(|best| priority(unknown) < priority(best)))
        {
            return json!({"method":null,"catalog":null,"reason":"incomplete_priority","order":null});
        }
        let Some(best) = best else {
            return json!({"method":"direct","catalog":null,"reason":"default_direct","order":null});
        };
        let settings = self.methods.get(best.method);
        let (method, reason) = if self.own && best.method == "direct" {
            (best.method, "explicit_direct")
        } else if self.own && best.excludes.contains(source.as_str()) {
            ("direct", "device_exception")
        } else if settings
            .and_then(|settings| settings.get("enabled"))
            .is_some_and(|value| !editor::truthy(value))
        {
            (best.method, "disabled_method")
        } else if best.force_tcp && probe.network == "udp" && probe.port == 443 {
            (best.method, "udp_rejected")
        } else if settings
            .and_then(|settings| settings.get("kind"))
            .and_then(Value::as_str)
            == Some("telegram_ws")
            && (probe.network == "udp"
                || ["tls", "http", "quic", "stun", "ssh"].contains(&probe.protocol))
        {
            (
                settings
                    .and_then(|settings| settings.get("fallback"))
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                "telegram_fallback",
            )
        } else if self.own && lowest < best.rank {
            (best.method, "specific_catalog")
        } else {
            (best.method, "first_rule")
        };
        json!({"method":method,"catalog":best.catalog,"reason":reason,"order":best.order})
    }

    fn witnesses(&self, pair: Pair<'_>, a: &Facts, b: &Facts, limited: &mut bool) -> Witnesses {
        let mut samples = BTreeMap::new();
        let mut add = |ip: IpAddr| {
            if self.lan.iter().any(|&network| has(network, ip)) {
                samples.insert(ip.to_string(), ip);
            }
        };
        for &network in &self.lan {
            let mut ip = network.0;
            for _ in 0..2 {
                if let Some(next) = next_ip(ip).filter(|&ip| has(network, ip)) {
                    ip = next;
                }
            }
            add(ip);
        }
        for id in [pair.0, pair.1] {
            for &index in &self.by_catalog[id] {
                for source in &self.assignments[index].excludes {
                    if let Ok(ip) = source.parse() {
                        add(ip);
                    }
                }
            }
        }
        for &sample in a.sources.iter().chain(&b.sources) {
            add(sample);
        }
        let ports = a.ports.union(&b.ports).copied().collect::<Vec<_>>();
        let source_ports = a
            .source_ports
            .union(&b.source_ports)
            .copied()
            .collect::<Vec<_>>();
        *limited |= samples.len() > 24 || ports.len() > 64 || source_ports.len() > 16;
        Witnesses {
            sources: samples.into_values().take(24).collect(),
            ports: ports.into_iter().take(64).collect(),
            source_ports: source_ports.into_iter().take(16).collect(),
        }
    }

    fn network_methods(&self, catalog: &str, network: &str) -> BTreeSet<&str> {
        self.by_catalog[catalog]
            .iter()
            .map(|&index| &self.assignments[index])
            .filter(|row| row.serves(network))
            .map(|row| row.method)
            .collect()
    }

    fn example(
        &self,
        address: &Address,
        network: &str,
        a: &Facts,
        b: &Facts,
        witness: &Witnesses,
    ) -> Option<Value> {
        let (host, ip) = if address.0 == "domain" {
            (address.1.as_str(), None)
        } else {
            ("", address.1.parse().ok())
        };
        let default = if network == "tcp" { "opaque" } else { "stun" };
        let mut protocols = BTreeSet::from([default]);
        protocols.extend(payloads(network).iter().copied().filter(|&protocol| {
            protocol != "opaque"
                && (a.protocols.contains(protocol) || b.protocols.contains(protocol))
        }));
        for &port in &witness.ports {
            for &source in &witness.sources {
                for &source_port in &witness.source_ports {
                    for protocol in &protocols {
                        let probe = Probe {
                            host,
                            ip,
                            source,
                            network,
                            protocol,
                            port,
                            source_port,
                        };
                        if a.evaluate(&probe) == Evidence::Yes
                            && b.evaluate(&probe) == Evidence::Yes
                        {
                            return Some(
                                json!({"address":address.1,"kind":address.0,"network":network,"protocol":protocol,"port":port,"source_ip":source,"decision":self.decision(&probe)}),
                            );
                        }
                    }
                }
            }
        }
        None
    }

    fn examples(
        &self,
        pair: Pair<'_>,
        addresses: &BTreeSet<Address>,
        limited: &mut bool,
    ) -> Vec<Value> {
        let (a, b) = (&self.facts[pair.0], &self.facts[pair.1]);
        let witness = self.witnesses(pair, a, b, limited);
        let networks = NETWORKS
            .into_iter()
            .filter(|network| {
                let left = self.network_methods(pair.0, network);
                let right = self.network_methods(pair.1, network);
                !(left.is_empty() || right.is_empty() || left.len() == 1 && left == right)
            })
            .collect::<Vec<_>>();
        addresses
            .iter()
            .flat_map(|address| {
                networks
                    .iter()
                    .filter_map(|network| self.example(address, network, a, b, &witness))
            })
            .take(MAX_EXAMPLES)
            .collect()
    }

    fn report(&self) -> Value {
        let pairs = self.candidate_pairs();
        let mut limited = pairs.limited;
        let mut conflicts = Vec::new();
        for (pair, addresses) in &pairs.witnesses {
            let examples = self.examples(*pair, addresses, &mut limited);
            if !examples.is_empty() {
                let catalogs = [pair.0,pair.1].map(|id| json!({"id":id,"label":label(self.catalogs[id]),"methods":self.method_sets[id]}));
                conflicts.push(json!({"catalogs":catalogs,"examples":examples}));
                if conflicts.len() >= MAX_REPORT {
                    limited = true;
                    break;
                }
            }
        }
        let semantics = if self.own {
            "own_specific_first"
        } else {
            "legacy_priority"
        };
        let mut labels = Map::from_iter([(String::from("direct"), Value::from("DIRECT"))]);
        labels.extend(
            self.methods
                .iter()
                .map(|(&id, row)| (id.to_owned(), label(row))),
        );
        json!({"version":1,"semantics":semantics,"conflicts":conflicts,"method_labels":labels,"selected_catalogs":self.by_catalog.len(),"checked_catalogs":self.facts.len(),"issues":self.issues,"truncated":limited,"complete":self.issues.is_empty()&&!limited,"confirmed_pairs":conflicts.len(),"checked_atoms":self.atoms})
    }
}

pub fn conflicts(mut input: impl BufRead, output: impl Write) -> io::Result<()> {
    let result = (|| {
        let request =
            line(&mut input)?.ok_or_else(|| invalid("Missing catalog conflict policy"))?;
        let mut analysis = Analysis::new(&request)?;
        let selected = analysis.by_catalog.keys().copied().collect::<Vec<_>>();
        for id in selected {
            let source =
                line(&mut input)?.ok_or_else(|| invalid("Incomplete catalog conflict sources"))?;
            if source["id"] != id {
                return Err(invalid(ERROR));
            }
            analysis.load(id, &source);
        }
        Ok(analysis.report())
    })();
    write_reply(output, result)
}
