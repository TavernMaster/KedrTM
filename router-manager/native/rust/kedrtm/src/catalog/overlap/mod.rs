use super::{digest, editor, frame, origins, overlay, reply, write_reply};
use crate::{routing, transport::profiles::invalid};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{self, BufRead, Read, Write};
use std::net::IpAddr;

mod facts;
mod report;

pub use report::conflicts;

const ERROR: &str = "Invalid catalog overlap predicate";
const NETWORKS: [&str; 2] = ["tcp", "udp"];
type Address = (&'static str, String);
type Selectors = BTreeMap<&'static str, BTreeSet<String>>;
type Prefix = (IpAddr, u8);

fn list(value: &Value) -> io::Result<&[Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| invalid(ERROR))
}

fn strings<'a>(rule: &'a Map<String, Value>, field: &str) -> io::Result<Vec<&'a str>> {
    rule.get(field).map_or(Ok(Vec::new()), |value| {
        editor::selector_values(value).ok_or_else(|| invalid(ERROR))
    })
}

fn array_strings(value: &Value) -> io::Result<Vec<&str>> {
    list(value)?
        .iter()
        .map(|value| value.as_str().ok_or_else(|| invalid(ERROR)))
        .collect()
}

fn prefix(text: &str) -> io::Result<Prefix> {
    editor::parse_prefix(text).ok_or_else(|| invalid(ERROR))
}

fn has(prefix: Prefix, ip: IpAddr) -> bool {
    overlay::contained(ip, prefix.0, prefix.1)
}

fn next_ip(address: IpAddr) -> Option<IpAddr> {
    match address {
        IpAddr::V4(ip) => u32::from(ip).checked_add(1).map(|ip| IpAddr::V4(ip.into())),
        IpAddr::V6(ip) => u128::from(ip)
            .checked_add(1)
            .map(|ip| IpAddr::V6(ip.into())),
    }
}

fn domain(value: &str) -> String {
    value.trim_end_matches('.').to_lowercase()
}

fn suffix_match(host: &str, suffixes: &BTreeSet<String>, strict: bool) -> bool {
    let host = host.trim_start_matches('.');
    suffixes.contains(host)
        || (strict && suffixes.contains(&format!(".{host}")))
        || host.match_indices('.').any(|(offset, _)| {
            suffixes.contains(&host[offset + 1..]) || suffixes.contains(&host[offset..])
        })
}

fn payloads(network: &str) -> &'static [&'static str] {
    if network == "tcp" {
        &["opaque", "tls", "http", "ssh", "stun"]
    } else {
        &["opaque", "quic", "stun", "dns", "dtls"]
    }
}

fn atoms(rules: &[Value]) -> io::Result<HashSet<(Address, String)>> {
    fn visit(
        rule: &Value,
        guards: &[&Value],
        depth: u8,
        inverted: bool,
        output: &mut HashSet<(Address, String)>,
    ) -> io::Result<()> {
        let row = rule
            .as_object()
            .filter(|_| depth <= 32)
            .ok_or_else(|| invalid(ERROR))?;
        let inverted = inverted || editor::truthy(&rule["invert"]);
        if rule["type"] == "logical" {
            let mode = rule["mode"]
                .as_str()
                .filter(|mode| matches!(*mode, "and" | "or"))
                .ok_or_else(|| invalid(ERROR))?;
            let children = list(&rule["rules"])?;
            for (index, child) in children.iter().enumerate() {
                let mut guards = guards.to_vec();
                if mode == "and" {
                    guards.extend(children[..index].iter().chain(&children[index + 1..]));
                }
                visit(child, &guards, depth + 1, inverted, output)?;
            }
        } else if !inverted {
            let mut conditions = row.clone();
            for field in editor::SELECTORS {
                conditions.remove(field);
            }
            let context = digest::measure(
                &json!([conditions, guards]),
                None,
                digest::Style::default(),
                frame::LIMIT,
            )?
            .0;
            for field in editor::SELECTORS {
                for value in strings(row, field)? {
                    let value = if matches!(field, "domain" | "domain_suffix") {
                        domain(value)
                    } else {
                        value.to_owned()
                    };
                    output.insert(((field, value), context.clone()));
                }
            }
        }
        Ok(())
    }
    let mut output = HashSet::new();
    for rule in rules {
        visit(rule, &[], 0, false, &mut output)?;
    }
    Ok(output)
}

fn index(addresses: impl Iterator<Item = Address>) -> Selectors {
    let mut result = Selectors::new();
    for (field, value) in addresses {
        result.entry(field).or_default().insert(value);
    }
    result
}

fn candidates(first: &Selectors, second: &Selectors) -> io::Result<BTreeSet<Address>> {
    let mut result = BTreeSet::new();
    let empty = BTreeSet::new();
    for (left, right) in [(first, second), (second, first)] {
        let exact = right.get("domain").unwrap_or(&empty);
        let suffixes = right.get("domain_suffix").unwrap_or(&empty);
        let keywords = right.get("domain_keyword").unwrap_or(&empty);
        for field in ["domain", "domain_suffix"] {
            for value in left.get(field).unwrap_or(&empty) {
                if (field == "domain" && exact.contains(value))
                    || suffix_match(
                        value,
                        suffixes,
                        field == "domain_suffix" && value.starts_with('.'),
                    )
                    || keywords.iter().any(|word| value.contains(word))
                {
                    result.insert((field, value.clone()));
                }
            }
        }
        let mut lengths: BTreeMap<(bool, u8), HashSet<IpAddr>> = BTreeMap::new();
        for value in right.get("ip_cidr").unwrap_or(&empty) {
            let (address, bits) = prefix(value)?;
            lengths
                .entry((address.is_ipv4(), bits))
                .or_default()
                .insert(address);
        }
        if !lengths.is_empty() {
            for value in left.get("ip_cidr").unwrap_or(&empty) {
                let (address, width) = prefix(value)?;
                for (&(_, bits), ancestors) in
                    lengths.range((address.is_ipv4(), 0)..=(address.is_ipv4(), width))
                {
                    let masked = match address {
                        IpAddr::V4(ip) => IpAddr::V4(
                            (u32::from(ip)
                                & u32::MAX.checked_shl(u32::from(32 - bits)).unwrap_or(0))
                            .into(),
                        ),
                        IpAddr::V6(ip) => IpAddr::V6(
                            (u128::from(ip)
                                & u128::MAX.checked_shl(u32::from(128 - bits)).unwrap_or(0))
                            .into(),
                        ),
                    };
                    if ancestors.contains(&masked) {
                        result.insert(("ip_cidr", format!("{address}/{width}")));
                        break;
                    }
                }
            }
        }
    }
    for field in ["domain_keyword", "domain_regex"] {
        for value in first
            .get(field)
            .unwrap_or(&empty)
            .intersection(second.get(field).unwrap_or(&empty))
        {
            result.insert((field, value.clone()));
        }
    }
    Ok(result)
}

pub(super) fn line(input: &mut impl BufRead) -> io::Result<Option<Value>> {
    let mut bytes = Vec::new();
    input
        .take(frame::LIMIT as u64 + 1)
        .read_until(b'\n', &mut bytes)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() > frame::LIMIT {
        return Err(invalid(ERROR));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| invalid(ERROR))
}

pub(super) fn optional_list(value: &Value) -> io::Result<&[Value]> {
    if value.is_null() {
        Ok(&[])
    } else {
        list(value)
    }
}

pub(super) struct Detector {
    changed: Selectors,
    before: facts::Facts,
    after: facts::Facts,
    lan: Vec<IpAddr>,
}

impl Detector {
    pub fn new(before: &[Value], after: &[Value], lan: &[Value]) -> io::Result<Self> {
        let old = atoms(before)?;
        let new = atoms(after)?;
        let changed = index(new.difference(&old).map(|(address, _)| address.clone()));
        let (before, after, lan) = if changed.is_empty() {
            (facts::Facts::default(), facts::Facts::default(), Vec::new())
        } else {
            let lan = lan
                .iter()
                .map(|address| {
                    let (ip, _) = prefix(address.as_str().ok_or_else(|| invalid(ERROR))?)?;
                    if !matches!(ip, IpAddr::V4(_)) {
                        return Err(invalid(
                            "invalid overlap LAN network: Invalid catalog overlap predicate",
                        ));
                    }
                    next_ip(ip).ok_or_else(|| invalid(ERROR))
                })
                .collect::<io::Result<Vec<_>>>()?;
            (
                facts::Facts::compile(before)?,
                facts::Facts::compile(after)?,
                lan,
            )
        };
        Ok(Self {
            changed,
            before,
            after,
            lan,
        })
    }

    pub fn changed(&self) -> bool {
        !self.changed.is_empty()
    }

    pub fn inspect(&self, id: &str, label: &Value, rules: &[Value]) -> io::Result<Vec<Value>> {
        let other = index(atoms(rules)?.into_iter().map(|atom| atom.0));
        let addresses = candidates(&self.changed, &other)?;
        let mut conflicts = Vec::new();
        if !addresses.is_empty() {
            let other = facts::Facts::compile(rules)?;
            let witnesses = facts::Witnesses::new(
                [&self.before, &self.after, &other],
                self.lan.iter().copied(),
            );
            for address in addresses {
                if matches!(address.0, "domain_keyword" | "domain_regex")
                    || witnesses.confirms(&address, &self.before, &self.after, &other)
                {
                    conflicts.push(
                        json!({"field":address.0,"value":address.1,"catalog":id,"label":label}),
                    );
                }
            }
        }
        Ok(conflicts)
    }
}

pub fn overlap(mut input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    let outcome = (|| {
        let start = line(&mut input)?.ok_or_else(|| invalid("Missing catalog overlap input"))?;
        let detector = Detector::new(
            optional_list(&start["before"])?,
            optional_list(&start["after"])?,
            optional_list(&start["lan"])?,
        )?;
        write_reply(&mut output, Ok(json!({"changed":detector.changed()})))?;
        output.flush()?;
        while let Some(source) = line(&mut input)? {
            let id = source["id"]
                .as_str()
                .filter(|id| valid_id(id))
                .ok_or_else(|| invalid(ERROR))?;
            let rules = list(&source["rules"])?;
            let conflicts = detector.inspect(id, &source["label"], rules)?;
            write_reply(&mut output, Ok(json!({"conflicts":conflicts})))?;
            output.flush()?;
        }
        Ok(())
    })();
    match outcome {
        Ok(()) => Ok(()),
        Err(error) => write_reply(output, Err(error)),
    }
}

fn valid_id(id: &str) -> bool {
    id.len() <= 101 && super::index::identifier(id)
}

fn by_id(rows: &[Value]) -> BTreeMap<&str, &Map<String, Value>> {
    rows.iter()
        .filter_map(|row| Some((row["id"].as_str()?, row.as_object()?)))
        .collect()
}

fn label(row: &Map<String, Value>) -> Value {
    row.get("label")
        .or_else(|| row.get("id"))
        .cloned()
        .unwrap_or(Value::Null)
}

fn rank(id: &str, entry: &Map<String, Value>) -> io::Result<u8> {
    if let Some(scope) = entry
        .get("ownership_scope")
        .filter(|scope| !scope.is_null())
        && !matches!(
            scope.as_str(),
            Some("aggregate" | "category" | "ecosystem" | "provider" | "service")
        )
    {
        return Err(invalid("Invalid catalog ownership scope"));
    }
    Ok(routing::scope(id, entry))
}

fn winner<'a>(
    entries: &BTreeMap<&str, &Map<String, Value>>,
    owners: &BTreeSet<&'a str>,
    address: &Address,
) -> io::Result<&'a str> {
    let (field, value) = address;
    if matches!(*field, "domain" | "domain_suffix")
        && (value.trim_start_matches('.') == "speedtest.net" || value.ends_with(".speedtest.net"))
        && owners.contains("russia_inside")
        && owners
            .iter()
            .any(|id| *id == "youtube" || id.starts_with("youtube_zapret_"))
    {
        return Ok("russia_inside");
    }
    let mut best: Option<(&str, u8)> = None;
    for &id in owners {
        let mut rank = rank(id, entries[id])?;
        if id == "catalog_amazon"
            && !entries[id].contains_key("ownership_scope")
            && ["catalog_category_ai_not_cn", "google_ai"]
                .iter()
                .any(|other| {
                    owners.contains(other) && !entries[other].contains_key("ownership_scope")
                })
        {
            rank = 0;
        }
        if best.is_none_or(|(_, highest)| rank > highest) {
            best = Some((id, rank));
        }
    }
    best.map(|(id, _)| id).ok_or_else(|| invalid(ERROR))
}

pub fn resolution(input: impl Read, output: impl Write) -> io::Result<()> {
    reply(
        input,
        output,
        resolve,
        "Invalid catalog conflict resolution",
    )
}

pub(super) fn resolve(request: Value) -> io::Result<Value> {
    let entries = by_id(optional_list(&request["catalogs"])?);
    let id = request["id"].as_str().unwrap_or("");
    let mut groups = BTreeMap::<Address, BTreeSet<&str>>::new();
    for conflict in optional_list(&request["conflicts"])? {
        let other = conflict["catalog"].as_str().unwrap_or("");
        let field = editor::SELECTORS
            .into_iter()
            .find(|field| conflict["field"] == *field)
            .ok_or_else(|| invalid(ERROR))?;
        if !entries.contains_key(id) || !entries.contains_key(other) {
            return Err(invalid(ERROR));
        }
        let address = (field, conflict["value"].as_str().unwrap_or("").to_owned());
        groups
            .entry(address)
            .or_insert_with(|| BTreeSet::from([id]))
            .insert(other);
    }
    let mut questions = Vec::new();
    let mut requested = Vec::new();
    for (address, owners) in &groups {
        if owners.iter().any(|id| {
            id.starts_with("list_") || entries[id].get("user_created").is_some_and(editor::truthy)
        }) {
            let catalogs = owners
                .iter()
                .map(|id| json!({"id":id,"label":label(entries[id])}))
                .collect::<Vec<_>>();
            questions.push(json!({"field":address.0,"value":address.1,"catalogs":catalogs}));
            requested.push(address);
        }
    }
    let questions = Value::Array(questions);
    let style = digest::Style {
        spaces: true,
        ascii: false,
    };
    let stamp = digest::measure(&questions, None, style, frame::LIMIT)?.0;
    let decision = &request["decision"];
    let mut chosen = BTreeMap::new();
    if decision["stamp"] == stamp && !decision["choices"].is_null() {
        let choices = array_strings(&decision["choices"])
            .ok()
            .filter(|choices| choices.len() == requested.len())
            .ok_or_else(|| invalid("Select one owner per conflicting address"))?;
        chosen.extend(requested.into_iter().zip(choices));
    } else if !requested.is_empty() {
        return Ok(json!({"stamp":stamp,"questions":questions}));
    }
    let mut exclusions = BTreeMap::<&str, BTreeMap<&str, Vec<&str>>>::new();
    for (address, owners) in &groups {
        let winner = match chosen.get(address).filter(|id| !id.is_empty()) {
            Some(id) => id,
            None => winner(&entries, owners, address)?,
        };
        if !owners.contains(winner) {
            return Err(invalid("Catalog conflict choice changed"));
        }
        for &id in owners {
            if id != winner {
                exclusions
                    .entry(id)
                    .or_default()
                    .entry(address.0)
                    .or_default()
                    .push(&address.1);
            }
        }
    }
    Ok(json!({"exclusions":exclusions}))
}

pub fn subtract(mut input: impl Read, output: impl Write) -> io::Result<()> {
    let result = frame::read(&mut input, frame::LIMIT)
        .map_err(|_| invalid("Invalid catalog exclusion request"))
        .and_then(|mut request| {
            if !request["source"].is_object() || !request["excluded"].is_object() {
                return Err(invalid("Invalid catalog exclusion request"));
            }
            let mut source = request["source"].take();
            subtract_from(&mut source, request["excluded"].as_object().unwrap())?;
            Ok(source)
        });
    frame::reply(output, result)
}

pub(super) fn subtract_from(source: &mut Value, excluded: &Map<String, Value>) -> io::Result<()> {
    if source["upstream"]["kind"] == "origin_union" {
        if let Some(origins) = source["upstream"]["origins"].as_array_mut() {
            for origin in origins.iter_mut().filter(|origin| origin.is_object()) {
                exclude(origin, excluded)?;
            }
        }
        let view = origins::assemble(source["upstream"].clone())?;
        source["base_ruleset"] = view["ruleset"].clone();
    } else {
        exclude(source, excluded)?;
    }
    source["ruleset"] = overlay::apply(source["base_ruleset"].clone(), &source["overlay"])?;
    Ok(())
}

fn exclude(source: &mut Value, excluded: &Map<String, Value>) -> io::Result<()> {
    let operations = source["overlay"]["operations"]
        .as_array_mut()
        .ok_or_else(|| invalid("Invalid overlay"))?;
    let mut fields = BTreeMap::<String, BTreeSet<String>>::new();
    let mut merge = |input: &Map<String, Value>| -> io::Result<()> {
        for (field, raw) in input {
            let error = || invalid("Invalid catalog domain exclusion operation");
            if !editor::SELECTORS.contains(&field.as_str()) {
                return Err(error());
            }
            let values = array_strings(raw).map_err(|_| error())?;
            fields
                .entry(field.clone())
                .or_default()
                .extend(values.into_iter().map(str::to_owned));
        }
        Ok(())
    };
    if let Some(last) = operations
        .last()
        .filter(|last| last["operation"] == "exclude_addresses")
    {
        merge(
            last["fields"]
                .as_object()
                .ok_or_else(|| invalid("Invalid catalog domain exclusion operation"))?,
        )?;
        operations.pop();
    }
    merge(excluded)?;
    operations.push(json!({"operation":"exclude_addresses","fields":fields}));
    source["overlay"]["version"] = json!(3);
    Ok(())
}
