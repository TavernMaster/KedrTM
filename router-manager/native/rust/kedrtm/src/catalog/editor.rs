use crate::transport::profiles::invalid;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(super) const SELECTORS: [&str; 5] = [
    "domain",
    "domain_suffix",
    "domain_keyword",
    "domain_regex",
    "ip_cidr",
];

pub(crate) fn statistics(ruleset: Value) -> io::Result<Value> {
    let rules = ruleset["rules"]
        .as_array()
        .ok_or_else(|| invalid("Invalid catalog statistics source"))?;
    let mut seen = HashSet::new();
    let mut count = 0;
    visit(rules, 0, &mut seen, &mut count)?;
    let subnets = seen.iter().filter(|(field, _)| *field == "ip_cidr").count();
    Ok(json!({"patterns":seen.len(),"domains":seen.len()-subnets,"subnets":subnets,"rules":count}))
}

fn visit(
    rules: &[Value],
    depth: u8,
    seen: &mut HashSet<(&'static str, String)>,
    count: &mut usize,
) -> io::Result<()> {
    for rule in rules {
        if depth > 64 || !rule.is_object() {
            return Err(invalid("Invalid catalog rule tree"));
        }
        *count += 1;
        if rule["type"] == "logical"
            && let Some(children) = rule.get("rules")
        {
            let children = children
                .as_array()
                .ok_or_else(|| invalid("Invalid catalog rule tree"))?;
            visit(children, depth + 1, seen, count)?;
        }
        for field in SELECTORS {
            if let Some(entry) = rule.get(field) {
                let values =
                    selector_values(entry).ok_or_else(|| invalid("Invalid catalog address"))?;
                for text in values {
                    let canonical = if matches!(field, "domain" | "domain_suffix") {
                        text.trim_end_matches('.').to_lowercase()
                    } else {
                        text.to_owned()
                    };
                    seen.insert((field, canonical));
                }
            }
        }
    }
    Ok(())
}

pub(super) fn selector_values(value: &Value) -> Option<Vec<&str>> {
    if let Some(values) = value.as_array() {
        values.iter().map(Value::as_str).collect()
    } else {
        value.as_str().map(|text| vec![text])
    }
}

pub(super) fn edit(mut request: Value) -> io::Result<Value> {
    let mut ruleset = request
        .get_mut("ruleset")
        .map(Value::take)
        .ok_or_else(|| invalid("Invalid ruleset"))?;
    let rules = ruleset
        .get_mut("rules")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| invalid("Invalid ruleset"))?;
    let operation = request["operation"].as_str().unwrap_or_default();
    let field = request["field"].as_str().unwrap_or_default();
    let value = &request["value"];
    if !request["rule_path"].is_null() {
        let path = rule_path(&request["rule_path"])?;
        tree(rules, &path, operation, &request["field"], value)?;
    } else {
        flat(
            rules,
            operation,
            &request["field"],
            field,
            value,
            &request["rule_index"],
        )?;
    }
    Ok(ruleset)
}

pub(super) fn flat(
    rules: &mut Vec<Value>,
    operation: &str,
    raw_field: &Value,
    field: &str,
    value: &Value,
    index: &Value,
) -> io::Result<()> {
    let position = entry_index(index).filter(|index| *index < rules.len());
    if operation == "remove_rule" {
        let position = position
            .filter(|_| raw_field.is_null() && value.is_null())
            .ok_or_else(|| invalid("Invalid rule removal"))?;
        if rules.len() == 1 {
            return Err(invalid("Cannot remove the last rule"));
        }
        rules.remove(position);
        return Ok(());
    }
    if operation == "add_rule_many" {
        if !index.is_null() {
            return Err(invalid("New rule must not specify an existing rule"));
        }
        rules.push(json!({(field):normalize_lines(field, value)?}));
        return Ok(());
    }
    if operation == "replace" {
        if !value.is_string() || !SELECTORS.contains(&field) {
            return Err(invalid("Unsupported entry"));
        }
        let position = position.ok_or_else(|| invalid("Invalid rule index"))?;
        if !replace(&mut rules[position], field, value)? {
            rules.remove(position);
        }
        return Ok(());
    }

    let value = normalize(field, value)?;
    if operation == "add_rule" {
        if !index.is_null() {
            return Err(invalid("New rule must not specify an existing rule"));
        }
        rules.push(json!({(field):[value]}));
        return Ok(());
    }
    let position = position.ok_or_else(|| invalid("Invalid rule index"))?;
    let values = rules[position]
        .get_mut(field)
        .ok_or_else(|| invalid("Field is not present in this rule"))?
        .as_array_mut()
        .filter(|values| values.iter().all(Value::is_string))
        .ok_or_else(|| invalid("Field cannot be edited as a list"))?;
    let mut matched = None;
    for (index, entry) in values.iter().enumerate() {
        if normalize(field, entry)? == value && matched.is_none() {
            matched = Some(index);
        }
    }
    match operation {
        "add" if matched.is_some() => Err(invalid("Entry already exists")),
        "add" => {
            values.push(Value::String(value));
            Ok(())
        }
        "remove" => {
            let matched = matched.ok_or_else(|| invalid("Entry not found"))?;
            if values.len() == 1 {
                return Err(invalid("Cannot remove the last entry of a rule"));
            }
            values.remove(matched);
            Ok(())
        }
        _ => Err(invalid("Unknown operation")),
    }
}

pub(super) fn rule_path(value: &Value) -> io::Result<Vec<usize>> {
    value
        .as_array()
        .filter(|path| (1..=32).contains(&path.len()))
        .and_then(|path| path.iter().map(entry_index).collect())
        .ok_or_else(|| invalid("Invalid rule path"))
}

pub(super) fn tree(
    rules: &mut Vec<Value>,
    path: &[usize],
    operation: &str,
    field: &Value,
    value: &Value,
) -> io::Result<bool> {
    let (&position, rest) = path
        .split_first()
        .ok_or_else(|| invalid("Invalid rule path"))?;
    let node = rules
        .get_mut(position)
        .ok_or_else(|| invalid("Rule path changed"))?;
    if !node.is_object() {
        return Err(invalid("Invalid rule"));
    }
    let remove = if rest.is_empty() {
        match operation {
            "remove_rule" if field.is_null() && value.is_null() => true,
            "remove_rule" => return Err(invalid("Invalid rule removal")),
            "replace" => !replace(node, field.as_str().unwrap_or_default(), value)?,
            _ => return Err(invalid("Unsupported tree edit")),
        }
    } else {
        if node["type"] != "logical" || !matches!(node["mode"].as_str(), Some("and" | "or")) {
            return Err(invalid("Path does not refer to a logical child"));
        }
        let keep_siblings = node["mode"] == "or" && !truthy(&node["invert"]);
        let children = node
            .get_mut("rules")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| invalid("Path does not refer to a logical child"))?;
        tree(children, rest, operation, field, value)? && (!keep_siblings || children.is_empty())
    };
    if remove {
        rules.remove(position);
    }
    Ok(remove)
}

pub(super) fn entry_index(value: &Value) -> Option<usize> {
    value.as_u64().and_then(|index| usize::try_from(index).ok())
}

pub(super) fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(v) => *v,
        Value::String(v) => !v.is_empty(),
        Value::Array(v) => !v.is_empty(),
        Value::Object(v) => !v.is_empty(),
        Value::Number(v) => v.as_f64().is_none_or(|number| number != 0.0),
    }
}

pub(super) fn replace(rule: &mut Value, field: &str, input: &Value) -> io::Result<bool> {
    let text = input
        .as_str()
        .filter(|_| SELECTORS.contains(&field))
        .ok_or_else(|| invalid("Unsupported entry"))?;
    let rule = rule
        .as_object_mut()
        .filter(|rule| {
            rule.get("type").is_none_or(|value| value != "logical")
                && rule.get(field).and_then(selector_values).is_some()
        })
        .ok_or_else(|| invalid("Field is not an editable list"))?;
    if strip(text).is_empty() {
        rule.remove(field);
        return Ok(SELECTORS.iter().any(|field| rule.contains_key(*field)));
    }
    rule.insert(field.to_owned(), json!(normalize_lines(field, input)?));
    Ok(true)
}

pub(super) fn strip(text: &str) -> &str {
    text.trim_matches(|character: char| {
        character.is_whitespace() || matches!(character, '\u{1c}'..='\u{1f}')
    })
}

pub(super) fn normalize_lines(field: &str, input: &Value) -> io::Result<Vec<String>> {
    let text = input
        .as_str()
        .filter(|text| text.len() <= (4 << 20))
        .ok_or_else(|| invalid("Text is missing or too large"))?;
    let lines: Vec<_> = text
        .split([
            '\r', '\n', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}',
            '\u{2029}',
        ])
        .map(strip)
        .filter(|line| !line.is_empty())
        .collect();
    if !(1..=150_000).contains(&lines.len()) {
        return Err(invalid("Enter between 1 and 150000 addresses"));
    }
    let entries = lines
        .into_iter()
        .map(|line| normalize_text(field, line))
        .collect::<io::Result<Vec<_>>>()?;
    if entries.iter().collect::<HashSet<_>>().len() != entries.len() {
        return Err(invalid("Duplicate address"));
    }
    Ok(entries)
}

pub(super) fn normalize(field: &str, value: &Value) -> io::Result<String> {
    normalize_text(
        field,
        value.as_str().ok_or_else(|| invalid("Unsupported entry"))?,
    )
}

fn domain_pattern(line: &str) -> io::Result<(&'static str, String)> {
    let pattern = line.trim_end_matches('.');
    if pattern.len() > 253
        || !pattern.bytes().any(|b| b.is_ascii_alphanumeric())
        || !pattern.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'*'))
        })
    {
        return Err(invalid("Invalid domain pattern"));
    }
    let mut glob = pattern.to_ascii_lowercase();
    while glob.contains("**") {
        glob = glob.replace("**", "*");
    }
    if let Some(word) = glob.strip_prefix('*').and_then(|s| s.strip_suffix('*'))
        && word.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Ok(("domain_keyword", word.to_owned()));
    }
    // Only the dots need escaping in the validated alphabet. Match the entire host.
    let body = glob.replace('.', r"\.").replace('*', ".*");
    Ok(("domain_regex", format!(r"\A{body}\z")))
}

fn mixed_address(line: &str) -> io::Result<(&'static str, String)> {
    let (field, text) = if let Some(text) = line.strip_prefix('=') {
        ("domain", text)
    } else if let Some(text) = line.strip_prefix("keyword:") {
        ("domain_keyword", text)
    } else if let Some(text) = line.strip_prefix("regex:") {
        ("domain_regex", text)
    } else if line.contains('*') {
        return domain_pattern(line);
    } else if parse_prefix(line).is_some() || line.contains(['/', ':']) {
        ("ip_cidr", line)
    } else {
        ("domain_suffix", line)
    };
    Ok((field, normalize_text(field, text)?))
}

pub(super) fn addresses(input: &str) -> io::Result<Vec<Value>> {
    if input.len() > 4 << 20 || input.lines().count() > 150_000 {
        return Err(invalid("Too many addresses"));
    }
    let mut fields = std::collections::BTreeMap::<&str, Vec<String>>::new();
    let mut seen = HashSet::new();
    for (index, line) in input.lines().map(strip).enumerate() {
        if line.is_empty() {
            continue;
        }
        let (field, address) = mixed_address(line).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Line {}: {error}", index + 1),
            )
        })?;
        if seen.insert((field, address.clone())) {
            fields.entry(field).or_default().push(address);
        }
    }
    Ok(fields
        .into_iter()
        .map(|(field, rows)| json!({(field):rows}))
        .collect())
}

pub(super) fn simple_addresses(rule: &Value) -> bool {
    rule.as_object().is_some_and(|fields| {
        fields.len() == 1
            && fields.iter().all(|(field, entries)| {
                SELECTORS.contains(&field.as_str()) && selector_values(entries).is_some()
            })
    })
}

pub(super) fn normalize_text(field: &str, value: &str) -> io::Result<String> {
    if !SELECTORS.contains(&field) {
        return Err(invalid("Unsupported entry"));
    }
    let text = strip(value);
    if matches!(field, "domain_keyword" | "domain_regex") {
        if text.is_empty()
            || text.chars().count() > 65536
            || text
                .chars()
                .any(|character| character < ' ' || character == '\u{7f}')
        {
            return Err(invalid("Invalid domain pattern"));
        }
        return Ok(if field == "domain_keyword" {
            text.to_lowercase()
        } else {
            text.to_owned()
        });
    }
    if field == "ip_cidr" {
        let (network, length) =
            parse_prefix(text).ok_or_else(|| invalid("Invalid IP address or CIDR"))?;
        return Ok(format!("{}/{}", ip_display(network), length));
    }
    let strict = field == "domain_suffix" && text.starts_with('.');
    let text = if strict { &text[1..] } else { text };
    let name = text.trim_end_matches('.');
    let prepared = name
        .to_lowercase()
        .replace('ß', "ss")
        .replace('ς', "σ")
        .replace(['\u{200c}', '\u{200d}', '\u{ad}'], "");
    let mut ascii = idna::domain_to_ascii(&prepared).map_err(|_| invalid("Invalid domain"))?;
    if ascii.len() > 253
        || !ascii.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
    {
        return Err(invalid("Invalid domain"));
    }
    if strict {
        ascii.insert(0, '.');
    }
    Ok(ascii)
}

pub(super) fn parse_prefix(text: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = text
        .split_once('/')
        .map_or((text, None), |(address, prefix)| (address, Some(prefix)));
    let address: IpAddr = address.parse().ok()?;
    let width = if address.is_ipv4() { 32 } else { 128 };
    let length = if let Some(prefix) = prefix {
        if prefix.bytes().all(|byte| byte.is_ascii_digit()) {
            prefix.parse::<u8>().ok()?
        } else if address.is_ipv4() {
            let mask = u32::from(prefix.parse::<Ipv4Addr>().ok()?);
            contiguous_mask(mask).or_else(|| contiguous_mask(!mask))?
        } else {
            return None;
        }
    } else {
        width
    };
    if length > width {
        return None;
    }
    let bits = width - length;
    let network = match address {
        IpAddr::V4(address) => IpAddr::V4(Ipv4Addr::from(
            u32::from(address) & u32::MAX.checked_shl(bits.into()).unwrap_or(0),
        )),
        IpAddr::V6(address) => IpAddr::V6(Ipv6Addr::from(
            u128::from(address) & u128::MAX.checked_shl(bits.into()).unwrap_or(0),
        )),
    };
    Some((network, length))
}

fn contiguous_mask(mask: u32) -> Option<u8> {
    let width = mask.leading_ones();
    (mask == u32::MAX.checked_shl(32 - width).unwrap_or(0)).then_some(width as u8)
}

pub(super) fn ip_display(address: IpAddr) -> String {
    if let IpAddr::V6(address) = address
        && let Some(mapped) = address.to_ipv4_mapped()
    {
        let [a, b, c, d] = mapped.octets();
        return format!(
            "::ffff:{:x}:{:x}",
            u16::from_be_bytes([a, b]),
            u16::from_be_bytes([c, d])
        );
    }
    address.to_string()
}
