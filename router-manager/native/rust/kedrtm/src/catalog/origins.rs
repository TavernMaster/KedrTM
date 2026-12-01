use super::{digest, index, overlay};
use crate::transport::profiles::invalid;
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::io;
use std::sync::LazyLock;

const LIMIT: usize = 4 << 20;
pub(super) const LOCAL_ADDITIONS: &str = "kedrtm_local_additions";
const DESCRIPTOR_FIELDS: [&str; 8] = [
    "id",
    "label",
    "url",
    "format",
    "fakeip",
    "download_method",
    "update_interval",
    "ownership_scope",
];
static INTERVAL: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"[0-9]+(?:\.[0-9]+)?[smhd]").unwrap());

pub(super) fn compose_request(input: Value) -> io::Result<Value> {
    compose(&input["parts"])
}

pub(super) fn assemble(record: Value) -> io::Result<Value> {
    let rows = record["origins"]
        .as_array()
        .filter(|rows| (1..=32).contains(&rows.len()))
        .ok_or_else(|| invalid("Invalid catalog origins"))?;
    if !exact_fields(&record, &["kind", "version", "origins"])
        || record["kind"] != "origin_union"
        || record["version"].as_u64() != Some(1)
    {
        return Err(invalid("Invalid catalog origins"));
    }
    digest::measure(&record, None, digest::Style::default(), 6 << 20)?;
    let mut parts = Vec::with_capacity(rows.len());
    for row in rows {
        if !exact_fields(row, &["id", "upstream", "base_ruleset", "overlay"]) {
            return Err(invalid("Invalid catalog origin"));
        }
        validate_upstream(&row["upstream"])?;
        compose(&json!([{"id":row["id"],"ruleset":row["base_ruleset"]}]))?;
        let effective = overlay::apply(row["base_ruleset"].clone(), &row["overlay"])?;
        parts.push(json!({"id":row["id"],"ruleset":effective,"source":row["upstream"]}));
    }
    compose(&Value::Array(parts))
}

fn validate_upstream(value: &Value) -> io::Result<()> {
    if value.is_null() {
        return Ok(());
    }
    let source = value
        .as_object()
        .filter(|source| {
            source
                .keys()
                .all(|field| DESCRIPTOR_FIELDS.contains(&field.as_str()))
        })
        .ok_or_else(|| invalid("Invalid catalog origin source"))?;
    if !value["url"]
        .as_str()
        .is_some_and(crate::policy::valid_catalog_url)
    {
        return Err(invalid("Invalid catalog origin URL"));
    }
    if source
        .get("format")
        .is_some_and(|format| !matches!(format.as_str(), Some("source" | "binary")))
    {
        return Err(invalid("Invalid catalog origin format"));
    }
    for field in ["id", "download_method"] {
        if source
            .get(field)
            .is_some_and(|id| !id.as_str().is_some_and(index::identifier))
        {
            return Err(invalid("Invalid origin identifier"));
        }
    }
    if let Some(interval) = source.get("update_interval") {
        interval_seconds(interval.as_str().unwrap_or_default())?;
    }
    Ok(())
}

pub(super) fn source_descriptor(value: &Value) -> Value {
    if let Some(source) = value.as_object() {
        Value::Object(Map::from_iter(DESCRIPTOR_FIELDS.into_iter().filter_map(
            |key| source.get(key).map(|value| (key.to_owned(), value.clone())),
        )))
    } else {
        Value::Null
    }
}

pub(super) fn empty_overlay() -> Value {
    json!({"version":3,"operations":[]})
}

pub(super) fn edit(record: &Value, mut edit: Value) -> io::Result<(Value, Value)> {
    let view = assemble(record.clone())?;
    let mut next = record.clone();
    let rows = next["origins"].as_array_mut().unwrap();
    let action = edit["operation"].as_str().unwrap_or_default().to_owned();
    let mut path: Vec<usize> = if let Some(path) = edit.get("rule_path") {
        serde_json::from_value(path.clone())?
    } else if let Some(index) = super::editor::entry_index(&edit["rule_index"]) {
        vec![index]
    } else {
        Vec::new()
    };
    let selected = if matches!(action.as_str(), "add_rule" | "add_rule_many") {
        if !path.is_empty() {
            return Err(invalid("New rule must not name an existing origin"));
        }
        match rows.iter().position(|row| row["id"] == LOCAL_ADDITIONS) {
            Some(index) => index,
            None if rows.len() < 32 => {
                let index = rows.len();
                rows.push(json!({"id":LOCAL_ADDITIONS,"upstream":null,
                    "base_ruleset":{"version":3,"rules":[]},"overlay":empty_overlay()}));
                index
            }
            None => return Err(invalid("Too many catalog origins")),
        }
    } else {
        if path.is_empty() {
            return Err(invalid("Missing catalog origin path"));
        }
        let group = path.remove(0);
        let layer = view["origins"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["group_index"] == group)
            .ok_or_else(|| invalid("Catalog origin path changed"))?;
        rows.iter()
            .position(|row| row["id"] == layer["id"])
            .unwrap()
    };
    let origin = &mut rows[selected];
    let mut current = overlay::apply(origin["base_ruleset"].clone(), &origin["overlay"])?;
    let fields = edit
        .as_object_mut()
        .ok_or_else(|| invalid("Invalid catalog edit"))?;
    fields.remove("rule_index");
    fields.remove("rule_path");
    if matches!(action.as_str(), "add_rule" | "add_rule_many") {
        append(origin, &mut edit, current)?;
    } else if path.is_empty() {
        if action != "remove_rule" || !edit["field"].is_null() || !edit["value"].is_null() {
            return Err(invalid("Select an address list inside the catalog origin"));
        }
        for index in (0..current["rules"].as_array().unwrap().len()).rev() {
            edit["rule_path"] = json!([index]);
            append(origin, &mut edit, current)?;
            current = overlay::apply(origin["base_ruleset"].clone(), &origin["overlay"])?;
        }
    } else {
        if matches!(action.as_str(), "replace" | "remove_rule") {
            edit["rule_path"] = json!(path);
        } else if path.len() == 1 && matches!(action.as_str(), "add" | "remove") {
            edit["rule_index"] = json!(path[0]);
        } else {
            return Err(invalid("Unsupported catalog origin edit"));
        }
        append(origin, &mut edit, current)?;
    }
    let active = assemble(next.clone())?["ruleset"].take();
    Ok((next, active))
}

fn append(origin: &mut Value, edit: &mut Value, current: Value) -> io::Result<()> {
    edit["ruleset"] = current;
    edit["overlay"] = origin["overlay"].clone();
    origin["overlay"] = overlay::append_request(edit.clone())?;
    Ok(())
}

pub(super) fn interval_seconds(interval: &str) -> io::Result<f64> {
    let mut cursor = 0;
    let mut seconds = 0.0;
    for part in INTERVAL.find_iter(interval) {
        if cursor != part.start() {
            return Err(invalid("Invalid catalog update interval"));
        }
        cursor = part.end();
        let (value, unit) = part.as_str().split_at(part.len() - 1);
        let weight = match unit {
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            "d" => 86_400.0,
            _ => unreachable!(),
        };
        seconds += value
            .parse::<f64>()
            .map_err(|_| invalid("Invalid catalog update interval"))?
            * weight;
    }
    if cursor == 0 || cursor != interval.len() {
        return Err(invalid("Invalid catalog update interval"));
    }
    if !(60.0..=31.0 * 86_400.0).contains(&seconds) {
        return Err(invalid(
            "Catalog interval must be between one minute and 31 days",
        ));
    }
    Ok(seconds)
}

pub(super) fn compose(parts: &Value) -> io::Result<Value> {
    let parts = parts
        .as_array()
        .filter(|parts| (1..=32).contains(&parts.len()))
        .ok_or_else(|| invalid("Invalid origin list"))?;
    let mut unique = HashSet::new();
    let mut groups = Vec::with_capacity(parts.len());
    let mut origins = Vec::with_capacity(parts.len());
    let mut budget = 32;
    for entry in parts {
        if !exact_fields(entry, &["id", "ruleset"])
            && !exact_fields(entry, &["id", "ruleset", "source"])
        {
            return Err(invalid("Invalid origin"));
        }
        let id = entry["id"]
            .as_str()
            .filter(|id| index::identifier(id))
            .ok_or_else(|| invalid("Invalid origin identifier"))?;
        if !unique.insert(id) {
            return Err(invalid("Duplicate origin"));
        }
        let document = &entry["ruleset"];
        let version = document["version"]
            .as_u64()
            .filter(|version| matches!(version, 2 | 3));
        let (Some(version), Some(rules)) = (version, document["rules"].as_array()) else {
            return Err(invalid("Invalid origin rule set"));
        };
        if !exact_fields(document, &["version", "rules"]) {
            return Err(invalid("Invalid origin rule set"));
        }
        validate_rules(rules, 0)?;
        budget += 128;
        if budget >= LIMIT {
            return Err(invalid("Origin union exceeds its source budget"));
        }
        let (sha256, bytes) =
            digest::measure(document, None, digest::Style::default(), LIMIT - budget)?;
        budget += bytes;
        let source = &entry["source"];
        if !source.is_null() {
            digest::measure(source, None, digest::Style::default(), 65_536)?;
        }
        let group_index = if rules.is_empty() {
            None
        } else {
            let index = groups.len();
            groups.push(json!({"type":"logical","mode":"or","rules":rules}));
            Some(index)
        };
        origins.push(json!({
            "id":id, "source_version":version, "source_sha256":sha256,
            "group_index":group_index, "source":source,
        }));
    }
    let ruleset = json!({"version":3,"rules":groups});
    digest::measure(&ruleset, None, digest::Style::default(), LIMIT)?;
    Ok(json!({"ruleset":ruleset,"origins":origins}))
}

fn validate_rules(rules: &[Value], depth: usize) -> io::Result<()> {
    if depth > 32 {
        return Err(invalid("Rule nesting is too deep"));
    }
    for rule in rules {
        if !rule.is_object() {
            return Err(invalid("Invalid origin rule"));
        }
        if rule["type"] == "logical" {
            let children = rule["rules"]
                .as_array()
                .ok_or_else(|| invalid("Invalid origin rule tree"))?;
            validate_rules(children, depth + 1)?;
        }
    }
    Ok(())
}

pub(super) fn exact_fields(value: &Value, fields: &[&str]) -> bool {
    value.as_object().is_some_and(|object| {
        object.len() == fields.len() && fields.iter().all(|field| object.contains_key(*field))
    })
}
