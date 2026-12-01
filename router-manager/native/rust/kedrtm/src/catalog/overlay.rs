use super::{digest, editor, origins::exact_fields};
use crate::transport::profiles::invalid;
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::io;
use std::net::IpAddr;

const MAX_OPERATIONS: usize = 1000;
const AMBIGUOUS: &str = "Upstream rule changed or is ambiguous; review overlay";
const AMBIGUOUS_TREE: &str = "Upstream rule changed or is ambiguous; review edit";

pub(super) fn apply_request(mut request: Value) -> io::Result<Value> {
    let ruleset = request
        .get_mut("ruleset")
        .map(Value::take)
        .unwrap_or(Value::Null);
    apply(ruleset, &request["overlay"])
}

pub(super) fn append_request(mut input: Value) -> io::Result<Value> {
    if !input["ruleset"]["rules"].is_array() {
        return Err(invalid("Invalid ruleset"));
    }
    let mut overlay = input
        .get_mut("overlay")
        .map(Value::take)
        .unwrap_or(Value::Null);
    if !editor::truthy(&overlay) {
        overlay = json!({"version":2,"operations":[]});
    }
    let original_version =
        version(&overlay["version"]).ok_or_else(|| invalid("Invalid overlay"))?;
    let operations = overlay["operations"]
        .as_array_mut()
        .ok_or_else(|| invalid("Invalid overlay"))?;
    let after = editor::edit(input.clone())?;
    let field = input["field"].as_str().unwrap_or_default();
    let action = input["operation"].as_str().unwrap_or_default();
    let document = &input["ruleset"];
    let rules = document["rules"].as_array().unwrap();
    let new_version = if input["rule_path"].is_null() {
        append_flat(operations, &input, rules, &after, action, field)?;
        original_version.max(2)
    } else {
        append_tree(operations, &input, document, rules, action, field)?;
        3
    };
    if operations.len() > MAX_OPERATIONS {
        return Err(invalid("Too many overlay operations"));
    }
    if new_version != original_version || !input["rule_path"].is_null() {
        overlay["version"] = Value::from(new_version);
    }
    Ok(overlay)
}

fn append_flat(
    operations: &mut Vec<Value>,
    input: &Value,
    rules: &[Value],
    after: &Value,
    action: &str,
    field: &str,
) -> io::Result<()> {
    if matches!(action, "add_rule" | "add_rule_many") {
        let added = after["rules"]
            .as_array()
            .and_then(|rules| rules.last())
            .ok_or_else(|| invalid("Invalid new overlay rule"))?;
        operations.push(json!({"operation":"add_rule_values","field":field,"values":added[field]}));
        return Ok(());
    }
    let position =
        editor::entry_index(&input["rule_index"]).ok_or_else(|| invalid("Invalid rule index"))?;
    let rule = &rules[position];
    let anchor = signature(rule, field)?;
    if action == "remove_rule" {
        operations.push(json!({"operation":"remove_rule","anchor":anchor}));
        return Ok(());
    }
    let original = rule_values(rule, field)?;
    let values = match action {
        "replace" => new_values(field, &input["value"])?,
        "add" => {
            let mut values = original.clone();
            values.push(editor::normalize(field, &input["value"])?);
            values
        }
        "remove" => {
            let removing = editor::normalize(field, &input["value"])?;
            original
                .iter()
                .filter(|value| **value != removing)
                .cloned()
                .collect()
        }
        _ => return Err(invalid("Unknown operation")),
    };
    let mut change = json!({"operation":"edit_values","anchor":anchor,"field":field});
    let (mut add, mut remove) = delta(&original, &values);
    if let Some(previous) = matching_tail(operations, &change, false) {
        (add, remove) = merge_deltas(&previous, add, remove)?;
    }
    if !add.is_empty() || !remove.is_empty() {
        change["add"] = json!(add);
        change["remove"] = json!(remove);
        operations.push(change);
    }
    Ok(())
}

fn append_tree(
    operations: &mut Vec<Value>,
    input: &Value,
    document: &Value,
    rules: &[Value],
    action: &str,
    field: &str,
) -> io::Result<()> {
    let path = editor::rule_path(&input["rule_path"])?;
    let (rule, scope) = target_scope(rules, &path)?;
    let mut change = json!({
        "operation":"remove_tree_rule", "anchor":signature(rule,field)?,
        "scope":scope, "source_digest":signature(document,"")?, "path_hint":path,
    });
    if action == "remove_rule" {
        operations.push(change);
        return Ok(());
    }
    let raw =
        editor::selector_values(&rule[field]).ok_or_else(|| invalid("Unsupported rule field"))?;
    let original = normalized(field, raw.clone())?;
    let values = new_values(field, &input["value"])?;
    let mut seen = HashSet::new();
    let samples = original
        .iter()
        .filter(|value| seen.insert(*value))
        .take(8)
        .collect::<Vec<_>>();
    change["operation"] = json!("edit_tree_values");
    change["field"] = json!(field);
    change["original_hash"] = json!(signature(&json!({"values":original}), "")?);
    change["original_canonical"] = json!(rule[field].is_array() && raw == original);
    change["order"] = json!(values);
    change["sample"] = json!(samples);
    let (mut add, mut remove) = delta(&original, &values);
    if let Some(previous) = matching_tail(operations, &change, true) {
        (add, remove) = merge_deltas(&previous, add, remove)?;
        for key in [
            "original_hash",
            "original_canonical",
            "source_digest",
            "path_hint",
            "sample",
        ] {
            change[key] = previous[key].clone();
        }
    }
    if add.is_empty()
        && remove.is_empty()
        && editor::truthy(&change["original_canonical"])
        && change["original_hash"] == signature(&json!({"values":values}), "")?
    {
        return Ok(());
    }
    change["add"] = json!(add);
    change["remove"] = json!(remove);
    operations.push(change);
    Ok(())
}

fn target_scope<'a>(
    mut rules: &'a [Value],
    path: &[usize],
) -> io::Result<(&'a Value, Vec<String>)> {
    let mut scope = Vec::new();
    let (&last, parents) = path
        .split_last()
        .ok_or_else(|| invalid("Invalid rule path"))?;
    for &index in parents {
        let rule = rules
            .get(index)
            .ok_or_else(|| invalid("Rule path changed"))?;
        scope.push(signature(rule, "rules")?);
        rules = rule["rules"]
            .as_array()
            .ok_or_else(|| invalid("Invalid rule tree"))?;
    }
    let node = rules
        .get(last)
        .ok_or_else(|| invalid("Rule path changed"))?;
    Ok((node, scope))
}

fn new_values(field: &str, value: &Value) -> io::Result<Vec<String>> {
    if value
        .as_str()
        .is_some_and(|text| editor::strip(text).is_empty())
    {
        return Ok(Vec::new());
    }
    editor::normalize_lines(field, value)
}

fn delta(before: &[String], after: &[String]) -> (Vec<String>, Vec<String>) {
    let original = before.iter().collect::<HashSet<_>>();
    let current = after.iter().collect::<HashSet<_>>();
    (
        after
            .iter()
            .filter(|value| !original.contains(value))
            .cloned()
            .collect(),
        before
            .iter()
            .filter(|value| !current.contains(value))
            .cloned()
            .collect(),
    )
}

fn matching_tail(operations: &mut Vec<Value>, change: &Value, tree: bool) -> Option<Value> {
    let previous = operations.last()?;
    if ["operation", "anchor", "field"]
        .iter()
        .any(|key| previous[*key] != change[*key])
        || (tree && (!previous["scope"].is_array() || previous["scope"] != change["scope"]))
    {
        return None;
    }
    operations.pop()
}

fn merge_deltas(
    previous: &Value,
    additions: Vec<String>,
    removals: Vec<String>,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut add = strings(&previous["add"])
        .ok_or_else(|| invalid("Invalid overlay operation"))?
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let mut remove = strings(&previous["remove"])
        .ok_or_else(|| invalid("Invalid overlay operation"))?
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    merge_side(additions, &mut add, &mut remove);
    merge_side(removals, &mut remove, &mut add);
    Ok((add, remove))
}

fn merge_side(entries: Vec<String>, keep: &mut Vec<String>, cancel: &mut Vec<String>) {
    for entry in entries {
        if let Some(index) = cancel.iter().position(|value| value == &entry) {
            cancel.remove(index);
        } else if !keep.contains(&entry) {
            keep.push(entry);
        }
    }
}

pub(super) fn apply(mut ruleset: Value, overlay: &Value) -> io::Result<Value> {
    if !ruleset["rules"].is_array() {
        return Err(invalid("Invalid upstream ruleset"));
    }
    let version = version(&overlay["version"]).ok_or_else(|| invalid("Invalid overlay"))?;
    let operations = overlay["operations"]
        .as_array()
        .ok_or_else(|| invalid("Invalid overlay"))?;
    if operations.len() > MAX_OPERATIONS {
        return Err(invalid("Too many overlay operations"));
    }
    for op in operations {
        let action = op["operation"].as_str().unwrap_or_default();
        match action {
            "exclude_domains" | "exclude_addresses" => {
                if version != 3 || !exact_fields(op, &["operation", "fields"]) {
                    return Err(invalid("Invalid catalog domain exclusion operation"));
                }
                apply_exclusions(&mut ruleset, &op["fields"], action == "exclude_domains")?;
            }
            "edit_tree_values" | "remove_tree_rule" => {
                if version != 3 {
                    return Err(invalid("Unsupported logical overlay version"));
                }
                apply_tree(&mut ruleset, op, action == "edit_tree_values")?;
            }
            _ => {
                let rules = ruleset["rules"].as_array_mut().unwrap();
                apply_flat(rules, op, action, version)?;
            }
        }
    }
    Ok(ruleset)
}

fn version(value: &Value) -> Option<u8> {
    if value == true {
        return Some(1);
    }
    let number = value.as_f64()?;
    (1..=3).find(|version| f64::from(*version) == number)
}

fn signature(value: &Value, omit: &str) -> io::Result<String> {
    let omit = (!omit.is_empty()).then_some(omit);
    digest::measure(value, omit, digest::Style::default(), 0).map(|(hash, _)| hash)
}

fn strings(value: &Value) -> Option<Vec<&str>> {
    value.as_array()?.iter().map(Value::as_str).collect()
}

fn normalized(field: &str, values: Vec<&str>) -> io::Result<Vec<String>> {
    values
        .into_iter()
        .map(|value| editor::normalize_text(field, value))
        .collect()
}

fn rule_values(rule: &Value, field: &str) -> io::Result<Vec<String>> {
    let values =
        editor::selector_values(&rule[field]).ok_or_else(|| invalid("Unsupported rule field"))?;
    normalized(field, values)
}

fn apply_flat(rules: &mut Vec<Value>, op: &Value, action: &str, version: u8) -> io::Result<()> {
    if version == 1 && matches!(action, "edit_values" | "add_rule_values") {
        return Err(invalid("Unsupported overlay version"));
    }
    let field = op["field"].as_str().unwrap_or_default();
    let invalid_op = || invalid("Invalid overlay operation");
    if matches!(action, "add_rule" | "add_rule_values") {
        let values = match action {
            "add_rule" if exact_fields(op, &["operation", "field", "value"]) => {
                vec![editor::normalize(field, &op["value"])?]
            }
            "add_rule_values" if exact_fields(op, &["operation", "field", "values"]) => {
                let values = strings(&op["values"]).ok_or_else(invalid_op)?;
                editor::normalize_lines(field, &json!(values.join("\n")))?
            }
            _ => return Err(invalid_op()),
        };
        if !rules.iter().any(|rule| {
            rule.as_object().is_some_and(|row| row.len() == 1)
                && strings(&rule[field]).is_some_and(|current| current == values)
        }) {
            rules.push(json!({(field):values}));
        }
        return Ok(());
    }
    let required = match action {
        "remove_rule" => &["operation", "anchor"][..],
        "add" | "remove" => &["operation", "anchor", "field", "value"][..],
        "edit_values" => &["operation", "anchor", "field", "add", "remove"][..],
        _ => return Err(invalid_op()),
    };
    let anchor = op["anchor"]
        .as_str()
        .filter(|_| exact_fields(op, required))
        .ok_or_else(invalid_op)?;
    let mut indices = Vec::new();
    for (position, rule) in rules.iter().enumerate() {
        if rule.is_object()
            && (field.is_empty() || rule.get(field).is_some())
            && signature(rule, field)? == anchor
        {
            indices.push(position);
        }
    }
    if action == "edit_values" {
        let (additions, removals) = changes(op, field)?;
        return apply_value_overlay(rules, &indices, field, additions, removals);
    }
    let [position] = indices.as_slice() else {
        return Err(invalid(AMBIGUOUS));
    };
    let position = json!(*position);
    if action == "remove_rule" {
        return editor::flat(rules, action, &Value::Null, field, &Value::Null, &position);
    }
    let address = editor::normalize(field, &op["value"])?;
    let current = rules[position.as_u64().unwrap() as usize][field]
        .as_array()
        .ok_or_else(|| invalid("Unsupported rule field"))?;
    let canonical = normalized(
        field,
        current
            .iter()
            .map(Value::as_str)
            .collect::<Option<_>>()
            .ok_or_else(|| invalid("Unsupported rule field"))?,
    )?;
    if canonical.contains(&address) == (action == "add") {
        return Ok(());
    }
    editor::flat(
        rules,
        action,
        &op["field"],
        field,
        &json!(address),
        &position,
    )
}

fn changes(op: &Value, field: &str) -> io::Result<(Vec<String>, Vec<String>)> {
    let invalid_op = || invalid("Invalid overlay operation");
    let add = strings(&op["add"]).ok_or_else(invalid_op)?;
    let remove = strings(&op["remove"]).ok_or_else(invalid_op)?;
    Ok((normalized(field, add)?, normalized(field, remove)?))
}

fn updated(current: Vec<String>, additions: Vec<String>, removals: Vec<String>) -> Vec<String> {
    let removals = removals.into_iter().collect::<HashSet<_>>();
    let mut kept = current
        .into_iter()
        .filter(|value| !removals.contains(value))
        .collect::<Vec<_>>();
    let mut present = kept.iter().cloned().collect::<HashSet<_>>();
    kept.extend(
        additions
            .into_iter()
            .filter(|value| present.insert(value.clone())),
    );
    kept
}

fn apply_value_overlay(
    rules: &mut Vec<Value>,
    indices: &[usize],
    field: &str,
    additions: Vec<String>,
    removals: Vec<String>,
) -> io::Result<()> {
    if let [index] = indices {
        let result = updated(rule_values(&rules[*index], field)?, additions, removals);
        if !editor::replace(&mut rules[*index], field, &json!(result.join("\n")))? {
            rules.remove(*index);
        }
        return Ok(());
    }
    if indices.is_empty()
        || indices
            .iter()
            .any(|&index| rules[index].as_object().is_none_or(|rule| rule.len() != 1))
    {
        return Err(invalid(AMBIGUOUS));
    }
    let mut present = HashSet::new();
    let removed = removals.into_iter().collect::<HashSet<_>>();
    for &index in indices.iter().rev() {
        let values = rule_values(&rules[index], field)?;
        let original_count = values.len();
        let kept = values
            .into_iter()
            .filter(|value| !removed.contains(value))
            .collect::<Vec<_>>();
        present.extend(kept.iter().cloned());
        if kept.len() != original_count {
            if kept.is_empty() {
                rules.remove(index);
            } else {
                rules[index] = json!({(field):kept});
            }
        }
    }
    let missing = additions
        .into_iter()
        .filter(|value| present.insert(value.clone()))
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        rules.push(json!({(field):editor::normalize_lines(field, &json!(missing.join("\n")))?}));
    }
    Ok(())
}

struct Target<'a> {
    path: Vec<usize>,
    rule: &'a Value,
}

fn apply_tree(ruleset: &mut Value, op: &Value, edits_values: bool) -> io::Result<()> {
    let mut fields = vec!["operation", "anchor", "scope", "source_digest", "path_hint"];
    if edits_values {
        fields.extend([
            "field",
            "add",
            "remove",
            "order",
            "original_hash",
            "original_canonical",
            "sample",
        ]);
    }
    let valid_digest = |text: &str| text.chars().count() == 64;
    let anchor = op["anchor"]
        .as_str()
        .filter(|text| valid_digest(text) && exact_fields(op, &fields))
        .ok_or_else(|| invalid("Invalid logical edit"))?;
    let scope = strings(&op["scope"])
        .filter(|scope| scope.len() <= 32 && scope.iter().all(|text| valid_digest(text)))
        .ok_or_else(|| invalid("Invalid logical edit"))?;
    let hint = editor::rule_path(&op["path_hint"])?;
    let source = op["source_digest"]
        .as_str()
        .filter(|text| valid_digest(text))
        .ok_or_else(|| invalid("Invalid rule provenance"))?;
    let field = op["field"].as_str().unwrap_or_default();
    if edits_values && !editor::SELECTORS.contains(&field) {
        return Err(invalid("Unsupported entry"));
    }
    let mut targets = Vec::new();
    let query = TreeQuery {
        field,
        expected: &scope,
        anchor,
    };
    query.walk(
        ruleset["rules"].as_array().unwrap(),
        &mut Vec::new(),
        &mut Vec::new(),
        &mut targets,
    )?;
    if targets.len() > 1
        && edits_values
        && let Some(index) = best_sample(&targets, op, field)?
    {
        targets = vec![targets.swap_remove(index)];
    }
    if targets.len() > 1 && signature(ruleset, "")? == source {
        targets.retain(|target| target.path == hint);
    }
    let [target] = targets.as_slice() else {
        return Err(invalid(AMBIGUOUS_TREE));
    };
    let path = target.path.clone();
    if !edits_values {
        return editor::tree(
            ruleset["rules"].as_array_mut().unwrap(),
            &path,
            "remove_rule",
            &Value::Null,
            &Value::Null,
        )
        .map(|_| ());
    }
    let order = strings(&op["order"])
        .filter(|_| op["original_canonical"].is_boolean() && op["original_hash"].is_string())
        .ok_or_else(|| invalid("Invalid address edit"))?;
    let (additions, removals) = changes(op, field)?;
    let current = updated(rule_values(target.rule, field)?, additions, removals);
    let mut ordered = normalized(field, order)?;
    let requested = ordered.iter().cloned().collect::<HashSet<_>>();
    let present = current.iter().collect::<HashSet<_>>();
    ordered.retain(|item| present.contains(item));
    ordered.extend(current.into_iter().filter(|item| !requested.contains(item)));
    editor::tree(
        ruleset["rules"].as_array_mut().unwrap(),
        &path,
        "replace",
        &op["field"],
        &json!(ordered.join("\n")),
    )
    .map(|_| ())
}

struct TreeQuery<'a> {
    field: &'a str,
    expected: &'a [&'a str],
    anchor: &'a str,
}

impl TreeQuery<'_> {
    fn walk<'a>(
        &self,
        rules: &'a [Value],
        path: &mut Vec<usize>,
        scope: &mut Vec<String>,
        matches: &mut Vec<Target<'a>>,
    ) -> io::Result<()> {
        if path.len() > 32 {
            return Err(invalid("Rule nesting is too deep"));
        }
        for (index, rule) in rules.iter().enumerate() {
            if !rule.is_object() {
                return Err(invalid("Invalid rule"));
            }
            path.push(index);
            if scope
                .iter()
                .map(String::as_str)
                .eq(self.expected.iter().copied())
                && (self.field.is_empty() || rule.get(self.field).is_some())
                && signature(rule, self.field)? == self.anchor
            {
                matches.push(Target {
                    path: path.clone(),
                    rule,
                });
            }
            if rule["type"] == "logical" {
                let children = rule["rules"]
                    .as_array()
                    .ok_or_else(|| invalid("Invalid rule tree"))?;
                scope.push(signature(rule, "rules")?);
                self.walk(children, path, scope, matches)?;
                scope.pop();
            }
            path.pop();
        }
        Ok(())
    }
}

fn best_sample(targets: &[Target<'_>], op: &Value, field: &str) -> io::Result<Option<usize>> {
    let samples = strings(&op["sample"])
        .filter(|sample| sample.len() <= 8)
        .ok_or_else(|| invalid("Invalid rule sample"))?
        .into_iter()
        .collect::<HashSet<_>>();
    let mut best = 0;
    let mut selection = None;
    for (index, target) in targets.iter().enumerate() {
        let values = rule_values(target.rule, field)?;
        let exact = op["original_hash"] == signature(&json!({"values":values}), "")?;
        let common = values.iter().map(String::as_str).collect::<HashSet<_>>();
        let score = usize::from(exact) * 9 + common.intersection(&samples).count();
        if score > best {
            best = score;
            selection = Some(index);
        } else if score == best {
            selection = None;
        }
    }
    Ok(selection)
}

fn apply_exclusions(ruleset: &mut Value, fields: &Value, domains_only: bool) -> io::Result<()> {
    let fields = fields
        .as_object()
        .filter(|fields| !fields.is_empty())
        .ok_or_else(|| invalid("Invalid catalog domain exclusions"))?;
    let mut excluded = Map::new();
    for (field, raw) in fields {
        let values = strings(raw)
            .filter(|values| {
                (1..=4096).contains(&values.len())
                    && editor::SELECTORS.contains(&field.as_str())
                    && (!domains_only || matches!(field.as_str(), "domain" | "domain_suffix"))
            })
            .ok_or_else(|| invalid("Invalid catalog domain exclusions"))?;
        excluded.insert(
            field.clone(),
            json!(editor::normalize_lines(field, &json!(values.join("\n")))?),
        );
    }
    let excluded = Value::Object(excluded);
    let rules = ruleset["rules"].as_array_mut().unwrap();
    let mut kept = Vec::with_capacity(rules.len());
    for mut rule in std::mem::take(rules) {
        if let Some(row) = rule.as_object_mut()
            && !row.is_empty()
            && row
                .keys()
                .all(|field| editor::SELECTORS.contains(&field.as_str()))
        {
            let fields = row.keys().cloned().collect::<Vec<_>>();
            for field in fields {
                let values = editor::selector_values(&row[&field])
                    .ok_or_else(|| invalid("Invalid catalog address"))?;
                let mut remaining = Vec::new();
                for value in values {
                    if !covers(&excluded, &field, value)? {
                        remaining.push(Value::from(value));
                    }
                }
                if remaining.is_empty() {
                    row.remove(&field);
                } else {
                    row.insert(field, Value::Array(remaining));
                }
            }
            if row.is_empty() {
                continue;
            }
        }
        kept.push(rule);
    }
    if kept.is_empty() {
        return Ok(());
    }
    let positive = if kept.len() == 1 {
        kept.pop().unwrap()
    } else {
        json!({"type":"logical","mode":"or","rules":kept})
    };
    let mut excluded = excluded;
    excluded["invert"] = Value::Bool(true);
    ruleset["version"] = Value::from(3);
    ruleset["rules"] = json!([{"type":"logical","mode":"and","rules":[positive,excluded]}]);
    Ok(())
}

fn covers(excluded: &Value, field: &str, value: &str) -> io::Result<bool> {
    let value = if field == "domain_regex" {
        value.to_owned()
    } else {
        value.trim_end_matches('.').to_lowercase()
    };
    let values = strings(&excluded[field]).unwrap_or_default();
    if field == "ip_cidr" {
        let (address, length) =
            editor::parse_prefix(&value).ok_or_else(|| invalid("Invalid IP address or CIDR"))?;
        return Ok(values
            .into_iter()
            .filter_map(editor::parse_prefix)
            .any(|(other, bits)| bits <= length && contained(address, other, bits)));
    }
    if matches!(field, "domain" | "domain_keyword" | "domain_regex")
        && values.contains(&value.as_str())
    {
        return Ok(true);
    }
    Ok(matches!(field, "domain" | "domain_suffix")
        && strings(&excluded["domain_suffix"])
            .unwrap_or_default()
            .into_iter()
            .any(|suffix| {
                let tail = suffix.strip_prefix('.').unwrap_or(suffix);
                value == suffix
                    || (field == "domain_suffix" && value.strip_prefix('.') == Some(suffix))
                    || value
                        .strip_suffix(tail)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }))
}

pub(super) fn contained(address: IpAddr, prefix: IpAddr, bits: u8) -> bool {
    match (address, prefix) {
        (IpAddr::V4(address), IpAddr::V4(prefix)) => {
            bits == 0 || u32::from(address) >> (32 - bits) == u32::from(prefix) >> (32 - bits)
        }
        (IpAddr::V6(address), IpAddr::V6(prefix)) => {
            bits == 0 || u128::from(address) >> (128 - bits) == u128::from(prefix) >> (128 - bits)
        }
        _ => false,
    }
}
