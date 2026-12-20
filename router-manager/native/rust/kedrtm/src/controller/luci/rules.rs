use super::{field, json_argument, rule_details::RuleDetails};
use crate::{
    catalog::{self, PolicySource},
    controller::{Settings, generation},
    policy, routing,
    transport::profiles::invalid,
};
use serde_json::{Map, Value, json};
use std::io;

const SCOPES: [&str; 5] = ["aggregate", "category", "ecosystem", "provider", "service"];

struct Current<'a> {
    entry: &'a Value,
    source: PolicySource,
    revision: String,
    policy_revision: &'a str,
}

impl<'a> Current<'a> {
    fn load(
        settings: &Settings,
        document: &'a Value,
        revision: &'a str,
        id: &str,
    ) -> io::Result<Self> {
        if !policy::valid_id(id) {
            return Err(invalid("Invalid catalog identifier"));
        }
        let entry = document["catalogs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .ok_or_else(|| invalid("Unknown catalog"))?;
        let source = catalog::policy_source(
            &settings.policy.with_file_name("catalogs"),
            &settings.assets,
            document,
            entry,
        )?;
        let identity = source.identity(entry)?;
        let assignments = policy::routing_revision(document, entry);
        let editor_revision = generation::hash(format!("{identity}\0{assignments}").as_bytes());
        Ok(Self {
            entry,
            source,
            revision: editor_revision,
            policy_revision: revision,
        })
    }

    fn accepts_revision(&self, revision: &str) -> bool {
        self.revision == revision
    }

    fn editable_pins(&self, edit: &Value) -> Vec<Value> {
        // Older LuCI clients submit only the manual part of the list.
        if edit["operation"] == "user_addresses" && edit["field"] == "mixed_with_journal" {
            return self.entry["journal_addresses"]
                .as_array()
                .cloned()
                .unwrap_or_default();
        }
        Vec::new()
    }

    fn view(&self, rules: &Value) -> io::Result<Value> {
        let id = self.entry["id"].as_str().unwrap();
        let upstream = !self.source.upstream.is_null();
        let overlay = self.source.overlay["operations"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
            || self.source.upstream["origins"]
                .as_array()
                .is_some_and(|origins| {
                    origins.iter().any(|entry| {
                        entry["overlay"]["operations"]
                            .as_array()
                            .is_some_and(|rows| !rows.is_empty())
                    })
                });
        let (source, additions) = catalog::address_lists(&self.source)?;
        let mut response = json!({
            "id":id,"label":self.entry["label"].as_str().unwrap_or(id),"revision":self.revision,
            "policy_revision":self.policy_revision,"kind":if upstream { "upstream" } else { "local" },
            "ruleset":rules,"user_rules":additions,"overlay_present":overlay,
            "ownership_scope":SCOPES[routing::scope(id,self.entry.as_object().unwrap()) as usize],
            "ownership_scope_explicit":self.entry.get("ownership_scope").is_some(),
            "scope_revision":scope_revision(self.entry),
        });
        if let Some(addresses) = self.entry.get("journal_addresses") {
            response["journal_addresses"] = addresses.clone();
        }
        if source != *rules {
            response["source_ruleset"] = source;
        }
        Ok(response)
    }
}

fn scope_revision(entry: &Value) -> String {
    generation::hash(&serde_json::to_vec(entry).expect("a rule definition is JSON"))
}

pub(super) fn rpc(
    settings: &Settings,
    document: &Value,
    revision: &str,
    method: &str,
    arguments: &Map<String, Value>,
) -> io::Result<Value> {
    let id = field(arguments, "id")?;
    let current = match Current::load(settings, document, revision, id) {
        Err(error)
            if method == "rule_read"
                && arguments.len() == 1
                && error.kind() == io::ErrorKind::NotFound
                && document["catalogs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| entry["id"] == id && entry["url"].is_string()) =>
        {
            return Ok(json!({"error":"Catalog source is not cached","source_missing":true}));
        }
        result => result?,
    };
    let view = |rules| -> io::Result<Value> {
        let mut view = current.view(rules)?;
        if super::rule_details::custom(current.entry) {
            RuleDetails::load(settings)?.project(current.entry, &mut view);
        }
        Ok(view)
    };
    match method {
        "rule_read" if arguments.len() == 1 => view(&current.source.effective),
        "rule_preview" | "rule_path_preview" if arguments.len() == 6 => {
            if !current.accepts_revision(field(arguments, "revision")?) {
                return Err(invalid("Catalog changed; reload before editing"));
            }
            let mut edit = selector_edit(arguments)?;
            if method == "rule_path_preview" {
                edit["rule_path"] = json!(json_argument::<Vec<usize>>(arguments, "rule_path")?);
            }
            let mut pins = current.editable_pins(&edit);
            let candidate = catalog::edited_source(&current.source, edit, &mut pins)?;
            if field(arguments, "operation")? == "user_addresses" {
                return Ok(json!({"policy_revision":revision,"saved":false,"activated":false}));
            }
            let mut response = view(&candidate)?;
            response["base_revision"] = json!(current.revision);
            response["saved"] = json!(false);
            response["activated"] = json!(false);
            Ok(response)
        }
        _ => Err(invalid("Invalid catalog editor request")),
    }
}

fn selector_edit(arguments: &Map<String, Value>) -> io::Result<Value> {
    let operation = field(arguments, "operation")?;
    let mut edit = json!({"operation":operation,"field":field(arguments,"field")?,"value":field(arguments,"value")?});
    if operation == "remove_rule" && edit["field"] == "" && edit["value"] == "" {
        edit["field"] = Value::Null;
        edit["value"] = Value::Null;
    }
    if let Some(index) = arguments.get("rule_index") {
        match index.as_i64() {
            Some(-1) if matches!(operation, "add_rule_many" | "add_rule" | "user_addresses") => (),
            Some(index) if index >= 0 => edit["rule_index"] = json!(index),
            _ => return Err(invalid("Invalid catalog rule index")),
        }
    }
    Ok(edit)
}

pub(in crate::controller) fn verify_job(action: &str, args: &Value) -> io::Result<()> {
    let input = args
        .as_object()
        .ok_or_else(|| invalid("Invalid rule job"))?;
    let id = field(input, "id")?;
    if !policy::valid_id(id) {
        return Err(invalid("Invalid rule identifier"));
    }
    let allowed = match action {
        "rule_fetch" => "id",
        "rule_create" => "id label collection field text icon",
        "rule_edit" => "id revision operation field value rule_index",
        "rule_edit_path" => "id revision operation field value rule_path",
        "rule_refresh" => "id revision",
        "rule_merge" => "id expected",
        "rule_pin" => "id address clear",
        "rule_scope" => "id scope expected",
        _ => return Err(invalid("Invalid rule action")),
    };
    if input
        .keys()
        .any(|key| !allowed.split_ascii_whitespace().any(|name| name == key))
    {
        return Err(invalid("Invalid rule job fields"));
    }
    if let Some(icon) = input.get("icon") {
        policy::validate_rule_icon(icon).map_err(invalid)?;
    }
    if action == "rule_pin"
        && (!policy::valid_journal_address(field(input, "address")?)
            || !input.get("clear").is_some_and(Value::is_boolean))
    {
        return Err(invalid("Invalid journal address selection"));
    }
    if let Some(expected) = input.get("expected")
        && !expected.as_str().is_some_and(catalog::storage::hash)
    {
        return Err(invalid("Invalid expected rule revision"));
    }
    Ok(())
}

pub(in crate::controller) fn change_policy(
    settings: &Settings,
    policy: &mut Value,
    revision: &str,
    action: &str,
    arguments: &Value,
) -> io::Result<()> {
    verify_job(action, arguments)?;
    let input = arguments.as_object().unwrap();
    let id = input["id"].as_str().unwrap();
    let root = settings.policy.with_file_name("catalogs");
    match action {
        "rule_pin" => {
            let address = field(input, "address")?;
            let clear = input["clear"] == true;
            policy_entry(policy, id)?;
            // A single locked policy commit moves ownership. Never edit downloaded lists.
            for entry in policy["catalogs"].as_array_mut().unwrap() {
                let target = entry["id"] == id;
                if let Some(items) = entry
                    .get_mut("journal_addresses")
                    .and_then(Value::as_array_mut)
                {
                    if clear && !target && items.iter().any(|item| item == address) {
                        return Err(invalid("policy_changed"));
                    }
                    items.retain(|item| item != address);
                    if items.is_empty() {
                        entry.as_object_mut().unwrap().remove("journal_addresses");
                    }
                }
            }
            if !clear {
                let target = policy_entry(policy, id)?.as_object_mut().unwrap();
                target
                    .entry("journal_addresses")
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .unwrap()
                    .push(json!(address));
            }
        }
        "rule_merge" => catalog::merge::merge(
            &root,
            &settings.assets,
            policy,
            id,
            input.get("expected").and_then(Value::as_str),
        )?,
        "rule_fetch" => {
            let entry = policy_entry(policy, id)?.clone();
            let source = || catalog::policy_source(&root, &settings.assets, policy, &entry);
            match source() {
                Ok(_) => (),
                Err(error)
                    if error.kind() == io::ErrorKind::NotFound && entry["url"].is_string() =>
                {
                    catalog::refresh_catalog(
                        settings.policy.parent().unwrap(),
                        settings.catalog_worker.as_deref(),
                        policy,
                        &entry,
                        revision,
                        true,
                    )?;
                    source()?;
                }
                Err(error) => return Err(error),
            }
            return Ok(());
        }
        "rule_create" => {
            let label = RuleDetails::load(settings)?.checked_label(
                policy,
                id,
                field(input, "label")?,
                true,
            )?;
            let collection = input
                .get("collection")
                .and_then(Value::as_str)
                .unwrap_or("Custom")
                .trim();
            let field = field(input, "field")?;
            let text = super::field(input, "text")?;
            let source = catalog::new_local_source(field, text)?;
            let artifact = catalog::create_local(&root, id, &source)?;
            let mut entry = json!({"id":id,"label":label,"collection":collection,"path":artifact["path"],
                "format":"binary","fakeip":true,"user_created":true});
            if let Some(icon) = input.get("icon") {
                entry["icon"] = icon.clone();
            }
            policy["catalogs"].as_array_mut().unwrap().push(entry);
        }
        "rule_edit" | "rule_edit_path" => {
            let current = Current::load(settings, policy, revision, id)?;
            if !current.accepts_revision(field(input, "revision")?) {
                return Err(invalid("policy_changed"));
            }
            let mut edit = selector_edit(input)?;
            if action == "rule_edit_path" {
                edit["rule_path"] = json!(serde_json::from_value::<Vec<usize>>(
                    input["rule_path"].clone()
                )?);
            }
            let mut pins = current.editable_pins(&edit);
            let count = pins.len();
            let artifact = catalog::edit_and_store(&root, id, &current.source, edit, &mut pins)?;
            let entry = policy_entry(policy, id)?;
            set_artifact(entry, &artifact);
            if pins.len() != count {
                if pins.is_empty() {
                    entry.as_object_mut().unwrap().remove("journal_addresses");
                } else {
                    entry["journal_addresses"] = Value::Array(pins);
                }
            }
        }
        "rule_refresh" => {
            let current = Current::load(settings, policy, revision, id)?;
            if !current.accepts_revision(field(input, "revision")?) {
                return Err(invalid("policy_changed"));
            }
            if let Some(artifact) = catalog::refresh_catalog(
                settings.policy.parent().unwrap(),
                settings.catalog_worker.as_deref(),
                policy,
                current.entry,
                revision,
                false,
            )? {
                set_artifact(policy_entry(policy, id)?, &artifact);
            }
        }
        "rule_scope" => {
            let scope = field(input, "scope")?;
            let expected = input.get("expected").and_then(Value::as_str);
            let entry = policy_entry(policy, id).map_err(|error| {
                if expected.is_some() {
                    invalid("policy_changed")
                } else {
                    error
                }
            })?;
            if expected.is_some_and(|revision| revision != scope_revision(entry)) {
                return Err(invalid("policy_changed"));
            }
            if scope == "auto" {
                entry.as_object_mut().unwrap().remove("ownership_scope");
            } else if SCOPES.contains(&scope) {
                entry["ownership_scope"] = json!(scope);
            } else {
                return Err(invalid("Invalid rule ownership scope"));
            }
        }
        _ => return Err(invalid("Invalid rule job")),
    }
    crate::policy::validate(policy).map_err(invalid)
}

fn set_artifact(entry: &mut Value, artifact: &Value) {
    let row = entry.as_object_mut().unwrap();
    row.remove("url");
    row.remove("update_interval");
    row.insert("path".to_owned(), artifact["path"].clone());
    row.insert("format".to_owned(), json!("binary"));
}

pub(in crate::controller) fn refresh_all(
    settings: &Settings,
    policy: &mut Value,
    revision: &str,
) -> io::Result<Value> {
    update_inventory(settings, policy)?;
    let (updates, failures) = catalog::refresh_all(
        settings.policy.parent().unwrap(),
        settings.catalog_worker.as_deref(),
        policy,
        revision,
    )?;
    let updated = updates.len();
    for (id, artifact) in updates {
        set_artifact(policy_entry(policy, &id)?, &artifact);
    }
    crate::policy::validate(policy).map_err(invalid)?;
    Ok(json!({"updated":updated,"failed":failures}))
}

fn update_inventory(settings: &Settings, document: &mut Value) -> io::Result<()> {
    let inventory: Value = match catalog::storage::read(&settings.assets.join("index.json")) {
        Ok(inventory) => inventory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let retired = inventory["retired"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<std::collections::HashSet<_>>();
    let used = document["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["catalog"].as_str().map(str::to_owned))
        .collect::<std::collections::HashSet<_>>();
    document["catalogs"].as_array_mut().unwrap().retain(|row| {
        let id = row["id"].as_str().unwrap();
        !retired.contains(id)
            || used.contains(id)
            || row.get("icon").is_some()
            || row.get("journal_addresses").is_some()
    });
    let Some(default) = inventory["catalogs"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|row| row["id"] == "porn" && row["url"].is_string())
    else {
        return Ok(());
    };
    let fresh = super::routing::pick(default, &["id", "label", "fakeip", "format", "url"]);
    let Some(entry) = document["catalogs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "porn")
    else {
        document["catalogs"].as_array_mut().unwrap().push(fresh);
        return Ok(());
    };
    if entry["url"] == fresh["url"] {
        return Ok(());
    }
    let root = settings.policy.with_file_name("catalogs");
    let old = catalog::policy_source(&root, &settings.assets, document, entry);
    if old
        .as_ref()
        .is_ok_and(|source| source.upstream["url"] == fresh["url"])
    {
        return Ok(());
    }
    let new = catalog::policy_source(&root, &settings.assets, document, &fresh)?;
    let artifact = match old {
        Ok(source)
            if !source.upstream.is_null()
                || source.overlay["operations"]
                    .as_array()
                    .is_some_and(|rows| !rows.is_empty()) =>
        {
            Some(catalog::rebase_catalog(&root, "porn", &source, &new)?)
        }
        _ => None,
    };
    let entry = policy_entry(document, "porn")?;
    entry["label"] = fresh["label"].clone();
    if let Some(artifact) = artifact {
        set_artifact(entry, &artifact);
    } else {
        entry.as_object_mut().unwrap().remove("path");
        entry["url"] = fresh["url"].clone();
        entry["format"] = json!("binary");
    }
    Ok(())
}

fn policy_entry<'a>(policy: &'a mut Value, id: &str) -> io::Result<&'a mut Value> {
    policy["catalogs"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["id"] == id)
        .ok_or_else(|| invalid("Unknown catalog"))
}
