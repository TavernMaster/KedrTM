use super::{field, json_argument};
use crate::{
    catalog::{self, PolicySource, projection},
    controller::{Settings, generation},
    policy,
    profiles::invalid,
    routing,
};
use icu_normalizer::ComposingNormalizer;
use serde_json::{Map, Value, json};
use std::io;

#[derive(Debug)]
pub(in crate::controller) struct Overlaps(pub Vec<Value>);

impl std::fmt::Display for Overlaps {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Catalog addresses overlap")
    }
}
impl std::error::Error for Overlaps {}

const SCOPES: [&str; 5] = ["aggregate", "category", "ecosystem", "provider", "service"];

struct Current<'a> {
    entry: &'a Value,
    source: PolicySource,
    revision: String,
    policy_revision: &'a str,
    view: projection::Projection,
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
        let view = projection::project(
            &settings.policy.with_file_name("catalogs"),
            &settings.assets,
            document,
            entry,
            &source.effective,
        )?;
        let revision_bound =
            generation::hash(format!("{identity}\0{revision}\0{}", view.dependency).as_bytes());
        Ok(Self {
            entry,
            source,
            revision: revision_bound,
            policy_revision: revision,
            view,
        })
    }

    fn view(&self, rules: &Value, projection: &projection::Projection) -> Value {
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
        json!({
            "id":id,"label":self.entry["label"].as_str().unwrap_or(id),"revision":self.revision,
            "policy_revision":self.policy_revision,"kind":if upstream { "upstream" } else { "local" },
            "ruleset":rules,"editor_ruleset":projection.rules,"delegation":projection.public,"overlay_present":overlay,
            "ownership_scope":SCOPES[routing::scope(id,self.entry.as_object().unwrap()) as usize],
            "ownership_scope_explicit":self.entry.get("ownership_scope").is_some(),
        })
    }
}

pub(super) fn icon(document: &Value, id: &str) -> io::Result<Value> {
    let icon = document["catalogs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .and_then(|row| row["icon"].as_str())
        .ok_or_else(|| invalid("Rule icon not found"))?;
    Ok(json!({"data":icon,"sha256":generation::hash(icon.as_bytes())}))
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
    match method {
        "rule_read" if arguments.len() == 1 => {
            Ok(current.view(&current.source.effective, &current.view))
        }
        "rule_preview" | "rule_path_preview" if arguments.len() == 6 => {
            if field(arguments, "revision")? != current.revision {
                return Err(invalid("Catalog changed; reload before editing"));
            }
            let mut edit = selector_edit(arguments)?;
            if method == "rule_path_preview" {
                edit["rule_path"] = json!(json_argument::<Vec<usize>>(arguments, "rule_path")?);
            }
            current.view.restore(&mut edit)?;
            let candidate = catalog::edited_source(&current.source, edit)?;
            let overlaps = overlaps(
                settings,
                document,
                id,
                &current.source.effective,
                &candidate,
            )?;
            if !overlaps.is_empty() {
                return Ok(json!({"error":"rule_overlap","overlaps":overlaps}));
            }
            let view = projection::project(
                &settings.policy.with_file_name("catalogs"),
                &settings.assets,
                document,
                current.entry,
                &candidate,
            )?;
            let mut response = current.view(&candidate, &view);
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
            Some(-1) if matches!(operation, "add_rule_many" | "add_rule") => (),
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
        "rule_merge" => "id",
        "rule_scope" => "id scope",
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
        "rule_merge" => catalog::merge::merge(&root, &settings.assets, policy, id)?,
        "rule_fetch" => {
            match Current::load(settings, policy, revision, id) {
                Ok(_) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let entry = policy_entry(policy, id)?.clone();
                    if entry["url"].is_null() {
                        return Err(error);
                    }
                    catalog::refresh_catalog(
                        settings.policy.parent().unwrap(),
                        settings.catalog_worker.as_deref(),
                        policy,
                        &entry,
                        revision,
                        true,
                    )?;
                    Current::load(settings, policy, revision, id)?;
                }
                Err(error) => return Err(error),
            }
            return Ok(());
        }
        "rule_create" => {
            let normalizer = ComposingNormalizer::new_nfc();
            let label = normalizer
                .normalize(field(input, "label")?.trim())
                .into_owned();
            let normalized = label.to_lowercase();
            let rules = policy["catalogs"].as_array().unwrap();
            if rules.iter().any(|row| {
                row["id"] == id
                    || row["label"]
                        .as_str()
                        .is_some_and(|text| normalizer.normalize(text).to_lowercase() == normalized)
            }) {
                return Err(invalid("duplicate_rule_name"));
            }
            if label.is_empty()
                || label.chars().count() > 119
                || label.chars().any(char::is_control)
            {
                return Err(invalid("Invalid rule label"));
            }
            let collection = input
                .get("collection")
                .and_then(Value::as_str)
                .unwrap_or("Custom")
                .trim();
            let field = field(input, "field")?;
            let text = super::field(input, "text")?;
            let source = catalog::new_local_source(field, text)?;
            reject_overlap(overlaps(settings, policy, id, &Value::Null, &source)?)?;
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
            if field(input, "revision")? != current.revision {
                return Err(invalid("Catalog changed; reload before editing"));
            }
            let mut edit = selector_edit(input)?;
            if action == "rule_edit_path" {
                edit["rule_path"] = json!(serde_json::from_value::<Vec<usize>>(
                    input["rule_path"].clone()
                )?);
            }
            current.view.restore(&mut edit)?;
            let proposed = catalog::edited_source(&current.source, edit.clone())?;
            reject_overlap(overlaps(
                settings,
                policy,
                id,
                &current.source.effective,
                &proposed,
            )?)?;
            let artifact = catalog::edit_and_store(&root, id, &current.source, edit)?;
            set_artifact(policy_entry(policy, id)?, &artifact);
        }
        "rule_refresh" => {
            let current = Current::load(settings, policy, revision, id)?;
            if field(input, "revision")? != current.revision {
                return Err(invalid("Catalog changed; reload before refreshing"));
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
            let entry = policy_entry(policy, id)?;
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

fn overlaps(
    settings: &Settings,
    document: &Value,
    id: &str,
    before: &Value,
    after: &Value,
) -> io::Result<Vec<Value>> {
    catalog::edit_overlaps(
        &settings.policy.with_file_name("catalogs"),
        &settings.assets,
        document,
        id,
        before,
        after,
    )
}

fn reject_overlap(overlaps: Vec<Value>) -> io::Result<()> {
    if overlaps.is_empty() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            Overlaps(overlaps),
        ))
    }
}

fn policy_entry<'a>(policy: &'a mut Value, id: &str) -> io::Result<&'a mut Value> {
    policy["catalogs"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["id"] == id)
        .ok_or_else(|| invalid("Unknown catalog"))
}
