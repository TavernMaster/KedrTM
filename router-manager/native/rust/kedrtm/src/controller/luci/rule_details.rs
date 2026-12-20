use super::icons::{Icons, Target};
use super::{Settings, field, generation, routing};
use crate::{catalog::storage, policy, transport::profiles::invalid};
use icu_normalizer::ComposingNormalizer;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::io;

const LIMIT: u64 = 8 << 20;
const FILE: &str = "rule-details.json";

// Keep presentation edits out of the active policy and leave the legacy icon
// store readable on downgrade. A missing override inherits the existing icon.
#[derive(Deserialize, Serialize)]
struct Details {
    label: String,
    collection: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    icon: Option<String>,
}

#[derive(Default, Deserialize, Serialize)]
pub(super) struct RuleDetails(BTreeMap<String, Details>);

pub(super) fn custom(row: &Value) -> bool {
    row["user_created"] == true || row["id"].as_str().is_some_and(|id| id.starts_with("list_"))
}

// Fetching icons on every journal sample would be expensive. The details
// file is replaced atomically. Cache only the small set of display names.
pub(in crate::controller) fn journal_inventory(
    settings: &Settings,
) -> impl FnMut(&Value) -> crate::journal::Inventory + '_ {
    use std::os::unix::fs::MetadataExt;
    let path = settings.policy.with_file_name(FILE);
    let mut previous = None;
    let mut labels = BTreeMap::new();
    move |document| {
        let stamp = std::fs::symlink_metadata(&path)
            .ok()
            .map(|stat| (stat.ino(), stat.mtime(), stat.mtime_nsec()));
        if stamp != previous {
            labels = RuleDetails::load(settings)
                .unwrap_or_default()
                .0
                .into_iter()
                .map(|(id, details)| (id, details.label))
                .collect();
            previous = stamp;
        }
        crate::journal::Inventory::new(document, &labels)
    }
}

impl RuleDetails {
    pub fn load(settings: &Settings) -> io::Result<Self> {
        match policy::read_regular(&settings.policy.with_file_name(FILE), LIMIT) {
            Ok(raw) => {
                serde_json::from_slice(&raw).map_err(|_| invalid("Invalid saved rule details"))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    fn write(&self, settings: &Settings) -> io::Result<()> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() as u64 > LIMIT {
            return Err(invalid("Saved rule details exceed the storage limit"));
        }
        storage::write(&settings.policy.with_file_name(FILE), &bytes)
    }

    fn get(&self, row: &Value) -> Option<&Details> {
        if !custom(row) {
            return None;
        }
        self.0.get(row["id"].as_str()?)
    }

    pub fn project(&self, row: &Value, view: &mut Value) {
        if let Some(details) = self.get(row) {
            view["label"] = json!(details.label);
            view["collection"] = json!(details.collection);
        }
    }

    pub fn icon(&self, row: &Value) -> Option<&str> {
        self.get(row)?.icon.as_deref()
    }

    pub fn set_icon(&mut self, settings: &Settings, row: &Value, data: &str) -> io::Result<bool> {
        if custom(row)
            && let Some(details) = self.0.get_mut(row["id"].as_str().unwrap())
        {
            details.icon = Some(data.to_owned());
            self.write(settings)?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn checked_label(
        &self,
        policy: &Value,
        id: &str,
        label: &str,
        creating: bool,
    ) -> io::Result<String> {
        let normalizer = ComposingNormalizer::new_nfc();
        let label = normalizer.normalize(label.trim()).into_owned();
        if label.is_empty() || label.chars().count() > 119 || label.chars().any(char::is_control) {
            return Err(invalid("Invalid rule label"));
        }
        let normalized = label.to_lowercase();
        for row in policy["catalogs"].as_array().unwrap() {
            if row["id"] == id && !creating {
                continue;
            }
            let current = self
                .get(row)
                .map(|d| d.label.as_str())
                .or_else(|| row["label"].as_str());
            if row["id"] == id
                || current
                    .is_some_and(|text| normalizer.normalize(text).to_lowercase() == normalized)
            {
                return Err(invalid("duplicate_rule_name"));
            }
        }
        Ok(label)
    }
}

fn revision(view: &Value) -> String {
    generation::hash(
        &serde_json::to_vec(&(
            &view["id"],
            &view["label"],
            &view["collection"],
            &view["icon_sha256"],
        ))
        .unwrap(),
    )
}

pub(super) fn project(icons: &Icons, row: &Value, result: &mut Value) {
    icons.project(Target::Rule, row, result);
    if custom(row) {
        icons.details.project(row, result);
        result["details_revision"] = json!(revision(result));
    }
}

fn view(icons: &Icons, row: &Value) -> Value {
    let mut result = routing::pick(row, &["id", "label", "collection"]);
    project(icons, row, &mut result);
    result
}

pub(super) fn save(settings: &Settings, args: &Map<String, Value>) -> io::Result<Value> {
    let id = field(args, "id")?;
    let expected = field(args, "revision")?;
    let collection = field(args, "collection")?.trim();
    if collection.is_empty()
        || collection.chars().count() > 64
        || collection.chars().any(char::is_control)
    {
        return Err(invalid("Invalid rule collection"));
    }
    let icon = if let Some(value) = args.get("icon") {
        if value != "" {
            policy::validate_rule_icon(value).map_err(invalid)?;
        }
        Some(field(args, "icon")?.to_owned())
    } else {
        None
    };
    if args.len() != 4 + usize::from(icon.is_some()) {
        return Err(invalid("Invalid rule details"));
    }
    let _lock = policy::acquire_lock(&settings.policy_lock, None)?;
    if settings.package_fenced() {
        return Err(invalid("KedrTM package maintenance is active"));
    }
    let (_, document) = policy::load_file(&settings.policy)?;
    let row = Target::Rule.row(&document, id)?;
    if !custom(row) {
        return Err(invalid("Not a user-created rule"));
    }
    let mut icons = Icons::load(settings)?;
    let before = view(&icons, row);
    if before["details_revision"] != expected {
        return Err(invalid("policy_changed"));
    }
    let label = icons
        .details
        .checked_label(&document, id, field(args, "label")?, false)?;
    let icon = icon.or_else(|| icons.details.icon(row).map(str::to_owned));
    icons.details.0.insert(
        id.to_owned(),
        Details {
            label,
            collection: collection.to_owned(),
            icon,
        },
    );
    let rule = view(&icons, row);
    if before != rule {
        icons.details.write(settings)?;
    }
    Ok(json!({"saved":true,"rule":rule}))
}
