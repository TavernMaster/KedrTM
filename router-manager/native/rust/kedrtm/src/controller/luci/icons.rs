pub(super) mod favicon;

use super::{Settings, field, generation, rule_details::RuleDetails};
use crate::{catalog::storage, policy, transport::profiles::invalid};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::io;

const LIMIT: u64 = 8 << 20;
type Overrides = BTreeMap<String, Option<String>>;

#[derive(Clone, Copy)]
pub(super) enum Target {
    Rule,
    Proxy,
}

impl Target {
    pub(super) fn row<'a>(self, document: &'a Value, id: &str) -> io::Result<&'a Value> {
        if !policy::valid_id(id) {
            return Err(invalid("Invalid icon target"));
        }
        let key = match self {
            Self::Rule => "catalogs",
            Self::Proxy => "methods",
        };
        document[key]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .ok_or_else(|| invalid("Icon target not found"))
    }

    fn inherited(self, row: &Value) -> Option<&str> {
        match self {
            Self::Rule => row["icon"].as_str(),
            Self::Proxy => None,
        }
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Icons {
    rules: Overrides,
    proxies: Overrides,
    #[serde(skip)]
    pub(super) details: RuleDetails,
}

impl Icons {
    pub fn load(settings: &Settings) -> io::Result<Self> {
        let path = settings.policy.with_file_name("icons.json");
        let mut icons: Self = match policy::read_regular(&path, LIMIT) {
            Ok(raw) => serde_json::from_slice(&raw).map_err(|_| invalid("Invalid saved icons"))?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Self::default(),
            Err(error) => return Err(error),
        };
        icons.details = RuleDetails::load(settings)?;
        Ok(icons)
    }

    fn effective<'a>(&'a self, target: Target, row: &'a Value) -> Option<&'a str> {
        let entries = match target {
            Target::Rule => {
                if let Some(icon) = self.details.icon(row) {
                    return (!icon.is_empty()).then_some(icon);
                }
                &self.rules
            }
            Target::Proxy => &self.proxies,
        };
        entries
            .get(row["id"].as_str().unwrap())
            .map_or_else(|| target.inherited(row), Option::as_deref)
    }

    pub fn project(&self, target: Target, row: &Value, view: &mut Value) {
        if let Some(data) = self.effective(target, row) {
            view["icon_sha256"] = json!(generation::hash(data.as_bytes()));
        }
    }
}

pub(super) fn read(
    settings: &Settings,
    target: Target,
    document: &Value,
    id: &str,
) -> io::Result<Value> {
    let missing = || {
        invalid(match target {
            Target::Rule => "Rule icon not found",
            Target::Proxy => "Proxy icon not found",
        })
    };
    let icons = Icons::load(settings)?;
    let row = target.row(document, id).map_err(|_| missing())?;
    let data = icons.effective(target, row).ok_or_else(missing)?;
    Ok(json!({"data":data,"sha256":generation::hash(data.as_bytes())}))
}

pub(super) fn save(settings: &Settings, arguments: &Map<String, Value>) -> io::Result<Value> {
    let target = match field(arguments, "target")? {
        "rule" => Target::Rule,
        "proxy" => Target::Proxy,
        _ => return Err(invalid("Invalid icon target")),
    };
    let id = field(arguments, "id")?;
    let expected = field(arguments, "sha256")?;
    let supplied = field(arguments, "data")?;
    let data = (!supplied.is_empty()).then_some(supplied);
    if data.is_some() {
        policy::validate_rule_icon(&arguments["data"]).map_err(|error| {
            invalid(match target {
                Target::Rule => error,
                Target::Proxy => "Invalid proxy icon",
            })
        })?;
    }

    let _lock = policy::acquire_lock(&settings.policy_lock, None)?;
    if settings.package_fenced() {
        return Err(invalid("KedrTM package maintenance is active"));
    }
    let (_, document) = policy::load_file(&settings.policy)?;
    let row = target.row(&document, id)?;
    let mut icons = Icons::load(settings)?;
    let current = icons.effective(target, row);
    let hash = |data: &str| generation::hash(data.as_bytes());
    let current_hash = current.map(hash);
    if current_hash.as_deref().unwrap_or_default() != expected {
        return Err(invalid("Icon changed; reload before saving"));
    }
    if current != data {
        if matches!(target, Target::Rule) && icons.details.set_icon(settings, row, supplied)? {
            return Ok(json!({"saved":true,"sha256":data.map(hash)}));
        }
        let entries = match target {
            Target::Rule => &mut icons.rules,
            Target::Proxy => &mut icons.proxies,
        };
        if data == target.inherited(row) {
            entries.remove(id);
        } else {
            entries.insert(id.to_owned(), data.map(str::to_owned));
        }
        let bytes = serde_json::to_vec(&icons)?;
        if bytes.len() as u64 > LIMIT {
            return Err(invalid("Saved icons exceed the storage limit"));
        }
        storage::write(&settings.policy.with_file_name("icons.json"), &bytes)?;
    }
    Ok(json!({"saved":true,"sha256":data.map(hash)}))
}
