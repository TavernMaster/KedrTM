use super::storage;
use crate::transport::profiles::invalid;
use serde::de::{MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::io;
use std::path::Path;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Schedule {
    version: u8,
    pub catalogs: Rows,
}

#[derive(Default)]
pub(super) struct Rows(pub Vec<(String, Value)>);

impl Rows {
    pub fn set(&mut self, id: &str, row: Value) {
        if let Some((_, previous)) = self.0.iter_mut().find(|(key, _)| key == id) {
            *previous = row;
        } else {
            self.0.push((id.to_owned(), row));
        }
    }
}

impl<'de> Deserialize<'de> for Rows {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Ordered;
        impl<'de> Visitor<'de> for Ordered {
            type Value = Rows;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("catalog schedule records")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Rows, M::Error> {
                let mut rows = Rows::default();
                while let Some((key, value)) = map.next_entry::<String, Value>()? {
                    rows.set(&key, value);
                }
                Ok(rows)
            }
        }
        deserializer.deserialize_map(Ordered)
    }
}

impl Serialize for Rows {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (id, row) in &self.0 {
            map.serialize_entry(id, row)?;
        }
        map.end()
    }
}

impl Schedule {
    pub fn read(root: &Path) -> io::Result<Self> {
        let schedule: Self = match storage::read(&root.join("schedule.json")) {
            Ok(schedule) => schedule,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Self {
                    version: 1,
                    catalogs: Rows::default(),
                });
            }
            Err(error) => return Err(error),
        };
        if schedule.version != 1 || schedule.catalogs.0.iter().any(|(id, row)| !valid(id, row)) {
            return Err(invalid("Invalid catalog schedule"));
        }
        Ok(schedule)
    }

    pub fn write(&self, root: &Path) -> io::Result<()> {
        storage::write_json(&root.join("schedule.json"), self)
    }
}

fn valid(id: &str, row: &Value) -> bool {
    storage::catalog_id(id)
        && row["entry"].as_str().is_some_and(storage::hash)
        && matches!(
            row["phase"].as_str(),
            Some("prepared" | "accepted" | "unchanged" | "failed" | "local")
        )
        && row.as_object().is_some_and(|fields| {
            fields.iter().all(|(key, value)| match key.as_str() {
                "entry" | "phase" | "failure" => true,
                "last_attempt" | "last_success" | "next_check" => {
                    value.as_f64().is_some_and(f64::is_finite)
                }
                "pending" => value.as_str().is_some_and(storage::version),
                "failures" => value.as_u64().is_some_and(|count| count <= 32),
                _ => false,
            })
        })
}
