use super::model::Connection;
use crate::{catalog::storage, transport::profiles::invalid};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::io;

pub(crate) const ENDPOINT: &str = "/kedrtm/journal";

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Cursor {
    pub(super) instance: String,
    pub(super) revision: u64,
}

impl Cursor {
    pub fn parse(value: &str) -> Option<Self> {
        let (instance, revision) = value.split_once('/')?;
        storage::version(instance).then_some(())?;
        Some(Self {
            instance: instance.to_owned(),
            revision: revision.parse().ok()?,
        })
    }

    pub fn path(&self) -> String {
        format!("{ENDPOINT}/{}/{}", self.instance, self.revision)
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Batch {
    pub generation: String,
    #[serde(default)]
    pub(super) cursor: Option<Cursor>,
    #[serde(default)]
    pub(super) reset: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) removed: Vec<u64>,
    #[serde(default)]
    pub(super) ids: Vec<u64>,
    pub(super) flows: Vec<Connection>,
}

#[derive(Default)]
pub(super) struct NativeJournal {
    cursor: Option<Cursor>,
    rows: BTreeMap<u64, Cached>,
}

struct Cached {
    row: Connection,
    emitted: bool,
}

impl NativeJournal {
    pub fn cursor(&self) -> Option<&Cursor> {
        self.cursor.as_ref()
    }

    pub fn sample(
        &mut self,
        batch: Option<Batch>,
        kernel: &mut io::Result<Vec<Connection>>,
        eligible: impl Fn(&str) -> bool,
    ) -> io::Result<Option<Vec<Connection>>> {
        let Some(batch) = batch else {
            *self = Self::default();
            return Ok(None);
        };
        let Some(cursor) = batch.cursor else {
            *self = Self::default();
            return Ok(Some(
                batch
                    .flows
                    .into_iter()
                    .filter(|row| eligible(&row.tuple.source_ip))
                    .collect(),
            ));
        };
        if !storage::version(&cursor.instance)
            || batch.ids.len() != batch.flows.len()
            || batch.ids.contains(&0)
            || !batch.reset
                && self.cursor.as_ref().is_none_or(|old| {
                    old.instance != cursor.instance || old.revision > cursor.revision
                })
        {
            self.cursor = None;
            return Err(invalid("Invalid native journal cursor"));
        }
        if batch.reset {
            self.rows.clear();
        }
        for id in batch.removed {
            self.rows.remove(&id);
        }
        self.rows
            .extend(batch.ids.into_iter().zip(batch.flows).map(|(id, row)| {
                (
                    id,
                    Cached {
                        row,
                        emitted: false,
                    },
                )
            }));
        self.cursor = Some(cursor);

        let mut keys = HashSet::with_capacity(self.rows.len());
        let mut flows = Vec::new();
        // The newest observation wins when a source socket reuses a tuple.
        for cached in self.rows.values_mut().rev() {
            if eligible(&cached.row.tuple.source_ip) && keys.insert(cached.row.key.as_str()) {
                if cached.row.active || !cached.emitted {
                    flows.push(cached.row.clone());
                    cached.emitted = true;
                }
            } else {
                cached.emitted = false;
            }
        }
        if let Ok(rows) = kernel {
            // Keep the native attribution of retained closed flows without copying
            // those rows into History on every conntrack sample.
            rows.retain(|row| !keys.contains(row.key.as_str()));
        }
        Ok(Some(flows))
    }
}
