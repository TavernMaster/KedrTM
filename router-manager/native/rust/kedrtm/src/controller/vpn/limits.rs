use super::{State, invalid};
use crate::policy;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
pub(super) struct Limits {
    expires_at: u64,
    limit_bytes: u64,
    generation: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edit {
    id: String,
    extend_days: u32,
    clear_expiry: bool,
    limit_bytes: u64,
    reset_usage: bool,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Limits {
    pub(super) fn empty(&self) -> bool {
        self.expires_at == 0 && self.limit_bytes == 0 && self.generation == 0
    }

    fn apply(&mut self, edit: &Edit, now: u64) -> io::Result<()> {
        if edit.extend_days > 3650
            || (edit.clear_expiry && edit.extend_days != 0)
            || edit.limit_bytes > 1_000_000_000_000_000
        {
            return Err(invalid("Invalid VPN subscription limits"));
        }
        if edit.clear_expiry {
            self.expires_at = 0;
        } else if edit.extend_days > 0 {
            self.expires_at = self
                .expires_at
                .max(now)
                .checked_add(u64::from(edit.extend_days) * 86400)
                .ok_or_else(|| invalid("Invalid VPN expiry"))?;
        }
        if edit.reset_usage || (self.limit_bytes != 0 && edit.limit_bytes == 0) {
            self.generation = self.generation.wrapping_add(1);
        }
        self.limit_bytes = edit.limit_bytes;
        Ok(())
    }

    fn used(&self, counter: &Value, month: u64) -> u64 {
        if self.limit_bytes != 0
            && counter["month"] == month
            && counter["generation"] == self.generation
        {
            counter["used"].as_u64().unwrap_or_default()
        } else {
            0
        }
    }
}

pub(super) fn edit(state: &mut State, value: &str) -> io::Result<()> {
    let edit: Edit =
        serde_json::from_str(value).map_err(|_| invalid("Invalid VPN subscription settings"))?;
    state
        .users
        .iter_mut()
        .find(|user| user.handle == edit.id)
        .ok_or_else(|| invalid("Unknown VPN user"))?
        .limits
        .apply(&edit, now())
}

pub(super) fn describe(root: &Path, state: &State, view: &mut Value) {
    let counters =
        policy::read_regular(Path::new("/var/run/kedrtm-vpn/usage/totals.json"), 64 << 10)
            .or_else(|_| policy::read_regular(&root.join("usage/totals.json"), 64 << 10))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .unwrap_or_default();
    let now = now();
    let date = time::OffsetDateTime::from_unix_timestamp(now as i64)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let month = date.year() as u64 * 100 + date.month() as u64;
    for (row, user) in view["users"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .zip(&state.users)
    {
        let limits = user.limits;
        let used = limits.used(&counters[&user.id], month);
        row["limits"] = json!({
            "expires_at":limits.expires_at, "limit_bytes":limits.limit_bytes, "used_bytes":used,
            "expired":limits.expires_at != 0 && now >= limits.expires_at,
            "exhausted":limits.limit_bytes != 0 && used >= limits.limit_bytes
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn renewal_and_allowance_are_independent() {
        let mut limits = Limits::default();
        let mut edit = Edit {
            id: "test".into(),
            extend_days: 30,
            clear_expiry: false,
            limit_bytes: 100_000_000_000,
            reset_usage: false,
        };
        limits.apply(&edit, 100).unwrap();
        let end = 100 + 30 * 86400;
        assert_eq!(limits.expires_at, end);
        edit.limit_bytes *= 2;
        limits.apply(&edit, 101).unwrap();
        assert_eq!(limits.expires_at, end + 30 * 86400);
        let counter = json!({"month":202612,"generation":0,"used":100_000_000_000u64});
        assert_eq!(limits.used(&counter, 202612), 100_000_000_000);
        assert_eq!(limits.used(&counter, 202701), 0);
        edit.reset_usage = true;
        let later = end + 40 * 86400;
        limits.apply(&edit, later).unwrap();
        assert_eq!(limits.expires_at, later + 30 * 86400);
        assert_eq!(limits.used(&counter, 202612), 0);
        edit.clear_expiry = true;
        assert!(limits.apply(&edit, later).is_err());
        edit.extend_days = 0;
        limits.apply(&edit, later).unwrap();
        assert_eq!(limits.expires_at, 0);
        assert_eq!(limits.limit_bytes, 200_000_000_000);
    }
}
