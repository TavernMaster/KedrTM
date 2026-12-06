use super::{Settings, generation, jobs, modules};
use crate::{catalog::storage, policy, transport::profiles::subscription::KIND};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const INTERVAL: u64 = 24 * 60 * 60;
const RETRY: u64 = 60 * 60;

fn schedule_path(settings: &Settings) -> PathBuf {
    settings.jobs_root.join("subscription-refresh.json")
}

fn schedule(settings: &Settings) -> io::Result<BTreeMap<String, u64>> {
    Ok(jobs::optional(&schedule_path(settings))?.unwrap_or_default())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn due(next_check: Option<&u64>, now: u64) -> bool {
    next_check.is_none_or(|&next| next <= now || next > now.saturating_add(INTERVAL))
}

fn ids(policy: &Value) -> impl Iterator<Item = &str> {
    policy["methods"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|method| method["kind"] == KIND)
        .filter_map(|method| method["id"].as_str())
}

pub(super) fn record(
    settings: &Settings,
    policy: &Value,
    id: &str,
    success: bool,
) -> io::Result<()> {
    let mut schedule = schedule(settings)?;
    let current = ids(policy).collect::<std::collections::BTreeSet<_>>();
    schedule.retain(|id, _| current.contains(id.as_str()));
    schedule.insert(
        id.to_owned(),
        now().saturating_add(if success { INTERVAL } else { RETRY }),
    );
    storage::write_json(&schedule_path(settings), &schedule)
}

pub(super) fn scheduled(settings: &Settings, id: &str) -> io::Result<bool> {
    Ok(due(schedule(settings)?.get(id), now()))
}

pub(crate) fn tick(file: &Path) -> io::Result<()> {
    let settings = Settings::read(file)?;
    if settings.package_fenced()
        || modules::require(&settings, "xray-rust").is_err()
        || jobs::held(&settings.job_lock)?
    {
        return Ok(());
    }
    let (raw, policy) = match policy::load_file(&settings.policy) {
        Ok(policy) => policy,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let rules = schedule(&settings)?;
    let now = now();
    if let Some(id) = ids(&policy).find(|id| due(rules.get(*id), now)) {
        jobs::refresh_subscription(&settings, file, &generation::hash(&raw), id)?;
    }
    Ok(())
}
