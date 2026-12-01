use super::{Settings, activation, service};
use crate::{catalog::storage, policy, transport::profiles::invalid};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const DEFAULT: u32 = 8192;
const MIN: u32 = DEFAULT;
const MAX: u32 = 65536;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    nofile: u32,
}

fn path(settings: &Settings) -> PathBuf {
    settings.policy.with_file_name("core-settings.json")
}

pub(super) fn lock(settings: &Settings) -> io::Result<File> {
    let directory = settings
        .policy
        .parent()
        .ok_or_else(|| invalid("Missing policy directory"))?;
    storage::mkdirs(directory)?;
    let path = directory.join("core-settings.lock");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match policy::acquire_lock(&path, None) {
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(40));
            }
            result => return result,
        }
    }
}

fn valid(value: u32) -> io::Result<u32> {
    if (MIN..=MAX).contains(&value) {
        Ok(value)
    } else {
        Err(invalid("Core file limit must be between 8192 and 65536"))
    }
}

pub(super) fn load(settings: &Settings) -> io::Result<u32> {
    match storage::read::<Limits>(&path(settings)) {
        Ok(limits) => valid(limits.nofile),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(DEFAULT),
        Err(error) => Err(error),
    }
}

fn limit(pid: u32, next: Option<&libc::rlimit>) -> io::Result<libc::rlimit> {
    let mut previous = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: prlimit writes to previous and reads next only when supplied.
    if unsafe {
        libc::prlimit(
            pid as libc::pid_t,
            libc::RLIMIT_NOFILE,
            next.map_or(std::ptr::null(), std::ptr::from_ref),
            &mut previous,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(previous)
}

pub(super) fn apply(pid: u32, value: u32) -> io::Result<libc::rlimit> {
    let soft = libc::rlim_t::from(value);
    let old = limit(pid, None)?;
    let target = libc::rlimit {
        rlim_cur: soft,
        rlim_max: old.rlim_max.max(soft),
    };
    if old.rlim_cur != soft || old.rlim_max != target.rlim_max {
        limit(pid, Some(&target))?;
    }
    Ok(old)
}

fn running_core(
    settings: &Settings,
    config: &Path,
) -> io::Result<Option<crate::process::ProcessId>> {
    let Some(generation) = activation::worker_generation(settings, config)? else {
        return Ok(None);
    };
    Ok(service::owner(settings, &generation)?
        .and_then(|owner| owner.core)
        .filter(|id| id.alive()))
}

pub(super) fn read(settings: &Settings, config: &Path) -> io::Result<Value> {
    let active = running_core(settings, config)?
        .and_then(|id| limit(id.pid, None).ok())
        .map(|value| value.rlim_cur);
    Ok(json!({"nofile":load(settings)?,"active_nofile":active,"min":MIN,"max":MAX}))
}

pub(super) fn save(settings: &Settings, config: &Path, value: &Value) -> io::Result<Value> {
    let value = valid(
        value
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| invalid("Invalid core file limit"))?,
    )?;
    let _core = policy::acquire_lock(&settings.core_lock, None)?;
    let _settings = lock(settings)?;
    let running = running_core(settings, config)?;
    let previous = if let Some(id) = running.filter(|id| id.alive()) {
        match apply(id.pid, value) {
            Ok(previous) => Some((id, previous)),
            Err(_) if !id.alive() => None,
            Err(error) => return Err(error),
        }
    } else {
        None
    };
    if let Err(error) = storage::write_json(&path(settings), &Limits { nofile: value }) {
        if let Some((id, previous)) = previous.filter(|(id, _)| id.alive())
            && let Err(rollback) = limit(id.pid, Some(&previous))
        {
            return Err(io::Error::other(format!(
                "{error}; restoring the active limit failed: {rollback}"
            )));
        }
        return Err(error);
    }
    read(settings, config)
}
