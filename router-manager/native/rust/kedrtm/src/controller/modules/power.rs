use super::{Module, OperationLocks, jobs, module_files, policy_or_empty, query, work};
use crate::{
    catalog::storage,
    controller::{Settings, activation, generation, openwrt, transports, vpn},
    policy,
    transport::{compat, profiles::invalid},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Clone, Default, Deserialize, Serialize)]
struct State {
    disabled: BTreeSet<String>,
    paused: BTreeSet<String>,
    vpn: Option<VpnState>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
struct VpnState {
    running: bool,
    autostart: bool,
}

#[derive(Deserialize, Serialize)]
struct Transition {
    before: State,
    stop: BTreeSet<String>,
    start: BTreeSet<String>,
    vpn_before: Option<VpnState>,
    #[serde(default)]
    journal: bool,
    core: bool,
}

fn state_path(settings: &Settings) -> PathBuf {
    work(settings).join("power.json")
}

pub(super) fn pending_path(settings: &Settings) -> PathBuf {
    work(settings).join("power-pending.json")
}

fn load(settings: &Settings) -> io::Result<State> {
    Ok(jobs::optional(&state_path(settings))?.unwrap_or_default())
}

pub(in crate::controller) fn default_journal_off(settings: &Settings) -> io::Result<()> {
    let path = state_path(settings);
    let mut state = load(settings)?;
    if state.disabled.insert("journal".to_owned()) {
        storage::mkdirs(&work(settings))?;
        storage::write_json(&path, &state)?;
    }
    Ok(())
}

pub(in crate::controller) fn disabled(settings: &Settings, id: &str) -> io::Result<bool> {
    Ok(load(settings)?.disabled.contains(id))
}

pub(super) fn disabled_modules(settings: &Settings) -> io::Result<BTreeSet<String>> {
    Ok(load(settings)?.disabled)
}

pub(in crate::controller) fn disabled_methods(
    settings: &Settings,
    document: &Value,
) -> io::Result<BTreeSet<String>> {
    load(settings)?.blocked(settings, document)
}

impl State {
    fn blocked(&self, settings: &Settings, document: &Value) -> io::Result<BTreeSet<String>> {
        let mut blocked = BTreeSet::new();
        if self.disabled.is_empty() {
            return Ok(blocked);
        }
        let methods = document["methods"]
            .as_array()
            .map_or(&[][..], Vec::as_slice);
        for method in methods {
            let Some(module) = super::for_method(method) else {
                continue;
            };
            if self.disabled.contains(module)
                || self.disabled.contains("compat")
                    && module == "xray-rust"
                    && compat::requires_module(&settings.vault, method)?
            {
                blocked.insert(method["id"].as_str().unwrap().to_owned());
            }
        }
        // A managed transport cannot use a disabled module through its underlay.
        loop {
            let previous = blocked.len();
            for method in methods {
                if method["underlay"]
                    .as_str()
                    .is_some_and(|id| blocked.contains(id))
                {
                    blocked.insert(method["id"].as_str().unwrap().to_owned());
                }
            }
            if blocked.len() == previous {
                return Ok(blocked);
            }
        }
    }
}

fn vpn_state() -> io::Result<VpnState> {
    Ok(VpnState {
        running: vpn::running()?,
        autostart: vpn::boot_enabled(),
    })
}

fn set_vpn(target: VpnState) -> io::Result<()> {
    vpn::set_boot_enabled(target.autostart)?;
    if target.running {
        vpn::resume_after_update()
    } else {
        vpn::pause_for_update()
    }
}

fn apply(
    settings: &Settings,
    config: &Path,
    locks: &OperationLocks,
    document: &Value,
    transition: &Transition,
    vpn: Option<VpnState>,
    rollback: bool,
) -> io::Result<()> {
    let (start, stop) = if rollback {
        (&transition.stop, &transition.start)
    } else {
        (&transition.start, &transition.stop)
    };
    if !start.is_empty() {
        transports::resume_set(settings, document, |method| {
            method["id"].as_str().is_some_and(|id| start.contains(id))
        })?;
    }
    if transition.core {
        let prepared = generation::prepare(&settings, &settings.policy, None)?;
        activation::dispatch(
            settings,
            config,
            "apply",
            prepared["generation"].as_str(),
            Some(locks.core.as_raw_fd()),
        )?;
    }
    for method in document["methods"].as_array().into_iter().flatten() {
        if method["id"].as_str().is_some_and(|id| stop.contains(id)) {
            transports::retire(settings, method)?;
        }
    }
    if let Some(target) = vpn {
        set_vpn(target)?;
    }
    if transition.journal {
        let actions = if disabled(settings, "journal")? {
            ["disable", "stop"]
        } else {
            ["enable", "start"]
        };
        for action in actions {
            if action == "stop"
                && openwrt::command("/etc/init.d/kedrtm-journal", &["running"]).is_err()
            {
                continue;
            }
            openwrt::command_until(
                "/etc/init.d/kedrtm-journal",
                &[action],
                Instant::now() + Duration::from_secs(15),
            )?;
        }
    }
    Ok(())
}

fn clear_pending(settings: &Settings) -> io::Result<()> {
    let path = pending_path(settings);
    fs::remove_file(&path)?;
    storage::sync_dir(path.parent().unwrap())
}

fn recover(
    settings: &Settings,
    config: &Path,
    locks: &OperationLocks,
    document: &Value,
    transition: &Transition,
) -> io::Result<()> {
    storage::write_json(&state_path(settings), &transition.before)?;
    apply(
        settings,
        config,
        locks,
        document,
        transition,
        transition.vpn_before,
        true,
    )?;
    clear_pending(settings)
}

pub(super) fn recover_locked(
    settings: &Settings,
    config: &Path,
    locks: &OperationLocks,
) -> io::Result<()> {
    let Some(transition) = jobs::optional::<Transition>(&pending_path(settings))? else {
        return Ok(());
    };
    let _vpn = transition
        .vpn_before
        .is_some()
        .then(|| policy::acquire_lock(&settings.jobs_root.join("vpn.lock"), None))
        .transpose()?;
    recover(
        settings,
        config,
        locks,
        &policy_or_empty(settings)?,
        &transition,
    )
}

pub(super) fn change(
    settings: &Settings,
    config: &Path,
    locks: &OperationLocks,
    module: &Module,
    enabled: bool,
) -> io::Result<()> {
    if query(&[&module.package], true)?.is_empty() || !module_files(&module.id)? {
        return Err(invalid(
            "Install or repair the module before changing its state",
        ));
    }
    if enabled && module.id == "compat" {
        super::require(settings, "xray-rust")?;
    }
    let before = load(settings)?;
    if before.disabled.contains(&module.id) != enabled {
        return Ok(());
    }
    let mut next = before.clone();
    if enabled {
        next.disabled.remove(&module.id);
    } else {
        next.disabled.insert(module.id.clone());
    }
    let _vpn = (module.id == "vpn")
        .then(|| policy::acquire_lock(&settings.jobs_root.join("vpn.lock"), None))
        .transpose()?;
    let vpn_before = (module.id == "vpn").then(vpn_state).transpose()?;
    let vpn_target = vpn_before.map(|current| {
        if enabled {
            next.vpn.take().unwrap_or(current)
        } else {
            next.vpn = Some(current);
            VpnState {
                running: false,
                autostart: false,
            }
        }
    });
    let document = policy_or_empty(settings)?;
    let blocked_before = before.blocked(settings, &document)?;
    let blocked_after = next.blocked(settings, &document)?;
    let mut stop = BTreeSet::new();
    let mut start = BTreeSet::new();
    for method in document["methods"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| transports::supported(row))
    {
        let id = method["id"].as_str().unwrap();
        if blocked_after.contains(id) && !blocked_before.contains(id) {
            let status = transports::status(settings, method)?;
            if status["job_running"] == true {
                return Err(invalid("A KedrTM proxy operation is running"));
            }
            if status["running"] == true {
                stop.insert(id.to_owned());
            }
        }
        if !blocked_after.contains(id) && next.paused.remove(id) && method["enabled"] != false {
            start.insert(id.to_owned());
        }
    }
    next.paused.extend(stop.iter().cloned());
    let core = blocked_before != blocked_after
        && activation::active_generation(settings, config)?.is_some();
    let transition = Transition {
        before,
        stop,
        start,
        vpn_before,
        journal: module.id == "journal",
        core,
    };
    storage::create_json(&pending_path(settings), &transition)?;
    let result = storage::write_json(&state_path(settings), &next).and_then(|()| {
        apply(
            settings,
            config,
            locks,
            &document,
            &transition,
            vpn_target,
            false,
        )
    });
    if let Err(error) = result {
        if let Err(restore) = recover(settings, config, locks, &document, &transition) {
            return Err(io::Error::other(format!(
                "{error}. Module state recovery: {restore}"
            )));
        }
        return Err(error);
    }
    clear_pending(settings)
}
