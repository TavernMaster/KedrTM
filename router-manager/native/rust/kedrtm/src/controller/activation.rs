use super::{
    Settings,
    generation::{self, Generation},
    jobs::milestone,
    openwrt::{Procd, capture::Capture, dns::Ownership},
    service,
};
use crate::catalog::storage;
use crate::{
    policy,
    process::{self, ProcessId},
    transport::profiles::invalid,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const START_WAIT: Duration = Duration::from_secs(38);
const STOP_WAIT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(80);

#[derive(Clone, Deserialize, Serialize)]
struct State {
    generation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    worker_generation: Option<String>,
    active: bool,
    #[serde(default)]
    capture: bool,
    dns: Option<Ownership>,
}

impl State {
    fn worker(&self) -> &str {
        self.worker_generation
            .as_deref()
            .unwrap_or(&self.generation)
    }
}

#[derive(Deserialize, Serialize)]
struct Intent {
    before: Option<State>,
    before_running: bool,
    candidate: String,
    launching: Option<Launch>,
    #[serde(default)]
    capture_reserved: bool,
    dns: Option<Ownership>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hot_worker: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct Launch {
    id: String,
    process: ProcessId,
}

struct Runtime<'a> {
    settings: &'a Settings,
    file: &'a Path,
}

pub(super) struct StatusSnapshot {
    pub status: Value,
    pub generation: Option<Generation>,
    pub worker_ready: bool,
}

pub(super) fn status_snapshot(
    settings: &Settings,
    file: &Path,
    revision: Option<&str>,
) -> io::Result<StatusSnapshot> {
    Runtime { settings, file }.status_snapshot(revision)
}

pub(super) fn dispatch(
    settings: &Settings,
    file: &Path,
    action: &str,
    generation: Option<&str>,
    inherited: Option<i32>,
) -> io::Result<Value> {
    let runtime = Runtime { settings, file };
    if action == "status" && generation.is_none() {
        return runtime.status();
    }
    storage::mkdirs(&settings.core_root)?;
    let _lock = policy::acquire_lock(&settings.core_lock, inherited)?;
    match (action, generation) {
        ("apply", Some(generation)) => {
            runtime.reconcile()?;
            runtime.finish_pending_stop()?;
            runtime.apply(generation)
        }
        ("recover", None) => {
            runtime.reconcile()?;
            runtime.finish_pending_stop()?;
            runtime.status()
        }
        ("stop", None) => {
            runtime.reconcile()?;
            if let Some(mut state) = runtime.state()? {
                state.active = false;
                storage::write_json(&runtime.state_path(), &state)?;
                runtime.finish_stop(state)?;
            }
            runtime.status()
        }
        ("boot", None) => {
            runtime.reconcile()?;
            runtime.boot()?;
            runtime.status()
        }
        ("restore-capture", None) => {
            runtime.restore_capture()?;
            Ok(json!({"ready":true}))
        }
        ("suspend", None) => {
            runtime.reconcile()?;
            if let Some(state) = runtime.state()? {
                runtime.stop_owned(state.worker())?;
            }
            runtime.status()
        }
        _ => Err(invalid("Invalid core runtime request")),
    }
}

pub(super) fn needs_service(settings: &Settings, file: &Path) -> io::Result<bool> {
    let runtime = Runtime { settings, file };
    let Some(state) = runtime.state()? else {
        return Ok(false);
    };
    if !state.active {
        return Ok(false);
    }
    if runtime.intent_path().is_file() {
        return Ok(false);
    }
    if let Some(procd) = runtime.procd()? {
        return Ok(procd.instance()?.is_none());
    }
    Ok(!runtime.owns_ready(state.worker())?)
}

pub(super) fn worker_generation(settings: &Settings, file: &Path) -> io::Result<Option<String>> {
    Ok(Runtime { settings, file }
        .state()?
        .filter(|state| state.active)
        .map(|state| state.worker().to_owned()))
}

pub(super) fn served_generation(
    settings: &Settings,
    worker: &str,
) -> io::Result<Option<Generation>> {
    let state = optional::<State>(&settings.core_root.join("runtime-state.json"))?;
    state
        .filter(|state| state.active && state.worker() == worker && state.generation != worker)
        .map(|state| Generation::read(settings, &state.generation))
        .transpose()
}

pub(super) fn active_generation(settings: &Settings, file: &Path) -> io::Result<Option<String>> {
    let runtime = Runtime { settings, file };
    Ok(runtime
        .state()?
        .filter(|state| state.active)
        .map(|state| state.generation))
}

pub(super) fn catalog_state(settings: &Settings, file: &Path) -> io::Result<Option<Value>> {
    let runtime = Runtime { settings, file };
    let Some(state) = runtime.state()? else {
        return Ok(None);
    };
    Ok(Some(
        json!({"generation":state.generation,"active":state.active,
        "capture_applied":state.capture,"switch_pending":runtime.intent_path().is_file(),"worker_generation":state.worker()}),
    ))
}

impl Runtime<'_> {
    fn procd(&self) -> io::Result<Option<Procd<'_>>> {
        self.settings
            .openwrt
            .as_ref()
            .map(|settings| Procd::new(settings, self.file))
            .transpose()
    }

    fn state_path(&self) -> PathBuf {
        self.settings.core_root.join("runtime-state.json")
    }

    fn intent_path(&self) -> PathBuf {
        self.settings.core_root.join("runtime-switch.json")
    }

    fn state(&self) -> io::Result<Option<State>> {
        let state = optional::<State>(&self.state_path())?;
        if state.as_ref().is_some_and(|item| {
            !storage::version(&item.generation) || !storage::version(item.worker())
        }) {
            return Err(invalid("Invalid core activation state"));
        }
        Ok(state)
    }

    fn status(&self) -> io::Result<Value> {
        Ok(self.status_snapshot(None)?.status)
    }

    fn status_snapshot(&self, revision: Option<&str>) -> io::Result<StatusSnapshot> {
        let state = self.state()?;
        let mut loaded = None;
        let mut worker_ready = false;
        let [running, desired, capture, dns] = if let Some(state) = &state
            && state.active
        {
            let generation = Generation::read(self.settings, &state.generation)?;
            let worker = state.worker();
            let owner = service::owner(self.settings, worker)?;
            worker_ready = owner.as_ref().is_some_and(service::Owner::ready);
            let running = if let Some(owner) = owner.as_ref().filter(|_| worker_ready) {
                self.owns_worker(owner, worker)? && self.generation_healthy(&generation)?
            } else {
                false
            };
            let result = [
                running,
                if let Some(revision) = revision {
                    generation.slots.revision == revision
                } else {
                    self.desired(&generation)?
                },
                state.capture && Capture::observe(false)?.complete(),
                state
                    .dns
                    .as_ref()
                    .map(Ownership::verified)
                    .transpose()?
                    .unwrap_or(false),
            ];
            loaded = Some(generation);
            result
        } else {
            [false, false, false, false]
        };
        let status = json!({
            "phase":if state.as_ref().is_some_and(|state|state.active) { "active" } else { "stopped" },
            "generation":state.map(|state|state.generation),
            "running":running,"api_ready":running,"capture_applied":capture,"dns_owned":dns,
            "desired_policy_matches":desired,"pending_switch":self.intent_path().is_file(),
        });
        Ok(StatusSnapshot {
            status,
            generation: loaded,
            worker_ready,
        })
    }

    fn desired(&self, generation: &Generation) -> io::Result<bool> {
        match policy::load_file(&self.settings.policy) {
            Ok((raw, _)) => Ok(generation::hash(&raw) == generation.slots.revision),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn apply(&self, id: &str) -> io::Result<Value> {
        let generation = Generation::read(self.settings, id)?;
        if !self.desired(&generation)? {
            return Err(invalid("Prepared policy is stale"));
        }
        let before = self.state()?;
        if let Some(procd) = self.procd()?
            && let Some(instance) = procd.instance()?
            && !before
                .as_ref()
                .map(|state| procd.matches(&instance, state.worker()))
                .transpose()?
                .unwrap_or(false)
        {
            return Err(invalid("procd core instance belongs to another owner"));
        }
        let before_running = before
            .as_ref()
            .map(|state| self.owns_ready(state.worker()))
            .transpose()?
            .unwrap_or(false);
        let old = before.as_ref().filter(|state| state.active);
        let capture = self.wants_capture();
        if old.is_some_and(|old| old.capture) && !capture {
            return Err(invalid(
                "Stop the owned capture before changing its operating mode",
            ));
        }
        if capture && Capture::observe(true)?.any() && !old.is_some_and(|old| old.capture) {
            return Err(invalid(
                "Existing route or capture reservation belongs to another owner",
            ));
        }
        let previous_dns = old.and_then(|old| old.dns.as_ref());
        let mut dns = None;
        if let Some(system) = &self.settings.openwrt
            && self.settings.lan_dns.is_some()
        {
            let launch: Value = storage::read(&generation.directory.join("launch.json"))?;
            let target = serde_json::from_value(launch["dns"].clone())?;
            dns = Some(Ownership::prepare(
                system.dnsmasq_section.as_deref(),
                target,
                previous_dns,
            )?);
        } else if previous_dns.is_some() {
            return Err(invalid(
                "Stop the owned DNS forwarder before changing its operating mode",
            ));
        }
        if before_running
            && before.as_ref().is_some_and(|state| state.generation == id)
            && self.ready(&generation, before.as_ref().unwrap().worker())?
            && (!capture || Capture::observe(false)?.complete())
            && dns
                .as_ref()
                .map(Ownership::verified)
                .transpose()?
                .unwrap_or(true)
        {
            return self.status();
        }
        let hot = if let Some(old) = old.filter(|_| before_running)
            && old.capture == capture
            && (!capture || Capture::observe(false)?.complete())
            && dns
                .as_ref()
                .map(Ownership::verified)
                .transpose()?
                .unwrap_or(true)
        {
            // The process retains its original control credentials across policy switches.
            let config = generation::read_api_config(self.settings, old.worker())?;
            if let Ok(health) =
                service::request(&config, "/kedrtm/health", Duration::from_millis(400))
                && health["generation"] == old.generation
                && health["policy_apply"] == true
                && generation.hot_compatible(
                    &Generation::read(self.settings, &old.generation)?,
                    health["dns_policy_apply"] == true,
                )?
            {
                Some((old.worker().to_owned(), config))
            } else {
                None
            }
        } else {
            None
        };
        let mut intent = Intent {
            before,
            before_running,
            candidate: id.to_owned(),
            launching: None,
            capture_reserved: false,
            dns,
            hot_worker: hot.as_ref().map(|(worker, _)| worker.clone()),
        };
        storage::create_json(&self.intent_path(), &intent)?;
        milestone("switch_recorded");
        let result = if let Some((_, config)) = hot {
            self.activate_hot(&generation, &intent, &config)
        } else {
            self.activate(&generation, &mut intent)
        };
        if let Err(error) = result {
            self.rollback(&mut intent)?;
            return Err(error);
        }
        self.clear_intent()?;
        self.status()
    }

    fn activate_hot(
        &self,
        generation: &Generation,
        intent: &Intent,
        config: &Value,
    ) -> io::Result<()> {
        let before = intent.before.as_ref().unwrap();
        let worker = intent.hot_worker.as_ref().unwrap();
        let reply = service::apply_policy(config, &before.generation, generation)?;
        if reply["generation"] != generation.id || !self.desired(generation)? {
            return Err(invalid("Policy changed while applying the prepared rules"));
        }
        milestone("rules_applied");
        storage::write_json(
            &self.state_path(),
            &State {
                generation: generation.id.clone(),
                worker_generation: (worker != &generation.id).then(|| worker.clone()),
                active: true,
                capture: before.capture,
                dns: before.dns.clone(),
            },
        )?;
        milestone("runtime_recorded");
        Ok(())
    }

    fn activate(&self, generation: &Generation, intent: &mut Intent) -> io::Result<()> {
        if let Some(before) = &intent.before {
            self.stop_owned(before.worker())?;
        }
        milestone("previous_stopped");
        self.start(generation, intent)?;
        milestone("candidate_ready");
        if !self.desired(generation)? {
            return Err(invalid("Policy changed while starting the core"));
        }
        if self.wants_capture() {
            let existing = Capture::observe(true)?;
            if existing.any() && !intent.before.as_ref().is_some_and(|before| before.capture) {
                return Err(invalid("Capture reservation was taken by another owner"));
            }
            intent.capture_reserved = true;
            storage::write_json(&self.intent_path(), intent)?;
            existing.install(&generation.directory.join("capture.nft"))?;
        }
        if let Some(dns) = &intent.dns {
            let previous = intent
                .before
                .as_ref()
                .filter(|old| old.active)
                .and_then(|before| before.dns.as_ref());
            dns.install(previous)?;
            self.verify_lan(generation)?;
        }
        storage::write_json(
            &self.state_path(),
            &State {
                generation: generation.id.clone(),
                worker_generation: None,
                active: true,
                capture: intent.capture_reserved,
                dns: intent.dns.clone(),
            },
        )?;
        milestone("runtime_recorded");
        Ok(())
    }

    fn wants_capture(&self) -> bool {
        self.settings.openwrt.is_some() && self.settings.transparent
    }

    fn verify_lan(&self, generation: &Generation) -> io::Result<()> {
        let config: Value = storage::read(&generation.directory.join("launch.json"))?;
        let deadline = Instant::now() + Duration::from_secs(16);
        loop {
            if service::request(&config, "/kedrtm/readiness", Duration::from_secs(9)).is_ok_and(
                |result| result["dns_checks"] == 4 && result["generation"] == generation.id,
            ) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(invalid("KedrTM LAN DNS could not be verified"));
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    fn finish_stop(&self, mut state: State) -> io::Result<()> {
        if let Some(dns) = &state.dns {
            dns.restore(None)?;
        }
        if state.capture {
            Capture::observe(false)?.remove()?;
        }
        self.stop_owned(state.worker())?;
        state.capture = false;
        state.dns = None;
        storage::write_json(&self.state_path(), &state)
    }

    fn finish_pending_stop(&self) -> io::Result<()> {
        if let Some(state) = self.state()?
            && !state.active
        {
            self.finish_stop(state)?;
        }
        Ok(())
    }

    fn boot(&self) -> io::Result<()> {
        let Some(state) = self.state()? else {
            return Ok(());
        };
        if !state.active {
            return self.finish_stop(state);
        }
        let generation = Generation::read(self.settings, &state.generation)?;
        if self.ready(&generation, state.worker())?
            && (!state.capture || Capture::observe(false)?.complete())
            && state
                .dns
                .as_ref()
                .map(Ownership::verified)
                .transpose()?
                .unwrap_or(true)
        {
            return Ok(());
        }
        let mut starting = Intent {
            before: Some(state.clone()),
            before_running: true,
            candidate: state.generation.clone(),
            launching: None,
            capture_reserved: state.capture,
            dns: state.dns.clone(),
            hot_worker: None,
        };
        storage::create_json(&self.intent_path(), &starting)?;
        self.start_from(&generation, state.worker(), &mut starting)?;
        if state.capture {
            Capture::observe(true)?.install(&generation.directory.join("capture.nft"))?;
        }
        if let Some(dns) = &state.dns {
            if !dns.verified()? {
                return Err(invalid("Owned DNS options changed before boot"));
            }
            self.verify_lan(&generation)?;
        }
        self.clear_intent()
    }

    fn restore_capture(&self) -> io::Result<()> {
        let Some(state) = self.state()?.filter(|state| state.active && state.capture) else {
            return Ok(());
        };
        if self.intent_path().is_file() {
            return Ok(());
        }
        let observed = Capture::observe(true)?;
        if observed.complete() {
            return Ok(());
        }
        let generation = Generation::read(self.settings, &state.generation)?;
        if !self.ready(&generation, state.worker())? {
            return Err(invalid(
                "KedrTM core must be ready before restoring capture",
            ));
        }
        observed.install(&generation.directory.join("capture.nft"))
    }

    fn ready(&self, generation: &Generation, worker: &str) -> io::Result<bool> {
        if !self.owns_ready(worker)? {
            return Ok(false);
        }
        self.generation_healthy(generation)
    }

    fn generation_healthy(&self, generation: &Generation) -> io::Result<bool> {
        let config = storage::read::<Value>(&generation.directory.join("launch.json"))?;
        Ok(
            service::request(&config, "/kedrtm/health", Duration::from_millis(400)).is_ok_and(
                |health| {
                    health["generation"] == generation.id
                        && health["catalogs"] == json!(generation.slots.hashes)
                },
            ),
        )
    }

    fn owns_ready(&self, id: &str) -> io::Result<bool> {
        let Some(owner) = service::owner(self.settings, id)? else {
            return Ok(false);
        };
        Ok(owner.ready() && self.owns_worker(&owner, id)?)
    }

    fn owns_worker(&self, owner: &service::Owner, id: &str) -> io::Result<bool> {
        if !self.owned_command(owner.worker, id, false)? {
            return Ok(false);
        }
        if let Some(procd) = self.procd()? {
            let Some(process) = procd.instance()? else {
                return Ok(false);
            };
            return Ok(process.running
                && process.pid == Some(owner.worker.pid)
                && procd.matches(&process, id)?);
        }
        Ok(true)
    }

    fn owned_command(&self, id: ProcessId, generation: &str, allow_gate: bool) -> io::Result<bool> {
        if !id.alive() {
            return Ok(false);
        }
        let program = std::env::current_exe()?;
        let actual = match fs::read(id.file("cmdline")) {
            Ok(actual) => actual,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let argv = actual
            .strip_suffix(&[0])
            .unwrap_or(&actual)
            .split(|byte| *byte == 0);
        let expected = [
            program.as_os_str().as_bytes(),
            b"core-service",
            self.file.as_os_str().as_bytes(),
            generation.as_bytes(),
        ];
        if argv.clone().eq(expected) {
            return Ok(true);
        }
        Ok(allow_gate
            && argv.eq([program.as_os_str().as_bytes(), b"guard-exec"]
                .into_iter()
                .chain(expected)))
    }

    fn start(&self, generation: &Generation, intent: &mut Intent) -> io::Result<()> {
        self.start_from(generation, &generation.id, intent)
    }

    fn start_from(
        &self,
        generation: &Generation,
        worker: &str,
        intent: &mut Intent,
    ) -> io::Result<()> {
        if self.ready(generation, worker)? {
            return Ok(());
        }
        if let Some(procd) = self.procd()? {
            procd.start(worker)?;
            return self.wait_start(generation, worker, None);
        }
        let work = service::working_directory(self.settings, worker)?;
        storage::mkdirs(&work)?;
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(work.join("service.log"))?;
        let program = std::env::current_exe()?;
        let mut child = Command::new(&program)
            .arg("guard-exec")
            .arg(&program)
            .arg("core-service")
            .arg(self.file)
            .arg(worker)
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()?;
        let process = ProcessId::read(child.id())?;
        intent.launching = Some(Launch {
            id: worker.to_owned(),
            process,
        });
        storage::write_json(&self.intent_path(), intent)?;
        milestone("candidate_recorded");
        process::admit(&mut child)?;
        self.wait_start(generation, worker, Some(&mut child))
    }

    fn wait_start(
        &self,
        generation: &Generation,
        worker: &str,
        mut child: Option<&mut std::process::Child>,
    ) -> io::Result<()> {
        let deadline = Instant::now() + START_WAIT;
        loop {
            if child
                .as_deref_mut()
                .map(|child| child.try_wait())
                .transpose()?
                .flatten()
                .is_some()
            {
                return Err(invalid("Prepared core did not start"));
            }
            if child.is_none()
                && service::owner(self.settings, worker)?
                    .is_some_and(|owner| owner.phase == "error")
                && self.procd()?.is_some_and(|procd| {
                    procd
                        .instance()
                        .is_ok_and(|instance| instance.is_some_and(|instance| !instance.running))
                })
            {
                return Err(invalid("Prepared procd core did not start"));
            }
            if self.ready(generation, worker)? {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Prepared core readiness timed out",
                ));
            }
            std::thread::sleep(POLL);
        }
    }

    fn stop_owned(&self, id: &str) -> io::Result<()> {
        if let Some(procd) = self.procd()? {
            return procd.stop(id);
        }
        if let Some(owner) = service::owner(self.settings, id)?
            && owner.worker.alive()
        {
            if !self.owned_command(owner.worker, id, false)? {
                return Err(invalid("Core worker identity changed"));
            }
            owner.worker.signal(libc::SIGTERM)?;
            process::wait_for_exit(&[owner.worker], STOP_WAIT)?;
        }
        Ok(())
    }

    fn rollback(&self, intent: &mut Intent) -> io::Result<()> {
        if let Some(worker) = &intent.hot_worker {
            let before = intent
                .before
                .as_ref()
                .ok_or_else(|| invalid("Missing previous rules"))?;
            if self.owns_ready(worker)? {
                let previous = Generation::read(self.settings, &before.generation)?;
                let receipt = service::apply_policy(
                    &generation::read_api_config(self.settings, worker)?,
                    &intent.candidate,
                    &previous,
                )?;
                if receipt["generation"] != before.generation {
                    return Err(invalid("Previous rules could not be restored"));
                }
            }
            storage::write_json(&self.state_path(), before)?;
            return self.clear_intent();
        }
        if let Some(launch) = &intent.launching
            && (launch.id == intent.candidate
                || intent
                    .before
                    .as_ref()
                    .is_some_and(|before| launch.id == before.worker()))
            && self.owned_command(launch.process, &launch.id, true)?
        {
            launch.process.signal(libc::SIGTERM)?;
            process::wait_for_exit(&[launch.process], STOP_WAIT)?;
        }
        if let Some(procd) = self.procd()? {
            if let Some(instance) = procd.instance()? {
                if procd.matches(&instance, &intent.candidate)? {
                    procd.stop(&intent.candidate)?;
                } else if !intent
                    .before
                    .as_ref()
                    .map(|before| procd.matches(&instance, before.worker()))
                    .transpose()?
                    .unwrap_or(false)
                {
                    return Err(invalid("procd core instance changed before rollback"));
                }
            }
        } else {
            self.stop_owned(&intent.candidate)?;
        }
        let previous = intent.before.as_ref().filter(|old| old.active);
        if let Some(dns) = &intent.dns {
            dns.restore(previous.and_then(|before| before.dns.as_ref()))?;
        }
        if intent.capture_reserved && !previous.is_some_and(|before| before.capture) {
            Capture::observe(false)?.remove()?;
        }
        if let Some(before) = intent.before.clone() {
            storage::write_json(&self.state_path(), &before)?;
            if intent.before_running {
                let generation = Generation::read(self.settings, &before.generation)?;
                self.start_from(&generation, before.worker(), intent)?;
                if before.capture {
                    Capture::observe(true)?.install(&generation.directory.join("capture.nft"))?;
                }
                if before.dns.is_some() {
                    self.verify_lan(&generation)?;
                }
            }
        } else {
            remove(&self.state_path())?;
        }
        self.clear_intent()
    }

    fn reconcile(&self) -> io::Result<()> {
        let Some(mut intent) = optional::<Intent>(&self.intent_path())? else {
            return Ok(());
        };
        let candidate = Generation::read(self.settings, &intent.candidate)?;
        if let Some(current) = self.state()?
            && current.generation == intent.candidate
            && current.active
            && self.desired(&candidate)?
            && self.ready(&candidate, current.worker())?
            && (!intent.capture_reserved || Capture::observe(false)?.complete())
            && intent
                .dns
                .as_ref()
                .map(Ownership::verified)
                .transpose()?
                .unwrap_or(true)
        {
            self.clear_intent()
        } else {
            self.rollback(&mut intent)
        }
    }

    fn clear_intent(&self) -> io::Result<()> {
        remove(&self.intent_path())
    }
}

fn optional<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match storage::read(path) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => storage::sync_dir(path.parent().unwrap()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}
