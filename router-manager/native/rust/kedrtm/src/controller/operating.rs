use super::{Settings, activation, generation, jobs, openwrt, transports};
use crate::{catalog::storage, policy, transport::profiles::invalid};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CONFIRM: Duration = Duration::from_secs(90);

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    First,
    Enable,
    Disable,
}

#[derive(Deserialize, Serialize)]
struct Operation {
    id: String,
    mode: Mode,
    revision: String,
    fingerprint: String,
    phase: String,
    generation: Option<String>,
    deadline: Option<u64>,
    resume: Vec<String>,
    error: Option<String>,
}

impl Operation {
    fn terminal(&self) -> bool {
        matches!(
            self.phase.as_str(),
            "committed" | "rolled_back" | "aborted" | "launch_failed"
        )
    }
}

struct Operating<'a> {
    settings: &'a Settings,
    config: &'a Path,
}

pub(super) fn rpc(
    settings: &Settings,
    config: &Path,
    method: &str,
    args: &Map<String, Value>,
) -> io::Result<Value> {
    let control = Operating { settings, config };
    let arg = |name: &str| args.get(name).unwrap_or(&Value::Null);
    match (method, args.len()) {
        ("activation_current", 0) => {
            if let Some(operation) = control.latest("first")? {
                control.public(&operation)
            } else {
                Ok(json!({"found":false,"eligible":control.eligible()?}))
            }
        }
        ("activation_preview", 0) => control.preview(),
        ("activation_lookup" | "activation_status", 1) => {
            let field = if method == "activation_status" {
                "operation"
            } else {
                "token"
            };
            match control.load(identifier(arg(field))?)? {
                Some(operation) if operation.mode == Mode::First => control.public(&operation),
                _ if method == "activation_lookup" => Ok(json!({"found":false})),
                _ => Err(invalid("Activation operation not found")),
            }
        }
        ("activation_submit", 3) => {
            let id = identifier(arg("token"))?;
            let revision = arg("revision")
                .as_str()
                .filter(|s| storage::hash(s))
                .ok_or_else(|| invalid("Invalid activation revision"))?;
            let fingerprint = arg("fingerprint")
                .as_str()
                .filter(|s| storage::hash(s))
                .ok_or_else(|| invalid("Invalid activation fingerprint"))?;
            if let Some(operation) = control.load(id)? {
                if operation.mode != Mode::First
                    || operation.revision != revision
                    || operation.fingerprint != fingerprint
                {
                    return Err(invalid("Activation token was reused for another operation"));
                }
                return control.public(&operation);
            }
            let lock = policy::acquire_lock(&settings.job_lock, None)?;
            if let Some(operation) = control.load(id)? {
                if operation.mode != Mode::First
                    || operation.revision != revision
                    || operation.fingerprint != fingerprint
                {
                    return Err(invalid("Activation token was reused for another operation"));
                }
                return control.public(&operation);
            }
            control.require_idle()?;
            let proof = control.preview()?;
            if proof["available"] != true
                || proof["revision"] != revision
                || proof["fingerprint"] != fingerprint
            {
                return Err(invalid("Activation state changed; preview again"));
            }
            control.launch(
                Operation {
                    id: id.to_owned(),
                    mode: Mode::First,
                    revision: revision.to_owned(),
                    fingerprint: fingerprint.to_owned(),
                    phase: "queued".to_owned(),
                    generation: None,
                    deadline: None,
                    resume: Vec::new(),
                    error: None,
                },
                &lock,
            )
        }
        ("activation_decide", 2) => control.decide(
            identifier(arg("operation"))?,
            arg("decision")
                .as_str()
                .filter(|value| matches!(*value, "confirm" | "cancel"))
                .ok_or_else(|| invalid("Invalid activation decision"))?,
        ),
        ("power_status", 0) => control.power_status(),
        ("power_set", 1) => control.power_set(
            arg("enabled")
                .as_bool()
                .ok_or_else(|| invalid("Invalid power request"))?,
        ),
        _ => Err(invalid("Invalid KedrTM activation or power request")),
    }
}

fn identifier(value: &Value) -> io::Result<&str> {
    value
        .as_str()
        .filter(|value| storage::version(value))
        .ok_or_else(|| invalid("Invalid activation operation identifier"))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Operating<'_> {
    fn root(&self) -> PathBuf {
        self.settings.jobs_root.join("operating")
    }

    fn record(&self, id: &str) -> PathBuf {
        self.root().join(id).join("state.json")
    }

    fn decision(&self, id: &str) -> PathBuf {
        self.root().join(id).join("decision.json")
    }

    fn load(&self, id: &str) -> io::Result<Option<Operation>> {
        let operation = jobs::optional::<Operation>(&self.record(id))?;
        if operation.as_ref().is_some_and(|row| {
            row.id != id
                || row
                    .generation
                    .as_deref()
                    .is_some_and(|generation| !storage::version(generation))
                || row.resume.iter().any(|id| !policy::valid_id(id))
        }) {
            return Err(invalid("Invalid KedrTM activation checkpoint"));
        }
        Ok(operation)
    }

    fn latest(&self, kind: &str) -> io::Result<Option<Operation>> {
        let Some(row) = jobs::optional::<Value>(&self.root().join(format!("{kind}.json")))? else {
            return Ok(None);
        };
        self.load(identifier(&row["id"])?)
    }

    fn write(&self, row: &Operation) -> io::Result<()> {
        storage::write_json(&self.record(&row.id), row)
    }

    fn core(&self, operation: &str, generation: Option<&str>) -> io::Result<Value> {
        activation::dispatch(self.settings, self.config, operation, generation, None)
    }

    fn available(&self) -> io::Result<bool> {
        let established = self
            .latest("first")?
            .is_some_and(|operation| operation.phase == "committed");
        let resumed = self.latest("power")?.is_some();
        Ok(established
            || resumed
            || (activation::active_generation(self.settings, self.config)?.is_some()
                && self
                    .latest("first")?
                    .is_none_or(|operation| operation.terminal())))
    }

    fn eligible(&self) -> io::Result<bool> {
        Ok(!self.available()?
            && self
                .latest("first")?
                .is_none_or(|operation| operation.terminal()))
    }

    fn public(&self, row: &Operation) -> io::Result<Value> {
        Ok(json!({
            "found":true,"operation":row.id,"phase":row.phase,"eligible":self.eligible()?,
            "running":!row.terminal() && jobs::held(&self.settings.job_lock)?,
            "confirmation_remaining":row.deadline.unwrap_or_default().saturating_sub(now()),
        }))
    }

    fn preview(&self) -> io::Result<Value> {
        if !self.eligible()? {
            return Ok(unavailable("first_start_existing_owner_requires_recovery"));
        }
        let (revision, observation) = match self.observe() {
            Ok(value) => value,
            Err(error) => return Ok(unavailable(&error.to_string())),
        };
        Ok(json!({"available":true,"revision":revision,
            "fingerprint":generation::hash(&serde_json::to_vec(&observation)?),
            "confirmation_seconds":CONFIRM.as_secs(),
        }))
    }

    fn observe(&self) -> io::Result<(String, Value)> {
        let (raw, document) = policy::load_file(&self.settings.policy)?;
        if !document["assignments"].as_array().unwrap().is_empty() {
            return Err(invalid("first_start_assign_catalogs_after_activation"));
        }
        if document["methods"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["enabled"] != false)
        {
            return Err(invalid("first_start_disable_methods_before_activation"));
        }
        for method in managed(&document) {
            let status = transports::status(self.settings, method)?;
            if status["running"] == true || status["job_running"] == true {
                return Err(invalid("first_start_transport_or_legacy_owner_active"));
            }
        }
        let revision = generation::hash(&raw);
        let mut observation = json!({"revision":revision,"boot":std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?});
        if self.settings.transparent {
            let capture = openwrt::capture::Capture::observe(true)
                .map_err(|_| invalid("first_start_foreign_capture_requires_migration"))?;
            if capture.any() {
                return Err(invalid("first_start_foreign_capture_requires_migration"));
            }
            let routes: Vec<Value> = serde_json::from_slice(&openwrt::command(
                "ip",
                &["-4", "-j", "route", "show", "default"],
            )?)?;
            if !routes.iter().any(|route| {
                route["dst"] == "default" && route["dev"] == document["network"]["wan"]
            }) {
                return Err(invalid("first_start_default_route_missing"));
            }
            observation["default_routes"] = json!(routes);
        }
        if let Some(system) = &self.settings.openwrt {
            let address = generation::dns_listener(&document["network"]);
            observation["dns"] = serde_json::to_value(openwrt::dns::initial_ownership(
                system.dnsmasq_section.as_deref(),
                address,
            )?)?;
        }
        Ok((revision, observation))
    }

    fn require_idle(&self) -> io::Result<()> {
        for kind in ["first", "power"] {
            if self
                .latest(kind)?
                .is_some_and(|operation| !operation.terminal())
            {
                return Err(invalid(
                    "Previous activation or power operation requires recovery",
                ));
            }
        }
        jobs::require_terminal(self.settings, self.config)
    }

    fn launch(&self, mut operation: Operation, lock: &std::fs::File) -> io::Result<Value> {
        let id = operation.id.clone();
        let state = self.record(&id);
        storage::mkdirs(state.parent().unwrap())?;
        storage::create_json(&state, &operation)?;
        let label = if operation.mode == Mode::First {
            "first"
        } else {
            "power"
        };
        storage::write_json(
            &self.root().join(format!("{label}.json")),
            &json!({"id":id}),
        )?;
        if let Err(error) =
            jobs::launch_worker(&state.with_file_name("worker.log"), lock, |command| {
                command.arg("operating-worker").arg(self.config).arg(&id);
            })
        {
            operation.phase = "launch_failed".to_owned();
            self.write(&operation)?;
            return Err(error);
        }
        if operation.mode == Mode::First {
            self.public(&operation)
        } else {
            self.power_status()
        }
    }

    fn decide(&self, id: &str, action: &str) -> io::Result<Value> {
        let row = self
            .load(id)?
            .filter(|row| row.mode == Mode::First)
            .ok_or_else(|| invalid("Activation operation not found"))?;
        if row.phase == "awaiting_confirmation"
            && row.deadline.is_some_and(|end| now() < end)
            && jobs::held(&self.settings.job_lock)?
        {
            let decision = self.decision(id);
            match storage::create_json(&decision, &json!({"decision":action,"at":now()})) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let existing: Value = storage::read(&decision)?;
                    if existing["decision"] != action {
                        return Err(invalid("The activation already has a decision"));
                    }
                }
                Err(error) => return Err(error),
            }
        }
        self.public(&row)
    }

    fn power_status(&self) -> io::Result<Value> {
        let row = self.latest("power")?;
        let runtime = self.core("status", None)?;
        let running = runtime["running"] == true;
        let available = self.available()?;
        let phase = match row.as_ref().filter(|row| !row.terminal()) {
            Some(row) if row.phase == "rollback_failed" => "error",
            Some(row) if row.mode == Mode::Enable => "enabling",
            Some(_) => "disabling",
            None if running => "enabled",
            None if available && runtime["phase"] == "active" => "degraded",
            None => "disabled",
        };
        Ok(
            json!({"available":available,"enabled":running,"phase":phase,
            "error":row.as_ref().and_then(|row| row.error.as_ref())}),
        )
    }

    fn power_set(&self, enabled: bool) -> io::Result<Value> {
        if !self.available()? {
            return Err(invalid("First KedrTM activation must be confirmed"));
        }
        let Ok(lock) = policy::acquire_lock(&self.settings.job_lock, None) else {
            return Ok(json!({"error":"operation_busy"}));
        };
        if let Some(mut previous) = self.latest("power")?.filter(|row| !row.terminal()) {
            if enabled {
                return Ok(json!({"error":"operation_busy"}));
            }
            let _policy = policy::acquire_lock(&self.settings.policy_lock, None)?;
            self.recover(&mut previous)?;
        }
        self.require_idle()?;
        let status = self.core("status", None)?;
        if enabled == (status["phase"] == "active") && enabled == (status["running"] == true) {
            return self.power_status();
        }
        let (raw, document) = policy::load_file(&self.settings.policy)?;
        let mut resume = self
            .latest("power")?
            .map(|row| row.resume)
            .unwrap_or_default();
        if !enabled {
            resume.clear();
            for method in managed(&document) {
                if transports::status(self.settings, method)?["running"] == true {
                    resume.push(method["id"].as_str().unwrap().to_owned());
                }
            }
        }
        self.launch(
            Operation {
                id: storage::uuid()?,
                mode: if enabled { Mode::Enable } else { Mode::Disable },
                revision: generation::hash(&raw),
                fingerprint: String::new(),
                phase: "queued".to_owned(),
                generation: None,
                deadline: None,
                resume,
                error: None,
            },
            &lock,
        )
    }

    fn execute(&self, row: &mut Operation) -> io::Result<()> {
        let _policy = policy::acquire_lock(&self.settings.policy_lock, None)?;
        let (raw, document) = policy::load_file(&self.settings.policy)?;
        if generation::hash(&raw) != row.revision {
            return self.finish(row, "aborted", Some("policy_changed"));
        }
        match row.mode {
            Mode::First => {
                let (revision, observation) = self.observe()?;
                if activation::active_generation(self.settings, self.config)?.is_some()
                    || revision != row.revision
                    || generation::hash(&serde_json::to_vec(&observation)?) != row.fingerprint
                {
                    return self.finish(row, "aborted", Some("source_changed"));
                }
                self.activate(row)?;
                let timeout = confirmation_time();
                let deadline = Instant::now() + timeout;
                row.deadline = Some(now() + timeout.as_secs());
                row.phase = "awaiting_confirmation".to_owned();
                self.write(row)?;
                jobs::milestone("activation_awaiting_confirmation");
                while Instant::now() < deadline {
                    if let Some(decision) = jobs::optional::<Value>(&self.decision(&row.id))? {
                        if decision["at"]
                            .as_u64()
                            .is_some_and(|at| at < row.deadline.unwrap())
                            && decision["decision"] == "confirm"
                            && self.core("status", None)?["running"] == true
                        {
                            return self.finish(row, "committed", None);
                        }
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                self.recover(row)
            }
            Mode::Enable => {
                row.phase = "starting_methods".to_owned();
                self.write(row)?;
                transports::resume_set(self.settings, &document, |method| {
                    row.resume.iter().any(|id| method["id"] == id.as_str())
                })?;
                self.activate(row)?;
                self.finish(row, "committed", None)
            }
            Mode::Disable => {
                row.generation = activation::active_generation(self.settings, self.config)?;
                self.direct(row, &document)?;
                self.finish(row, "committed", None)
            }
        }
    }

    fn activate(&self, row: &mut Operation) -> io::Result<()> {
        let ready = generation::prepare(self.settings, &self.settings.policy, None)?;
        let id = identifier(&ready["generation"])?;
        row.generation = Some(id.to_owned());
        row.phase = "applying".to_owned();
        self.write(row)?;
        let runtime = self.core("apply", Some(id))?;
        if runtime["running"] != true
            || runtime["desired_policy_matches"] != true
            || runtime["generation"] != id
            || runtime["pending_switch"] != false
        {
            return Err(invalid("Activated KedrTM core did not pass readiness"));
        }
        Ok(())
    }

    fn finish(&self, row: &mut Operation, phase: &str, reason: Option<&str>) -> io::Result<()> {
        row.phase = phase.to_owned();
        row.deadline = None;
        row.error = reason.map(str::to_owned);
        self.write(row)
    }

    fn direct(&self, row: &mut Operation, document: &Value) -> io::Result<()> {
        if let Some(id) = activation::active_generation(self.settings, self.config)?
            && row.generation.as_deref() != Some(&id)
        {
            return Err(invalid("KedrTM ownership changed during network recovery"));
        }
        row.phase = "rolling_back".to_owned();
        self.write(row)?;
        if row.generation.is_some() {
            let stopped = self.core("stop", None)?;
            if stopped["phase"] != "stopped"
                || stopped["running"] == true
                || stopped["capture_applied"] == true
                || stopped["dns_owned"] == true
            {
                return Err(invalid("Direct network restoration could not be verified"));
            }
        }
        if row.mode != Mode::First {
            for method in managed(document) {
                transports::retire(self.settings, method)?;
            }
        }
        Ok(())
    }

    fn recover(&self, row: &mut Operation) -> io::Result<()> {
        if row.phase == "queued" {
            return self.finish(row, "aborted", Some("interrupted"));
        }
        let (_, document) = policy::load_file(&self.settings.policy)?;
        match self.direct(row, &document) {
            Ok(()) => {
                let reason = match row.mode {
                    Mode::First => None,
                    Mode::Enable => Some("enable_failed"),
                    Mode::Disable => Some("interrupted"),
                };
                self.finish(row, "rolled_back", reason)
            }
            Err(error) => {
                self.finish(row, "rollback_failed", Some("recovery_unverified"))?;
                Err(error)
            }
        }
    }
}

fn confirmation_time() -> Duration {
    #[cfg(debug_assertions)]
    if let Ok(value) = std::env::var("KEDRTM_TEST_CONFIRM_SECONDS")
        && let Ok(seconds) = value.parse::<u64>()
        && (2..CONFIRM.as_secs()).contains(&seconds)
    {
        return Duration::from_secs(seconds);
    }
    CONFIRM
}

pub(super) fn worker(settings: &Settings, config: &Path, id: &str, fd: i32) -> io::Result<()> {
    if !storage::version(id) {
        return Err(invalid("Invalid activation worker"));
    }
    let _lock = policy::acquire_lock(&settings.job_lock, Some(fd))?;
    // SAFETY: acquire_lock validated the inherited descriptor and duplicated it.
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
    let control = Operating { settings, config };
    let mut row = control
        .load(id)?
        .filter(|row| row.phase == "queued")
        .ok_or_else(|| invalid("Activation worker has no pending operation"))?;
    if let Err(error) = control.execute(&mut row) {
        let _policy = policy::acquire_lock(&settings.policy_lock, None)?;
        control.recover(&mut row)?;
        return Err(error);
    }
    Ok(())
}

pub(super) fn require_terminal(settings: &Settings, config: &Path) -> io::Result<()> {
    let control = Operating { settings, config };
    for kind in ["first", "power"] {
        if control
            .latest(kind)?
            .is_some_and(|operation| !operation.terminal())
        {
            return Err(invalid(
                "Previous activation or power operation requires recovery",
            ));
        }
    }
    Ok(())
}

pub(super) fn require_confirmed_policy(settings: &Settings, config: &Path) -> io::Result<()> {
    let control = Operating { settings, config };
    if control.latest("first")?.is_some_and(|row| !row.terminal()) {
        return Err(invalid(
            "First activation still owns the provisional policy",
        ));
    }
    Ok(())
}

pub(super) fn recover_interrupted(settings: &Settings, config: &Path) -> io::Result<()> {
    if jobs::held(&settings.job_lock)? {
        return Ok(());
    }
    let control = Operating { settings, config };
    for kind in ["first", "power"] {
        if let Some(mut row) = control.latest(kind)?.filter(|row| !row.terminal()) {
            let _job = policy::acquire_lock(&settings.job_lock, None)?;
            let _policy = policy::acquire_lock(&settings.policy_lock, None)?;
            // Read again under the lock to avoid treating a just completed operation as interrupted.
            row = control
                .load(&row.id)?
                .ok_or_else(|| invalid("Operation checkpoint disappeared"))?;
            if !row.terminal() {
                control.recover(&mut row)?;
            }
        }
    }
    Ok(())
}

fn unavailable(reason: &str) -> Value {
    json!({"available":false,"reason":reason})
}

fn managed(document: &Value) -> impl Iterator<Item = &Value> {
    document["methods"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|method| transports::supported(method))
}
