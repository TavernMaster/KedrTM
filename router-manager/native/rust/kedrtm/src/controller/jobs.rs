use super::{Settings, activation, generation, luci, subscriptions, transports};
use crate::catalog::{digest, storage};
use crate::{policy, transport::profiles::invalid};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::{fs::OpenOptionsExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

mod queue;
pub(super) use queue::resume;

const MAX_JOB: u64 = 6 << 20;
const MAX_EDITS: usize = 4096;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    action: String,
    revision: String,
    arguments: Value,
    apply: bool,
}

#[derive(Deserialize, Serialize)]
struct Checkpoint {
    before_revision: String,
    candidate_revision: String,
    previous: Option<String>,
    generation: Option<String>,
    #[serde(default, alias = "removed")]
    retired_method: Option<Value>,
    #[serde(default)]
    stop_method: bool,
}

struct Job<'a> {
    settings: &'a Settings,
    control: &'a Path,
    id: &'a str,
}

impl Request {
    fn edits(&self) -> io::Result<Vec<Value>> {
        let invalid = || invalid("Invalid KedrTM job");
        if !storage::hash(&self.revision) {
            return Err(invalid());
        }
        let args = self.arguments.as_object().ok_or_else(invalid)?;
        let output = match self.action.as_str() {
            "apply" if args.is_empty() => Vec::new(),
            "rule_refresh_all" if args.is_empty() => Vec::new(),
            "geoip" => {
                luci::geoip::verify(&self.arguments)?;
                Vec::new()
            }
            "assign"
                if args.keys().all(|key| {
                    matches!(key.as_str(), "operations" | "expected" | "rule_order")
                }) =>
            {
                args.get("operations")
                    .and_then(Value::as_array)
                    .filter(|rows| {
                        (!rows.is_empty() || args.get("rule_order").is_some_and(Value::is_array))
                            && rows.len() <= MAX_EDITS
                    })
                    .filter(|rows| rows.iter().all(policy::is_routing_edit))
                    .ok_or_else(invalid)?
                    .clone()
            }
            "dns"
                if args
                    .keys()
                    .all(|key| matches!(key.as_str(), "settings" | "block_quic"))
                    && args.contains_key("settings") =>
            {
                let mut args = args.clone();
                args.insert("operation".to_owned(), json!("dns"));
                vec![Value::Object(args)]
            }
            "rule_unassign" if args.len() == 1 => args
                .get("ids")
                .and_then(Value::as_array)
                .filter(|ids| !ids.is_empty() && ids.len() <= MAX_EDITS)
                .ok_or_else(invalid)?
                .iter()
                .map(|id| json!({"operation":"unassign_rule","catalog":id}))
                .collect(),
            "rule_fetch" | "rule_create" | "rule_edit" | "rule_edit_path" | "rule_scope"
            | "rule_refresh" | "rule_merge" | "rule_pin" => {
                super::luci::rules::verify_job(&self.action, &self.arguments)?;
                Vec::new()
            }
            "method_remove" | "method_stop"
                if args.len() == 1
                    && args
                        .get("id")
                        .and_then(Value::as_str)
                        .is_some_and(policy::valid_id) =>
            {
                if self.action == "method_stop" {
                    vec![json!({"operation":"enable_method","id":args["id"],"enabled":false})]
                } else {
                    Vec::new()
                }
            }
            "subscription_refresh"
                if !self.apply
                    && args
                        .keys()
                        .all(|key| matches!(key.as_str(), "id" | "automatic"))
                    && args
                        .get("id")
                        .and_then(Value::as_str)
                        .is_some_and(policy::valid_id)
                    && args.get("automatic").is_none_or(Value::is_boolean) =>
            {
                Vec::new()
            }
            _ => return Err(invalid()),
        };
        if self.action == "assign"
            && let Some(expected) = args.get("expected")
        {
            let touched = output
                .iter()
                .map(|row| row["catalog"].as_str().filter(|id| policy::valid_id(id)))
                .collect::<Option<HashSet<_>>>()
                .ok_or_else(invalid)?;
            let expected = expected.as_object().ok_or_else(invalid)?;
            if expected.len() != touched.len()
                || !expected.iter().all(|(id, scope)| {
                    touched.contains(id.as_str()) && scope.as_str().is_some_and(storage::hash)
                })
            {
                return Err(invalid());
            }
        }
        Ok(output)
    }

    fn accepts_revision(&self, revision: &str, policy_at_commit: &Value) -> bool {
        if self.revision == revision {
            return true;
        }
        if self.arguments.get("rule_order").is_some() {
            return false;
        }
        // These actions revalidate their inputs against the policy in the worker.
        match self.action.as_str() {
            "rule_create" | "rule_fetch" => return true,
            "rule_edit" | "rule_edit_path" | "rule_refresh" => {
                return self.arguments["revision"]
                    .as_str()
                    .is_some_and(storage::hash);
            }
            "rule_scope" | "rule_merge" => {
                return self.arguments["expected"]
                    .as_str()
                    .is_some_and(storage::hash);
            }
            _ => (),
        }
        let Some(expected) = self.arguments["expected"]
            .as_object()
            .filter(|_| self.action == "assign")
        else {
            return false;
        };
        let current = policy::routing_revisions(policy_at_commit);
        expected
            .iter()
            .all(|(id, scope)| current.get(id.as_str()).map(String::as_str) == scope.as_str())
    }

    fn fingerprint(&self) -> io::Result<String> {
        let value = serde_json::to_value(self)?;
        Ok(digest::measure(
            &value,
            None,
            digest::Style {
                ascii: true,
                spaces: false,
            },
            MAX_JOB as usize,
        )?
        .0)
    }
}

pub(super) fn rpc(
    settings: &Settings,
    file: &Path,
    operation: &str,
    input: impl Read,
    mut output: impl Write,
) -> io::Result<()> {
    let result = (|| {
        let mut args: Value = serde_json::from_slice(&policy::read_bounded(input, MAX_JOB)?)?;
        let row = args
            .as_object_mut()
            .ok_or_else(|| invalid("Invalid KedrTM job request"))?;
        row.remove("ubus_rpc_session");
        match operation {
            "job_status" if row.len() == 1 || row.len() == 2 && row.contains_key("phase") => {
                let previous = row
                    .get("phase")
                    .map(|value| {
                        value
                            .as_str()
                            .ok_or_else(|| invalid("Invalid KedrTM job phase"))
                    })
                    .transpose()?;
                job(settings, file, row.get("job"))?.observe(previous)
            }
            "job_lookup" if row.len() == 1 => {
                let token = checked_id(row.get("token"))?;
                let Some(entry) = queue::lookup(settings, token)? else {
                    return Ok(json!({"found":false}));
                };
                let mut found = job(settings, file, entry.get("job"))?.public()?;
                found["found"] = json!(true);
                Ok(found)
            }
            "job_recover" if row.len() == 1 => {
                job(settings, file, row.get("job"))?.submit_recovery()
            }
            "rule_fetch" if row.len() == 3 => {
                let token = checked_id(row.get("token"))?;
                let revision = row["revision"].as_str().unwrap_or_default().to_owned();
                let request = Request {
                    action: "rule_fetch".to_owned(),
                    revision,
                    arguments: json!({"id":row["id"]}),
                    apply: false,
                };
                submit(settings, file, token, request)
            }
            "job_submit" => {
                let token = row
                    .remove("token")
                    .filter(|token| token.is_string())
                    .ok_or_else(|| invalid("Invalid job token"))?;
                if let Some(raw) = row.get("arguments").and_then(Value::as_str) {
                    let args = serde_json::from_str(raw)?;
                    row.insert("arguments".to_owned(), args);
                }
                let request: Request = serde_json::from_value(args)?;
                submit(settings, file, checked_id(Some(&token))?, request)
            }
            _ => Err(invalid("Invalid KedrTM job request")),
        }
    })();
    let reply = result.unwrap_or_else(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            json!({"error":"operation_busy"})
        } else {
            json!({"error":error.to_string()})
        }
    });
    serde_json::to_writer(&mut output, &reply)?;
    writeln!(output)
}

fn checked_id(value: Option<&Value>) -> io::Result<&str> {
    value
        .and_then(Value::as_str)
        .filter(|id| storage::version(id))
        .ok_or_else(|| invalid("Invalid KedrTM job identifier"))
}

fn job<'a>(settings: &'a Settings, file: &'a Path, id: Option<&'a Value>) -> io::Result<Job<'a>> {
    Ok(Job {
        settings,
        control: file,
        id: checked_id(id)?,
    })
}

fn token_path(settings: &Settings, token: &str) -> PathBuf {
    settings
        .jobs_root
        .join("tokens")
        .join(format!("{token}.json"))
}

fn submit(settings: &Settings, file: &Path, token: &str, request: Request) -> io::Result<Value> {
    request.edits()?;
    queue::submit(settings, file, token, request)
}

pub(super) fn refresh_subscription(
    settings: &Settings,
    file: &Path,
    revision: &str,
    id: &str,
) -> io::Result<Value> {
    submit(
        settings,
        file,
        &storage::uuid()?,
        Request {
            action: "subscription_refresh".to_owned(),
            revision: revision.to_owned(),
            arguments: json!({"id":id,"automatic":true}),
            apply: false,
        },
    )
}

pub(super) fn terminal(phase: &str) -> bool {
    matches!(
        phase,
        "applied" | "saved" | "ready" | "unchanged" | "rolled_back" | "rejected" | "launch_failed"
    )
}

pub(super) fn require_terminal(settings: &Settings, file: &Path) -> io::Result<()> {
    if let Some(active) = optional::<Value>(&settings.jobs_root.join("active.json"))? {
        let work = job(settings, file, active.get("job"))?;
        let status: Value = storage::read(&work.path("status.json"))?;
        if !terminal(status["phase"].as_str().unwrap_or_default()) {
            return Err(invalid("Previous job requires recovery"));
        }
    }
    Ok(())
}

impl Job<'_> {
    fn path(&self, name: &str) -> PathBuf {
        self.settings.jobs_root.join(self.id).join(name)
    }

    fn require_active(&self) -> io::Result<()> {
        let active: Value = storage::read(&self.settings.jobs_root.join("active.json"))?;
        if active["job"] != self.id {
            return Err(invalid("Job was superseded"));
        }
        Ok(())
    }

    fn phase(&self, name: &str, mut body: Value) -> io::Result<()> {
        body["phase"] = json!(name);
        storage::write_json(&self.path("status.json"), &body)?;
        Ok(())
    }

    fn observe(&self, previous: Option<&str>) -> io::Result<Value> {
        // Register before reading the status so an atomic replacement cannot be missed.
        let watch = previous.and_then(|_| self.watch_status().ok());
        let mut status = self.public()?;
        let mut wait_for_phase = previous.is_none() || watch.is_some();
        if let (Some(previous), Some(watch)) = (previous, watch)
            && status["phase"] == previous
            && status["running"] == true
            && !terminal(previous)
        {
            let mut event = libc::pollfd {
                fd: watch.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: event points to one initialized pollfd. The descriptor stays open.
            wait_for_phase = unsafe { libc::poll(&raw mut event, 1, 750) } >= 0;
            status = self.public()?;
        }
        status["wait_for_phase"] = json!(wait_for_phase);
        Ok(status)
    }

    fn watch_status(&self) -> io::Result<OwnedFd> {
        let path = self.path("status.json");
        let name = CString::new(path.as_os_str().as_encoded_bytes())?;
        // SAFETY: inotify_init1 takes flags and returns an owned descriptor on success.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: The successful inotify descriptor belongs to this call.
        let watch = unsafe { OwnedFd::from_raw_fd(fd) };
        // An atomic replacement removes the watched inode's link at this path.
        // SAFETY: name is a valid, NUL-terminated path and watch is open.
        let result = unsafe {
            libc::inotify_add_watch(
                watch.as_raw_fd(),
                name.as_ptr(),
                libc::IN_ATTRIB | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF | libc::IN_DONT_FOLLOW,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(watch)
    }

    fn public(&self) -> io::Result<Value> {
        let path = self.path("status.json");
        let mut status: Value = storage::read(&path)?;
        milestone("job_status_read");
        let active = optional::<Value>(&self.settings.jobs_root.join("active.json"))?;
        let running =
            active.is_some_and(|row| row["job"] == self.id) && held(&self.settings.job_lock)?;
        let in_progress = |phase: &str| {
            matches!(
                phase,
                "queued" | "preparing" | "committing" | "applying" | "rolling_back" | "recovering"
            )
        };
        if !running && status["phase"].as_str().is_some_and(in_progress) {
            // The worker may have saved a terminal receipt before releasing its lock.
            status = storage::read(&path)?;
        }
        let mut phase = status["phase"]
            .as_str()
            .ok_or_else(|| invalid("Invalid job status"))?;
        if !running && in_progress(phase) {
            phase = if phase == "queued" && queue::includes_head(self.settings, self.id)? {
                "waiting"
            } else {
                "interrupted"
            };
        }
        let action = if terminal(phase) {
            optional::<Request>(&self.path("request.json"))?.map(|request| request.action)
        } else {
            None
        };
        Ok(json!({
            "job":self.id,"phase":phase,"running":running || phase == "waiting",
            "action":action,
            "saved":status["saved"].as_bool().unwrap_or(false),
            "applied":status["applied"].as_bool().unwrap_or(false),
            "structural_verified":status["structural_verified"].as_bool().unwrap_or(false),
            "revision":status["revision"].as_str().unwrap_or_default(),
            "reason":status["reason"].as_str().unwrap_or_default(),
            "method_removed":status["method_removed"]==true,
            "method_stopped":status["method_stopped"]==true,
            "catalog_refresh":if action.as_deref() == Some("rule_refresh_all") {
                optional::<Value>(&self.path("catalog-refresh.json"))?
            } else {None},
            "overlaps":status["overlaps"].as_array().cloned().unwrap_or_default(),
        }))
    }

    fn submit_recovery(&self) -> io::Result<Value> {
        let lock = policy::acquire_lock(&self.settings.job_lock, None)?;
        self.require_active()?;
        let old: Value = storage::read(&self.path("status.json"))?;
        let phase = old["phase"].as_str().unwrap_or_default();
        if matches!(phase, "waiting" | "queued") && queue::includes_head(self.settings, self.id)? {
            queue::resume(self.settings, self.control)?;
            return Ok(json!({"job":self.id,"phase":"waiting"}));
        }
        if terminal(phase) {
            return Ok(json!({"job":self.id,"phase":phase}));
        }
        self.phase("recovering", json!({}))?;
        if let Err(error) = self.launch("recover", &lock) {
            storage::write_json(&self.path("status.json"), &old)?;
            return Err(error);
        }
        if let Err(error) = queue::resume(self.settings, self.control) {
            eprintln!("KedrTM job queue: {error}");
        }
        Ok(json!({"job":self.id,"phase":"recovering"}))
    }

    fn launch(&self, operation: &str, lock: &File) -> io::Result<()> {
        launch_worker(&self.path("worker.log"), lock, |command| {
            command
                .arg("job-worker")
                .arg(self.control)
                .arg(self.id)
                .arg(operation);
        })
    }

    fn execute(&self) -> io::Result<()> {
        let request = storage::read::<Request>(&self.path("request.json"))?;
        let edits = request.edits()?;
        self.phase("preparing", json!({}))?;
        let routing_job = matches!(request.action.as_str(), "assign" | "rule_unassign");
        let early_lock = (routing_job
            || matches!(
                request.action.as_str(),
                "rule_create"
                    | "rule_edit"
                    | "rule_edit_path"
                    | "rule_merge"
                    | "rule_scope"
                    | "rule_pin"
            ))
        .then(|| policy::wait_for_lock(&self.settings.policy_lock))
        .transpose()?;
        let (before, original) = policy::load_file(&self.settings.policy)?;
        let revision = generation::hash(&before);
        if !request.accepts_revision(&revision, &original) {
            return Err(invalid("policy_changed"));
        }
        let mut candidate = original.clone();
        if routing_job {
            policy::apply_routing_edits(&mut candidate, &edits)?;
            if let Some(order) = request
                .arguments
                .get("rule_order")
                .filter(|_| request.action == "assign")
            {
                policy::order_catalogs(&mut candidate, order)?;
            }
        } else {
            for edit in edits {
                policy::apply_edit(&mut candidate, &edit)?;
            }
        }
        if matches!(
            request.action.as_str(),
            "rule_fetch"
                | "rule_create"
                | "rule_edit"
                | "rule_edit_path"
                | "rule_scope"
                | "rule_pin"
                | "rule_refresh"
                | "rule_merge"
        ) {
            super::luci::rules::change_policy(
                self.settings,
                &mut candidate,
                &revision,
                &request.action,
                &request.arguments,
            )?;
            if request.action == "rule_fetch" {
                return self.finish("ready", &revision, false, false, true);
            }
        }
        if request.action == "geoip" {
            luci::geoip::change(self.settings, &mut candidate, &revision, &request.arguments)?;
        }
        if request.action == "rule_refresh_all" {
            let summary = luci::rules::refresh_all(self.settings, &mut candidate, &revision)?;
            storage::write_json(&self.path("catalog-refresh.json"), &summary)?;
        }
        let id = &request.arguments["id"];
        let refresh_id = (request.action == "subscription_refresh").then(|| id.as_str().unwrap());
        let credential = if let Some(id) = refresh_id {
            if request.arguments["automatic"] == true
                && !subscriptions::scheduled(self.settings, id)?
            {
                return self.finish("unchanged", &revision, true, false, false);
            }
            luci::methods::refresh_subscription(self.settings, &mut candidate, id)?
        } else {
            None
        };
        let stop_method = request.action == "method_stop";
        let retired_method = match request.action.as_str() {
            "method_remove" => Some(luci::methods::remove(
                self.settings,
                &mut candidate,
                id.as_str().unwrap(),
            )?),
            "method_stop" => original["methods"]
                .as_array()
                .unwrap()
                .iter()
                .find(|method| method["id"] == *id)
                .cloned(),
            _ => None,
        };
        let next = if candidate == original {
            before.clone()
        } else {
            let mut content = serde_json::to_vec_pretty(&candidate)?;
            content.push(b'\n');
            if content.len() > 8 << 20 {
                return Err(invalid("Policy is too large"));
            }
            content
        };
        let after = generation::hash(&next);
        let policy_lock = if let Some(lock) = early_lock {
            lock
        } else {
            let lock = policy::wait_for_lock(&self.settings.policy_lock)?;
            let (actual, _) = policy::load_file(&self.settings.policy)?;
            if generation::hash(&actual) != revision {
                return Err(invalid("policy_changed"));
            }
            lock
        };
        let refresh_changed = refresh_id.is_some() && revision != after;
        let core_lock = (request.apply || retired_method.is_some() || refresh_changed)
            .then(|| policy::wait_for_lock(&self.settings.core_lock))
            .transpose()?;
        if !request.apply
            && let (Some(method), Some(active)) = (
                &retired_method,
                activation::active_generation(self.settings, self.control)?,
            )
        {
            let snapshot = generation::Generation::read(self.settings, &active)?;
            let (_, running) = policy::load_file(&snapshot.directory.join("policy.json"))?;
            if running["methods"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["id"] == method["id"] && (!stop_method || row["enabled"] != false))
            {
                return Err(invalid("Apply new routes before retiring an active proxy"));
            }
        }
        let mut checkpoint = Checkpoint {
            before_revision: revision.clone(),
            candidate_revision: after.clone(),
            previous: None,
            generation: None,
            retired_method,
            stop_method,
        };
        if let Some(lock) = core_lock
            .as_ref()
            .filter(|_| request.apply || refresh_changed)
        {
            let current = self.core("status", None, Some(lock))?;
            if request.apply && current["running"] != true {
                return Err(invalid("Active KedrTM ownership is required"));
            }
            let refresh_active = refresh_changed
                && current["running"] == true
                && current["desired_policy_matches"] == true
                && current["pending_switch"] == false;
            if refresh_active
                || request.apply
                    && (request.action == "apply"
                        || current["desired_policy_matches"] != true
                        || revision != after)
            {
                checkpoint.previous = Some(checked_id(current.get("generation"))?.to_owned());
            } else if request.apply && !stop_method {
                return self.finish("unchanged", &revision, true, true, true);
            }
        } else if revision == after && !stop_method {
            self.finish("unchanged", &revision, true, false, false)?;
            self.record_subscription_refresh(&candidate, refresh_id);
            return Ok(());
        }
        if let Some((path, profile)) = credential {
            storage::create_json(&path, &profile)?;
        }
        storage::write(&self.path("policy-before.json"), &before)?;
        let draft = self.path("candidate.json");
        storage::write(&draft, &next)?;
        if let Some(previous) = checkpoint.previous.as_deref() {
            let ready = generation::prepare(self.settings, &draft, Some(previous))?;
            checkpoint.generation = Some(checked_id(ready.get("generation"))?.to_owned());
        }
        storage::write_json(&self.path("checkpoint.json"), &checkpoint)?;
        self.phase("committing", json!({}))?;
        milestone("prepared");
        let outcome = self.commit(
            &checkpoint,
            &before,
            &next,
            &policy_lock,
            core_lock.as_ref(),
        );
        if let Err(error) = outcome {
            if self.retirement_committed(&checkpoint)? {
                return Err(error);
            }
            self.phase("rolling_back", json!({}))?;
            self.reconcile(&checkpoint, &policy_lock, core_lock.as_ref(), false)?;
        } else {
            self.record_subscription_refresh(&candidate, refresh_id);
        }
        Ok(())
    }

    fn record_subscription_refresh(&self, policy: &Value, id: Option<&str>) {
        if let Some(id) = id
            && let Err(error) = subscriptions::record(self.settings, policy, id, true)
        {
            eprintln!("KedrTM subscription scheduler: {error}");
        }
    }

    fn write_policy(&self, lock: &File, revision: &str, bytes: &[u8]) -> io::Result<()> {
        policy::commit_policy(
            &self.settings.policy,
            &self.settings.policy_lock,
            &self.settings.backup_root,
            lock,
            revision,
            bytes,
        )?;
        Ok(())
    }

    fn commit(
        &self,
        checkpoint: &Checkpoint,
        before: &[u8],
        next: &[u8],
        policy_lock: &File,
        core_lock: Option<&File>,
    ) -> io::Result<()> {
        if before != next {
            self.write_policy(policy_lock, &checkpoint.before_revision, next)?;
        }
        milestone("policy_saved");
        if let Some(candidate) = &checkpoint.generation {
            self.phase(
                "applying",
                json!({"saved":true,"revision":checkpoint.candidate_revision}),
            )?;
            let status = self.core("apply", Some(candidate), core_lock)?;
            if !verified(&status, candidate) {
                return Err(invalid("Applied generation did not pass readiness"));
            }
            milestone("runtime_active");
            self.finish_commit(checkpoint, true)
        } else {
            self.finish_commit(checkpoint, false)
        }
    }

    fn retirement_committed(&self, checkpoint: &Checkpoint) -> io::Result<bool> {
        let Some(marker) = optional::<Value>(&self.path("method-removal-commit.json"))? else {
            return Ok(false);
        };
        if checkpoint
            .retired_method
            .as_ref()
            .is_none_or(|method| marker["id"] != method["id"])
        {
            return Err(invalid("Invalid proxy retirement checkpoint"));
        }
        Ok(true)
    }

    fn finish_commit(&self, checkpoint: &Checkpoint, applied: bool) -> io::Result<()> {
        let phase = if applied { "applied" } else { "saved" };
        let Some(method) = &checkpoint.retired_method else {
            return self.finish(
                phase,
                &checkpoint.candidate_revision,
                true,
                applied,
                applied,
            );
        };
        if !self.retirement_committed(checkpoint)? {
            storage::write_json(
                &self.path("method-removal-commit.json"),
                &json!({"id":method["id"]}),
            )?;
        }
        milestone("method_retirement_pending");
        transports::retire(self.settings, method)?;
        self.phase(
            phase,
            json!({
                "revision":checkpoint.candidate_revision,
                "saved":true,"applied":applied,"structural_verified":applied,
                "method_removed":!checkpoint.stop_method,"method_stopped":checkpoint.stop_method
            }),
        )
    }

    fn core(
        &self,
        operation: &str,
        generation: Option<&str>,
        lock: Option<&File>,
    ) -> io::Result<Value> {
        activation::dispatch(
            self.settings,
            self.control,
            operation,
            generation,
            lock.map(AsRawFd::as_raw_fd),
        )
    }

    fn finish(
        &self,
        phase: &str,
        revision: &str,
        saved: bool,
        applied: bool,
        verified: bool,
    ) -> io::Result<()> {
        self.phase(phase,json!({"revision":revision,"saved":saved,"applied":applied,"structural_verified":verified}))
    }

    fn recover(&self) -> io::Result<()> {
        let Some(checkpoint) = optional::<Checkpoint>(&self.path("checkpoint.json"))? else {
            return self.phase("rejected", json!({"reason":"worker_stopped_before_commit"}));
        };
        let policy_lock = policy::wait_for_lock(&self.settings.policy_lock)?;
        let core_lock = (checkpoint.generation.is_some() || checkpoint.retired_method.is_some())
            .then(|| policy::wait_for_lock(&self.settings.core_lock))
            .transpose()?;
        self.reconcile(&checkpoint, &policy_lock, core_lock.as_ref(), true)
    }

    fn reconcile(
        &self,
        checkpoint: &Checkpoint,
        policy_lock: &File,
        core_lock: Option<&File>,
        accept: bool,
    ) -> io::Result<()> {
        let (prior, _) = policy::load_file(&self.path("policy-before.json"))?;
        let (next, _) = policy::load_file(&self.path("candidate.json"))?;
        if generation::hash(&prior) != checkpoint.before_revision
            || generation::hash(&next) != checkpoint.candidate_revision
        {
            return Err(invalid("Job checkpoint changed"));
        }
        let (raw, _) = policy::load_file(&self.settings.policy)?;
        let current = generation::hash(&raw);
        let retired = self.retirement_committed(checkpoint)?;
        if retired && current != checkpoint.candidate_revision {
            return Err(invalid("Policy changed after proxy retirement"));
        }
        if current != checkpoint.before_revision && current != checkpoint.candidate_revision {
            return self.phase(
                "rollback_failed",
                json!({"reason":"concurrent_policy_change"}),
            );
        }
        if (accept || retired) && current == checkpoint.candidate_revision {
            if let Some(candidate) = &checkpoint.generation {
                let status = self.core("status", None, core_lock)?;
                if verified(&status, candidate) {
                    return self.finish_commit(checkpoint, true);
                }
                if retired {
                    if !verified(&self.core("apply", Some(candidate), core_lock)?, candidate) {
                        return Err(invalid("Replacement generation could not be restored"));
                    }
                    return self.finish_commit(checkpoint, true);
                }
            } else {
                return self.finish_commit(checkpoint, false);
            }
        }
        if current != checkpoint.before_revision {
            self.write_policy(policy_lock, &current, &prior)?;
        }
        if let Some(previous) = &checkpoint.previous {
            let observed = self.core("recover", None, core_lock)?;
            if !verified(&observed, previous)
                && !verified(&self.core("apply", Some(previous), core_lock)?, previous)
            {
                return Err(invalid("Previous generation could not be restored"));
            }
        }
        self.finish(
            "rolled_back",
            &checkpoint.before_revision,
            false,
            false,
            checkpoint.previous.is_some(),
        )
    }
}

pub(super) fn worker(
    settings: &Settings,
    file: &Path,
    id: &str,
    action: &str,
    fd: i32,
) -> io::Result<()> {
    if !storage::version(id) || !matches!(action, "run" | "recover" | "drain") {
        return Err(invalid("Invalid job worker request"));
    }
    let path = if action == "drain" {
        queue::dispatch_lock(settings)
    } else {
        settings.job_lock.clone()
    };
    let lock = policy::acquire_lock(&path, Some(fd))?;
    // SAFETY: acquire_lock verified that this inherited descriptor is open.
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
    if action == "drain" {
        return queue::drain(settings, file, lock);
    }
    let job = Job {
        settings,
        control: file,
        id,
    };
    let action = if action == "run" {
        queue::begin(&job)?;
        job.execute()
    } else {
        job.require_active()?;
        job.recover()
    };
    if let Err(error) = action {
        let committing = job.path("checkpoint.json").is_file();
        job.phase(
            if committing {
                "rollback_failed"
            } else {
                "rejected"
            },
            json!({"reason":if committing { "recovery_unverified" } else if error.kind()==io::ErrorKind::WouldBlock {
                "operation_busy"
            } else {
                match error.to_string().as_str() {
                    "duplicate_rule_name" => "duplicate_rule_name",
                    "policy_changed" => "policy_changed",
                    "geoip_source_unavailable" => "geoip_source_unavailable",
                    "geoip_proxy_unavailable" => "geoip_proxy_unavailable",
                    _ => "operation_failed",
                }
            }}),
        )?;
        return Err(error);
    }
    Ok(())
}

pub(super) fn recover_boot(settings: &Settings, file: &Path) -> io::Result<()> {
    let Some(active) = optional::<Value>(&settings.jobs_root.join("active.json"))? else {
        return Ok(());
    };
    let _lock = policy::acquire_lock(&settings.job_lock, None)?;
    let job = job(settings, file, active.get("job"))?;
    job.require_active()?;
    let status: Value = storage::read(&job.path("status.json"))?;
    let phase = status["phase"].as_str().unwrap_or_default();
    if !terminal(phase)
        && !(matches!(phase, "waiting" | "queued") && queue::includes_head(settings, job.id)?)
    {
        job.phase("recovering", json!({}))?;
        job.recover()?;
    }
    Ok(())
}

pub(super) fn launch_worker(
    log_path: &Path,
    lock: &File,
    arguments: impl FnOnce(&mut Command),
) -> io::Result<()> {
    spawn_worker(log_path, lock, arguments).map(drop)
}

fn spawn_worker(
    log_path: &Path,
    lock: &File,
    arguments: impl FnOnce(&mut Command),
) -> io::Result<std::process::Child> {
    let fd = lock.as_raw_fd();
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(log_path)?;
    let mut command = Command::new(std::env::current_exe()?);
    arguments(&mut command);
    command
        .arg(fd.to_string())
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    // SAFETY: The worker inherits a checked lock descriptor and duplicates it
    // with CLOEXEC before closing the inherited copy.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn()
}

pub(super) fn optional<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match storage::read(path) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn held(path: &Path) -> io::Result<bool> {
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(invalid("Job lock must be a regular file"));
    }
    // All owners take exclusive locks. Concurrent status probes must not
    // mistake each other for an active owner.
    match file.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(error) => Err(io::Error::from(error)),
    }
}

fn verified(result: &Value, id: &str) -> bool {
    result["running"] == true
        && result["desired_policy_matches"] == true
        && result["generation"] == id
        && result["pending_switch"] == false
}

pub(super) fn milestone(_phase: &str) {
    #[cfg(debug_assertions)]
    if std::env::var_os("KEDRTM_TEST_JOB_STOP_AT").as_deref() == Some(std::ffi::OsStr::new(_phase))
    {
        // This is compiled out of the packaged release binary.
        unsafe {
            libc::raise(libc::SIGSTOP);
        }
    }
}
