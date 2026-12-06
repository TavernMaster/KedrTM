use super::{Controller, LOCAL, check_dns, ensure, process, resolver_settings, string};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::net::SocketAddrV4;
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

const CHECKPOINTS: [&str; 9] = [
    "prepared",
    "policy_saved",
    "switch_recorded",
    "previous_stopped",
    "candidate_recorded",
    "candidate_ready",
    "rules_applied",
    "runtime_recorded",
    "runtime_active",
];
const TERMINAL: [&str; 7] = [
    "applied",
    "saved",
    "unchanged",
    "rejected",
    "rolled_back",
    "rollback_failed",
    "launch_failed",
];
const CHECKPOINT_ENV: &str = "KEDRTM_TEST_JOB_STOP_AT";

fn revision(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}

fn request(
    controller: &Controller,
    method: &str,
    args: &Value,
    halt: Option<&str>,
) -> io::Result<Value> {
    let mut child = controller.command("job-rpc", &[method]);
    child.env_remove(CHECKPOINT_ENV);
    if let Some(phase) = halt {
        child.env(CHECKPOINT_ENV, phase);
    }
    let output = process::with_input(&mut child, 5, &serde_json::to_vec(args)?)?;
    Ok(serde_json::from_slice(&output)?)
}

fn wait(
    controller: &Controller,
    job: &str,
    predicate: impl Fn(&Value) -> bool,
) -> io::Result<Value> {
    let deadline = Instant::now() + Duration::from_secs(12);
    let args = json!({"job":job});
    loop {
        let status = request(controller, "job_status", &args, None)?;
        if predicate(&status) {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("Job did not settle: {status}"),
            ));
        }
        thread::sleep(Duration::from_millis(40));
    }
}

fn done(controller: &Controller, job: &str) -> io::Result<Value> {
    wait(controller, job, |status| {
        status["running"] == false
            && status["phase"]
                .as_str()
                .is_some_and(|phase| TERMINAL.contains(&phase))
    })
}

fn submit(
    controller: &Controller,
    revision: &str,
    upstream: SocketAddrV4,
    index: usize,
    halt: Option<&str>,
) -> io::Result<(String, Value)> {
    let settings = json!({"upstream":resolver_settings(upstream),"fakeip_ttl":30 + index});
    let mut arguments = json!({"settings":settings});
    if matches!(
        halt,
        Some("previous_stopped" | "candidate_recorded" | "candidate_ready")
    ) {
        // A capture change exercises the restart path even when DNS can be applied in place.
        let current: Value = serde_json::from_slice(&fs::read(controller.policy())?)?;
        arguments["block_quic"] = json!(current["network"]["block_quic"] != true);
    }
    let payload = json!({"action":"dns","arguments":arguments.to_string(),
        "apply":true,"revision":revision,"token":format!("{index:032x}")});
    let job = request(controller, "job_submit", &payload, halt)?;
    ensure(job["phase"] == "queued", || {
        format!("Job was not queued: {job}")
    })?;
    Ok((string(&job, "job")?.to_owned(), payload))
}

fn missing_process(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
}

fn stopped(stat: &str) -> bool {
    stat.rsplit_once(')')
        .and_then(|(_, after)| after.split_whitespace().next())
        == Some("T")
}

fn job_process(controller: &Controller, job: &str, dispatcher: bool) -> io::Result<Option<libc::pid_t>> {
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse().ok())
        else {
            continue;
        };
        let path = entry.path();
        let raw = match fs::read(path.join("cmdline")) {
            Ok(bytes) => bytes,
            Err(error) if missing_process(&error) => continue,
            Err(error) => return Err(error),
        };
        let mut argv = raw.split(|&byte| byte == 0).skip(1);
        if argv.next() != Some(b"job-worker")
            || argv.next() != Some(controller.config.as_os_str().as_encoded_bytes())
            || argv.next() != Some(job.as_bytes())
        {
            continue;
        }
        if dispatcher {
            if argv.next() == Some(b"drain") {
                return Ok(Some(pid));
            }
            continue;
        }
        let stat = match fs::read_to_string(path.join("stat")) {
            Ok(text) => text,
            Err(error) if missing_process(&error) => continue,
            Err(error) => return Err(error),
        };
        if stopped(&stat) {
            return Ok(Some(pid));
        }
    }
    Ok(None)
}

fn wait_stopped_worker(controller: &Controller, job: &str) -> io::Result<libc::pid_t> {
    wait_worker(controller, job, false)
}

fn wait_worker(controller: &Controller, job: &str, dispatcher: bool) -> io::Result<libc::pid_t> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(pid) = job_process(controller, job, dispatcher)? {
            return Ok(pid);
        }
        thread::sleep(Duration::from_millis(20));
    }
    let status = request(controller, "job_status", &json!({"job":job}), None)?;
    let log = fs::read_to_string(controller.root.join("jobs").join(job).join("worker.log"))
        .unwrap_or_default();
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("Job process did not appear in the expected state: {status}. Worker log: {}", log.trim()),
    ))
}

fn kill_at_checkpoint(controller: &Controller, job: &str) -> io::Result<()> {
    let pid = wait_stopped_worker(controller, job)?;
    if unsafe { libc::kill(pid, libc::SIGKILL) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn healthy(
    controller: &Controller,
    dns: SocketAddrV4,
    expected: Option<&str>,
) -> io::Result<String> {
    let status = controller.runtime(&["status"])?;
    let generation = string(&status, "generation")?;
    ensure(
        status["running"] == true
            && status["desired_policy_matches"] == true
            && status["pending_switch"] == false
            && expected.is_none_or(|id| id == generation),
        || format!("Unexpected running generation: {status}"),
    )?;
    check_dns(dns, "canary.fixture.test", LOCAL)?;
    Ok(generation.to_owned())
}

fn recover(
    controller: &Controller,
    dns: SocketAddrV4,
    resolver: SocketAddrV4,
    prior: &str,
    index: usize,
    checkpoint: &str,
) -> io::Result<()> {
    let before = fs::read(controller.policy())?;
    let original_revision = revision(&before);
    let (job, payload) = submit(
        controller,
        &original_revision,
        resolver,
        index,
        Some(checkpoint),
    )?;
    kill_at_checkpoint(controller, &job)?;
    wait(controller, &job, |status| status["phase"] == "interrupted")?;
    let repeated = request(controller, "job_submit", &payload, None)?;
    ensure(
        repeated["job"] == job && repeated["duplicate"] == true,
        || format!("Retry did not keep the job: {repeated}"),
    )?;
    let recovery = request(controller, "job_recover", &json!({"job":job}), None)?;
    ensure(recovery["phase"] == "recovering", || {
        format!("Recovery did not start: {recovery}")
    })?;
    let status = done(controller, &job)?;
    let after = fs::read(controller.policy())?;
    if checkpoint == "runtime_active" {
        ensure(
            status["phase"] == "applied"
                && status["structural_verified"] == true
                && after != before
                && status["revision"] == revision(&after)
                && healthy(controller, dns, None)? != prior,
            || format!("Committed job was lost: {status}"),
        )?;
    } else {
        ensure(
            status["phase"] == "rolled_back"
                && status["revision"] == original_revision
                && before == after,
            || format!("Previous policy did not survive {checkpoint}: {status}"),
        )?;
        healthy(controller, dns, Some(prior))?;
    }
    println!(
        "SIGKILL at {checkpoint} recovered to {}.",
        string(&status, "phase")?
    );
    Ok(())
}

fn exercise(
    controller: &Controller,
    dns: SocketAddrV4,
    resolver: SocketAddrV4,
    generation: &str,
) -> io::Result<()> {
    for (index, checkpoint) in CHECKPOINTS.into_iter().enumerate() {
        recover(controller, dns, resolver, generation, index + 1, checkpoint)?;
    }
    let prior = healthy(controller, dns, None)?;
    let before = fs::read(controller.policy())?;
    let original_revision = revision(&before);
    let unavailable = SocketAddrV4::new(*resolver.ip(), 9);
    let (rejected, _) = submit(controller, &original_revision, unavailable, 22, None)?;
    let status = done(controller, &rejected)?;
    ensure(
        status["phase"] == "rolled_back" && fs::read(controller.policy())? == before,
        || format!("Unavailable DNS did not restore the policy: {status}"),
    )?;
    healthy(controller, dns, Some(&prior))?;
    let (applied, payload) = submit(controller, &original_revision, resolver, 10, None)?;
    let status = done(controller, &applied)?;
    ensure(
        status["phase"] == "applied"
            && status["structural_verified"] == true
            && healthy(controller, dns, None)? != prior,
        || format!("Next job could not apply: {status}"),
    )?;
    let found = request(
        controller,
        "job_lookup",
        &json!({"token":payload["token"]}),
        None,
    )?;
    ensure(
        found["found"] == true
            && found["job"] == applied
            && found["revision"] == revision(&fs::read(controller.policy())?),
        || format!("Missing job receipt: {found}"),
    )?;
    let repeated = request(controller, "job_submit", &payload, None)?;
    ensure(
        repeated == json!({"duplicate":true,"job":applied,"phase":"applied"}),
        || format!("Unexpected duplicate job: {repeated}"),
    )?;
    let mut changed = payload;
    changed["arguments"] = json!(json!({"settings":{},"block_quic":false}).to_string());
    let response = request(controller, "job_submit", &changed, None)?;
    ensure(response.get("error").is_some(), || {
        "Reuse of a token for different arguments succeeded".into()
    })?;

    let payload = json!({
        "action":"assign", "arguments":{"operations":[{"operation":"assign","catalog":"local","network":"tcp","method":"direct","exclude_devices":[]}]},
        "apply":true, "revision":revision(&fs::read(controller.policy())?), "token":format!("{:032x}",11),
    });
    let job_lock = fs::File::options()
        .read(true)
        .write(true)
        .open(controller.root.join("job.lock"))?;
    job_lock.try_lock().map_err(io::Error::from)?;
    let response = request(controller, "job_submit", &payload, None)?;
    let queued = string(&response, "job")?.to_owned();
    let duplicate = request(controller, "job_submit", &payload, None)?;
    let found = request(
        controller,
        "job_lookup",
        &json!({"token":payload["token"]}),
        None,
    )?;
    ensure(
        response["phase"] == "waiting"
            && duplicate["job"] == queued
            && duplicate["duplicate"] == true
            && found["job"] == queued
            && found["phase"] == "waiting"
            && found["running"] == true,
        || {
            format!(
                "A held execution lock lost the submitted job: {response}, {duplicate}, {found}"
            )
        },
    )?;
    let policy_lock = fs::File::options()
        .read(true)
        .write(true)
        .open(controller.root.join("policy.lock"))?;
    policy_lock.try_lock().map_err(io::Error::from)?;
    let core_lock = fs::File::options()
        .read(true)
        .write(true)
        .open(controller.root.join("core.lock"))?;
    core_lock.try_lock().map_err(io::Error::from)?;
    // The first request has returned. Releasing the lock is enough to run it.
    drop(job_lock);
    wait(controller, &queued, |status| {
        status["phase"] == "preparing" && status["running"] == true
    })?;
    thread::sleep(Duration::from_millis(160));
    drop(policy_lock);
    thread::sleep(Duration::from_millis(160));
    let waiting = request(controller, "job_status", &json!({"job":queued}), None)?;
    ensure(
        waiting["phase"] == "preparing" && waiting["running"] == true,
        || format!("A briefly held policy or core lock rejected the accepted job: {waiting}"),
    )?;
    drop(core_lock);
    let applied = done(controller, &queued)?;
    ensure(applied["phase"] == "applied", || {
        format!("Accepted routing job did not apply: {applied}")
    })?;
    println!(
        "A routing edit reused its request token and survived contention on job, policy and core locks."
    );
    scoped_save(controller, resolver)?;
    scoped_editor_save(controller, resolver)?;
    resume_queue_after_crash(controller)?;
    status_at_completion(controller, resolver)?;
    retry_before_receipt(controller, resolver)?;
    Ok(())
}

fn retry_before_receipt(controller: &Controller, resolver: SocketAddrV4) -> io::Result<()> {
    let before = fs::read(controller.policy())?;
    let lock = lock_until_queued(controller)?;
    let payload = json!({
        "action":"apply", "apply":false, "revision":revision(&before),
        "arguments":{}, "token":format!("{:032x}",20),
    });
    let accepted = request(controller, "job_submit", &payload, Some("job_before_receipt"))?;
    let id = string(&accepted, "job")?;
    drop(lock);
    let paused = wait_stopped_worker(controller, id)?;
    let appended = (|| {
        let found = request(
            controller,
            "job_lookup",
            &json!({"token":payload["token"]}),
            None,
        )?;
        ensure(
            found["job"] == id && found["phase"] == "queued" && fs::read(controller.policy())? == before,
            || format!("The job is missing from the durable queue before its receipt: {found}"),
        )?;
        let tail = request(controller, "job_submit", &json!({
            "action":"dns", "apply":true, "revision":revision(&before),
            "arguments":{"settings":{"upstream":resolver_settings(resolver),"fakeip_ttl":50}},
            "token":format!("{:032x}",21),
        }), None)?;
        ensure(tail["phase"] == "waiting", || {
            format!("Recording the first receipt blocked a second submission: {tail}")
        })?;
        Ok::<_, io::Error>(tail)
    })();
    if unsafe { libc::kill(paused, libc::SIGKILL) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let tail = appended?;
    wait_dispatch_idle(controller)?;
    let duplicate = request(controller, "job_submit", &payload, None)?;
    ensure(duplicate["duplicate"] == true && duplicate["job"] == id, || {
        format!("Retry did not reuse the accepted job: {duplicate}")
    })?;
    let finished = done(controller, id)?;
    ensure(finished["phase"] == "unchanged", || {
        format!("Retry did not resume the job: {finished}")
    })?;
    let second = done(controller, string(&tail, "job")?)?;
    ensure(second["phase"] == "applied", || {
        format!("Resuming the first job overwrote an appended change: {second}")
    })?;
    println!("A second change entered the queue during the first receipt write. Both survived SIGKILL and replay.");
    Ok(())
}

fn status_at_completion(controller: &Controller, resolver: SocketAddrV4) -> io::Result<()> {
    let revision = revision(&fs::read(controller.policy())?);
    let (job, _) = submit(controller, &revision, resolver, 19, Some("prepared"))?;
    let worker = wait_stopped_worker(controller, &job)?;
    let mut observer = controller
        .command("job-rpc", &["job_status"])
        .env(CHECKPOINT_ENV, "job_status_read")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut resumed = false;
    let observed = (|| {
        serde_json::to_writer(observer.stdin.take().unwrap(), &json!({"job":job}))?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let stat = format!("/proc/{}/stat", observer.id());
        while !stopped(&fs::read_to_string(&stat)?) {
            ensure(
                Instant::now() < deadline && observer.try_wait()?.is_none(),
                || "Status reader did not stop after its first read".into(),
            )?;
            thread::sleep(Duration::from_millis(10));
        }
        if unsafe { libc::kill(worker, libc::SIGCONT) } != 0 {
            return Err(io::Error::last_os_error());
        }
        resumed = true;
        let finished = done(controller, &job)?;
        ensure(finished["phase"] == "applied", || {
            format!("Job did not commit: {finished}")
        })?;
        if unsafe { libc::kill(observer.id() as libc::pid_t, libc::SIGCONT) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if let Err(error) = observed {
        if !resumed {
            unsafe {
                libc::kill(worker, libc::SIGCONT);
            }
        }
        let _ = observer.kill();
        let _ = observer.wait();
        return Err(error);
    }
    let value: Value = serde_json::from_slice(&observer.wait_with_output()?.stdout)?;
    ensure(
        value["phase"] == "applied" && value["running"] == false,
        || format!("Status reported interruption when the worker had already committed: {value}"),
    )?;
    println!("A status read racing with completion returned the committed receipt.");
    Ok(())
}

fn wait_dispatch_idle(controller: &Controller) -> io::Result<()> {
    let dispatch = fs::File::options()
        .read(true)
        .write(true)
        .open(controller.root.join("jobs/dispatch.lock"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match dispatch.try_lock() {
            Ok(()) => break,
            Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(io::Error::from(error)),
        }
    }
    Ok(())
}

fn lock_until_queued(controller: &Controller) -> io::Result<fs::File> {
    // Start a fresh dispatcher so its command line identifies the new job.
    wait_dispatch_idle(controller)?;
    let job_lock = fs::File::options()
        .read(true)
        .write(true)
        .open(controller.root.join("job.lock"))?;
    job_lock.try_lock().map_err(io::Error::from)?;
    Ok(job_lock)
}

fn kill_dispatcher(controller: &Controller, job: &str) -> io::Result<()> {
    let pid = wait_worker(controller, job, true)?;
    if unsafe { libc::kill(pid, libc::SIGKILL) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn resume_queue_after_crash(controller: &Controller) -> io::Result<()> {
    let job_lock = lock_until_queued(controller)?;
    let payload = json!({
        "action":"assign", "arguments":{"operations":[{"operation":"assign","catalog":"local","network":"tcp","method":"direct"}]},
        "apply":true, "revision":revision(&fs::read(controller.policy())?), "token":format!("{:032x}",18),
    });
    let response = request(controller, "job_submit", &payload, None)?;
    ensure(response["phase"] == "waiting", || {
        format!("The pending job was not accepted: {response}")
    })?;
    let id = string(&response, "job")?;
    kill_dispatcher(controller, id)?;
    let found = request(
        controller,
        "job_lookup",
        &json!({"token":payload["token"]}),
        None,
    )?;
    ensure(found["phase"] == "waiting" && found["job"] == id, || {
        format!("The pending job was lost after the dispatcher was killed: {found}")
    })?;
    drop(job_lock);
    controller.runtime(&["boot"])?;
    let finished = done(controller, id)?;
    ensure(finished["phase"] == "applied", || {
        format!("Boot did not resume the pending job: {finished}")
    })?;
    println!("A pending job applied after SIGKILL of its dispatcher and controller boot.");
    Ok(())
}

fn scoped_save(controller: &Controller, resolver: SocketAddrV4) -> io::Result<()> {
    let output = process::with_input(
        &mut controller.command("luci-rpc", &["call", "routing_read"]),
        5,
        b"{}",
    )?;
    let view: Value = serde_json::from_slice(&output)?;
    let scope = view["categories"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["id"] == "local"))
        .ok_or_else(|| io::Error::other(format!("Missing routing inventory: {view}")))?;
    let baseline = string(&view, "revision")?;
    let stamp = string(scope, "routing_revision")?;
    let (dns, _) = submit(controller, baseline, resolver, 12, Some("prepared"))?;
    let worker = wait_stopped_worker(controller, &dns)?;
    let payload = |index, operation| {
        json!({
            "action":"assign", "arguments": json!({"operations":[operation],"expected":{"local":stamp}}).to_string(),
            "apply":true, "revision":baseline, "token":format!("{index:032x}")
        })
    };
    let remove = payload(
        13,
        json!({"operation":"assign","catalog":"local","network":"tcp","method":null}),
    );
    let restore = payload(
        14,
        json!({"operation":"assign","catalog":"local","network":"tcp","method":"direct"}),
    );
    let accepted = request(controller, "job_submit", &remove, None);
    let conflicting = request(controller, "job_submit", &restore, None);
    if unsafe { libc::kill(worker, libc::SIGCONT) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let accepted = accepted?;
    let conflicting = conflicting?;
    ensure(
        accepted["phase"] == "waiting" && conflicting["phase"] == "waiting",
        || format!("Routing edits were not accepted during DNS apply: {accepted}, {conflicting}"),
    )?;
    let changed = done(controller, &dns)?;
    ensure(
        changed["phase"] == "applied" && changed["revision"] != baseline,
        || format!("Unrelated edit did not move the policy revision: {changed}"),
    )?;
    let status = done(controller, string(&accepted, "job")?)?;
    let conflict = done(controller, string(&conflicting, "job")?)?;
    let saved = fs::read(controller.policy())?;
    let document: Value = serde_json::from_slice(&saved)?;
    ensure(
        status["phase"] == "applied"
            && conflict["phase"] == "rejected"
            && conflict["reason"] == "policy_changed"
            && document["network"]["dns"]["fakeip_ttl"] == 42
            && document["assignments"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["network"] != "tcp"),
        || format!("Routing edit did not preserve the unrelated edit: {status}"),
    )?;
    println!(
        "Two routing edits queued during DNS apply. The first preserved DNS and the second correctly rejected the stale rule."
    );
    Ok(())
}

fn scoped_editor_save(controller: &Controller, resolver: SocketAddrV4) -> io::Result<()> {
    let editor = |method: &str, args: &Value| -> io::Result<Value> {
        let mut child = controller.command("luci-rpc", &["call", method]);
        let output = process::with_input(&mut child, 5, &serde_json::to_vec(args)?)?;
        Ok(serde_json::from_slice(&output)?)
    };
    let source = editor("rule_read", &json!({"id":"local"}))?;
    let mut edit = json!({
        "id":"local","revision":source["revision"],"operation":"add_rule_many",
        "field":"domain","value":"first.editor.fixture.test","rule_index":-1
    });
    let preview = editor("rule_preview", &edit)?;
    ensure(preview["saved"] == false, || {
        format!("Editor preview failed: {preview}")
    })?;
    let previous = string(&preview, "policy_revision")?;
    let (dns, _) = submit(controller, previous, resolver, 15, None)?;
    ensure(done(controller, &dns)?["phase"] == "applied", || {
        "Concurrent DNS edit failed".into()
    })?;
    let payload = |index, edit: &Value| {
        json!({
            "action":"rule_edit","arguments":edit.to_string(),"apply":true,"revision":previous,
            "token":format!("{index:032x}")
        })
    };
    let submitted = request(controller, "job_submit", &payload(16, &edit), None)?;
    let status = done(controller, string(&submitted, "job")?)?;
    let edited = editor("rule_read", &json!({"id":"local"}))?;
    ensure(
        status["phase"] == "applied"
            && edited["ruleset"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["domain"] == json!(["first.editor.fixture.test"])),
        || format!("Catalog edit was lost after an unrelated revision: {status}"),
    )?;
    let saved = fs::read(controller.policy())?;
    edit["value"] = json!("stale.editor.fixture.test");
    let submitted = request(controller, "job_submit", &payload(17, &edit), None)?;
    let status = done(controller, string(&submitted, "job")?)?;
    ensure(
        status["phase"] == "rejected"
            && status["reason"] == "policy_changed"
            && fs::read(controller.policy())? == saved,
        || format!("A stale editor overwrote modified catalog data: {status}"),
    )?;
    println!("An address edit survived an unrelated DNS save and rejected a stale catalog editor.");
    Ok(())
}

pub(super) fn run(
    controller: &Controller,
    _: Value,
    _: Value,
    dns: SocketAddrV4,
    resolver: SocketAddrV4,
) -> io::Result<()> {
    let generation = controller.prepared()?;
    let result = (|| {
        controller.runtime(&["apply", &generation])?;
        exercise(controller, dns, resolver, &generation)
    })();
    result.and(controller.runtime(&["stop"]).map(|_| ()))?;
    println!(
        "Ten interrupted or failed changes retained verified policy and DNS. The next job applied and retained its token receipt."
    );
    Ok(())
}
