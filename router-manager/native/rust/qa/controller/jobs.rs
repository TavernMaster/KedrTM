use super::{Controller, LOCAL, check_dns, ensure, process, resolver_settings, string};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::net::SocketAddrV4;
use std::thread;
use std::time::{Duration, Instant};

const CHECKPOINTS: [&str; 8] = [
    "prepared",
    "policy_saved",
    "switch_recorded",
    "previous_stopped",
    "candidate_recorded",
    "candidate_ready",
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
    let payload = json!({"action":"dns","arguments":json!({"settings":settings}).to_string(),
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

fn stopped_worker(controller: &Controller, job: &str) -> io::Result<Option<libc::pid_t>> {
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
        let stat = match fs::read_to_string(path.join("stat")) {
            Ok(text) => text,
            Err(error) if missing_process(&error) => continue,
            Err(error) => return Err(error),
        };
        if stat
            .rsplit_once(')')
            .and_then(|(_, after)| after.split_whitespace().next())
            == Some("T")
        {
            return Ok(Some(pid));
        }
    }
    Ok(None)
}

fn kill_at_checkpoint(controller: &Controller, job: &str) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(pid) = stopped_worker(controller, job)? {
            if unsafe { libc::kill(pid, libc::SIGKILL) } != 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
        thread::sleep(Duration::from_millis(20));
    }
    let status = request(controller, "job_status", &json!({"job":job}), None)?;
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("Worker did not reach its checkpoint: {status}"),
    ))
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
    let (rejected, _) = submit(controller, &original_revision, unavailable, 9, None)?;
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
    })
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
        "Nine interrupted or failed changes retained verified policy and DNS. The next job applied and retained its token receipt."
    );
    Ok(())
}
