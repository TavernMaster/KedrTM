use super::{Settings, generation, jobs};
use crate::{
    catalog::storage,
    policy,
    process::ProcessId,
    transport::{
        profiles::{awg, credential, invalid},
        supervisor, xray_config,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::{fs::OpenOptionsExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const START_WAIT: Duration = Duration::from_secs(21);
const POLL: Duration = Duration::from_millis(80);

#[derive(Clone, Deserialize, Serialize)]
struct Instance {
    generation: String,
    method: Value,
    worker: Option<ProcessId>,
}

#[derive(Deserialize, Serialize)]
struct MethodJob {
    revision: String,
    action: String,
    phase: String,
    error: Option<String>,
}

fn roots(settings: &Settings) -> (PathBuf, PathBuf) {
    let persistent = settings
        .methods_root
        .clone()
        .unwrap_or_else(|| settings.policy.with_file_name("methods"));
    let running = settings
        .methods_runtime
        .clone()
        .unwrap_or_else(|| settings.core_root.join("method-runtime"));
    (persistent, running)
}

fn id(method: &Value) -> io::Result<&str> {
    method["id"]
        .as_str()
        .filter(|id| {
            id.strip_prefix("m_").is_some_and(|value| {
                value.len() == 12
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        })
        .ok_or_else(|| invalid("Invalid managed method ID"))
}

fn read(settings: &Settings, method: &Value) -> io::Result<Option<Instance>> {
    let id = id(method)?;
    let root = roots(settings).1;
    let state = jobs::optional::<Instance>(&root.join(id).join("instance.json"))?;
    if state
        .as_ref()
        .is_some_and(|state| state.method["id"] != id || !storage::version(&state.generation))
    {
        return Err(invalid("Invalid managed method owner"));
    }
    Ok(state)
}

pub(super) fn status(settings: &Settings, method: &Value) -> io::Result<Value> {
    let ident = id(method)?;
    let directory = roots(settings).1;
    let mut reply = json!({"phase":"stopped","running":false,"job_running":false});
    if let Some(instance) = read(settings, method)? {
        reply = supervisor::method_state(
            OsStr::new(ident),
            OsStr::new(&instance.generation),
            &directory,
        )?;
        reply["settings_changed"] = json!(instance.method != *method && reply["running"] == true);
        if reply["phase"] == "ready" {
            reply["phase"] = json!(if reply["running"] == true {
                "running"
            } else {
                "error"
            });
        }
    }
    let base = directory.join(ident);
    let locked = jobs::held(&base.join("change.lock"))?;
    reply["job_running"] = json!(locked);
    if let Some(job) = jobs::optional::<MethodJob>(&base.join("job.json"))? {
        match job.phase.as_str() {
            "queued" | "starting" | "stopping" => {
                reply["phase"] = json!(if locked {
                    job.phase.as_str()
                } else {
                    "interrupted"
                });
            }
            "failed" => {
                reply["error"] = json!(job.error);
                if reply["running"] != true {
                    reply["phase"] = json!("error");
                }
            }
            "complete" => (),
            _ => return Err(invalid("Invalid managed method job")),
        }
    }
    Ok(reply)
}

pub(super) fn supported(method: &Value) -> bool {
    method["managed"] == true
        && id(method).is_ok()
        && (matches!(
            method["kind"].as_str(),
            Some("amnezia" | "warp" | "zapret" | "telegram_ws")
        ) || standalone_xray(method))
}

pub(super) fn standalone_xray(method: &Value) -> bool {
    method["managed"] == true && method["kind"] == "vless" && method["socks_port"].is_u64()
}

pub(super) fn tunnel_endpoint(settings: &Settings, method: &Value) -> Option<String> {
    let ident = id(method).ok()?;
    let (persistent, runtime) = roots(settings);
    match method["kind"].as_str()? {
        "amnezia" => {
            let instance = read(settings, method).ok().flatten()?;
            let path = runtime
                .join(ident)
                .join(format!("awg-{}.conf", instance.generation));
            let source = policy::read_regular(&path, 65536).ok()?;
            let source = std::str::from_utf8(&source).ok()?;
            let endpoint = source
                .lines()
                .find_map(|line| line.strip_prefix("Endpoint="))?;
            Some(
                endpoint
                    .rsplit_once(':')?
                    .0
                    .trim_matches(['[', ']'])
                    .to_owned(),
            )
        }
        "warp" => warp::endpoint(&persistent.join(ident).join("warp.json")),
        _ => None,
    }
}

pub(super) fn retire(settings: &Settings, method: &Value) -> io::Result<()> {
    if !supported(method) {
        return Ok(());
    }
    let Some(_) = read(settings, method)? else {
        return Ok(());
    };
    let runtime = roots(settings).1.canonicalize()?;
    let id = id(method)?;
    let _lock = policy::acquire_lock(&runtime.join(id).join("change.lock"), None)?;
    if let Some(instance) = read(settings, method)? {
        stop(&runtime, id, &instance)?;
    }
    Ok(())
}

fn resume(settings: &Settings, document: &Value, method: &Value) -> io::Result<()> {
    if !supported(method) || method["enabled"] == false {
        return Ok(());
    }
    let ident = id(method)?;
    let (config, running) = roots(settings);
    storage::mkdirs(&config.join(ident))?;
    storage::mkdirs(&running.join(ident))?;
    let runtime = running.canonicalize()?;
    let base = runtime.join(ident);
    let _lock = policy::acquire_lock(&base.join("change.lock"), None)?;
    if let Some(previous) = read(settings, method)? {
        if active(&runtime, ident, &previous)? {
            return Ok(());
        }
        stop(&runtime, ident, &previous)?;
    }
    let token = storage::uuid()?;
    prepare(
        settings,
        document,
        &config.canonicalize()?.join(ident),
        &runtime,
        &token,
        method,
    )?;
    start(
        &runtime,
        &base.join("instance.json"),
        method.clone(),
        &token,
    )
}

pub(super) fn resume_set(
    settings: &Settings,
    document: &Value,
    select: impl Fn(&Value) -> bool,
) -> io::Result<()> {
    let mut pending: Vec<_> = document["methods"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|method| supported(method) && method["enabled"] != false && select(method))
        .collect();
    let mut first_failure = None;
    while !pending.is_empty() {
        let next = pending
            .iter()
            .position(|row| {
                ["bootstrap_method", "underlay"]
                    .into_iter()
                    .all(|field| !pending.iter().any(|other| other["id"] == row[field]))
            })
            .ok_or_else(|| invalid("Circular managed transport dependencies"))?;
        let candidate = pending.remove(next);
        if let Err(error) = resume(settings, document, candidate)
            && first_failure.is_none()
        {
            first_failure = Some(io::Error::new(
                error.kind(),
                format!(
                    "Could not resume {} method {}: {error}",
                    candidate["kind"].as_str().unwrap_or_default(),
                    id(candidate)?
                ),
            ));
        }
    }
    first_failure.map_or(Ok(()), Err)
}

pub(super) fn restore_running(settings: &Settings, cold: bool) -> io::Result<()> {
    let _policy = policy::acquire_lock(&settings.policy_lock, None)?;
    let (_, document) = policy::load_file(&settings.policy)?;
    let mut wanted = std::collections::BTreeSet::new();
    for method in document["methods"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|method| supported(method))
    {
        let expected = if cold {
            method["autostart"] == true
        } else {
            let value = status(settings, method)?;
            !value["running"].as_bool().unwrap_or(false)
                && matches!(value["phase"].as_str(), Some("interrupted" | "error"))
                || value["phase"] == "stopped" && method["autostart"] == true
        };
        if expected && method["enabled"] != false {
            wanted.insert(id(method)?);
        }
    }
    resume_set(settings, &document, |method| {
        method["id"].as_str().is_some_and(|id| wanted.contains(id))
    })
}

pub(super) fn shutdown(settings: &Settings) -> io::Result<()> {
    let document = match policy::load_file(&settings.policy) {
        Ok((_, document)) => document,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for method in document["methods"].as_array().unwrap() {
        retire(settings, method)?;
    }
    Ok(())
}

pub(super) fn submit(
    settings: &Settings,
    control: &Path,
    method: &Value,
    revision: &str,
    action: &str,
) -> io::Result<Value> {
    if !supported(method)
        || !matches!(action, "start" | "restart" | "stop")
        || !storage::hash(revision)
    {
        return Err(invalid("Unsupported managed method action"));
    }
    if action != "stop"
        && let Some(module) = super::modules::for_method(method)
    {
        super::modules::require(settings, module)?;
    }
    let ident = id(method)?;
    let root = roots(settings).1;
    let base = root.join(ident);
    storage::mkdirs(&base)?;
    let lock = policy::acquire_lock(&base.join("change.lock"), None)?;
    let (raw, _) = policy::load_file(&settings.policy)?;
    if generation::hash(&raw) != revision {
        return Err(invalid("Policy changed; reload before changing the proxy"));
    }
    let path = base.join("job.json");
    let mut job = MethodJob {
        revision: revision.to_owned(),
        action: action.to_owned(),
        phase: "queued".to_owned(),
        error: None,
    };
    storage::write_json(&path, &job)?;
    if let Err(error) = jobs::launch_worker(&base.join("method-action.log"), &lock, |command| {
        command.arg("method-action-worker").arg(control).arg(ident);
    }) {
        job.phase = "failed".to_owned();
        job.error = Some("worker_launch_failed".to_owned());
        storage::write_json(&path, &job)?;
        return Err(error);
    }
    Ok(json!({"id":ident,"phase":"queued","job_running":true}))
}

pub(super) fn worker(settings: &Settings, ident: &str, fd: i32) -> io::Result<()> {
    let checked = id(&json!({"id":ident}))?.to_owned();
    let base = roots(settings).1.join(&checked);
    let _serial = policy::acquire_lock(&base.join("change.lock"), Some(fd))?;
    // SAFETY: the inherited descriptor has been verified and duplicated.
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
    let path = base.join("job.json");
    let mut job: MethodJob = storage::read(&path)?;
    if job.phase != "queued" {
        return Err(invalid("Stale managed method command"));
    }
    job.phase = if job.action == "stop" {
        "stopping"
    } else {
        "starting"
    }
    .to_owned();
    storage::write_json(&path, &job)?;
    let result = (|| {
        let (_, document) = policy::load_file(&settings.policy)?;
        let method = document["methods"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == ident)
            .ok_or_else(|| invalid("Managed proxy was removed"))?;
        change(settings, method, &job.revision, &job.action)
    })();
    job.phase = if result.is_ok() { "complete" } else { "failed" }.to_owned();
    job.error = result.as_ref().err().map(|error| {
        let message = error.to_string();
        if (message.starts_with("warp_registration_")
            || message.starts_with("warp_license_")
            || message == "warp_provider_invalid")
            && message
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            message
        } else {
            "operation_failed".to_owned()
        }
    });
    storage::write_json(&path, &job)?;
    result.map(drop)
}

fn change(settings: &Settings, method: &Value, revision: &str, action: &str) -> io::Result<Value> {
    if !supported(method) || !matches!(action, "start" | "restart" | "stop") {
        return Err(invalid("Unsupported managed method action"));
    }
    let method_id = id(method)?;
    let (config_root, run_root) = roots(settings);
    storage::mkdirs(&run_root.join(method_id))?;
    storage::mkdirs(&config_root.join(method_id))?;
    let runtime = run_root.canonicalize()?;
    let directory = config_root.canonicalize()?.join(method_id);
    let state = runtime.join(method_id).join("instance.json");
    let deadline = Instant::now() + Duration::from_secs(8);
    let policy_lock = loop {
        match policy::acquire_lock(&settings.policy_lock, None) {
            Ok(lock) => break lock,
            Err(error)
                if action == "stop"
                    && error.kind() == io::ErrorKind::WouldBlock
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(POLL);
            }
            Err(error) => return Err(error),
        }
    };
    let (before, mut document) = policy::load_file(&settings.policy)?;
    if generation::hash(&before) != revision {
        return Err(invalid("Policy changed; reload before changing the proxy"));
    }
    let previous = read(settings, method)?;
    let previous_running = previous
        .as_ref()
        .map(|it| active(&runtime, method_id, it))
        .transpose()?
        .unwrap_or(false);
    let enabled = action != "stop";
    let launching = action == "restart" || enabled && !previous_running;
    policy::apply_edit(
        &mut document,
        &json!({"operation":"enable_method","id":method_id,"enabled":enabled}),
    )?;
    let mut bytes = serde_json::to_vec_pretty(&document)?;
    bytes.push(b'\n');
    if launching {
        let mut next = method.clone();
        next["enabled"] = json!(true);
        let token = storage::uuid()?;
        prepare(settings, &document, &directory, &runtime, &token, &next)?;
        if let Some(old) = &previous {
            stop(&runtime, method_id, old)?;
        }
        if let Err(error) = start(&runtime, &state, next, &token) {
            if let Some(old) = previous.as_ref().filter(|_| previous_running) {
                start(&runtime, &state, old.method.clone(), &old.generation)?;
            }
            return Err(error);
        }
    } else if !enabled && let Some(old) = &previous {
        stop(&runtime, method_id, old)?;
    }
    let saved = policy::commit_policy(
        &settings.policy,
        &settings.policy_lock,
        &settings.backup_root,
        &policy_lock,
        revision,
        &bytes,
    );
    if saved.is_err() && (launching || !enabled && previous_running) {
        if launching && let Some(next) = read(settings, method)? {
            stop(&runtime, method_id, &next)?;
        }
        if let Some(old) = previous.as_ref().filter(|_| previous_running) {
            start(&runtime, &state, old.method.clone(), &old.generation)?;
        }
    }
    let mut reply = saved?;
    reply["running"] = json!(enabled);
    reply["phase"] = json!(if enabled { "running" } else { "stopped" });
    reply["id"] = json!(method_id);
    Ok(reply)
}

fn prepare(
    settings: &Settings,
    document: &Value,
    directory: &Path,
    runtime: &Path,
    token: &str,
    method: &Value,
) -> io::Result<()> {
    if let Some(module) = super::modules::for_method(method) {
        super::modules::require(settings, module)?;
    }
    let ident = id(method)?;
    let base = runtime.join(ident);
    let mut plan = json!({"id":ident,"generation":token,"kind":method["kind"],"method":method,
        "runtime":base,"directory":directory});
    match method["kind"].as_str().unwrap_or_default() {
        "vless" => {
            let path = base.join(format!("xray-{token}.json"));
            xray_config::write_managed(document, method, &settings.vault, &settings.xray, &path)?;
            plan["command"] = json!([settings.xray, "run", "-config", path]);
        }
        "telegram_ws" => {
            let selected = method["underlay"].as_str().unwrap_or("direct");
            let (interface, mark) = warp::underlay(document, selected)?;
            plan["egress"] = json!({"interface":interface,"mark":mark,
                "bootstrap":crate::catalog::bootstrap_for(settings.catalog_worker.as_deref())?});
        }
        "amnezia" => {
            let value = credential(&settings.vault, method)?;
            let raw = value["profile"]
                .as_str()
                .ok_or_else(|| invalid("Missing AmneziaWG profile"))?;
            let profile = awg::Profile::parse(raw, None)?;
            let native = resolved_awg(settings, document, &profile.native())?;
            storage::write(&base.join(format!("awg-{token}.conf")), native.as_bytes())?;
            plan["addresses"] = json!(profile.addresses);
            plan["mtu"] = json!(profile.mtu);
        }
        "warp" => {
            warp::ensure(settings, document, method, directory)?;
            let mut args = vec![
                "/usr/bin/usque".to_owned(),
                "-c".to_owned(),
                directory.join("warp.json").to_string_lossy().into_owned(),
                "nativetun".to_owned(),
                "--interface-name".to_owned(),
                method["interface"].as_str().unwrap().to_owned(),
                "--mtu".to_owned(),
                method["mtu"].as_u64().unwrap_or(1280).to_string(),
                "--always-reconnect".to_owned(),
                "--no-tunnel-ipv6".to_owned(),
                "--no-iproute2".to_owned(),
            ];
            if let Some(sni) = method["sni"].as_str() {
                args.extend(["--sni-address".to_owned(), sni.to_owned()]);
            }
            plan["command"] = json!(args);
        }
        "zapret" => {
            let queue = method["queue_num"].as_u64().unwrap() as u16;
            let strategy = method["strategy"].as_str().unwrap_or("hostfakesplit");
            let path = base.join(format!("nfqws-{token}.conf"));
            let config = zapret_profile(strategy, queue, None)?;
            storage::write(&path, config.as_bytes())?;
            let staged = base.join(format!("nfqws-check-{token}.conf"));
            storage::write(&staged, format!("{config}--dry-run\n").as_bytes())?;
            super::openwrt::command(
                "/opt/zapret-discord/nfqws2",
                &[&format!("@{}", staged.display())],
            )?;
            plan["command"] = json!(["/opt/zapret-discord/nfqws2", format!("@{}", path.display())]);
        }
        _ => return Err(invalid("Unknown managed method")),
    }
    storage::create_json(&base.join(format!("plan-{token}.json")), &plan)
}

fn resolved_awg(settings: &Settings, document: &Value, source: &str) -> io::Result<String> {
    if !source.lines().any(|line| line.starts_with("Endpoint=")) {
        return Ok(source.to_owned());
    }
    let wan = document["network"]["wan"].as_str().unwrap();
    let bootstrap = crate::catalog::bootstrap_for(settings.catalog_worker.as_deref())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut output = String::with_capacity(source.len());
        let mut answers = std::collections::BTreeMap::new();
        for line in source.lines() {
            if let Some(endpoint) = line.strip_prefix("Endpoint=") {
                let (host, port) = endpoint
                    .rsplit_once(':')
                    .ok_or_else(|| invalid("Invalid AWG tunnel endpoint"))?;
                if !answers.contains_key(host) {
                    let address =
                        crate::catalog::bootstrap::resolve_ipv4(wan, &bootstrap, host).await?;
                    answers.insert(host, address);
                }
                use std::fmt::Write;
                writeln!(output, "Endpoint={}:{}", answers[host], port).unwrap();
            } else {
                output.push_str(line);
                output.push('\n');
            }
        }
        Ok(output)
    })
}

fn active(runtime: &Path, id: &str, instance: &Instance) -> io::Result<bool> {
    Ok(
        supervisor::method_state(OsStr::new(id), OsStr::new(&instance.generation), runtime)?["running"]
            == true,
    )
}

fn stop(runtime: &Path, id: &str, instance: &Instance) -> io::Result<()> {
    supervisor::stop_method(OsStr::new(id), OsStr::new(&instance.generation), runtime)?;
    if let Some(pid) = instance.worker {
        crate::process::wait_for_exit(&[pid], Duration::from_secs(3))?;
    }
    Ok(())
}

fn start(runtime: &Path, state: &Path, method: Value, generation: &str) -> io::Result<()> {
    let mut instance = Instance {
        generation: generation.to_owned(),
        method,
        worker: None,
    };
    storage::write_json(state, &instance)?;
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(runtime.join(id(&instance.method)?).join("runner.log"))?;
    let id = id(&instance.method)?.to_owned();
    let mut process = Command::new(std::env::current_exe()?)
        .arg("method-runner")
        .arg(&id)
        .arg(generation)
        .arg(runtime)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()?;
    let outcome = (|| {
        instance.worker = Some(ProcessId::read(process.id())?);
        storage::write_json(state, &instance)?;
        let timeout = if instance.method["kind"] == "telegram_ws" {
            supervisor::TELEGRAM_START_TIMEOUT + Duration::from_secs(8)
        } else {
            START_WAIT
        };
        let deadline = Instant::now() + timeout;
        while !active(runtime, &id, &instance)? {
            if process.try_wait()?.is_some() || Instant::now() >= deadline {
                return Err(invalid("Managed method did not become ready"));
            }
            std::thread::sleep(POLL);
        }
        Ok(())
    })();
    if outcome.is_err() {
        if let Some(worker) = instance.worker {
            worker.signal(libc::SIGTERM)?;
            if crate::process::wait_for_exit(&[worker], Duration::from_secs(5)).is_err() {
                worker.signal(libc::SIGKILL)?;
            }
        } else {
            let _ = process.kill();
        }
        process.wait()?;
        supervisor::stop_method(OsStr::new(&id), OsStr::new(generation), runtime)?;
    }
    outcome
}

pub(super) fn zapret_profile(
    strategy: &str,
    queue: u16,
    benchmark_mark: Option<u32>,
) -> io::Result<String> {
    let tls = match strategy {
        "hostfakesplit" => "hostfakesplit:host=google.com:midhost=midsld:badsum",
        "multisplit" => "multisplit:pos=1,midsld",
        _ => return Err(invalid("Invalid Zapret strategy")),
    };
    let mut config = format!(
        concat!(
            "--qnum={}\n--ctrack-disable=0\n",
            "--lua-init=@/opt/zapret-discord/lua/zapret-lib.lua\n",
            "--lua-init=@/opt/zapret-discord/lua/zapret-antidpi.lua\n",
            "--filter-tcp=80,443,8443\n--payload=tls_client_hello\n--lua-desync={}\n",
            "--payload=http_req\n--lua-desync=multisplit:pos=method+2\n",
        ),
        queue, tls
    );
    if let Some(mark) = benchmark_mark {
        config.push_str(&format!("--fwmark={mark:#x}\n--debug=0\n"));
    } else {
        config.push_str(concat!(
            "--blob=quic_google:@/opt/zapret-discord/fake/quic_initial_www_google_com.bin\n",
            "--new\n--filter-udp=19294-19344,50000-65535\n--filter-l7=discord,stun\n",
            "--payload=stun,discord_ip_discovery\n--lua-desync=fake:blob=quic_google:repeats=6\n",
        ));
    }
    Ok(config)
}
mod warp;
