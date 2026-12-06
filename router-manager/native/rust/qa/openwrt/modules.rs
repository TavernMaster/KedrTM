use super::{
    CONFIG, RECOVERY, RECOVERY_MARKER, command, guard, private_json, process, read_json, require,
    write_private,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

const ROOT: &str = "/root/kedrtm-module-fixture";
const MARKER: (&str, &str) = (
    "/root/kedrtm-module-fixture/isolated-openwrt",
    "Isolated KedrTM module test guest",
);
const REPOSITORY: &str = "/etc/apk/repositories.d/kedr-module-fixture.list";
const STATE: &str = "/usr/share/kedrtm/modules";
const V1: &str = "0.4.1-r1";
const V2: &str = "0.4.1-r2";
const MODULES: [&str; 6] = [
    "xray-rust",
    "telegram_ws",
    "amnezia",
    "zapret",
    "warp",
    "compat",
];

type Rows = BTreeMap<String, Value>;

fn rpc(method: &str, payload: Value) -> io::Result<Value> {
    let bytes = command(
        &[
            "ubus",
            "-t",
            "8",
            "call",
            "luci.kedrtm",
            method,
            &payload.to_string(),
        ],
        10,
    )?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn listing() -> io::Result<(Value, Rows)> {
    let reply = rpc("modules_read", json!({}))?;
    require(
        reply.get("error").is_none() && reply["disk_free_bytes"].as_u64().unwrap_or(0) > 0,
        || format!("Invalid module inventory: {reply}"),
    )?;
    let mut rows = Rows::new();
    let modules = reply["modules"]
        .as_array()
        .ok_or_else(|| io::Error::other("Missing module rows"))?;
    for row in modules {
        let id = row["id"]
            .as_str()
            .ok_or_else(|| io::Error::other("Module has no ID"))?;
        require(rows.insert(id.to_owned(), row.clone()).is_none(), || {
            format!("Duplicate module {id}")
        })?;
    }
    require(
        MODULES.iter().all(|&id| rows.contains_key(id)) && rows.len() == MODULES.len(),
        || format!("Unexpected module list: {:?}", rows.keys()),
    )?;
    Ok((reply["job"].clone(), rows))
}

fn request(module: &str, action: &str, version: &str) -> io::Result<Value> {
    rpc(
        "module_action",
        json!({"module":module,"action":action,"version":version}),
    )
}

fn queued(job: &Value) -> io::Result<()> {
    require(job["phase"] == "queued" && job["id"].is_string(), || {
        format!("Module request was not queued: {job}")
    })
}

fn wait_job(submitted: &Value, expected: &str) -> io::Result<(Rows, Value)> {
    let deadline = Instant::now() + Duration::from_secs(135);
    while Instant::now() < deadline {
        let (job, rows) = listing()?;
        if job["id"] == submitted["id"]
            && !matches!(job["phase"].as_str(), Some("queued" | "running"))
        {
            require(job["phase"] == expected, || {
                format!("Unexpected module job result: {job}")
            })?;
            return Ok((rows, job));
        }
        thread::sleep(Duration::from_millis(400));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("Module job did not finish: {submitted}"),
    ))
}

fn act(module: &str, action: &str, version: &str, expected: &str) -> io::Result<(Rows, Value)> {
    for _ in 0..25 {
        let job = request(module, action, version)?;
        if job["error"] != "Another KedrTM policy edit is running" {
            queued(&job)?;
            return wait_job(&job, expected);
        }
        thread::sleep(Duration::from_millis(300));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("The policy stayed busy for {action} {module}"),
    ))
}

fn lock(path: impl AsRef<Path>) -> io::Result<File> {
    let descriptor = File::open(path)?;
    if unsafe { libc::flock(descriptor.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(descriptor)
}

fn apk_removing(package: &[u8]) -> io::Result<bool> {
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let bytes = match fs::read(entry.path().join("cmdline")) {
            Ok(bytes) => bytes,
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(libc::ESRCH) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        let args: Vec<_> = bytes.split(|&byte| byte == 0).collect();
        if args.first() == Some(&b"/usr/bin/apk".as_slice())
            && args.ends_with(&[b"del", package, b""])
            && !args.contains(&b"--simulate".as_slice())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn remove_with_apk_busy() -> io::Result<(Rows, Value)> {
    let lock = lock("/lib/apk/db/lock")?;
    let job = request("telegram_ws", "remove", "")?;
    queued(&job)?;
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        let (active, rows) = listing()?;
        require(
            active["id"] == job["id"]
                && matches!(active["phase"].as_str(), Some("queued" | "running"))
                && rows["telegram_ws"]["installed"].is_object(),
            || format!("The Telegram removal did not wait with the package installed: {active}"),
        )?;
        if apk_removing(b"kedrtm-module-telegram")? {
            drop(lock);
            return wait_job(&job, "complete");
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "APK did not reach the locked Telegram removal",
    ))
}

fn installed(row: &Value, version: Option<&str>) -> io::Result<()> {
    let id = row["id"]
        .as_str()
        .ok_or_else(|| io::Error::other("Missing module ID"))?;
    let marker = Path::new(STATE).join(format!("{id}.json"));
    let state = &row["installed"];
    let matches = match version {
        Some(version) => {
            state["version"] == version
                && row["ready"] == true
                && state["installed-size"].as_u64().unwrap_or(0) > 0
                && read_json(&marker)?["version"] == version
        }
        None => row.get("installed") == Some(&Value::Null) && !marker.exists(),
    };
    require(matches, || {
        format!("Unexpected installed state for {id}: {row}")
    })
}

fn flows() -> io::Result<()> {
    let reply: Value = serde_json::from_slice(&process::run(
        Command::new("ip")
            .args(["netns", "exec", "kf_client"])
            .arg(env::current_exe()?)
            .arg("client"),
        40,
    )?)?;
    require(
        reply == read_json(Path::new(RECOVERY).join("flows.before.json"))?,
        || format!("LAN traffic changed: {reply}"),
    )
}

fn status() -> io::Result<Value> {
    let output = command(
        &[
            "/usr/libexec/kedrtm/kedrtm-rust",
            "core-runtime",
            CONFIG,
            "status",
        ],
        30,
    )?;
    Ok(serde_json::from_slice(&output)?)
}

fn set_repo(version: &str) -> io::Result<()> {
    require(matches!(version, "r1" | "r2" | "missing"), || {
        "Unknown fixture repository".into()
    })?;
    fs::write(REPOSITORY, format!("{ROOT}/repo-{version}/packages.adb\n"))
}

fn change_repo(version: &str) -> io::Result<()> {
    set_repo(version)?;
    let (_, job) = act("", "refresh", "", "complete")?;
    require(job["module"] == "", || {
        format!("Unexpected repository job: {job}")
    })
}

fn config_path(settings: &Value, key: &str) -> io::Result<PathBuf> {
    settings[key]
        .as_str()
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other(format!("Missing {key} in the controller settings")))
}

fn job_protection(settings: &Value) -> io::Result<()> {
    {
        let _lock = lock(config_path(settings, "job_lock")?)?;
        let reply = request("warp", "remove", "")?;
        require(reply.get("error").is_some(), || {
            format!("Concurrent job admitted: {reply}")
        })?;
    }
    for (module, action, version) in [
        ("luci-app-kedrtm", "remove", ""),
        ("warp", "install", "; whoami"),
    ] {
        let reply = request(module, action, version)?;
        require(reply.get("error").is_some(), || {
            format!("Invalid request admitted: {reply}")
        })?;
    }
    let job = {
        let _lock = lock(config_path(settings, "policy_lock")?)?;
        let job = request("compat", "remove", "")?;
        queued(&job)?;
        thread::sleep(Duration::from_millis(900));
        job
    };
    let (rows, _) = wait_job(&job, "complete")?;
    installed(&rows["compat"], None)?;
    let (rows, _) = act("compat", "install", V1, "complete")?;
    installed(&rows["compat"], Some(V1))
}

fn process_protection() -> io::Result<()> {
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port();
    let config = Path::new(ROOT).join("unused-xray.json");
    private_json(
        &config,
        &json!({
            "inbounds":[{"tag":"test","listen":"127.0.0.1","port":port,"protocol":"socks",
                         "settings":{"auth":"noauth","udp":true}}],
            "outbounds":[{"tag":"local","protocol":"freedom"}]
        }),
    )?;
    let mut xray = Command::new("/usr/libexec/kedrtm/xray-rust")
        .args(["run", "-config"])
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let proof = (|| {
        for _ in 0..30 {
            if listing()?.1["xray-rust"]["in_use"] == true {
                break;
            }
            thread::sleep(Duration::from_millis(200));
        }
        let (rows, job) = act("xray-rust", "remove", "", "failed")?;
        require(
            rows["xray-rust"]["in_use"] == true
                && job["error"]
                    .as_str()
                    .is_some_and(|error| error.contains("in use"))
                && xray.try_wait()?.is_none(),
            || format!("Running xray was not protected: {job}"),
        )
    })();
    let shutdown = (|| -> io::Result<()> {
        if xray.try_wait()?.is_none()
            && unsafe { libc::kill(xray.id() as libc::pid_t, libc::SIGTERM) } != 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if xray.try_wait()?.is_some() {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(50));
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Test xray did not exit after SIGTERM",
        ))
    })();
    if shutdown.is_err() {
        let _ = xray.kill();
        let _ = xray.wait();
    }
    proof.and(shutdown)
}

fn missing_update() -> io::Result<()> {
    let path = Path::new(ROOT).join(format!("repo-r2/kedrtm-module-xray-{V2}.apk"));
    let saved = path.with_extension("saved");
    require(!saved.exists(), || {
        "An interrupted xray fixture update needs the original APK restored".into()
    })?;
    fs::rename(&path, &saved)?;
    let proof = (|| {
        let (rows, job) = act("xray-rust", "update", V2, "failed")?;
        require(
            job["error"]
                .as_str()
                .is_some_and(|error| error.contains("APK rejected the module transaction")),
            || format!("Unexpected missing APK result: {job}"),
        )?;
        installed(&rows["xray-rust"], Some(V1))
    })();
    proof.and(fs::rename(&saved, &path))
}

fn methods(policy: &mut Value) -> io::Result<&mut Vec<Value>> {
    policy["methods"]
        .as_array_mut()
        .ok_or_else(|| io::Error::other("Missing fixture methods"))
}

fn next_id(methods: &[Value]) -> io::Result<String> {
    let used: BTreeSet<_> = methods
        .iter()
        .filter_map(|method| method["id"].as_str())
        .collect();
    (1..=used.len() + 1)
        .map(|index| format!("m_{index:012x}"))
        .find(|id| !used.contains(id.as_str()))
        .ok_or_else(|| io::Error::other("Could not allocate test method ID"))
}

fn configured_protection(path: &Path, baseline: &[u8]) -> io::Result<()> {
    let mut document: Value = serde_json::from_slice(baseline)?;
    let rows = methods(&mut document)?;
    let id = next_id(rows)?;
    rows.push(
        json!({"id":id,"label":"Module protection fixture","kind":"warp","managed":true,
        "enabled":true,"interface":"ktwrp99","credential_ref":format!("c_{}", "a".repeat(32))}),
    );
    private_json(path, &document)?;
    let proof = (|| {
        let (rows, job) = act("warp", "remove", "", "failed")?;
        require(
            rows["warp"]["configured"] == true
                && job["error"]
                    .as_str()
                    .is_some_and(|error| error.contains("require the module")),
            || format!("Configured WARP was not protected: {job}"),
        )?;
        installed(&rows["warp"], Some(V2))
    })();
    proof.and(write_private(path, baseline))
}

fn check(settings: &Value) -> io::Result<Value> {
    let policy = config_path(settings, "policy")?;
    let baseline = fs::read(&policy)?;
    let network = fs::read("/etc/config/network")?;
    let nft = ["nft", "list", "table", "inet", "ktfixture"];
    let firewall = command(&nft, 30)?;
    let before = status()?;
    require(
        before["running"] == true && before["capture_applied"] == true,
        || format!("No active LAN runtime: {before}"),
    )?;
    flows()?;

    change_repo("r1")?;
    for row in listing()?.1.values() {
        installed(row, Some(V1))?;
        let low = row["ram_mib"][0].as_f64().unwrap_or(0.0);
        let high = row["ram_mib"][1].as_f64().unwrap_or(0.0);
        require(
            row["available"]["version"] == V1 && low > 0.0 && high >= low,
            || format!("Invalid fixture metadata: {row}"),
        )?;
    }
    println!("Verified all six installed module packages");
    job_protection(settings)?;
    println!(
        "Concurrent requests, invalid requests and temporary policy locks behaved as expected"
    );

    for id in MODULES {
        let (rows, _) = if id == "telegram_ws" {
            remove_with_apk_busy()?
        } else {
            act(id, "remove", "", "complete")?
        };
        installed(&rows[id], None)?;
        require(
            rows[id]["available"]["installed-size"]
                .as_u64()
                .unwrap_or(0)
                > 0
                && status()? == before,
            || format!("Routing status or the available size changed during removal of {id}"),
        )?;
    }
    flows()?;
    println!("Removed all six unused modules including Telegram after the APK lock was released");
    for id in MODULES {
        let (rows, _) = act(id, "install", V1, "complete")?;
        installed(&rows[id], Some(V1))?;
    }
    flows()?;
    process_protection()?;

    change_repo("r2")?;
    missing_update()?;
    flows()?;
    println!("Unavailable update left xray-rust intact");
    for id in MODULES {
        let (rows, _) = act(id, "update", V2, "complete")?;
        installed(&rows[id], Some(V2))?;
    }
    flows()?;
    configured_protection(&policy, &baseline)?;
    for id in MODULES {
        let (rows, _) = act(id, "remove", "", "complete")?;
        installed(&rows[id], None)?;
    }
    flows()?;
    require(
        fs::read(&policy)? == baseline
            && fs::read("/etc/config/network")? == network
            && command(&nft, 30)? == firewall
            && status()? == before,
        || "Policy, network, firewall or running core changed".into(),
    )?;
    let apk_world = fs::read_to_string("/etc/apk/world")?;
    for package in [
        "amneziawg-tools",
        "kmod-amneziawg",
        "python3",
        "libopenssl3",
        "kmod-nft-queue",
        "kmod-tun",
    ] {
        require(
            apk_world
                .lines()
                .any(|line| line.split('=').next() == Some(package)),
            || format!("Missing shared APK dependency {package}"),
        )?;
    }
    let report = json!({
        "slots":MODULES.len(),"installed_versions":[V1,V2],"apk_database_lock_waited":true,
        "any_working_module_removed_only_when_unused":true,"running_module_process_protected":true,
        "missing_apk_kept_old_version":true,"global_concurrent_job_rejected":true,
        "temporary_policy_lock_retried":true,"policy_network_nft_and_lan_flows_preserved":true,
        "shared_openwrt_dependencies_retained":true
    });
    private_json(&Path::new(ROOT).join("result.json"), &report)?;
    Ok(report)
}

fn browser_seed(settings: &Value) -> io::Result<()> {
    let path = config_path(settings, "policy")?;
    let mut document = read_json(&path)?;
    for (kind, field, value) in [
        ("amnezia", "interface", json!("qaawg111")),
        ("zapret", "queue_num", json!(241)),
        ("warp", "interface", json!("qawarp111")),
    ] {
        act(kind, "install", V2, "complete")?;
        let rows = methods(&mut document)?;
        let label = format!("QA {kind}");
        rows.retain(|method| method["label"] != label);
        let mut method = json!({"id":next_id(rows)?,"label":label,"kind":kind,"managed":true,
            "enabled":true,"autostart":false});
        method[field] = value;
        rows.push(method);
    }
    private_json(&path, &document)
}

pub(super) fn run(args: &[String]) -> io::Result<Option<Value>> {
    guard(&[RECOVERY_MARKER])?;
    guard(&[MARKER])?;
    let settings = read_json(CONFIG)?;
    match args {
        [action] if action == "check" => check(&settings).map(Some),
        [action] if action == "browser-seed" => {
            browser_seed(&settings)?;
            Ok(None)
        }
        [action, version] if action == "browser-repo" => {
            let index = config_path(&settings, "jobs_root")?.join("modules/index.json");
            set_repo(version)?;
            match OpenOptions::new().write(true).open(index) {
                Ok(file) => {
                    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1);
                    file.set_times(FileTimes::new().set_accessed(old).set_modified(old))?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            Ok(None)
        }
        _ => Err(io::Error::other("Unknown module fixture action")),
    }
}
