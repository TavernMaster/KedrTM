use super::{Settings, activation, generation, jobs, openwrt, operating, transports, update};
use crate::{catalog::storage, policy, process, transport::profiles::invalid};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const CATALOG: &str = "/usr/share/kedrtm/module-catalog.json";
const MARKERS: &str = "/usr/share/kedrtm/modules";
const APK: &str = "/usr/bin/apk";
const APK_LOCK_WAIT: &str = "45";
const FIELDS: &str = "name,version,installed-size,file-size";
const RESERVE: u64 = 4 << 20;
const INDEX_MAX_AGE: Duration = Duration::from_secs(300);
const INDEX_RETRY: Duration = Duration::from_secs(60);

#[derive(Deserialize, Serialize)]
struct Module {
    id: String,
    package: String,
    ram_mib: [u32; 2],
    dependencies: Vec<String>,
}

#[derive(Clone, Deserialize, Serialize)]
struct Package {
    name: String,
    version: String,
    #[serde(rename = "installed-size", default)]
    bytes: u64,
    #[serde(rename = "file-size", default)]
    download_bytes: u64,
}

#[derive(Deserialize, Serialize)]
struct Job {
    id: String,
    module: String,
    action: String,
    version: String,
    phase: String,
    error: Option<String>,
}

fn enabled(settings: &Settings) -> bool {
    settings.openwrt.is_some() && Path::new(CATALOG).is_file()
}

fn catalog() -> io::Result<Vec<Module>> {
    serde_json::from_str(include_str!(
        "../../../openwrt/defaults/module-catalog.json"
    ))
    .map_err(io::Error::from)
}

fn work(settings: &Settings) -> PathBuf {
    settings.jobs_root.join("modules")
}

fn index_lock(settings: &Settings) -> PathBuf {
    work(settings).join("index.lock")
}

pub(super) fn require(settings: &Settings, id: &str) -> io::Result<()> {
    if enabled(settings) && !module_files(id)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Install the KedrTM module {id} first"),
        ));
    }
    Ok(())
}

fn module_files(id: &str) -> io::Result<bool> {
    let path = Path::new(MARKERS).join(format!("{id}.json"));
    let Some(marker) = jobs::optional::<Value>(&path)? else {
        return Ok(false);
    };
    let paths: &[&str] = match id {
        "xray-rust" => &["/usr/libexec/kedrtm/xray-rust"],
        "vpn" => &["/usr/libexec/kedrtm/xray-lite", "/etc/init.d/kedrtm-vpn"],
        "compat" => &["/usr/libexec/kedrtm/kedrtm-compat"],
        "telegram_ws" if Path::new(process::TELEGRAM_PROGRAM).is_file() => {
            &[process::TELEGRAM_PROGRAM]
        }
        "telegram_ws" => &[process::PYTHON_PROGRAM, process::TELEGRAM_LEGACY],
        "amnezia" => &["/usr/bin/awg"],
        "warp" => &["/usr/bin/usque"],
        "zapret" => &[
            "/opt/zapret-discord/nfqws2",
            "/opt/zapret-discord/lua/zapret-lib.lua",
        ],
        _ => return Ok(false),
    };
    Ok(marker["abi"] == 1
        && marker["id"] == id
        && paths.iter().all(|path| Path::new(path).exists()))
}

pub(super) fn for_method(method: &Value) -> Option<&'static str> {
    match method["kind"].as_str()? {
        "amnezia" => Some("amnezia"),
        "telegram_ws" => Some("telegram_ws"),
        "warp" => Some("warp"),
        "zapret" => Some("zapret"),
        "anytls"
        | "http"
        | "shadowtls"
        | "shadowsocks"
        | "socks"
        | "ssh"
        | "trojan"
        | "vless"
        | "vmess"
        | crate::transport::profiles::subscription::KIND => Some("xray-rust"),
        _ => None,
    }
}

fn uses(settings: &Settings, document: &Value, module: &Module) -> io::Result<bool> {
    for method in document["methods"].as_array().into_iter().flatten() {
        if method["enabled"] == false {
            continue;
        }
        if for_method(method) == Some(module.id.as_str()) {
            return Ok(true);
        }
        if module.id == "compat"
            && for_method(method) == Some("xray-rust")
            && !transports::standalone_xray(method)
            && crate::transport::compat::requires_module(&settings.vault, method)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn invoke_apk(args: &[&str], duration: Duration) -> io::Result<Output> {
    let mut all = vec!["--no-progress", "--no-logfile", "--timeout", "12"];
    all.extend(args);
    openwrt::invoke_until(APK, &all, Instant::now() + duration)
}

fn checked(output: Output, operation: &'static str) -> io::Result<Vec<u8>> {
    if !output.status.success() {
        io::stderr().write_all(&output.stderr)?;
        io::stderr().write_all(&output.stdout)?;
        if output.stderr.split(|byte| *byte == b'\n').any(|line| {
            matches!(
                line.strip_prefix(b"ERROR: Unable to lock database: "),
                Some(b"Resource temporarily unavailable" | b"Interrupted system call")
            )
        }) {
            return Err(invalid(
                "APK package database is busy. Try again when the other operation finishes.",
            ));
        }
        return Err(invalid(operation));
    }
    Ok(output.stdout)
}

fn query(names: &[&str], installed: bool) -> io::Result<Vec<Package>> {
    let from = if installed {
        "installed"
    } else {
        "repositories"
    };
    let mut args = vec![
        "--no-network",
        "query",
        "--from",
        from,
        "--format",
        "json",
        "--fields",
        FIELDS,
    ];
    args.extend(names);
    let raw = checked(
        invoke_apk(&args, Duration::from_secs(8))?,
        "Could not read the APK package index",
    )?;
    serde_json::from_slice(&raw).map_err(io::Error::from)
}

fn filesystem(path: &str) -> io::Result<libc::statvfs> {
    use std::ffi::CString;
    let path = CString::new(path).unwrap();
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: The path is NUL-terminated and statvfs initializes the output on success.
    if unsafe { libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stats.assume_init() })
}

fn free(path: &str) -> io::Result<u64> {
    let stats = filesystem(path)?;
    Ok(stats.f_bavail.saturating_mul(stats.f_frsize))
}

fn active_policy(settings: &Settings, config: &Path) -> io::Result<Option<Value>> {
    activation::active_generation(settings, config)?
        .map(|id| {
            let prepared = generation::Generation::read(settings, &id)?;
            policy::load_file(&prepared.slots.policy).map(|(_, document)| document)
        })
        .transpose()
}

fn running(settings: &Settings, document: &Value, module: &Module) -> io::Result<bool> {
    for method in document["methods"].as_array().into_iter().flatten() {
        if for_method(method) == Some(module.id.as_str()) && transports::supported(method) {
            let status = transports::status(settings, method)?;
            if status["running"] == true || status["job_running"] == true {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn live_payloads() -> io::Result<BTreeSet<&'static str>> {
    let mut running = BTreeSet::new();
    for entry in fs::read_dir("/proc")?.flatten() {
        if !entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let path = entry.path();
        let Ok(exe) = fs::read_link(path.join("exe")) else {
            continue;
        };
        let Some(exe) = exe.to_str() else { continue };
        match exe.strip_suffix(" (deleted)").unwrap_or(exe) {
            "/usr/libexec/kedrtm/xray-lite" => {
                running.insert("vpn");
            }
            "/usr/libexec/kedrtm/xray-rust" => {
                running.insert("xray-rust");
            }
            "/usr/libexec/kedrtm/kedrtm-compat" => {
                running.insert("compat");
            }
            "/usr/bin/usque" => {
                running.insert("warp");
            }
            "/opt/zapret-discord/nfqws2" => {
                running.insert("zapret");
            }
            process::TELEGRAM_PROGRAM => {
                running.insert("telegram_ws");
            }
            path_to_exe if path_to_exe.starts_with(process::PYTHON_PROGRAM) => {
                let args = File::open(path.join("cmdline"))
                    .and_then(|file| policy::read_bounded(file, 32768));
                if args.is_ok_and(|args| {
                    args.split(|byte| *byte == 0)
                        .any(|arg| arg == process::TELEGRAM_LEGACY.as_bytes())
                }) {
                    running.insert("telegram_ws");
                }
            }
            _ => (),
        }
    }
    Ok(running)
}

fn policy_or_empty(settings: &Settings) -> io::Result<Value> {
    match policy::load_file(&settings.policy) {
        Ok((_, policy)) => Ok(policy),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Value::Null),
        Err(error) => Err(error),
    }
}

fn package_named<'a>(rows: &'a [Package], name: &str) -> Option<&'a Package> {
    rows.iter().find(|row| row.name == name)
}

pub(super) fn newer(installed: &str, available: &str) -> io::Result<bool> {
    if installed == available {
        return Ok(false);
    }
    let raw = checked(
        invoke_apk(
            &["version", "--test", available, installed],
            Duration::from_secs(4),
        )?,
        "Could not compare APK versions",
    )?;
    Ok(raw == b">\n")
}

fn read_job(path: &Path, lock: &Path) -> io::Result<Option<Job>> {
    let mut job = jobs::optional::<Job>(path)?;
    if job
        .as_ref()
        .is_some_and(|job| matches!(job.phase.as_str(), "queued" | "running"))
        && !jobs::held(lock)?
    {
        // The worker may have finished between the initial read and the lock check.
        let previous = job.as_ref().map(|job| job.id.as_str());
        let mut latest = jobs::optional::<Job>(path)?;
        if let Some(latest) = &mut latest
            && Some(latest.id.as_str()) == previous
            && matches!(latest.phase.as_str(), "queued" | "running")
        {
            latest.phase = "interrupted".to_owned();
        }
        job = latest;
    }
    Ok(job)
}

fn index_due(path: &Path, job: Option<&Job>) -> io::Result<bool> {
    let delay = match job.map(|job| job.phase.as_str()) {
        None => return Ok(true),
        Some("queued" | "running") => return Ok(false),
        Some("complete") => INDEX_MAX_AGE,
        Some(_) => INDEX_RETRY,
    };
    Ok(fs::metadata(path)?
        .modified()?
        .elapsed()
        .is_ok_and(|age| age >= delay))
}

fn list(settings: &Settings, config: &Path) -> io::Result<Value> {
    // Read terminal job status before the APK snapshots it describes.
    let job = read_job(&work(settings).join("state.json"), &settings.job_lock)?;
    let path = work(settings).join("index.json");
    let index = read_job(&path, &index_lock(settings))?;
    let due = index_due(&path, index.as_ref())?;
    let modules = catalog()?;
    let names: BTreeSet<_> = modules
        .iter()
        .flat_map(|m| {
            std::iter::once(m.package.as_str()).chain(m.dependencies.iter().map(String::as_str))
        })
        .collect();
    let names: Vec<_> = names.into_iter().collect();
    let installed = query(&names, true)?;
    let available = query(&names, false)?;
    let release_modules = update::module_release(settings)?;
    let baseline: Value = storage::read(Path::new(CATALOG))?;
    let desired = policy_or_empty(settings)?;
    let active = active_policy(settings, config)?;
    let live = live_payloads()?;
    let mut rows = Vec::new();
    for module in modules {
        let current = package_named(&installed, &module.package);
        let latest = package_named(&available, &module.package);
        if module.id == "vpn" && current.is_none() && latest.is_none() && baseline["vpn"].is_null() {
            continue;
        }
        let in_use = live.contains(module.id.as_str())
            || active
                .as_ref()
                .map(|p| uses(settings, p, &module))
                .transpose()?
                .unwrap_or(false)
            || running(settings, &desired, &module)?;
        let upgrade = match (current, latest) {
            (Some(current), Some(latest)) => newer(&current.version, &latest.version)?,
            _ => false,
        };
        let mut release_upgrade = None;
        let version_floor = if upgrade { latest } else { current };
        if let (Some(current), Some(release)) = (version_floor, &release_modules)
            && let Some(version) = release.version(&module.package)
            && newer(&current.version, version)?
        {
            release_upgrade = Some(json!({"version":version,"url":release.url(&module.package)}));
        }
        let (dependency_bytes, additional_dependency_bytes) =
            module
                .dependencies
                .iter()
                .fold((0_u64, 0_u64), |(present, missing), name| {
                    if let Some(package) = package_named(&installed, name) {
                        (present + package.bytes, missing)
                    } else {
                        (
                            present,
                            missing + package_named(&available, name).map_or(0, |p| p.bytes),
                        )
                    }
                });
        rows.push(json!({
            "id":module.id,"installed":current,"available":latest,"release_upgrade":release_upgrade,
            "release_bytes":baseline[&module.id]["bytes"],
            "ram_mib":module.ram_mib,"dependencies":module.dependencies,
            "dependency_bytes":dependency_bytes,"additional_dependency_bytes":additional_dependency_bytes,
            "ready":current.is_some() && module_files(&module.id)?,
            "in_use":in_use,"configured":uses(settings,&desired,&module)?,"upgrade":upgrade,
        }));
    }
    let disk = filesystem("/")?;
    let (ram_total, ram_used) = fs::read_to_string("/proc/meminfo")
        .ok()
        .as_deref()
        .and_then(memory_usage)
        .unzip();
    Ok(json!({
        "modules":rows,"job":job,"index":index,"index_due":due,
        "disk_free_bytes":disk.f_bavail.saturating_mul(disk.f_frsize),
        "disk_used_bytes":disk.f_blocks.saturating_sub(disk.f_bfree).saturating_mul(disk.f_frsize),
        "disk_total_bytes":disk.f_blocks.saturating_mul(disk.f_frsize),
        "ram_total_bytes":ram_total,"ram_used_bytes":ram_used
    }))
}

fn memory_usage(info: &str) -> Option<(u64, u64)> {
    let bytes = |key: &str| {
        let mut values = info
            .lines()
            .find_map(|line| line.strip_prefix(key))?
            .split_whitespace();
        let kib: u64 = values.next()?.parse().ok()?;
        (values.next()? == "kB").then(|| kib.saturating_mul(1024))
    };
    let total = bytes("MemTotal:")?;
    Some((total, total.saturating_sub(bytes("MemAvailable:")?)))
}

pub(super) fn rpc(
    settings: &Settings,
    config: &Path,
    method: &str,
    args: &Map<String, Value>,
) -> io::Result<Value> {
    if !enabled(settings) {
        return Err(invalid(
            "KedrTM module packages are unavailable on this installation",
        ));
    }
    match method {
        "modules_read" if args.is_empty() => list(settings, config),
        "module_action" if args.len() == 3 => {
            let field = |name| {
                args.get(name)
                    .and_then(Value::as_str)
                    .ok_or_else(|| invalid("Invalid module request"))
            };
            submit(
                settings,
                config,
                field("module")?,
                field("action")?,
                field("version")?,
            )
        }
        _ => Err(invalid("Invalid module RPC request")),
    }
}

fn submit(
    settings: &Settings,
    config: &Path,
    module: &str,
    action: &str,
    version: &str,
) -> io::Result<Value> {
    let valid = match action {
        "refresh" | "refresh-index" => module.is_empty() && version.is_empty(),
        "install" | "update" => {
            catalog()?.iter().any(|entry| entry.id == module)
                && !version.is_empty()
                && version.len() < 80
                && version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".+_~-".contains(&b))
        }
        "remove" => catalog()?.iter().any(|entry| entry.id == module) && version.is_empty(),
        _ => false,
    };
    if !valid {
        return Err(invalid("Invalid KedrTM module action"));
    }
    let directory = work(settings);
    storage::mkdirs(&directory)?;
    let index_refresh = action == "refresh-index";
    let index_lock = index_lock(settings);
    let (path, guard) = if index_refresh {
        let path = directory.join("index.json");
        let guard = match policy::acquire_lock(&index_lock, None) {
            Ok(lock) => lock,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Ok(json!({"phase":"running"}));
            }
            Err(error) => return Err(error),
        };
        let previous = jobs::optional::<Job>(&path)?;
        let delay = index_due(
            &path,
            previous
                .as_ref()
                .filter(|job| !matches!(job.phase.as_str(), "queued" | "running")),
        )?;
        if !delay {
            return Ok(serde_json::to_value(previous)?);
        }
        (path, guard)
    } else {
        let guard = policy::acquire_lock(&settings.job_lock, None)?;
        operating::require_terminal(settings, config)?;
        jobs::require_terminal(settings, config)?;
        (directory.join("state.json"), guard)
    };
    let id = storage::uuid()?;
    let mut job = Job {
        id: if index_refresh {
            format!("index-{id}")
        } else {
            id
        },
        module: module.to_owned(),
        action: action.to_owned(),
        version: version.to_owned(),
        phase: "queued".to_owned(),
        error: None,
    };
    storage::write_json(&path, &job)?;
    let log = directory.join(if index_refresh {
        "index.log"
    } else {
        "worker.log"
    });
    // Open with no-follow and truncate old diagnostics so each task has its own log.
    match fs::remove_file(&log) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    if let Err(error) = jobs::launch_worker(&log, &guard, |command| {
        command.arg("module-worker").arg(config).arg(&job.id);
    }) {
        job.phase = "failed".to_owned();
        job.error = Some("Could not start the module worker".to_owned());
        storage::write_json(&path, &job)?;
        return Err(error);
    }
    Ok(serde_json::to_value(job)?)
}

fn apply(settings: &Settings, config: &Path, job: &Job) -> io::Result<()> {
    if settings.package_fenced() {
        return Err(invalid("KedrTM package maintenance is active"));
    }
    if matches!(job.action.as_str(), "refresh" | "refresh-index") {
        let output = invoke_apk(
            &["--wait", APK_LOCK_WAIT, "update"],
            Duration::from_secs(145),
        )?;
        // APK can exit successfully when an index was skipped and other
        // repositories are still available.
        let skipped = [&output.stderr, &output.stdout].into_iter().any(|stream| {
            stream
                .split(|byte| *byte == b'\n')
                .any(|line| line.starts_with(b"WARNING:") || line.starts_with(b"ERROR:"))
        });
        if output.status.success() && skipped {
            io::stderr().write_all(&output.stderr)?;
            io::stderr().write_all(&output.stdout)?;
            return Err(invalid("Could not refresh all APK repositories"));
        }
        checked(output, "Could not refresh the APK repositories")?;
        return Ok(());
    }
    let benchmark = settings
        .benchmark_lock
        .clone()
        .unwrap_or_else(|| settings.job_lock.with_file_name("kedrtm-benchmark.lock"));
    let paths = [&settings.policy_lock, &settings.core_lock, &benchmark];
    let deadline = Instant::now() + Duration::from_secs(8);
    let _locks = loop {
        match paths
            .iter()
            .map(|path| policy::acquire_lock(path, None))
            .collect::<io::Result<Vec<_>>>()
        {
            Ok(locks) => break locks,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(140));
            }
            Err(error) => return Err(error),
        }
    };
    let module = catalog()?
        .into_iter()
        .find(|entry| entry.id == job.module)
        .ok_or_else(|| invalid("Unknown KedrTM module"))?;
    let desired = policy_or_empty(settings)?;
    if job.action != "install"
        && (live_payloads()?.contains(module.id.as_str())
            || running(settings, &desired, &module)?
            || active_policy(settings, config)?
                .as_ref()
                .map(|p| uses(settings, p, &module))
                .transpose()?
                .unwrap_or(false))
    {
        return Err(invalid(
            "The module is in use. Stop its methods and apply the updated policy first.",
        ));
    }
    if job.action == "remove" && uses(settings, &desired, &module)? {
        return Err(invalid(
            "Disable methods that require the module before removing it.",
        ));
    }
    change_package(&module, job)
}

fn change_package(module: &Module, job: &Job) -> io::Result<()> {
    let installed = query(&[&module.package], true)?;
    let current = package_named(&installed, &module.package);
    let pin = format!("{}={}", module.package, job.version);
    let mut args = match job.action.as_str() {
        "remove" if current.is_none() => return Ok(()),
        "remove" => {
            retain_dependencies(module)?;
            vec!["del", &module.package]
        }
        "install" | "update"
            if current.is_some_and(|package| package.version == job.version)
                && module_files(&module.id)? =>
        {
            return Ok(());
        }
        "install" | "update" => {
            if (job.action == "install") != current.is_none() {
                return Err(invalid(
                    "Installed module version changed. Refresh the list.",
                ));
            }
            let available = query(&[&module.package], false)?;
            let selected = package_named(&available, &module.package)
                .filter(|p| p.version == job.version)
                .ok_or_else(|| {
                    invalid("Module release changed or is unavailable. Refresh the list.")
                })?;
            if let Some(old) = current
                && !newer(&old.version, &selected.version)?
            {
                return Err(invalid("The module repository has no newer release"));
            }
            vec!["add", &pin]
        }
        _ => return Err(invalid("Invalid APK module action")),
    };
    let mut closure = Vec::<Package>::new();
    if job.action != "remove" {
        // Preserve shared OpenWrt tools and drivers when uninstalling the module.
        args.extend(dependencies_without_root(module)?);
        let world = fs::read_to_string("/etc/apk/world")?;
        let mut query = vec![
            "--no-network",
            "query",
            "--recursive",
            "--format",
            "json",
            "--fields",
            FIELDS,
            "--",
        ];
        // An APK add replaces the old constraint for the requested package.
        query.extend(
            world
                .lines()
                .filter(|line| !line.is_empty() && world_name(line) != module.package),
        );
        query.extend(args.iter().skip(1).copied());
        let raw = checked(
            invoke_apk(&query, Duration::from_secs(10))?,
            "Could not resolve APK module dependencies",
        )?;
        closure = serde_json::from_slice(&raw)?;
        if package_named(&closure, &module.package).is_none_or(|p| p.version != job.version) {
            return Err(invalid(
                "Could not resolve the requested version with installed packages",
            ));
        }
    }
    let mut simulate = vec!["--simulate", "--no-network"];
    simulate.extend(&args);
    let plan = checked(
        invoke_apk(&simulate, Duration::from_secs(10))?,
        "APK could not resolve the module transaction",
    )?;
    let touched = transaction(
        &String::from_utf8_lossy(&plan),
        module,
        &job.action,
        &closure,
    )?;
    if job.action != "remove" {
        let names: Vec<_> = touched.iter().map(String::as_str).collect();
        let (disk, download) =
            names
                .into_iter()
                .try_fold((RESERVE, 0_u64), |(disk, download), name| {
                    let package = package_named(&closure, name).ok_or_else(|| {
                        invalid("A module package is missing from the repository index")
                    })?;
                    Ok::<_, io::Error>((
                        disk.saturating_add(package.bytes),
                        download.saturating_add(package.download_bytes),
                    ))
                })?;
        if free("/")? < disk || free("/tmp")? < download.saturating_add(RESERVE) {
            return Err(invalid(
                "Not enough free space to stage the module packages",
            ));
        }
    }
    commit(&args)?;
    let installed = query(&[&module.package], true)?;
    let current = package_named(&installed, &module.package);
    if job.action == "remove" && current.is_none()
        || current.is_some_and(|p| p.version == job.version) && module_files(&module.id)?
    {
        return Ok(());
    }
    Err(invalid(
        "APK did not finish applying the module transaction",
    ))
}

fn dependencies_without_root(module: &Module) -> io::Result<Vec<&str>> {
    if module.dependencies.is_empty() {
        return Ok(Vec::new());
    }
    let world = fs::read_to_string("/etc/apk/world")?;
    Ok(module
        .dependencies
        .iter()
        .map(String::as_str)
        .filter(|name| !world.lines().any(|line| world_name(line) == *name))
        .collect())
}

fn world_name(line: &str) -> &str {
    line.split(['=', '~', '<', '>', '@'])
        .next()
        .unwrap_or_default()
}

fn retain_dependencies(module: &Module) -> io::Result<()> {
    let dependencies = dependencies_without_root(module)?;
    if dependencies.is_empty() {
        return Ok(());
    }
    let mut keep = vec!["--no-network", "add"];
    keep.extend(dependencies);
    let mut dry = vec!["--simulate"];
    dry.extend(&keep);
    let plan = checked(
        invoke_apk(&dry, Duration::from_secs(10))?,
        "Could not retain shared module dependencies",
    )?;
    if String::from_utf8_lossy(&plan)
        .lines()
        .any(|line| line.trim_start().starts_with('('))
    {
        return Err(invalid(
            "Retaining shared dependencies would change other packages",
        ));
    }
    commit(&keep)
}

fn transaction(
    plan: &str,
    module: &Module,
    action: &str,
    closure: &[Package],
) -> io::Result<Vec<String>> {
    let mut touched = Vec::new();
    for line in plan.lines().map(str::trim) {
        let Some((counter, change)) = line
            .strip_prefix('(')
            .and_then(|line| line.split_once(") "))
        else {
            continue;
        };
        if !counter.split_once('/').is_some_and(|(a, b)| {
            a.trim().parse::<u32>().is_ok() && b.trim().parse::<u32>().is_ok()
        }) {
            return Err(invalid("Could not identify the APK transaction"));
        }
        let mut parts = change.split_ascii_whitespace();
        let verb = parts.next().unwrap_or_default();
        let name = parts.next().unwrap_or_default();
        let safe = if name == module.package {
            matches!(
                (action, verb),
                ("install", "Installing") | ("update", "Upgrading") | ("remove", "Purging")
            )
        } else {
            action != "remove"
                && verb == "Installing"
                && name != "luci-app-kedrtm"
                && !name.starts_with("kedrtm-module-")
                && name != "podkop"
                && !name.starts_with("luci-app-podkop")
                && package_named(closure, name).is_some()
        };
        if !safe {
            return Err(invalid(
                "APK would modify packages outside this module and its missing dependencies",
            ));
        }
        touched.push(name.to_owned());
    }
    if !touched.iter().any(|name| name == &module.package) {
        return Err(invalid("APK did not plan the requested module change"));
    }
    Ok(touched)
}

fn commit(args: &[&str]) -> io::Result<()> {
    let output = Command::new(APK)
        .args([
            "--no-progress",
            "--timeout",
            "15",
            "--wait",
            APK_LOCK_WAIT,
            "--cache-predownload",
        ])
        .args(args)
        .stdin(Stdio::null())
        .output()?;
    if output.status.success() {
        io::stderr().write_all(&output.stderr)?;
    }
    io::stdout().write_all(&checked(output, "APK rejected the module transaction")?)?;
    Ok(())
}

pub(super) fn worker(settings: &Settings, config: &Path, id: &str, fd: i32) -> io::Result<()> {
    let index_refresh = id.starts_with("index-");
    let index_lock = index_lock(settings);
    let lock = if index_refresh {
        &index_lock
    } else {
        &settings.job_lock
    };
    let _lock = policy::acquire_lock(lock, Some(fd))?;
    // SAFETY: acquire_lock validated and duplicated the inherited descriptor.
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
    let path = work(settings).join(if index_refresh {
        "index.json"
    } else {
        "state.json"
    });
    let mut job: Job = storage::read(&path)?;
    if job.id != id
        || job.phase != "queued"
        || (job.action == "refresh-index") != index_refresh
        || !enabled(settings)
    {
        return Err(invalid("Invalid module worker state"));
    }
    job.phase = "running".to_owned();
    storage::write_json(&path, &job)?;
    let result = apply(settings, config, &job);
    job.phase = if result.is_ok() { "complete" } else { "failed" }.to_owned();
    job.error = result.as_ref().err().map(ToString::to_string);
    storage::write_json(&path, &job)?;
    result
}
