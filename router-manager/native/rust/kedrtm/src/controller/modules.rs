mod power;

pub(super) use power::{default_journal_off, disabled, disabled_methods};

use super::{Settings, activation, generation, jobs, openwrt, operating, transports, update, vpn};
use crate::{catalog::storage, policy, process, transport::profiles::invalid};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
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
    #[serde(default)]
    built_in: bool,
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

pub(super) fn modular(settings: &Settings) -> bool {
    settings.openwrt.is_some() && Path::new(CATALOG).is_file()
}

fn catalog() -> io::Result<Vec<Module>> {
    serde_json::from_str(include_str!("../../../../../../modules/catalog.json"))
        .map_err(io::Error::from)
}

fn work(settings: &Settings) -> PathBuf {
    settings.jobs_root.join("modules")
}

fn index_lock(settings: &Settings) -> PathBuf {
    work(settings).join("index.lock")
}

pub(super) fn require(settings: &Settings, id: &str) -> io::Result<()> {
    if power::disabled(settings, id)? {
        return Err(invalid("The KedrTM module is switched off"));
    }
    if modular(settings) && !module_files(id)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Install the KedrTM module {id} first"),
        ));
    }
    Ok(())
}

pub(super) fn availability(settings: &Settings) -> io::Result<Value> {
    let modular = modular(settings);
    let disabled = power::disabled_modules(settings)?;
    let mut result = Map::new();
    for module in catalog()? {
        let id = module.id.as_str();
        if (!modular && id != "vpn") || module_files(id).unwrap_or(false) {
            let active = !disabled.contains(id);
            result.insert(module.id, json!(active));
        }
    }
    Ok(Value::Object(result))
}

fn module_files(id: &str) -> io::Result<bool> {
    let path = Path::new(MARKERS).join(format!("{id}.json"));
    let Some(marker) = jobs::optional::<Value>(&path)? else {
        return Ok(false);
    };
    let paths: &[&str] = match id {
        "xray-rust" => &["/usr/libexec/kedrtm/xray-rust"],
        "vpn" => &["/usr/libexec/kedrtm/xray-lite", "/etc/init.d/kedrtm-vpn"],
        "journal" => &[
            "/usr/libexec/kedrtm/kedrtm-journal.init",
            "/usr/libexec/rpcd/luci.kedrtm-journal",
            "/www/luci-static/resources/routermanager/journal/connections_v1.js",
        ],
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
    for_kind(method["kind"].as_str()?)
}

pub(super) fn for_kind(kind: &str) -> Option<&'static str> {
    match kind {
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
            &["version", "-t", available, installed],
            Duration::from_secs(4),
        )?,
        "Could not compare APK versions",
    )?;
    match String::from_utf8_lossy(&raw).trim() {
        ">" => Ok(true),
        "<" | "=" => Ok(false),
        _ => Err(invalid("Could not compare APK versions")),
    }
}

pub(super) fn release_updates(
    release: Option<&update::ModuleRelease>,
) -> io::Result<Option<std::collections::BTreeMap<String, String>>> {
    let mut updates = std::collections::BTreeMap::new();
    let Some(release) = release else {
        return Ok(Some(updates));
    };
    let modules = catalog()?;
    let names: Vec<_> = modules
        .iter()
        .filter(|module| !module.built_in)
        .map(|module| module.package.as_str())
        .collect();
    let installed = query(&names, true)?;
    for module in modules.into_iter().filter(|module| !module.built_in) {
        if let (Some(package), Some(version)) = (
            package_named(&installed, &module.package),
            release.version(&module.package),
        ) {
            if newer(version, &package.version)? {
                return Ok(None);
            }
            if newer(&package.version, version)? {
                updates.insert(module.id, module.package);
            }
        }
    }
    Ok(Some(updates))
}

pub(super) fn release_versions(packages: &[(&str, &str)]) -> io::Result<bool> {
    let names = packages.iter().map(|(name, _)| *name).collect::<Vec<_>>();
    let installed = query(&names, true)?;
    Ok(packages.iter().all(|(name, version)| {
        package_named(&installed, name).is_some_and(|p| p.version == *version)
    }))
}

pub(super) fn release_completed(
    settings: &Settings,
    release: Option<&update::ModuleRelease>,
    ids: &BTreeSet<String>,
) -> io::Result<bool> {
    let Some(release) = release else {
        return Ok(false);
    };
    if ids.is_empty() || resume_path(settings).exists() {
        return Ok(false);
    }
    let modules = catalog()?;
    let names = modules
        .iter()
        .filter(|module| !module.built_in && ids.contains(&module.id))
        .map(|module| module.package.as_str())
        .collect::<Vec<_>>();
    if names.len() != ids.len() {
        return Ok(false);
    }
    let installed = query(&names, true)?;
    Ok(names.iter().all(|name| {
        release.version(name).is_some_and(|version| {
            package_named(&installed, name).is_some_and(|package| package.version == version)
        })
    }))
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
    let github = update::rpc(settings, config, None, false)
        .unwrap_or_else(|error| json!({"phase":"idle","error":error.to_string()}));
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
    // Repository metadata is optional and used for local dependency estimates.
    let available = query(&names, false).unwrap_or_default();
    let release_modules = update::module_release(settings)?;
    let baseline: Value = storage::read(Path::new(CATALOG))?;
    let desired = policy_or_empty(settings)?;
    let active = active_policy(settings, config)?;
    let live = live_payloads()?;
    let mut rows = Vec::new();
    for module in modules {
        let mut current = package_named(&installed, &module.package).cloned();
        if module.built_in && let Some(package) = &mut current {
            package.bytes = baseline[&module.id]["bytes"].as_u64().unwrap_or_default();
        }
        let current = current.as_ref();
        let release_modules = release_modules.as_ref().filter(|_| !module.built_in);
        let latest = (!module.built_in)
            .then(|| package_named(&available, &module.package))
            .flatten();
        let release = release_modules.and_then(|release| {
            release.version(&module.package).map(|version| {
                json!({"version":version,"url":release.url(&module.package),
                    "download_bytes":release.size(&module.package)})
            })
        });
        if module.id == "vpn"
            && current.is_none()
            && latest.is_none()
            && release.is_none()
            && baseline["vpn"].is_null()
        {
            continue;
        }
        let enabled = !power::disabled(settings, &module.id)?;
        let in_use = live.contains(module.id.as_str())
            || enabled
                && active
                    .as_ref()
                    .map(|p| uses(settings, p, &module))
                    .transpose()?
                    .unwrap_or(false)
            || running(settings, &desired, &module)?;
        let upgrade = match (current, latest) {
            (Some(current), Some(latest)) => newer(&current.version, &latest.version)?,
            _ => false,
        };
        let release_upgrade = match (current, release_modules.and_then(|r| r.version(&module.package))) {
            (Some(current), Some(version)) if newer(&current.version, version)? => release.as_ref(),
            _ => None,
        };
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
            "id":module.id,"installed":current,"available":latest,"release":release,"release_upgrade":release_upgrade,
            "built_in":module.built_in,
            "release_bytes":baseline[&module.id]["bytes"],
            "ram_mib":module.ram_mib,"dependencies":module.dependencies,
            "dependency_bytes":dependency_bytes,"additional_dependency_bytes":additional_dependency_bytes,
            "ready":current.is_some() && module_files(&module.id)?,
            "enabled":enabled,
            "in_use":in_use,"configured":enabled && uses(settings,&desired,&module)?,"upgrade":upgrade,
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
        "release_checking":github["phase"] == "checking",
        "release_error":if github["phase"] == "idle" { github["error"].as_str() } else { None },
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
    if !modular(settings) {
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
        "install" | "install-release" | "update" => {
            catalog()?.iter().any(|entry| entry.id == module && !entry.built_in)
                && !version.is_empty()
                && version.len() < 80
                && version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".+_~-".contains(&b))
        }
        "remove" => catalog()?.iter().any(|entry| entry.id == module && !entry.built_in) && version.is_empty(),
        "enable" | "disable" => {
            catalog()?.iter().any(|entry| entry.id == module) && version.is_empty()
        }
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
    let locks = operation_locks(settings)?;
    let module = catalog()?
        .into_iter()
        .find(|entry| entry.id == job.module)
        .ok_or_else(|| invalid("Unknown KedrTM module"))?;
    recover_locked(settings, config, &locks)?;
    power::recover_locked(settings, config, &locks)?;
    if matches!(job.action.as_str(), "enable" | "disable") {
        return power::change(settings, config, &locks, &module, job.action == "enable");
    }
    if module.built_in {
        return Err(invalid("The built-in KedrTM component is managed with the main package"));
    }
    if job.action == "install-release" {
        return install_release(&module, &job.version);
    }
    let desired = policy_or_empty(settings)?;
    if job.action == "remove" {
        require_unused(settings, config, std::iter::once(&module))?;
    }
    if job.action == "remove"
        && !power::disabled(settings, &module.id)?
        && uses(settings, &desired, &module)?
    {
        return Err(invalid(
            "Disable methods that require the module before removing it.",
        ));
    }
    change_package(&module, job, |args| {
        if job.action == "update" {
            with_quiesced(settings, config, &locks, [module.id.as_str()], || {
                commit(args)
            })
        } else {
            commit(args)
        }
    })
}

pub(super) struct OperationLocks {
    _policy: File,
    core: File,
    _benchmark: File,
}

pub(super) fn operation_locks(settings: &Settings) -> io::Result<OperationLocks> {
    let benchmark = settings
        .benchmark_lock
        .clone()
        .unwrap_or_else(|| settings.job_lock.with_file_name("kedrtm-benchmark.lock"));
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let acquire = || {
            Ok::<_, io::Error>(OperationLocks {
                _policy: policy::acquire_lock(&settings.policy_lock, None)?,
                core: policy::acquire_lock(&settings.core_lock, None)?,
                _benchmark: policy::acquire_lock(&benchmark, None)?,
            })
        };
        match acquire() {
            Ok(locks) => return Ok(locks),
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(140));
            }
            Err(error) => return Err(error),
        }
    }
}

fn require_unused<'a>(
    settings: &Settings,
    config: &Path,
    modules: impl Iterator<Item = &'a Module>,
) -> io::Result<()> {
    let desired = policy_or_empty(settings)?;
    let live = live_payloads()?;
    let active = active_policy(settings, config)?;
    for module in modules {
        if live.contains(module.id.as_str())
            || running(settings, &desired, &module)?
            || !power::disabled(settings, &module.id)?
                && active
                    .as_ref()
                    .map(|p| uses(settings, p, &module))
                    .transpose()?
                    .unwrap_or(false)
        {
            return Err(invalid(
                "The module is in use. Stop its methods and apply the updated policy first.",
            ));
        }
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
struct UpgradeResume {
    core: bool,
    methods: BTreeSet<String>,
    vpn: bool,
}

fn resume_path(settings: &Settings) -> PathBuf {
    work(settings).join("upgrade-resume.json")
}

fn resume_upgrade(
    settings: &Settings,
    config: &Path,
    locks: &OperationLocks,
    resume: &UpgradeResume,
) -> io::Result<()> {
    let methods = (|| {
        if resume.methods.is_empty() {
            return Ok(());
        }
        let document = policy_or_empty(settings)?;
        transports::resume_set(settings, &document, |method| {
            method["id"]
                .as_str()
                .is_some_and(|id| resume.methods.contains(id))
        })
    })();
    let core = if resume.core {
        activation::dispatch(settings, config, "boot", None, Some(locks.core.as_raw_fd()))
            .map(|_| ())
    } else {
        Ok(())
    };
    let vpn = if resume.vpn {
        vpn::resume_after_update()
    } else {
        Ok(())
    };
    methods.and(core).and(vpn)?;
    let path = resume_path(settings);
    fs::remove_file(&path)?;
    storage::sync_dir(path.parent().unwrap())
}

fn recover_locked(settings: &Settings, config: &Path, locks: &OperationLocks) -> io::Result<()> {
    let Some(resume) = jobs::optional::<UpgradeResume>(&resume_path(settings))? else {
        return Ok(());
    };
    // APK can outlive an interrupted update worker.
    let apk = File::open("/lib/apk/db/lock")?;
    apk.try_lock()?;
    let _vpn = resume
        .vpn
        .then(|| policy::acquire_lock(&settings.jobs_root.join("vpn.lock"), None))
        .transpose()?;
    resume_upgrade(settings, config, locks, &resume)
}

pub(super) fn recover_upgrade(settings: &Settings, config: &Path) -> io::Result<()> {
    if resume_path(settings).is_file() || power::pending_path(settings).is_file() {
        let _job = policy::acquire_lock(&settings.job_lock, None)?;
        let locks = operation_locks(settings)?;
        recover_locked(settings, config, &locks)?;
        power::recover_locked(settings, config, &locks)?;
    }
    Ok(())
}

pub(super) fn with_quiesced<'a>(
    settings: &Settings,
    config: &Path,
    locks: &OperationLocks,
    ids: impl IntoIterator<Item = &'a str>,
    install: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    recover_locked(settings, config, locks)?;
    power::recover_locked(settings, config, locks)?;
    let ids: BTreeSet<_> = ids.into_iter().collect();
    let _vpn = ids
        .contains("vpn")
        .then(|| policy::acquire_lock(&settings.jobs_root.join("vpn.lock"), None))
        .transpose()?;
    let document = policy_or_empty(settings)?;
    let methods = document["methods"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|method| {
            transports::supported(method)
                && for_method(method).is_some_and(|module| ids.contains(module))
        });
    let mut resume = UpgradeResume {
        core: false,
        methods: BTreeSet::new(),
        vpn: ids.contains("vpn") && vpn::running()?,
    };
    if (ids.contains("xray-rust") || ids.contains("compat"))
        && let Some(mut active) = active_policy(settings, config)?
    {
        active["methods"]
            .as_array_mut()
            .unwrap()
            .retain(|method| !transports::standalone_xray(method));
        for module in catalog()?
            .iter()
            .filter(|module| ids.contains(module.id.as_str()))
        {
            if matches!(module.id.as_str(), "xray-rust" | "compat")
                && uses(settings, &active, module)?
            {
                resume.core = true;
            }
        }
    }
    for method in methods {
        let status = transports::status(settings, method)?;
        if status["job_running"] == true {
            return Err(invalid("A KedrTM proxy operation is running"));
        }
        if status["running"] == true {
            resume
                .methods
                .insert(method["id"].as_str().unwrap().to_owned());
        }
    }
    let check = || {
        if let Some(id) = live_payloads()?.into_iter().find(|id| ids.contains(id)) {
            return Err(io::Error::other(format!(
                "An unmanaged {id} process is still running"
            )));
        }
        Ok(())
    };
    if !resume.core && resume.methods.is_empty() && !resume.vpn {
        check()?;
        return install();
    }
    storage::mkdirs(&work(settings))?;
    storage::create_json(&resume_path(settings), &resume)?;
    let result = (|| {
        if resume.vpn {
            vpn::pause_for_update()?;
        }
        if resume.core {
            activation::dispatch(
                settings,
                config,
                "suspend",
                None,
                Some(locks.core.as_raw_fd()),
            )?;
        }
        for method in document["methods"].as_array().into_iter().flatten() {
            if method["id"]
                .as_str()
                .is_some_and(|id| resume.methods.contains(id))
            {
                transports::retire(settings, method)?;
            }
        }
        check()?;
        install()
    })();
    let restored = resume_upgrade(settings, config, locks, &resume);
    match (result, restored) {
        (Err(upgrade), Err(restore)) => Err(io::Error::other(format!(
            "{upgrade}. Service recovery: {restore}"
        ))),
        (Ok(()), Err(restore)) => Err(io::Error::other(format!(
            "Service recovery after updating: {restore}"
        ))),
        (result, Ok(())) => result,
    }
}

fn change_package(
    module: &Module,
    job: &Job,
    commit: impl FnOnce(&[&str]) -> io::Result<()>,
) -> io::Result<()> {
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

fn install_release(module: &Module, version: &str) -> io::Result<()> {
    if !query(&[&module.package], true)?.is_empty() {
        return Err(invalid("The module is already installed"));
    }
    let (_temporary, asset) = update::stage_missing_module(&module.package, version)?;
    install_verified_asset(module, version, &asset)
}

fn install_verified_asset(module: &Module, version: &str, asset: &Path) -> io::Result<()> {
    let deps = dependencies_without_root(module)?;
    let mut files = vec![asset.to_string_lossy().into_owned()];
    let directory = asset
        .parent()
        .unwrap()
        .to_str()
        .ok_or_else(|| invalid("Invalid module staging directory"))?;
    let mut closure = Vec::<Package>::new();
    if !deps.is_empty() {
        let mut args = vec![
            "--no-network",
            "query",
            "--recursive",
            "--format",
            "json",
            "--fields",
            FIELDS,
            "--",
        ];
        args.extend(deps);
        closure = serde_json::from_slice(&checked(
            invoke_apk(&args, Duration::from_secs(12))?,
            "Could not resolve OpenWrt module dependencies",
        )?)?;
        if closure.iter().any(|package| {
            package.name.starts_with("kedrtm-module-") || package.name == "luci-app-kedrtm"
        }) {
            return Err(invalid("A shared dependency would change KedrTM packages"));
        }
        let names: Vec<_> = closure
            .iter()
            .map(|package| package.name.as_str())
            .collect();
        let installed = if names.is_empty() {
            Vec::new()
        } else {
            query(&names, true)?
        };
        let missing: Vec<_> = closure
            .iter()
            .filter(|package| package_named(&installed, &package.name).is_none())
            .collect();
        storage::space([(
            asset.parent().unwrap(),
            missing.iter().map(|package| package.download_bytes).sum(),
        )])?;
        for package in missing {
            checked(
                invoke_apk(
                    &[
                        "--wait",
                        APK_LOCK_WAIT,
                        "fetch",
                        "--output",
                        directory,
                        "--",
                        &package.name,
                    ],
                    Duration::from_secs(65),
                )?,
                "Could not fetch an OpenWrt dependency",
            )?;
            let file = format!("{directory}/{}-{}.apk", package.name, package.version);
            // Fetch checks the package identity against the authenticated index.
            // OpenWrt does not sign each dependency APK separately.
            if !Path::new(&file).is_file() {
                return Err(invalid("OpenWrt dependencies changed during download"));
            }
            files.push(file);
        }
    }
    let mut args = vec![
        "--no-network",
        "--allow-untrusted",
        "--repositories-file",
        "/dev/null",
        "add",
    ];
    args.extend(files.iter().map(String::as_str));
    let mut simulate = vec!["--simulate"];
    simulate.extend_from_slice(&args);
    let plan = checked(
        invoke_apk(&simulate, Duration::from_secs(12))?,
        "APK could not resolve the module installation",
    )?;
    transaction(&String::from_utf8_lossy(&plan), module, "install", &closure)?;
    let mut apply = vec!["--no-progress", "--wait", APK_LOCK_WAIT];
    apply.extend_from_slice(&args);
    checked(
        Command::new(APK)
            .args(apply)
            .stdin(Stdio::null())
            .output()?,
        "APK rejected the module installation",
    )?;
    if !release_versions(&[(&module.package, version)])? || !module_files(&module.id)? {
        return Err(invalid("APK did not complete the module installation"));
    }
    Ok(())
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
        || !modular(settings)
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
