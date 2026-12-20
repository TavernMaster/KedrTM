mod activation;
mod benchmark;
mod core_settings;
mod generation;
mod history;
mod jobs;
mod luci;
mod modules;
mod openwrt;
mod operating;
mod peer_ping;
mod probes;
mod service;
pub(crate) mod subscriptions;
mod transports;
mod update;
mod vpn;
pub(crate) use vpn::sni_worker;

use crate::{catalog::storage, journal, transport::profiles::invalid};
use serde::Deserialize;
use serde_json::Value;
use std::io;
use std::net::SocketAddrV4;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    policy: PathBuf,
    core_root: PathBuf,
    jobs_root: PathBuf,
    policy_lock: PathBuf,
    core_lock: PathBuf,
    job_lock: PathBuf,
    backup_root: PathBuf,
    assets: PathBuf,
    vault: PathBuf,
    xray: PathBuf,
    compatibility: PathBuf,
    fakeip_cache: PathBuf,
    benchmark_root: Option<PathBuf>,
    benchmark_lock: Option<PathBuf>,
    methods_root: Option<PathBuf>,
    methods_runtime: Option<PathBuf>,
    catalog_worker: Option<PathBuf>,
    package_marker: Option<PathBuf>,
    initial_network: Option<Value>,
    #[serde(default)]
    journal: journal::Config,
    #[serde(default)]
    transparent: bool,
    dns_check_name: Option<String>,
    lan_dns: Option<SocketAddrV4>,
    openwrt: Option<openwrt::Settings>,
}

impl Settings {
    fn read(path: &Path) -> io::Result<Self> {
        let settings: Self = storage::read(path)?;
        if [
            &settings.policy,
            &settings.core_root,
            &settings.jobs_root,
            &settings.policy_lock,
            &settings.core_lock,
            &settings.job_lock,
            &settings.backup_root,
            &settings.assets,
            &settings.vault,
            &settings.xray,
            &settings.compatibility,
            &settings.fakeip_cache,
        ]
        .into_iter()
        .any(|path| !path.is_absolute())
        {
            return Err(invalid("Controller paths must be absolute"));
        }
        if settings.policy_lock == settings.core_lock
            || settings.core_lock == settings.job_lock
            || settings.job_lock == settings.policy_lock
            || settings
                .benchmark_root
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
            || [
                &settings.methods_root,
                &settings.methods_runtime,
                &settings.catalog_worker,
                &settings.package_marker,
            ]
            .into_iter()
            .flatten()
            .any(|path| !path.is_absolute())
            || settings.benchmark_lock.as_ref().is_some_and(|path| {
                !path.is_absolute()
                    || [
                        &settings.policy_lock,
                        &settings.core_lock,
                        &settings.job_lock,
                    ]
                    .contains(&path)
            })
            || settings
                .lan_dns
                .is_some_and(|address| !address.ip().is_loopback() || address.port() == 0)
        {
            return Err(invalid("Invalid KedrTM controller settings"));
        }
        if let Some(system) = &settings.openwrt {
            system.validate()?;
        }
        settings.journal.validate()?;
        if let Some(network) = &settings.initial_network {
            crate::policy::network::validate(
                network
                    .as_object()
                    .ok_or_else(|| invalid("Invalid initial network"))?,
            )
            .map_err(invalid)?;
        }
        Ok(settings)
    }

    fn generation_path(&self, id: &str) -> io::Result<PathBuf> {
        if !storage::version(id) {
            return Err(invalid("Invalid core generation"));
        }
        Ok(self.core_root.join("generations").join(id))
    }

    fn package_pending(&self) -> bool {
        self.package_marker
            .as_ref()
            .is_some_and(|path| path.symlink_metadata().is_ok())
    }

    fn package_fenced(&self) -> bool {
        self.package_pending() || jobs::held(&update::install_lock(self)).unwrap_or(true)
    }
}

pub fn prepare(settings: &Path, policy: Option<&Path>) -> io::Result<()> {
    let settings = Settings::read(settings)?;
    let result = generation::prepare(&settings, policy.unwrap_or(&settings.policy), None)?;
    println!("{result}");
    Ok(())
}

pub fn job_rpc(
    file: &Path,
    operation: &str,
    input: impl io::Read,
    output: impl io::Write,
) -> io::Result<()> {
    let file = file.canonicalize()?;
    jobs::rpc(&Settings::read(&file)?, &file, operation, input, output)
}

pub fn job_worker(file: &Path, id: &str, operation: &str, descriptor: i32) -> io::Result<()> {
    let file = file.canonicalize()?;
    jobs::worker(&Settings::read(&file)?, &file, id, operation, descriptor)
}

pub fn operating_worker(file: &Path, id: &str, descriptor: i32) -> io::Result<()> {
    let file = file.canonicalize()?;
    operating::worker(&Settings::read(&file)?, &file, id, descriptor)
}

pub fn method_action_worker(file: &Path, id: &str, descriptor: i32) -> io::Result<()> {
    let file = file.canonicalize()?;
    transports::worker(&Settings::read(&file)?, id, descriptor)
}

pub fn module_worker(file: &Path, id: &str, descriptor: i32) -> io::Result<()> {
    let file = file.canonicalize()?;
    modules::worker(&Settings::read(&file)?, &file, id, descriptor)
}

pub fn update_worker(file: &Path, descriptor: i32) -> io::Result<()> {
    update::worker(&Settings::read(file)?, file, descriptor)
}

pub fn benchmark_rpc(
    file: &Path,
    operation: &str,
    input: impl io::Read,
    output: impl io::Write,
) -> io::Result<()> {
    let file = file.canonicalize()?;
    benchmark::rpc(&Settings::read(&file)?, &file, operation, input, output)
}

pub fn benchmark_worker(file: &Path, id: &str, descriptor: i32) -> io::Result<()> {
    let file = file.canonicalize()?;
    benchmark::worker(&Settings::read(&file)?, &file, id, descriptor)
}

pub fn probe_rpc(file: &Path, input: impl io::Read, output: impl io::Write) -> io::Result<()> {
    let file = file.canonicalize()?;
    probes::rpc(&Settings::read(&file)?, &file, input, output)
}

pub fn luci_rpc(
    file: &Path,
    operation: &[&str],
    input: impl io::Read,
    output: impl io::Write,
) -> io::Result<()> {
    match operation {
        ["list"] => {
            println!("{}", luci::list());
            Ok(())
        }
        ["call", method] => {
            let file = file.canonicalize()?;
            luci::rpc(&Settings::read(&file)?, &file, method, input, output)
        }
        _ => {
            println!("{}", serde_json::json!({"error":"Unknown method"}));
            Ok(())
        }
    }
}

pub fn journal_run(file: &Path) -> io::Result<()> {
    let file = file.canonicalize()?;
    let settings = Settings::read(&file)?;
    modules::require(&settings, "journal")?;
    journal::run(
        &settings.journal,
        &settings.policy,
        |cursor| core_journal(&settings, &file, cursor),
        journal_device_hints,
        luci::journal_inventory(&settings),
    )
}

pub fn journal_enabled(file: &Path) -> io::Result<bool> {
    let settings = Settings::read(file)?;
    Ok(modules::availability(&settings)?["journal"] == true)
}

pub fn journal_default_off(file: &Path) -> io::Result<()> {
    let settings = Settings::read(file)?;
    if !settings.package_pending() {
        return Err(invalid(
            "Journal initialization requires a KedrTM package transaction",
        ));
    }
    modules::default_journal_off(&settings)
}

pub(crate) fn journal_device_hints() -> io::Result<Value> {
    let hints = openwrt::command("ubus", &["-t", "2", "call", "luci-rpc", "getHostHints"])?;
    serde_json::from_slice(&hints).map_err(Into::into)
}

pub(crate) fn journal_capture_state() -> (bool, Option<Value>) {
    use std::time::{Duration, Instant};
    let zapret = openwrt::command_until(
        "pidof",
        &["nfqws2"],
        Instant::now() + Duration::from_secs(3),
    )
    .is_ok_and(|data| data.iter().any(|byte| !byte.is_ascii_whitespace()));
    let capture = openwrt::command_until(
        "nft",
        &["-j", "list", "set", "inet", "PodkopTable", "podkop_subnets"],
        Instant::now() + Duration::from_secs(3),
    )
    .ok()
    .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    (zapret, capture)
}

pub fn journal_rpc(
    file: &Path,
    arguments: &[&str],
    input: impl io::Read,
    mut output: impl io::Write,
) -> io::Result<()> {
    if arguments == ["list"] {
        return journal::rpc(&journal::Config::default(), arguments, input, output);
    }
    let settings = Settings::read(file)?;
    if let Err(error) = modules::require(&settings, "journal") {
        return writeln!(output, "{}", serde_json::json!({"error":error.to_string()}));
    }
    journal::rpc(&settings.journal, arguments, input, output)
}

fn core_journal(
    settings: &Settings,
    file: &Path,
    cursor: Option<&journal::JournalCursor>,
) -> io::Result<Option<journal::NativeBatch>> {
    let Some(generation_id) = activation::active_generation(settings, file)? else {
        return Ok(None);
    };
    let directory = settings.generation_path(&generation_id)?;
    let manifest: Value = storage::read(&directory.join("manifest.json"))?;
    if manifest["version"] != 3 || manifest["generation"] != generation_id {
        return Err(invalid("Invalid active journal generation"));
    }
    let config = generation::api_config(&directory, &manifest)?;
    let request = |path| {
        service::request_bounded::<journal::NativeBatch>(
            &config,
            path,
            std::time::Duration::from_secs(1),
            8 << 20,
        )
    };
    let result = match cursor {
        Some(cursor) => match request(&cursor.path()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                request(journal::JOURNAL_ENDPOINT)
            }
            result => result,
        },
        None => request(journal::JOURNAL_ENDPOINT),
    };
    if activation::active_generation(settings, file)?.as_deref() != Some(&generation_id) {
        return Ok(None);
    }
    let result = result?;
    if result.generation != generation_id {
        return Err(invalid("Journal API returned a different generation"));
    }
    Ok(Some(result))
}

pub fn inspect(settings: &Path, id: &str) -> io::Result<()> {
    let settings = Settings::read(settings)?;
    let generation = generation::Generation::read(&settings, id)?;
    println!("{}", generation.summary());
    Ok(())
}

pub fn run_generation(settings: &Path, id: &str) -> io::Result<()> {
    service::run(&Settings::read(settings)?, id)
}

pub fn runtime(settings: &Path, action: &str, generation: Option<&str>) -> io::Result<()> {
    let file = settings.canonicalize()?;
    let settings = Settings::read(&file)?;
    let boot = action == "boot" && generation.is_none();
    if action == "stop-all" && generation.is_none() {
        let locks = update::runtime_locks(&settings, update::LOCK_WAIT)?;
        operating::require_terminal(&settings, &file)?;
        jobs::require_terminal(&settings, &file)?;
        let result =
            activation::dispatch(&settings, &file, "stop", None, Some(locks.core.as_raw_fd()))?;
        transports::shutdown(&settings)?;
        println!("{result}");
        return Ok(());
    }
    if action == "restore-active" && generation.is_none() {
        let marker = settings
            .package_marker
            .as_ref()
            .ok_or_else(|| invalid("Missing package transaction path"))?;
        let operation: Value = storage::read(marker)?;
        if operation["owner"] != "kedrtm-apk"
            || operation["phase"] != "quiesced"
            || !operation["active"].is_boolean()
        {
            return Err(invalid(
                "No active network to resume after the package transition",
            ));
        }
        let resume: Vec<String> = serde_json::from_value(operation["resume_methods"].clone())?;
        let locks = update::runtime_locks(&settings, update::LOCK_WAIT)?;
        let (_, document) = crate::policy::load_file(&settings.policy)?;
        transports::resume_set(&settings, &document, |method| {
            resume.iter().any(|id| method["id"] == id.as_str())
        })?;
        if operation["active"] != true {
            return Ok(());
        }
        let prepared = generation::prepare(&settings, &settings.policy, None)?;
        let id = prepared["generation"].as_str().unwrap();
        let result = activation::dispatch(
            &settings,
            &file,
            "apply",
            Some(id),
            Some(locks.core.as_raw_fd()),
        )?;
        println!("{result}");
        return Ok(());
    }
    if boot {
        if let Some(worker) = &settings.catalog_worker {
            crate::catalog::recover_worker(worker)?;
        }
        operating::recover_interrupted(&settings, &file)?;
        jobs::recover_boot(&settings, &file)?;
        if let Err(error) = benchmark::recover_boot(&settings, &file) {
            eprintln!("KedrTM benchmark recovery: {error}");
        }
        modules::recover_upgrade(&settings, &file)?;
        restore_methods(&settings, &file, true)?;
    }
    let result = activation::dispatch(&settings, &file, action, generation, None)?;
    if boot && let Err(error) = jobs::resume(&settings, &file) {
        eprintln!("KedrTM job queue: {error}");
    }
    println!("{result}");
    Ok(())
}

pub(crate) fn catalog_owner(config: &Path, core: &Path) -> io::Result<Option<Value>> {
    let settings = Settings::read(config)?;
    if settings.core_root != core {
        return Err(invalid(
            "Catalog worker belongs to another KedrTM controller",
        ));
    }
    let Some(state) = activation::catalog_state(&settings, config)? else {
        return Ok(None);
    };
    let id = state["worker_generation"].as_str().unwrap();
    let owner = service::owner(&settings, id)?;
    let ready = owner.as_ref().is_some_and(service::Owner::ready);
    let process = owner.and_then(|owner| owner.core).filter(|pid| pid.alive());
    let mut reply = state;
    reply.as_object_mut().unwrap().remove("worker_generation");
    if settings.package_fenced() {
        reply["switch_pending"] = serde_json::json!(true);
    }
    reply["phase"] = serde_json::json!(if reply["active"] != true {
        "stopped"
    } else if reply["capture_applied"] == true {
        "active"
    } else {
        "shadow"
    });
    reply["ready"] = serde_json::json!(ready);
    reply["identity"] = serde_json::json!(process);
    Ok(Some(reply))
}

pub(crate) fn catalog_lock_paths(
    config: &Path,
    core: &Path,
    policy: &Path,
    jobs: &Path,
) -> io::Result<[PathBuf; 3]> {
    let settings = Settings::read(config)?;
    if settings.core_root != core || settings.policy != policy || settings.jobs_root != jobs {
        return Err(invalid(
            "Catalog layout belongs to another KedrTM controller",
        ));
    }
    Ok([settings.job_lock, settings.policy_lock, settings.core_lock])
}

pub(crate) fn collect_history(
    config: &Path,
    base: &Path,
    locks: &[PathBuf],
    references: &[PathBuf],
) -> io::Result<Option<Value>> {
    // The catalog worker holds these controller locks throughout collection.
    let settings = Settings::read(config)?;
    if settings.core_root != base.join("core")
        || settings.policy != base.join("policy.json")
        || settings.jobs_root != base.join("jobs")
        || locks.iter().map(PathBuf::as_path).ne([
            settings.job_lock.as_path(),
            settings.policy_lock.as_path(),
            settings.core_lock.as_path(),
        ])
    {
        return Err(invalid(
            "Catalog worker layout changed before history collection",
        ));
    }
    history::collect(
        &settings,
        config,
        &base.join("catalog-sync"),
        references,
        std::time::SystemTime::now(),
    )?
    .map(serde_json::to_value)
    .transpose()
    .map_err(Into::into)
}

pub(crate) fn catalog_control(directory: &Path, record: &Value) -> io::Result<Value> {
    generation::api_config(directory, record)
}

pub fn watch(path: &Path) -> io::Result<()> {
    let file = path.canonicalize()?;
    let settings = Settings::read(&file)?;
    crate::process::install_stop_handlers()?;
    while !crate::process::stopping() {
        let result = (|| {
            if settings.package_fenced() {
                return Ok(());
            }
            operating::recover_interrupted(&settings, &file)?;
            if !jobs::held(&settings.job_lock)? {
                modules::recover_upgrade(&settings, &file)?;
                restore_methods(&settings, &file, false)?;
            }
            if settings.package_fenced() {
                return Ok(());
            }
            if activation::needs_service(&settings, &file)? {
                if let Some(worker) = &settings.catalog_worker {
                    crate::catalog::recover_worker(worker)?;
                }
                jobs::recover_boot(&settings, &file)?;
                activation::dispatch(&settings, &file, "boot", None, None)?;
            } else if settings.transparent
                && settings.openwrt.is_some()
                && activation::active_generation(&settings, &file)?.is_some()
            {
                activation::dispatch(&settings, &file, "restore-capture", None, None)?;
            }
            jobs::resume(&settings, &file)?;
            Ok::<_, io::Error>(())
        })();
        if let Err(error) = result {
            eprintln!("KedrTM watchdog: {error}");
        }
        for _ in 0..20 {
            if crate::process::stopping() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
    Ok(())
}

fn restore_methods(settings: &Settings, file: &Path, cold: bool) -> io::Result<()> {
    if activation::active_generation(settings, file)?.is_some()
        && let Err(error) = transports::restore_running(settings, cold)
    {
        eprintln!("KedrTM transport recovery: {error}");
    }
    Ok(())
}
