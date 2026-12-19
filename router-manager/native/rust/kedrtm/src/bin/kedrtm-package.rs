use kedrtm_panel::{SNAPSHOT_LIMIT, snapshot};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const OWNER: &str = "kedrtm-apk";
const ROOT: &str = "/etc/kedrtm";
const CONFIG: &str = "/etc/kedrtm/controller.json";
const RECORD: &str = "/etc/kedrtm/package.json";
const PENDING: &str = "/etc/kedrtm/rust-package-transaction.json";
const COMMAND_FAILURE: &str = "/etc/kedrtm/.rust-package-command-error";
const RUNTIME_FAILURE: &str = "/etc/kedrtm/.rust-package-runtime-error";
const STDERR_LIMIT: usize = 16 << 10;
const UNINSTALL_HELPER: &str = "/etc/kedrtm/.rust-package-uninstall";
const JOURNAL_UPGRADE: &str = "/etc/kedrtm/.rust-journal-upgrade.json";
const POLICY: &str = "/etc/kedrtm/policy.json";
const MAIN: &str = "/usr/libexec/kedrtm/kedrtm-rust";
const INSTALLER: &str = "/usr/libexec/kedrtm/kedrtm-package";
const LUCI_RPC: &str = "/usr/libexec/rpcd/luci.kedrtm";
const RPC_REGISTRATIONS: [(&str, &str); 2] = [
    (LUCI_RPC, "/usr/share/rpcd/acl.d/luci-app-kedrtm.json"),
    (
        "/usr/libexec/rpcd/luci.kedrtm-journal",
        "/usr/share/rpcd/acl.d/luci-app-kedrtm-journal.json",
    ),
];
const SERVICES: [&str; 2] = ["kedrtm-core", "kedrtm-catalog-sync"];
const JOURNAL: &str = "/etc/init.d/kedrtm-journal";
const JOURNAL_MODULE: &str = "/usr/share/kedrtm/modules/journal.json";
const JOURNAL_APK: &str = "kedrtm-module-journal";
const LEGACY: [&str; 7] = [
    "kedrtm-catalog-sync",
    "router-panel",
    "kedrtm-core",
    "kedrtm-journal",
    "kedrtm-methods",
    "kedrtm-recovery",
    "zz-kedrtm-recovery",
];

#[derive(Deserialize, Serialize)]
struct Transaction {
    owner: String,
    package_version: String,
    operation: String,
    previous_version: Option<String>,
    policy_sha256: Option<String>,
    active: bool,
    resume_methods: Vec<String>,
    #[serde(default)]
    journal_was_installed: bool,
    #[serde(default)]
    rpc_registration: Option<String>,
    phase: String,
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn read(path: &str, limit: u64) -> io::Result<Option<Vec<u8>>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(invalid("Invalid package state file"));
    }
    let mut raw = Vec::new();
    file.take(limit + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > limit {
        return Err(invalid("Package state file is too large"));
    }
    Ok(Some(raw))
}

fn load<T: serde::de::DeserializeOwned>(path: &str) -> io::Result<Option<T>> {
    read(path, 8 << 20)?
        .map(|raw| serde_json::from_slice(&raw).map_err(io::Error::from))
        .transpose()
}

fn atomic(path: &str, raw: &[u8], mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let path = Path::new(path);
    if path
        .symlink_metadata()
        .is_ok_and(|metadata| !metadata.is_file())
    {
        return Err(invalid("Package state path belongs to another owner"));
    }
    let parent = path.parent().unwrap();
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    file.write_all(raw)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    File::open(parent)?.sync_all()
}

fn save<T: Serialize>(path: &str, value: &T) -> io::Result<()> {
    atomic(path, &serde_json::to_vec(value)?, 0o600)
}

fn drop_file(path: &str) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => File::open(Path::new(path).parent().unwrap())?.sync_all(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn checksum(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn policy_hash() -> io::Result<Option<String>> {
    Ok(read(POLICY, 8 << 20)?.as_deref().map(checksum))
}

fn capture(file: &mut File, limit: usize) -> io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(0))?;
    let mut buffer = Vec::new();
    file.take(limit as u64).read_to_end(&mut buffer)?;
    Ok(buffer)
}

fn with_stderr(mut message: String, stderr: &[u8]) -> String {
    let detail = String::from_utf8_lossy(&stderr[..stderr.len().min(STDERR_LIMIT)]);
    let detail = detail.trim_end();
    if !detail.is_empty() {
        message.push('\n');
        message.push_str(detail);
    }
    if stderr.len() > STDERR_LIMIT {
        message.push_str("\n[command stderr truncated]");
    }
    message
}

fn run(timeout: u32, program: &str, args: &[&str]) -> io::Result<Output> {
    let deadline = Instant::now() + Duration::from_secs(u64::from(timeout));
    if program == MAIN && args == ["core-runtime", CONFIG, "stop-all"] {
        // pre-upgrade still runs the installed core. Older versions fail
        // immediately on lock contention, before changing the runtime. APK
        // is already running, so allow a catalog pass to finish within the
        // original command timeout.
        let until = deadline.min(Instant::now() + Duration::from_secs(45));
        return retry_legacy_stop(until, || run_until(deadline, program, args));
    }
    run_until(deadline, program, args)
}

fn retry_legacy_stop(
    until: Instant,
    mut stop: impl FnMut() -> io::Result<Output>,
) -> io::Result<Output> {
    loop {
        let output = stop()?;
        if output.status.code() != Some(1)
            || output.stderr.trim_ascii() != b"kedrtm-rust: Another KedrTM policy edit is running"
            || Instant::now() >= until
        {
            return Ok(output);
        }
        std::thread::sleep(
            Duration::from_millis(500).min(until.saturating_duration_since(Instant::now())),
        );
    }
}

fn run_until(deadline: Instant, program: &str, args: &[&str]) -> io::Result<Output> {
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    let mut child = Command::new(program)
        .args(args)
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .process_group(0)
        .stdin(std::process::Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()?;
    let status = loop {
        let error = match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            Ok(None) => io::Error::new(io::ErrorKind::TimedOut, format!("{program} timed out")),
            Err(error) => error,
        };
        // SAFETY: the child leads a new process group. Its positive PID fits in pid_t.
        unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
        let _ = child.wait();
        if let Ok(detail) = capture(&mut stderr, STDERR_LIMIT + 1) {
            return Err(io::Error::new(
                error.kind(),
                with_stderr(error.to_string(), &detail),
            ));
        }
        return Err(error);
    };
    Ok(Output {
        status,
        stdout: capture(&mut stdout, 8 << 20)?,
        stderr: capture(&mut stderr, STDERR_LIMIT + 1)?,
    })
}

fn command(timeout: u32, program: &str, args: &[&str]) -> io::Result<Vec<u8>> {
    command_with_log(timeout, program, args, COMMAND_FAILURE)
}

fn command_with_log(timeout: u32, program: &str, args: &[&str], path: &str) -> io::Result<Vec<u8>> {
    let operation = match args {
        ["core-runtime", _, action, ..] if program == MAIN => format!(" core-runtime {action}"),
        [action, ..] => format!(" {action}"),
        [] => String::new(),
    };
    let prefix = format!("Package command failed: {program}{operation}");
    let (kind, diagnostic) = match run(timeout, program, args) {
        Ok(output) if output.status.success() => return Ok(output.stdout),
        Ok(output) => (
            io::ErrorKind::Other,
            with_stderr(format!("{prefix} ({})", output.status), &output.stderr),
        ),
        Err(error) => (error.kind(), format!("{prefix}: {error}")),
    };
    Err(saved_command_error(path, kind, diagnostic))
}

fn saved_command_error(path: &str, kind: io::ErrorKind, diagnostic: String) -> io::Error {
    let location = match atomic(path, diagnostic.as_bytes(), 0o600) {
        Ok(()) => format!("Details saved in {path}"),
        Err(error) => format!("Could not save details in {path}: {error}"),
    };
    io::Error::new(kind, format!("{diagnostic}\n{location}"))
}

fn rpc(object: &str, method: &str, arguments: &str) -> io::Result<Value> {
    let output = command(20, "ubus", &["-t", "16", "call", object, method, arguments])?;
    rpc_reply(&output)
}

fn rpc_reply(output: &[u8]) -> io::Result<Value> {
    let reply: Value = serde_json::from_slice(output)?;
    if reply["error"].is_string() {
        return Err(invalid(
            "The previous KedrTM control plane rejected the package operation",
        ));
    }
    Ok(reply)
}

fn service(name: &str, action: &str) -> io::Result<()> {
    let path = format!("/etc/init.d/{name}");
    command(145, &path, &[action]).map(drop)
}

fn remove_boot_links(name: &str) -> io::Result<()> {
    let relative = format!("../init.d/{name}");
    let absolute = format!("/etc/init.d/{name}");
    for entry in fs::read_dir("/etc/rc.d")? {
        let entry = entry?;
        let filename = entry.file_name();
        let [b'S' | b'K', rest @ ..] = filename.as_encoded_bytes() else {
            continue;
        };
        let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
        if digits == 0 || rest[digits..] != *name.as_bytes() || !entry.file_type()?.is_symlink() {
            continue;
        }
        let target = fs::read_link(entry.path())?;
        if target == Path::new(&relative) || target == Path::new(&absolute) {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn version(value: &str) -> bool {
    let Some((base, release)) = value.split_once("-r") else {
        return false;
    };
    let digits = |value: &str| {
        !value.is_empty() && value.len() <= 8 && value.bytes().all(|b| b.is_ascii_digit())
    };
    base.split('.').count() == 3 && base.split('.').all(digits) && digits(release)
}

fn check_platform() -> io::Result<()> {
    // SAFETY: geteuid has no memory effects; only the root package hook is admitted.
    let root = unsafe { libc::geteuid() == 0 };
    if !root
        || std::env::consts::ARCH != "aarch64"
        || !Path::new("/etc/openwrt_release").is_file()
        || ["IPKG_INSTROOT", "APK_ROOT"]
            .into_iter()
            .filter_map(std::env::var_os)
            .any(|path| !path.is_empty() && path != "/")
    {
        return Err(invalid(
            "KedrTM package hooks require root on ARM64 OpenWrt",
        ));
    }
    Ok(())
}

fn account(install: bool) -> io::Result<()> {
    for (path, line, mode) in [
        ("/etc/group", "tgws:x:5570:", 0o644),
        (
            "/etc/passwd",
            "tgws:x:5570:5570:KedrTM Telegram transport:/var/empty:/bin/false",
            0o644,
        ),
        ("/etc/shadow", "tgws:!:0:0:99999:7:::", 0o600),
    ] {
        let Some(raw) = read(path, 2 << 20)? else {
            if path == "/etc/shadow" {
                continue;
            }
            return Err(invalid("Missing OpenWrt account file"));
        };
        let text = std::str::from_utf8(&raw).map_err(io::Error::other)?;
        let mut found = false;
        for row in text.lines() {
            let fields: Vec<_> = row.split(':').collect();
            if fields.first() == Some(&"tgws") {
                let valid = match path {
                    "/etc/shadow" => fields
                        .get(1)
                        .is_some_and(|field| matches!(*field, "!" | "*" | "!!")),
                    "/etc/passwd" => {
                        fields.get(2..4) == Some(&["5570", "5570"][..])
                            && fields.last() == Some(&"/bin/false")
                    }
                    _ => fields.get(2) == Some(&"5570"),
                };
                if found || !valid {
                    return Err(invalid(
                        "The Telegram service account belongs to another owner",
                    ));
                }
                found = true;
            } else if path != "/etc/shadow" && fields.get(2) == Some(&"5570") {
                return Err(invalid(
                    "The Telegram service UID or GID is already allocated",
                ));
            }
        }
        if install && !found {
            let data = format!("{}\n{line}\n", text.trim_end_matches('\n'));
            atomic(path, data.as_bytes(), mode)?;
        }
    }
    Ok(())
}

fn installed() -> io::Result<Option<Value>> {
    let installed = load::<Value>(RECORD)?;
    if installed
        .as_ref()
        .is_some_and(|row| row["owner"] != OWNER || !row["version"].as_str().is_some_and(version))
    {
        return Err(invalid("KedrTM package record belongs to another owner"));
    }
    Ok(installed)
}

fn built_in_journal() -> io::Result<bool> {
    Ok(load::<Value>(JOURNAL_MODULE)?.is_some_and(|marker| marker["built_in"] == true))
}

fn journal_installed_before_upgrade() -> io::Result<bool> {
    if Path::new(JOURNAL_MODULE).is_file()
        || Path::new("/usr/libexec/kedrtm/kedrtm-journal.init").is_file()
            && Path::new("/etc/rc.d/S96kedrtm-journal").is_symlink()
    {
        return Ok(true);
    }
    // APK can remove the standalone files before running the core pre-upgrade hook.
    // The installed database on disk still describes the pre-transaction packages.
    Ok(run(
        5,
        "/usr/bin/apk",
        &["--no-network", "info", "-e", JOURNAL_APK],
    )?
    .status
    .success())
}

fn active(prior: Option<&Value>) -> io::Result<bool> {
    if prior.is_none() {
        return Ok(false);
    }
    if prior.is_some_and(|row| row["runtime"] == "rust") {
        let answer: Value =
            serde_json::from_slice(&command(25, MAIN, &["core-runtime", CONFIG, "status"])?)?;
        return Ok(answer["phase"] == "active");
    }
    let state = load::<Value>("/etc/kedrtm/core/state.json")?;
    Ok(state.is_some_and(|row| row["routes_owned"] == true || row["phase"] == "active"))
}

fn save_legacy_journal() -> io::Result<()> {
    if read(JOURNAL_UPGRADE, SNAPSHOT_LIMIT)?.is_some() {
        return Ok(());
    }
    let services = rpc("service", "list", r#"{"name":"router-panel"}"#)?;
    let Some(instance) = services["router-panel"]["instances"]
        .as_object()
        .and_then(|instances| instances.values().find(|value| value["running"] == true))
    else {
        return Ok(());
    };
    let entry = &instance["command"];
    if entry[0] != "/opt/router-panel/router-panel"
        && !(entry[0] == "/usr/bin/python3" && entry[2] == "/opt/router-panel/server.py")
    {
        return Err(invalid("Previous journal service belongs to another owner"));
    }
    let snapshot = snapshot(12)?;
    atomic(JOURNAL_UPGRADE, &snapshot, 0o600)
}

fn quiesce(prior: Option<&Value>) -> io::Result<()> {
    let Some(prior) = prior else {
        return Ok(());
    };
    if prior["runtime"] == "rust" {
        command(135, MAIN, &["core-runtime", CONFIG, "stop-all"])?;
        if Path::new(JOURNAL).is_file() {
            if run(15, JOURNAL, &["running"])?.status.success() {
                service("kedrtm-journal", "stop")?;
            }
            if !Path::new(JOURNAL_MODULE).is_file() {
                service("kedrtm-journal", "disable")?;
            }
        }
        for name in SERVICES.into_iter().rev() {
            service(name, "stop")?;
        }
        return Ok(());
    }
    save_legacy_journal()?;
    if active(Some(prior))? {
        rpc("luci.kedrtm", "power_set", r#"{"enabled":false}"#)?;
        let until = Instant::now() + Duration::from_secs(75);
        loop {
            let answer = rpc("luci.kedrtm", "power_status", "{}")?;
            if answer["phase"] == "disabled" && answer["enabled"] == false {
                break;
            }
            if answer["phase"] == "error" || Instant::now() >= until {
                return Err(invalid(
                    "Previous KedrTM routing did not reach verified direct mode",
                ));
            }
            std::thread::sleep(Duration::from_millis(350));
        }
    }
    for name in LEGACY {
        if Path::new(&format!("/etc/init.d/{name}")).is_file() {
            service(name, "stop")?;
            service(name, "disable")?;
        }
        remove_boot_links(name)?;
    }
    remove_legacy_firewall()?;
    Ok(())
}

fn remove_legacy_firewall() -> io::Result<()> {
    let get = run(15, "uci", &["-q", "get", "firewall.kedrtm_core.path"]).map_err(|error| {
        saved_command_error(
            COMMAND_FAILURE,
            error.kind(),
            format!("Package command failed: uci get firewall.kedrtm_core.path: {error}"),
        )
    })?;
    if !get.status.success() {
        return Ok(());
    }
    if get.stdout != b"/etc/kedrtm/core/firewall.sh\n" {
        return Ok(());
    }
    let kind = command(15, "uci", &["-q", "get", "firewall.kedrtm_core"])?;
    if kind != b"include\n" {
        return Err(invalid("Existing KedrTM firewall include changed"));
    }
    let stage = tempfile::tempdir()?;
    let directory = stage
        .path()
        .to_str()
        .ok_or_else(|| invalid("Invalid private UCI directory"))?;
    command(
        15,
        "uci",
        &["-t", directory, "delete", "firewall.kedrtm_core"],
    )?;
    command(15, "uci", &["-t", directory, "commit", "firewall"])?;
    Ok(())
}

fn rpc_registration() -> io::Result<String> {
    let mut registration = Vec::new();
    for (handler, acl) in RPC_REGISTRATIONS {
        let methods: Option<Value> = if Path::new(handler).try_exists()? {
            Some(rpc_reply(&command(8, handler, &["list"])?)?)
        } else {
            None
        };
        let permissions: Option<Value> = load(acl)?;
        registration.push((methods, permissions));
    }
    Ok(checksum(&serde_json::to_vec(&registration)?))
}

fn resume_methods(active: bool, rust: bool) -> io::Result<(Vec<String>, bool)> {
    let (public, rpc_ready) = if rust {
        match command(
            20,
            "ubus",
            &["-t", "16", "call", "luci.kedrtm", "read", "{}"],
        ) {
            Ok(output) => (rpc_reply(&output)?, true),
            Err(error) => {
                eprintln!("KedrTM RPC unavailable during package preparation: {error}");
                let output = command(
                    20,
                    "/bin/sh",
                    &[
                        "-c",
                        r#"printf '%s\n' '{}' | "$1" call read"#,
                        "kedrtm-package",
                        LUCI_RPC,
                    ],
                )?;
                (rpc_reply(&output)?, false)
            }
        }
    } else if active {
        (rpc("luci.kedrtm", "read", "{}")?, true)
    } else {
        return Ok((Vec::new(), true));
    };
    let runtime = public["runtime"]
        .as_object()
        .ok_or_else(|| invalid("Previous KedrTM method state is unavailable"))?;
    let methods = runtime
        .iter()
        .filter(|(_, value)| value["running"] == true)
        .map(|(id, _)| id.clone())
        .collect();
    Ok((methods, rpc_ready))
}

fn pre(release: &str, operation: &str) -> io::Result<()> {
    account(false)?;
    if Path::new(ROOT)
        .symlink_metadata()
        .is_ok_and(|entry| !entry.is_dir())
    {
        return Err(invalid("KedrTM private directory belongs to another owner"));
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(ROOT)?;
    let prior = installed()?;
    if (operation == "install") != prior.is_none() {
        return Err(invalid(
            "Package action differs from the installed KedrTM state",
        ));
    }
    for path in [
        "/etc/kedrtm/handover-active.json",
        "/etc/kedrtm/reverse-active.json",
        "/etc/kedrtm/catalog-publication-active.json",
        "/etc/kedrtm/package-maintenance.json",
    ] {
        if Path::new(path).symlink_metadata().is_ok() {
            return Err(invalid("Another KedrTM transaction requires recovery"));
        }
    }
    let mut transaction = match load::<Transaction>(PENDING)? {
        Some(row)
            if row.owner == OWNER
                && row.package_version == release
                && row.operation == operation =>
        {
            row
        }
        Some(_) => return Err(invalid("Another package transaction requires recovery")),
        None => {
            let active = active(prior.as_ref())?;
            let rust = prior.as_ref().is_some_and(|row| row["runtime"] == "rust");
            let (resume_methods, rpc_ready) = resume_methods(active, rust)?;
            let rpc_registration = if rust && rpc_ready && operation != "remove" {
                match rpc_registration() {
                    Ok(registration) => Some(registration),
                    Err(error) => {
                        eprintln!("Could not read the previous KedrTM RPC registration: {error}");
                        None
                    }
                }
            } else {
                None
            };
            Transaction {
                owner: OWNER.to_owned(),
                package_version: release.to_owned(),
                operation: operation.to_owned(),
                previous_version: prior
                    .as_ref()
                    .and_then(|row| row["version"].as_str())
                    .map(str::to_owned),
                policy_sha256: policy_hash()?,
                active,
                resume_methods,
                journal_was_installed: prior.is_some() && journal_installed_before_upgrade()?,
                rpc_registration,
                phase: "planned".to_owned(),
            }
        }
    };
    save(PENDING, &transaction)?;
    quiesce(prior.as_ref())?;
    if transaction.policy_sha256 != policy_hash()? {
        return Err(invalid("KedrTM policy changed during package preparation"));
    }
    if operation == "remove" {
        let binary = read(INSTALLER, 8 << 20)?
            .ok_or_else(|| invalid("Missing installed KedrTM package helper"))?;
        atomic(UNINSTALL_HELPER, &binary, 0o700)?;
        for name in SERVICES {
            service(name, "disable")?;
        }
        if built_in_journal()? {
            service("kedrtm-journal", "disable")?;
        }
    }
    transaction.phase = "quiesced".to_owned();
    save(PENDING, &transaction)
}

fn verify_payload() -> io::Result<()> {
    let inventory: Value = load("/usr/share/kedrtm/package-files.json")?
        .ok_or_else(|| invalid("Missing APK receipt"))?;
    if inventory["version"] != 1 {
        return Err(invalid("Unexpected APK receipt"));
    }
    let files = inventory["files"]
        .as_object()
        .ok_or_else(|| invalid("Missing APK files"))?;
    for (member, info) in files {
        use std::path::Component;
        if !Path::new(member)
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
        {
            return Err(invalid("Invalid APK receipt path"));
        }
        let path = format!("/{member}");
        let raw = read(&path, 64 << 20)?.ok_or_else(|| invalid("Installed APK file is missing"))?;
        if info["sha256"] != checksum(&raw) {
            return Err(invalid("Installed APK file checksum mismatch"));
        }
    }
    Ok(())
}

fn configuration() -> io::Result<()> {
    for name in ["credentials", "catalogs", "core", "jobs", "instances"] {
        let path = format!("{ROOT}/{name}");
        if Path::new(&path)
            .symlink_metadata()
            .is_ok_and(|entry| !entry.is_dir())
        {
            return Err(invalid("KedrTM private directory belongs to another owner"));
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)?;
    }
    for filename in ["controller.json", "catalog-worker.json"] {
        let target = format!("{ROOT}/{filename}");
        if read(&target, 1 << 20)?.is_none() {
            let source = format!("/usr/share/kedrtm/defaults/{filename}");
            let raw = read(&source, 1 << 20)?
                .ok_or_else(|| invalid("Missing packaged runtime settings"))?;
            atomic(&target, &raw, 0o600)?;
        }
    }
    let preservation = "/etc/sysupgrade.conf";
    let current = String::from_utf8(read(preservation, 1 << 20)?.unwrap_or_default())
        .map_err(io::Error::other)?;
    if !current.lines().any(|line| line.trim() == "/etc/kedrtm/") {
        atomic(
            preservation,
            format!("{}\n/etc/kedrtm/\n", current.trim_end_matches('\n')).as_bytes(),
            0o644,
        )?;
    }
    Ok(())
}

fn clear_ui_cache() -> io::Result<()> {
    for file in fs::read_dir("/tmp")? {
        let file = file?;
        if file
            .file_name()
            .to_string_lossy()
            .starts_with("luci-indexcache.")
            && file.file_type()?.is_file()
        {
            fs::remove_file(file.path())?;
        }
    }
    Ok(())
}

fn restore_active() -> io::Result<()> {
    let Err(error) = command_with_log(
        255,
        MAIN,
        &["core-runtime", CONFIG, "restore-active"],
        RUNTIME_FAILURE,
    ) else {
        return Ok(());
    };
    let diagnostic = format!("KedrTM runtime restore failed: {error}");
    if let Err(error) = command(135, MAIN, &["core-runtime", CONFIG, "stop-all"]) {
        return Err(io::Error::other(format!(
            "{diagnostic}. Cleanup failed: {error}"
        )));
    }
    Err(io::Error::other(diagnostic))
}

fn post(release: &str, operation: &str) -> io::Result<()> {
    let transaction: Transaction =
        load(PENDING)?.ok_or_else(|| invalid("Missing KedrTM package preflight"))?;
    if transaction.owner != OWNER
        || transaction.package_version != release
        || transaction.operation != operation
        || transaction.phase != "quiesced"
        || transaction.policy_sha256 != policy_hash()?
    {
        return Err(invalid("Package preparation changed before completion"));
    }
    if operation == "remove" {
        clear_ui_cache()?;
        service("rpcd", "restart")?;
        drop_file(RECORD)?;
        drop_file(PENDING)?;
        return drop_file(UNINSTALL_HELPER);
    }
    verify_payload()?;
    configuration()?;
    account(true)?;
    let journal_built_in = built_in_journal()?;
    if journal_built_in && !transaction.journal_was_installed {
        command(15, MAIN, &["journal-default-off", CONFIG])?;
    }
    if transaction.active || !transaction.resume_methods.is_empty() {
        restore_active()?;
    }
    for name in SERVICES {
        service(name, "enable")?;
        service(name, "start")?;
    }
    if Path::new(JOURNAL).is_file() {
        if journal_built_in {
            if run(15, MAIN, &["journal-enabled", CONFIG])?
                .status
                .success()
            {
                service("kedrtm-journal", "enable")?;
                service("kedrtm-journal", "start")?;
            } else {
                service("kedrtm-journal", "disable")?;
            }
        } else if Path::new(JOURNAL_MODULE).is_file() {
            if run(15, JOURNAL, &["enabled"])?.status.success() {
                service("kedrtm-journal", "start")?;
            }
        } else if !Path::new("/usr/share/kedrtm/module-catalog.json").is_file() {
            service("kedrtm-journal", "enable")?;
            service("kedrtm-journal", "start")?;
        }
    }
    clear_ui_cache()?;
    // rpcd opens LuCI ucode plugins again on reload. Preserve its sessions and
    // descriptors when the new payload exports the same methods and permissions.
    if transaction.rpc_registration.as_deref() != Some(rpc_registration()?.as_str()) {
        service("rpcd", "restart")?;
    }
    save(
        RECORD,
        &json!({"version":release,"owner":OWNER,"runtime":"rust"}),
    )?;
    drop_file(RUNTIME_FAILURE)?;
    drop_file(PENDING)
}

fn dispatch() -> io::Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args == ["--version"] {
        println!("kedrtm-package v1");
        return Ok(());
    }
    let [release, hook] = args.as_slice() else {
        return Err(invalid("Provide the APK version and hook"));
    };
    if !version(release) {
        return Err(invalid("Invalid KedrTM APK version"));
    }
    check_platform()?;
    fs::create_dir_all("/var/lock")?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/var/lock/kedrtm-apk-hook.lock")?;
    lock.try_lock().map_err(io::Error::from)?;
    let (phase, action) = hook
        .split_once('-')
        .ok_or_else(|| invalid("Invalid APK hook name"))?;
    let operation = match action {
        "install" => "install",
        "upgrade" => "upgrade",
        "deinstall" => "remove",
        _ => return Err(invalid("Invalid APK hook action")),
    };
    match phase {
        "pre" => pre(release, operation),
        "post" => post(release, operation),
        _ => Err(invalid("Invalid APK hook phase")),
    }
}

fn main() {
    if let Err(error) = dispatch() {
        eprintln!("kedrtm-package: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn legacy_stop_retries_only_the_known_lock_conflict_within_budget() -> io::Result<()> {
        let busy = b"kedrtm-rust: Another KedrTM policy edit is running\n";
        let now = Instant::now();
        let later = now + Duration::from_secs(3);
        for (until, status, stderr, expected_calls) in [
            (now, 1, busy.as_slice(), 1),
            (later, 2, busy, 1),
            (later, 1, b"kedrtm-rust: Previous job requires recovery", 1),
            (later, 1, busy, 2),
        ] {
            let mut calls = 0;
            let result = retry_legacy_stop(until, || {
                calls += 1;
                Ok(Output {
                    status: std::process::ExitStatus::from_raw(if calls == 1 {
                        status << 8
                    } else {
                        0
                    }),
                    stdout: vec![],
                    stderr: stderr.to_vec(),
                })
            })?;
            assert_eq!(calls, expected_calls);
            assert_eq!(result.status.success(), calls == 2);
        }
        Ok(())
    }

    #[test]
    fn a_failed_command_preserves_stderr_privately_after_a_successful_retry() -> io::Result<()> {
        let work = tempfile::tempdir()?;
        let log = work.path().join("command-error");
        let path = log.to_str().unwrap();
        let error = command_with_log(
            3,
            "/bin/sh",
            &[
                "-c",
                "printf 'private stdout'; printf 'Another KedrTM policy edit is running\\n' >&2; exit 1",
            ],
            path,
        )
        .unwrap_err();
        let saved = fs::read_to_string(&log)?;
        assert!(saved.contains("exit status: 1"));
        assert!(saved.ends_with("Another KedrTM policy edit is running"));
        assert!(error.to_string().contains(&saved));
        assert!(!saved.contains("private stdout"));
        assert_eq!(fs::metadata(&log)?.permissions().mode() & 0o777, 0o600);

        let output = command_with_log(3, "/bin/sh", &["-c", "printf 'ready'"], path)?;
        assert_eq!(output, b"ready");
        assert_eq!(fs::read_to_string(log)?, saved);
        Ok(())
    }

    #[test]
    fn a_timed_out_command_preserves_stderr_already_written() -> io::Result<()> {
        let work = tempfile::tempdir()?;
        let log = work.path().join("command-error");
        let error = command_with_log(
            1,
            "/bin/sh",
            &["-c", "printf 'waiting for a lock\\n' >&2; exec sleep 30"],
            log.to_str().unwrap(),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let saved = fs::read_to_string(log)?;
        assert!(saved.contains("timed out"));
        assert!(saved.ends_with("waiting for a lock"));
        assert!(error.to_string().contains(&saved));
        Ok(())
    }
}
