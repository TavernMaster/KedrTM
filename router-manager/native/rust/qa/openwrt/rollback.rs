use super::{CONFIG, RECOVERY, command, private_json, process, read_json, require, rpc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const PENDING: &str = "/etc/kedrtm/.qa-r103-rollback.json";
const FENCE: &str = "/etc/kedrtm/rust-package-transaction.json";
const OLD: &str = "0.3.0-r103";
const NEW: &str = "0.4.0-r1";
const APK_SHA256: &str = "720975c959428084ea6e1dc612ce3b92239c16368ad477c5fda67118e662a508";
const LEGACY_CORE: &str = "414f136dc47252279efab2b442348bae577737fa496d4650132e2299c8f44d86";
const WRAPPER: &str = "/usr/libexec/kedrtm/kedrtm-rust";

fn verify_digest(path: &Path, expected: &str) -> io::Result<()> {
    let mut input = BufReader::new(fs::File::open(path)?);
    let mut hash = Sha256::new();
    loop {
        let bytes = input.fill_buf()?;
        if bytes.is_empty() {
            break;
        }
        hash.update(bytes);
        let amount = bytes.len();
        input.consume(amount);
    }
    require(hex::encode(hash.finalize()) == expected, || {
        format!("SHA-256 mismatch at {}", path.display())
    })
}

fn release() -> io::Result<&'static str> {
    let value = read_json("/etc/kedrtm/package.json")?;
    if value["owner"] == "kedrtm-apk" {
        match value["version"].as_str() {
            Some(OLD) => return Ok(OLD),
            Some(NEW) => return Ok(NEW),
            _ => {}
        }
    }
    Err(io::Error::other("Unexpected rollback fixture package"))
}

fn boot_id() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}

fn apk(arguments: &[&str], archive: &Path) -> io::Result<Vec<u8>> {
    process::run(
        Command::new("apk")
            .args([
                "--repositories-file",
                "/dev/null",
                "--no-network",
                "--allow-untrusted",
            ])
            .args(arguments)
            .arg(archive),
        240,
    )
}

fn audit_network(qa: &Path) -> io::Result<()> {
    let capture = command(&["nft", "list", "table", "inet", "ktfixture"], 20)?;
    require(capture == fs::read(qa.join("firewall.before.txt"))?, || {
        "The independent nftables table changed".into()
    })?;
    let paths = read_json(qa.join("files.before.json"))?;
    for (path, expected) in paths
        .as_object()
        .ok_or_else(|| io::Error::other("Invalid rollback file digest list"))?
    {
        verify_digest(
            Path::new(path),
            expected
                .as_str()
                .ok_or_else(|| io::Error::other("Invalid rollback file digest"))?,
        )?;
    }
    Ok(())
}

fn quiesce(qa: &Path, archive: &Path) -> io::Result<Value> {
    let pending = Path::new(PENDING);
    if !pending.exists() {
        require(
            release()? == NEW
                && !Path::new(FENCE).exists()
                && rpc("power_status", json!({}), 20)?["phase"] == "enabled",
            || "Expected an enabled Rust installation with no package transaction".into(),
        )?;
        verify_digest(archive, APK_SHA256)?;
        println!(
            "{}",
            String::from_utf8_lossy(&apk(&["--simulate", "add"], archive)?).trim()
        );
        audit_network(qa)?;
        private_json(
            pending,
            &json!({"owner":"kedrtm-qa","phase":"planned","boot":boot_id()?}),
        )?;
    }
    let mut state = read_json(pending)?;
    require(state["owner"] == "kedrtm-qa", || {
        "Unexpected owner of pending rollback".into()
    })?;
    if state["phase"] == "quiesced" {
        return Ok(state);
    }
    require(state["phase"] == "planned", || {
        "Unexpected pending rollback phase".into()
    })?;
    private_json(
        Path::new(FENCE),
        &json!({"owner":"kedrtm-apk","phase":"local_rollback"}),
    )?;
    command(&[WRAPPER, "core-runtime", CONFIG, "stop-all"], 145)?;
    for service in ["kedrtm-catalog-sync", "kedrtm-journal", "kedrtm-core"] {
        let path = format!("/etc/init.d/{service}");
        command(&[&path, "stop"], 60)?;
        command(&[&path, "disable"], 20)?;
    }
    audit_network(qa)?;
    let tables = command(&["nft", "list", "tables"], 20)?;
    require(
        !String::from_utf8_lossy(&tables)
            .lines()
            .any(|line| line == "table inet kedrtm"),
        || "Rust capture survived quiesce".into(),
    )?;
    state["phase"] = json!("quiesced");
    private_json(pending, &state)?;
    Ok(state)
}

fn activate() -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(145);
    let mut asked = false;
    while Instant::now() < deadline {
        let output = command(&["ubus", "call", "luci.kedrtm", "power_status", "{}"], 20);
        if let Ok(bytes) = output {
            let status: Value = serde_json::from_slice(&bytes)?;
            require(
                status["error"].is_null() || status["error"] == false,
                || format!("power_status: {status}"),
            )?;
            match status["phase"].as_str() {
                Some("enabled") => return Ok(()),
                Some("disabled") if !asked => {
                    rpc("power_set", json!({"enabled":true}), 20)?;
                    asked = true;
                }
                Some("error") => {
                    return Err(io::Error::other(
                        "The archived release did not restore routing",
                    ));
                }
                _ => {}
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "The archived release did not become active",
    ))
}

fn restore(qa: &Path, archive: &Path, checkpoint: Value) -> io::Result<Value> {
    verify_digest(archive, APK_SHA256)?;
    if release()? == NEW {
        io::stdout().write_all(&apk(&["add"], archive)?)?;
    }
    require(release()? == OLD, || {
        "The archived package was not installed".into()
    })?;
    activate()?;
    audit_network(qa)?;
    verify_digest(Path::new("/usr/libexec/kedrtm/sing-box"), LEGACY_CORE)?;
    require(!Path::new(WRAPPER).exists(), || {
        "The Rust controller is still installed".into()
    })?;
    let flows: Value = serde_json::from_slice(&process::run(
        Command::new("ip")
            .args(["netns", "exec", "kf_client"])
            .arg(env::current_exe()?)
            .arg("client"),
        45,
    )?)?;
    require(flows == read_json(qa.join("flows.before.json"))?, || {
        format!("Restored LAN responses differ: {flows}")
    })?;
    let report = json!({"version":OLD,"apk_sha256":APK_SHA256,
        "reboot_between_quiesce_and_restore":checkpoint["boot"] != boot_id()?,
        "flows":flows,"nft_and_files_preserved":true});
    private_json(&qa.join("rollback-result.json"), &report)?;
    fs::remove_file(FENCE)?;
    fs::remove_file(PENDING)?;
    Ok(report)
}

pub(super) fn run(action: &str) -> io::Result<Value> {
    let qa = Path::new(RECOVERY);
    let archive = qa.join("r103.apk");
    match action {
        "interrupt" => {
            quiesce(qa, &archive)?;
            println!("Interrupted after durable quiesce and before changing the APK");
            io::stdout().flush()?;
            std::process::exit(86);
        }
        "restore" => {
            let checkpoint = quiesce(qa, &archive)?;
            restore(qa, &archive, checkpoint)
        }
        _ => Err(io::Error::other("Unknown OpenWrt rollback action")),
    }
}
