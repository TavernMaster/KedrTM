use serde::Deserialize;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

const LOCK: &str = include_str!("../../../../../../modules/xray-rust/upstream.lock.json");

#[derive(Deserialize)]
struct UpstreamLock {
    version: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ValidationReport {
    core_version: String,
    valid: bool,
}

pub fn check_config(executable: &Path, config: &Path) -> io::Result<()> {
    let lock: UpstreamLock = serde_json::from_str(LOCK).map_err(io::Error::other)?;
    let output = Command::new(executable)
        .args(["config", "check", "--json", "-config"])
        .arg(config)
        .stdin(Stdio::null())
        .output()?;
    let report: ValidationReport = serde_json::from_slice(&output.stdout)
        .map_err(|_| io::Error::other("xray-rust did not return a configuration report"))?;
    if report.core_version != lock.version {
        return Err(io::Error::other(format!(
            "expected xray-rust {}, received {}",
            lock.version, report.core_version
        )));
    }
    if !output.status.success() || !report.valid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "xray-rust rejected the configuration",
        ));
    }
    Ok(())
}

pub fn run(executable: &Path, config: &Path) -> io::Result<()> {
    check_config(executable, config)?;
    Err(Command::new(executable)
        .args(["run", "-config"])
        .arg(config)
        .stdin(Stdio::null())
        .exec())
}
