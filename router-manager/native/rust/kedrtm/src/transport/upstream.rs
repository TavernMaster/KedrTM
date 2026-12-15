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
    #[serde(default)]
    diagnostics: Vec<Diagnostic>,
}

#[derive(Deserialize)]
struct Diagnostic {
    severity: String,
    path: String,
}

fn report(executable: &Path, config: &Path) -> io::Result<ValidationReport> {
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
    if !output.status.success() && report.valid {
        return Err(io::Error::other("xray-rust configuration check failed"));
    }
    Ok(report)
}

// The diagnostic message may contain private input. Only use the index of
// the offending outbound, and leave global errors to the full bundle check.
pub(super) fn rejected_outbounds(executable: &Path, config: &Path) -> io::Result<Vec<usize>> {
    let report = report(executable, config)?;
    if report.valid {
        return Ok(Vec::new());
    }
    Ok(report
        .diagnostics
        .iter()
        .filter(|d| d.severity == "error")
        .filter_map(|d| {
            d.path
                .strip_prefix("$.outbounds[")?
                .split_once(']')?
                .0
                .parse()
                .ok()
        })
        .collect())
}

pub fn check_config(executable: &Path, config: &Path) -> io::Result<()> {
    if !report(executable, config)?.valid {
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
