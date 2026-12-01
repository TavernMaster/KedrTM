use super::{Settings, jobs, modules, openwrt, operating};
use crate::{catalog::storage, policy, transport::profiles::invalid};
use reqwest::{Client, StatusCode, redirect};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const APK: &str = "/usr/bin/apk";
const PACKAGE: &str = "luci-app-kedrtm";
const REPO: &str = "TavernMaster/KedrTM";
const RECORD: &str = "/etc/kedrtm/package.json";
const TRANSACTION: &str = "/etc/kedrtm/rust-package-transaction.json";
const MAX_METADATA: usize = 512 << 10;
const MAX_DOWNLOAD: u64 = 64 << 20;

#[derive(Deserialize)]
struct Asset {
    name: String,
    digest: Option<String>,
    size: u64,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct InstalledPackage {
    name: String,
    version: String,
    arch: String,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    #[default]
    Idle,
    Checking,
    Installing,
    Complete,
    Failed,
}

#[derive(Default, Deserialize, Serialize)]
struct State {
    phase: Phase,
    checked_at: u64,
    installed: Option<String>,
    available: Option<String>,
    error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    modules: Option<ModuleRelease>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct ModuleRelease {
    version: String,
    arch: String,
    packages: BTreeSet<String>,
}

impl ModuleRelease {
    pub(super) fn version(&self, name: &str) -> Option<&str> {
        self.packages.contains(name).then_some(&self.version)
    }

    pub(super) fn url(&self, name: &str) -> String {
        download_url(
            &self.version,
            &format!("{name}-{}_{}.apk", self.version, self.arch),
        )
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn version(value: &str) -> bool {
    let numeric = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    value.len() <= 40
        && value.split_once("-r").is_some_and(|(base, revision)| {
            numeric(revision) && base.split('.').count() == 3 && base.split('.').all(numeric)
        })
}

fn installed() -> io::Result<Option<String>> {
    let record = jobs::optional::<Value>(Path::new(RECORD))?;
    Ok(record
        .as_ref()
        .and_then(|record| record["version"].as_str())
        .map(str::to_owned))
}

fn maintenance(settings: &Settings) -> bool {
    settings.package_fenced() || Path::new(TRANSACTION).exists()
}

fn directory(settings: &Settings) -> PathBuf {
    settings.jobs_root.join("update")
}

pub(super) fn module_release(settings: &Settings) -> io::Result<Option<ModuleRelease>> {
    let state = jobs::optional::<State>(&directory(settings).join("state.json"))?;
    Ok(state.and_then(|state| state.modules))
}

pub(super) fn rpc(
    settings: &Settings,
    config: &Path,
    requested: Option<&str>,
) -> io::Result<Value> {
    if settings.openwrt.is_none() || !Path::new(APK).is_file() {
        return Ok(json!({ "phase": "idle", "available": null }));
    }
    let directory = directory(settings);
    storage::mkdirs(&directory)?;
    let path = directory.join("state.json");
    let lock = match policy::acquire_lock(&directory.join("lock"), None) {
        Ok(lock) => Some(lock),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
        Err(error) => return Err(error),
    };
    let mut state = jobs::optional::<State>(&path)?.unwrap_or_default();
    let Some(lock) = lock else {
        if requested.is_some() {
            return Err(invalid("A KedrTM update operation is already running"));
        }
        return Ok(serde_json::to_value(state)?);
    };
    let installed = installed()?;
    let maintenance = maintenance(settings);
    if matches!(state.phase, Phase::Checking | Phase::Installing) {
        state.error = Some("The KedrTM update operation was interrupted".into());
        state.phase = if state.phase == Phase::Checking {
            Phase::Idle
        } else {
            Phase::Failed
        };
        state.checked_at = now();
        storage::write_json(&path, &state)?;
    }
    let interval = if state.error.is_some() && state.available.is_none() {
        300
    } else {
        3600
    };
    let stale = now()
        .checked_sub(state.checked_at)
        .is_none_or(|age| age >= interval);
    if let Some(requested) = requested {
        if maintenance
            || installed.is_none()
            || installed != state.installed
            || state.available.as_deref() != Some(requested)
            || !version(requested)
        {
            return Err(invalid("The selected KedrTM update is no longer available"));
        }
        state.phase = Phase::Installing;
    } else if !maintenance && installed.is_some() && (installed != state.installed || stale) {
        state = State {
            phase: Phase::Checking,
            installed,
            modules: state.modules,
            ..State::default()
        };
    } else {
        if maintenance {
            state.available = None;
        }
        return Ok(serde_json::to_value(state)?);
    }
    state.error = None;
    storage::write_json(&path, &state)?;
    if let Err(error) = jobs::launch_worker(&directory.join("worker.log"), &lock, |command| {
        command.arg("update-worker").arg(config);
    }) {
        state.checked_at = now();
        state.phase = if requested.is_some() {
            Phase::Failed
        } else {
            Phase::Idle
        };
        state.error = Some("Could not start the KedrTM update worker".into());
        storage::write_json(&path, &state)?;
        return Err(error);
    }
    Ok(serde_json::to_value(state)?)
}

fn client() -> io::Result<Client> {
    Client::builder()
        .user_agent("KedrTM")
        .https_only(true)
        .no_proxy()
        .referer(false)
        .connect_timeout(Duration::from_secs(8))
        .read_timeout(Duration::from_secs(15))
        .redirect(redirect::Policy::custom(|attempt| {
            if attempt.previous().len() <= 3
                && attempt.url().host_str() == Some("release-assets.githubusercontent.com")
            {
                attempt.follow()
            } else {
                attempt.error("Unexpected GitHub release redirect")
            }
        }))
        .build()
        .map_err(io::Error::other)
}

impl Release {
    fn version(&self) -> Option<&str> {
        if self.draft || self.prerelease {
            return None;
        }
        self.tag_name
            .strip_prefix('v')
            .filter(|value| version(value))
    }

    fn package(&self, arch: &str) -> Option<(&str, &Asset)> {
        let version = self.version()?;
        let name = format!("{PACKAGE}_{version}_{arch}.apk");
        let asset = self
            .assets
            .iter()
            .find(|asset| asset.name == name && asset.verified())?;
        Some((version, asset))
    }

    fn modules(&self, arch: &str) -> Option<ModuleRelease> {
        let version = self.version()?;
        let suffix = format!("-{version}_{arch}.apk");
        let packages = self
            .assets
            .iter()
            .filter(|asset| asset.verified())
            .filter_map(|asset| asset.name.strip_suffix(&suffix))
            .filter(|name| name.starts_with("kedrtm-module-"))
            .map(str::to_owned)
            .collect();
        Some(ModuleRelease {
            version: version.into(),
            arch: arch.into(),
            packages,
        })
    }
}

impl Asset {
    fn verified(&self) -> bool {
        (1..=MAX_DOWNLOAD).contains(&self.size)
            && self
                .digest
                .as_deref()
                .and_then(|digest| digest.strip_prefix("sha256:"))
                .is_some_and(storage::hash)
    }
}

async fn latest(client: &Client) -> io::Result<Option<Release>> {
    let mut response = client
        .get(format!(
            "https://api.github.com/repos/{REPO}/releases/latest"
        ))
        .header("Accept", "application/vnd.github+json")
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .map_err(io::Error::other)?;
    if response.status() == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    response.error_for_status_ref().map_err(io::Error::other)?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(io::Error::other)? {
        if chunk.len() > MAX_METADATA - bytes.len() {
            return Err(invalid("GitHub release metadata is too large"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn apk_text(args: &[&str]) -> io::Result<String> {
    let output = openwrt::invoke_until(APK, args, Instant::now() + Duration::from_secs(5))?;
    if !output.status.success() {
        return Err(invalid(
            "Could not read the OpenWrt APK version or architecture",
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn verify_transaction(args: &[&str]) -> io::Result<()> {
    let mut preview = vec!["--simulate"];
    preview.extend_from_slice(args);
    let output = openwrt::invoke_until(APK, &preview, Instant::now() + Duration::from_secs(10))?;
    let plan = String::from_utf8_lossy(&output.stdout);
    let mut changes = plan
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with('('));
    if output.status.success()
        && changes.next().is_some_and(|change| {
            change
                .strip_prefix("(1/1) Upgrading ")
                .and_then(|row| row.split_ascii_whitespace().next())
                == Some(PACKAGE)
        })
        && changes.next().is_none()
    {
        return Ok(());
    }
    io::stderr().write_all(&output.stdout)?;
    io::stderr().write_all(&output.stderr)?;
    Err(invalid("APK could not plan an upgrade limited to KedrTM"))
}

fn download_url(version: &str, name: &str) -> String {
    format!("https://github.com/{REPO}/releases/download/v{version}/{name}")
}

async fn download(client: &Client, version: &str, asset: &Asset, path: &Path) -> io::Result<()> {
    let mut response = client
        .get(download_url(version, &asset.name))
        .timeout(Duration::from_secs(180))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(io::Error::other)?;
    let mut file = std::fs::File::create_new(path)?;
    let mut hash = Sha256::new();
    let mut size = 0;
    while let Some(chunk) = response.chunk().await.map_err(io::Error::other)? {
        size += chunk.len() as u64;
        if size > asset.size {
            return Err(invalid(
                "The downloaded APK is larger than the GitHub release asset",
            ));
        }
        file.write_all(&chunk)?;
        hash.update(&chunk);
    }
    let digest = format!("sha256:{}", hex::encode(hash.finalize()));
    if size != asset.size || asset.digest.as_deref() != Some(&digest) {
        return Err(invalid(
            "The downloaded APK failed SHA-256 or size verification",
        ));
    }
    Ok(())
}

async fn update(settings: &Settings, config: &Path, state: &mut State) -> io::Result<()> {
    let current = state
        .installed
        .as_deref()
        .ok_or_else(|| invalid("KedrTM is not installed"))?;
    let packages: Vec<InstalledPackage> = serde_json::from_str(&apk_text(&[
        "--no-network",
        "query",
        "--from",
        "installed",
        "--format",
        "json",
        "--fields",
        "name,version,arch",
        PACKAGE,
    ])?)?;
    let arch = packages
        .iter()
        .find(|package| package.name == PACKAGE && package.version == current)
        .map(|package| package.arch.as_str())
        .ok_or_else(|| invalid("Installed KedrTM does not match the APK database"))?;
    let client = client()?;
    let latest = latest(&client).await?;
    let supported = matches!(arch, "aarch64_cortex-a53" | "aarch64_generic");
    let mut candidate = None;
    if supported
        && let Some((version, asset)) = latest.as_ref().and_then(|release| release.package(arch))
        && modules::newer(current, version)?
    {
        candidate = Some((version, asset));
    }
    if state.phase == Phase::Checking {
        state.available = candidate.map(|(version, _)| version.to_owned());
        state.modules = latest
            .as_ref()
            .filter(|_| supported)
            .and_then(|release| release.modules(arch));
        return Ok(());
    }
    let selected = state.available.take();
    let (version, asset) = candidate
        .filter(|(version, _)| Some(*version) == selected.as_deref())
        .ok_or_else(|| invalid("The selected KedrTM update is no longer available"))?;
    state.available = selected;
    let temporary = tempfile::Builder::new()
        .prefix("kedrtm-update-")
        .tempdir_in("/tmp")?;
    storage::space([(temporary.path(), asset.size)])?;
    let path = temporary.path().join(&asset.name);
    download(&client, version, asset, &path).await?;
    if maintenance(settings) || installed()?.as_deref() != Some(current) {
        return Err(invalid(
            "The installed KedrTM package changed before the update",
        ));
    }
    let path = path
        .to_str()
        .ok_or_else(|| invalid("Invalid local APK path"))?;
    let args = [
        "--no-network",
        "--allow-untrusted",
        "--no-progress",
        "add",
        path,
    ];
    verify_transaction(&args)?;
    operating::require_terminal(settings, config)?;
    jobs::require_terminal(settings, config)?;
    let status = Command::new(APK).args(args).status()?;
    if !status.success()
        || Path::new(TRANSACTION).exists()
        || installed()?.as_deref() != Some(version)
    {
        return Err(invalid(
            "APK did not complete the KedrTM upgrade. See the update and package logs.",
        ));
    }
    state.installed = Some(version.to_owned());
    state.available = None;
    Ok(())
}

pub(super) fn worker(settings: &Settings, config: &Path, fd: i32) -> io::Result<()> {
    let directory = directory(settings);
    let _lock = policy::acquire_lock(&directory.join("lock"), Some(fd))?;
    // SAFETY: acquire_lock validated the inherited descriptor and duplicated it.
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
    let path = directory.join("state.json");
    let mut state: State = storage::read(&path)?;
    let installing = state.phase == Phase::Installing;
    if !installing && state.phase != Phase::Checking {
        return Err(invalid("Invalid KedrTM update worker state"));
    }
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .and_then(|runtime| runtime.block_on(update(settings, config, &mut state)));
    state.phase = match (installing, result.is_ok()) {
        (false, _) => Phase::Idle,
        (true, true) => Phase::Complete,
        (true, false) => Phase::Failed,
    };
    state.checked_at = now();
    state.error = result.as_ref().err().map(ToString::to_string);
    storage::write_json(&path, &state)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_only_the_verified_apk_for_the_router_architecture() {
        let mut release = Release {
            tag_name: "v0.4.1-r73".into(),
            prerelease: false,
            draft: false,
            assets: vec![Asset {
                name: "luci-app-kedrtm_0.4.1-r73_aarch64_generic.apk".into(),
                digest: Some(format!("sha256:{}", "a".repeat(64))),
                size: 12,
            }],
        };
        assert_eq!(release.package("aarch64_generic").unwrap().0, "0.4.1-r73");
        assert!(release.package("aarch64_cortex-a53").is_none());
        release.prerelease = true;
        assert!(release.package("aarch64_generic").is_none());
        release.prerelease = false;
        release.assets[0].digest = None;
        assert!(release.package("aarch64_generic").is_none());
        release.assets.push(Asset {
            name: "kedrtm-module-xray-0.4.1-r73_aarch64_generic.apk".into(),
            digest: Some(format!("sha256:{}", "a".repeat(64))),
            size: 12,
        });
        let modules = release.modules("aarch64_generic").unwrap();
        assert_eq!(modules.version("kedrtm-module-xray"), Some("0.4.1-r73"));
        assert!(modules.version("kedrtm-module-vpn").is_none());
        assert!(
            release
                .modules("aarch64_cortex-a53")
                .unwrap()
                .packages
                .is_empty()
        );
        assert!(!version("../../0.4.1-r73"));
    }
}
