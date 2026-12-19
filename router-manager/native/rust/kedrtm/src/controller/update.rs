use super::{Settings, jobs, modules, openwrt, operating};
use crate::{catalog::storage, policy, transport::profiles::invalid};
use reqwest::{Client, StatusCode, redirect};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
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
const INTERRUPTED: &str = "The KedrTM update operation was interrupted";
pub(super) const LOCK_WAIT: Duration = Duration::from_secs(8);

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
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    requested_modules: BTreeSet<String>,
}

struct StagedUpgrade {
    _directory: tempfile::TempDir,
    version: String,
    paths: Vec<String>,
    release: Option<ModuleRelease>,
    modules: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct ModuleRelease {
    version: String,
    arch: String,
    packages: BTreeSet<String>,
    #[serde(default)]
    versions: BTreeMap<String, String>,
    #[serde(default)]
    sizes: BTreeMap<String, u64>,
}

impl ModuleRelease {
    pub(super) fn version(&self, name: &str) -> Option<&str> {
        self.packages
            .contains(name)
            .then(|| self.versions.get(name).unwrap_or(&self.version).as_str())
    }

    pub(super) fn url(&self, name: &str) -> String {
        download_url(
            &self.version,
            &module_filename(
                name,
                self.version(name).unwrap_or(&self.version),
                &self.arch,
            ),
        )
    }

    pub(super) fn size(&self, name: &str) -> Option<u64> {
        self.sizes.get(name).copied()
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

fn module_filename(name: &str, version: &str, arch: &str) -> String {
    format!("{name}-{version}_{arch}.apk")
}

fn module_asset<'a>(name: &'a str, suffix: &str) -> Option<(&'a str, &'a str)> {
    let stem = name.strip_suffix(suffix)?;
    let (base, _) = stem.rsplit_once("-r")?;
    let (package, _) = base.rsplit_once('-')?;
    let version_start = package.len() + 1;
    let ver = &stem[version_start..];
    let kind = package.strip_prefix("kedrtm-module-")?;
    (!kind.is_empty()
        && kind
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
        && version(ver))
    .then_some((package, ver))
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

pub(super) fn install_lock(settings: &Settings) -> PathBuf {
    directory(settings).join("install.lock")
}

pub(super) struct RuntimeLocks {
    _job: File,
    _policy: File,
    pub(super) core: File,
}

// Keep the same order as catalog publication. Take all three locks before
// stopping or resuming any transports, with one deadline for the whole set.
pub(super) fn runtime_locks(settings: &Settings, wait: Duration) -> io::Result<RuntimeLocks> {
    let deadline = Instant::now() + wait;
    let acquire = |path: &Path| {
        policy::acquire_lock_with_interval(
            path,
            deadline.saturating_duration_since(Instant::now()),
            Duration::from_millis(100),
        )
        .map_err(|error| {
            if error.kind() == io::ErrorKind::WouldBlock {
                io::Error::new(
                    error.kind(),
                    format!(
                        "KedrTM is busy ({}). Retry the update when the operation finishes.",
                        path.display()
                    ),
                )
            } else {
                error
            }
        })
    };
    Ok(RuntimeLocks {
        _job: acquire(&settings.job_lock)?,
        _policy: acquire(&settings.policy_lock)?,
        core: acquire(&settings.core_lock)?,
    })
}

fn prepare_install(settings: &Settings, config: &Path, wait: Duration) -> io::Result<File> {
    // APK can replace files even when pre-upgrade exits with an error.
    // Block new edits while draining in-flight work, including the watchdog.
    // The hooks need the runtime locks themselves, so only the install lock
    // survives the handoff to APK. Closing it clears the fence even on exit.
    let deadline = Instant::now() + wait;
    let guard = policy::acquire_lock_with_interval(
        &install_lock(settings),
        wait,
        Duration::from_millis(100),
    )?;
    let _locks = runtime_locks(settings, deadline.saturating_duration_since(Instant::now()))?;
    operating::require_terminal(settings, config)?;
    jobs::require_terminal(settings, config)?;
    Ok(guard)
}

pub(super) fn module_release(settings: &Settings) -> io::Result<Option<ModuleRelease>> {
    let state = jobs::optional::<State>(&directory(settings).join("state.json"))?;
    Ok(state.and_then(|state| state.modules))
}

pub(super) fn rpc(
    settings: &Settings,
    config: &Path,
    requested: Option<(&str, BTreeSet<String>)>,
    refresh: bool,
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
    let installed = installed()?;
    let maintenance = maintenance(settings);
    let offers = if maintenance
        || installed.is_none()
        || state.installed != installed
        || matches!(state.phase, Phase::Checking | Phase::Installing)
    {
        None
    } else {
        modules::release_updates(state.modules.as_ref())?
    };
    if offers.is_none() && state.phase != Phase::Installing {
        state.available = None;
    }
    let reply = |state: &State, offers: Option<&BTreeMap<String, String>>| -> io::Result<Value> {
        let mut value = serde_json::to_value(state)?;
        if let Some(offers) = offers.filter(|offers| !offers.is_empty()) {
            value["module_updates"] = json!(offers.keys().collect::<Vec<_>>());
            value["module_version"] = json!(state.modules.as_ref().map(|release| &release.version));
        }
        Ok(value)
    };
    let Some(lock) = lock else {
        if requested.is_some() {
            return Err(invalid("A KedrTM update operation is already running"));
        }
        return reply(&state, offers.as_ref());
    };
    let restored = (state.phase == Phase::Installing
        || state.phase == Phase::Failed && state.error.as_deref() == Some(INTERRUPTED))
        && !maintenance
        && state.installed == installed
        && !state.requested_modules.is_empty()
        && modules::release_completed(settings, state.modules.as_ref(), &state.requested_modules)?;
    if restored || matches!(state.phase, Phase::Checking | Phase::Installing) {
        if restored {
            state.phase = Phase::Complete;
            state.error = None;
            state.requested_modules.clear();
        } else {
            state.error = Some(INTERRUPTED.into());
            state.phase = if state.phase == Phase::Checking {
                Phase::Idle
            } else {
                Phase::Failed
            };
        }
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
    let installing = requested.is_some();
    if let Some((version_requested, ids)) = requested {
        let offered = if ids.is_empty() {
            state.available.as_deref() == Some(version_requested)
        } else {
            state
                .modules
                .as_ref()
                .is_some_and(|release| release.version == version_requested)
                && offers
                    .as_ref()
                    .is_some_and(|offers| ids.iter().all(|id| offers.contains_key(id)))
        };
        if maintenance
            || installed.is_none()
            || installed != state.installed
            || !offered
            || !version(version_requested)
        {
            return Err(invalid("The selected KedrTM update is no longer available"));
        }
        state.requested_modules = ids;
        state.phase = Phase::Installing;
    } else if !maintenance
        && installed.is_some()
        && (installed != state.installed || stale || refresh && !restored)
    {
        state = State {
            phase: Phase::Checking,
            installed,
            modules: state.modules,
            ..State::default()
        };
    } else {
        return reply(&state, offers.as_ref());
    }
    state.error = None;
    storage::write_json(&path, &state)?;
    if let Err(error) = jobs::launch_worker(&directory.join("worker.log"), &lock, |command| {
        command.arg("update-worker").arg(config);
    }) {
        state.checked_at = now();
        state.phase = if installing {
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
        let suffix = format!("_{arch}.apk");
        let mut versions = BTreeMap::new();
        let mut sizes = BTreeMap::new();
        for asset in self.assets.iter().filter(|asset| asset.verified()) {
            if let Some((package, packaged_version)) = module_asset(&asset.name, &suffix) {
                if versions
                    .insert(package.to_owned(), packaged_version.to_owned())
                    .is_some()
                {
                    return None;
                }
                sizes.insert(package.to_owned(), asset.size);
            }
        }
        Some(ModuleRelease {
            version: version.into(),
            arch: arch.into(),
            packages: sizes.keys().cloned().collect(),
            versions,
            sizes,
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

fn verify_transaction(args: &[&str], packages: &[(&str, &str)]) -> io::Result<()> {
    let mut preview = vec!["--simulate"];
    preview.extend_from_slice(args);
    let output = openwrt::invoke_until(APK, &preview, Instant::now() + Duration::from_secs(10))?;
    let plan = String::from_utf8_lossy(&output.stdout);
    if output.status.success() && only_upgrades(&plan, packages) {
        return Ok(());
    }
    io::stderr().write_all(&output.stdout)?;
    io::stderr().write_all(&output.stderr)?;
    Err(invalid("APK could not plan an upgrade limited to KedrTM"))
}

fn apk_installed_size(prefix: &[u8]) -> io::Result<u64> {
    #[derive(Deserialize)]
    struct Info {
        #[serde(rename = "installed-size")]
        bytes: u64,
    }

    // APK writes the info object first. Script bodies later in the dump can
    // contain raw binary bytes, including in its JSON output.
    let info = prefix
        .trim_ascii_start()
        .strip_prefix(b"{")
        .and_then(|body| body.trim_ascii_start().strip_prefix(b"\"info\""))
        .and_then(|body| body.trim_ascii_start().strip_prefix(b":"))
        .ok_or_else(|| invalid("Missing APK package metadata"))?;
    let row = serde_json::Deserializer::from_slice(info)
        .into_iter::<Info>()
        .next()
        .transpose()?
        .ok_or_else(|| invalid("Missing APK package metadata"))?;
    Ok(row.bytes)
}

fn verify_install_space(paths: &[String]) -> io::Result<()> {
    let mut bytes = 0_u64;
    for path in paths {
        // Read only the metadata prefix to keep embedded scripts out of /tmp.
        // The APK solver has already validated each file in this transaction.
        let output = openwrt::invoke(
            "/bin/sh",
            &[
                "-c",
                "\"$1\" --no-network adbdump --format json \"$2\" | head -c 16384",
                "apk-info",
                APK,
                path,
            ],
        )?;
        if !output.status.success() {
            return Err(invalid("Could not read the staged APK package size"));
        }
        bytes = bytes.saturating_add(apk_installed_size(&output.stdout)?);
    }
    // APK can stage replacements alongside the files in the installed version.
    // Leave the standard storage reserve for its database, hooks and recovery.
    storage::space([(Path::new("/"), bytes), (Path::new("/tmp"), 0)]).map_err(|error| {
        if error.raw_os_error() == Some(libc::ENOSPC) {
            io::Error::other("Not enough free space to install the staged KedrTM packages")
        } else {
            error
        }
    })
}

fn only_upgrades(plan: &str, packages: &[(&str, &str)]) -> bool {
    let mut expected = packages.iter().copied().collect::<BTreeMap<_, _>>();
    for line in plan
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with('('))
    {
        let Some((_, change)) = line.split_once(") Upgrading ") else {
            return false;
        };
        let Some((name, _)) = change.split_once(" (") else {
            return false;
        };
        let Some(version) = expected.remove(name) else {
            return false;
        };
        if !change.ends_with(&format!(" -> {version})")) {
            return false;
        }
    }
    expected.is_empty()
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

pub(super) fn stage_missing_module(
    package: &str,
    selected: &str,
) -> io::Result<(tempfile::TempDir, PathBuf)> {
    let current = installed()?.ok_or_else(|| invalid("KedrTM is not installed"))?;
    let arch = installed_arch(&current)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let client = client()?;
        let release = latest(&client)
            .await?
            .ok_or_else(|| invalid("The selected module release is no longer available"))?;
        let metadata = release
            .modules(&arch)
            .filter(|release| release.version(package) == Some(selected))
            .ok_or_else(|| invalid("The selected module release is no longer available"))?;
        let name = module_filename(package, selected, &arch);
        let asset = release
            .assets
            .iter()
            .find(|asset| asset.name == name && asset.verified())
            .ok_or_else(|| invalid("No verified release asset for this router"))?;
        let directory = tempfile::Builder::new()
            .prefix("kedrtm-module-")
            .tempdir_in("/tmp")?;
        storage::space([(directory.path(), asset.size)])?;
        let path = directory.path().join(name);
        download(&client, &metadata.version, asset, &path).await?;
        Ok((directory, path))
    })
}

fn installed_arch(current: &str) -> io::Result<String> {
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
    packages
        .into_iter()
        .find(|package| package.name == PACKAGE && package.version == current)
        .map(|package| package.arch)
        .ok_or_else(|| invalid("Installed KedrTM does not match the APK database"))
}

async fn stage_upgrade(state: &mut State) -> io::Result<Option<StagedUpgrade>> {
    let current = state
        .installed
        .as_deref()
        .ok_or_else(|| invalid("KedrTM is not installed"))?;
    let architecture = installed_arch(current)?;
    let arch = architecture.as_str();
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
        return Ok(None);
    }
    if !state.requested_modules.is_empty() {
        return stage_modules(state, &client, latest.as_ref(), arch)
            .await
            .map(Some);
    }
    let selected = state.available.take();
    let release_modules = latest.as_ref().and_then(|release| release.modules(arch));
    if modules::release_updates(release_modules.as_ref())?.is_none() {
        return Err(invalid(
            "An installed KedrTM module is newer than the GitHub release",
        ));
    }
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
    Ok(Some(StagedUpgrade {
        _directory: temporary,
        version: version.to_owned(),
        paths: vec![
            path.into_os_string()
                .into_string()
                .map_err(|_| invalid("Invalid local APK path"))?,
        ],
        release: release_modules,
        modules: None,
    }))
}

async fn stage_modules(
    state: &State,
    client: &Client,
    latest: Option<&Release>,
    arch: &str,
) -> io::Result<StagedUpgrade> {
    let unavailable = || invalid("The selected module updates are no longer available");
    let selected = state.modules.as_ref().ok_or_else(unavailable)?;
    let release = latest.ok_or_else(unavailable)?;
    let metadata = release
        .modules(arch)
        .filter(|metadata| metadata.version == selected.version)
        .ok_or_else(unavailable)?;
    let offers = modules::release_updates(Some(&metadata))?.ok_or_else(unavailable)?;
    let assets = state
        .requested_modules
        .iter()
        .map(|id| {
            let package = offers.get(id).ok_or_else(unavailable)?;
            let version = metadata
                .version(package)
                .filter(|version| Some(*version) == selected.version(package))
                .ok_or_else(unavailable)?;
            let file = module_filename(package, version, arch);
            let asset = release
                .assets
                .iter()
                .find(|asset| asset.name == file && asset.verified())
                .ok_or_else(unavailable)?;
            Ok((package.as_str(), asset))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let temporary = tempfile::Builder::new()
        .prefix("kedrtm-update-")
        .tempdir_in("/tmp")?;
    storage::space([(
        temporary.path(),
        assets.iter().map(|(_, asset)| asset.size).sum(),
    )])?;
    let mut paths = Vec::new();
    for (_, asset) in &assets {
        let path = temporary.path().join(&asset.name);
        download(client, &metadata.version, asset, &path).await?;
        paths.push(
            path.into_os_string()
                .into_string()
                .map_err(|_| invalid("Invalid local APK path"))?,
        );
    }
    Ok(StagedUpgrade {
        _directory: temporary,
        version: metadata.version.clone(),
        paths,
        release: Some(metadata),
        modules: Some(offers),
    })
}

fn install_staged(
    settings: &Settings,
    config: &Path,
    state: &mut State,
    staged: StagedUpgrade,
) -> io::Result<()> {
    let version = staged.version.as_str();
    let mut args = vec!["--no-network", "--allow-untrusted", "--no-progress", "add"];
    args.extend(staged.paths.iter().map(String::as_str));
    if let Some(offers) = staged.modules {
        let _job = policy::acquire_lock(&settings.job_lock, None)?;
        operating::require_terminal(settings, config)?;
        jobs::require_terminal(settings, config)?;
        let locks = modules::operation_locks(settings)?;
        if maintenance(settings)
            || installed()? != state.installed
            || modules::release_updates(staged.release.as_ref())?.as_ref() != Some(&offers)
        {
            return Err(invalid(
                "The selected module updates are no longer available",
            ));
        }
        let release = staged.release.as_ref().unwrap();
        let packages = state
            .requested_modules
            .iter()
            .map(|id| {
                let name = offers[id].as_str();
                (name, release.version(name).unwrap())
            })
            .collect::<Vec<_>>();
        verify_transaction(&args, &packages)?;
        verify_install_space(&staged.paths)?;
        return modules::with_quiesced(
            settings,
            config,
            &locks,
            state.requested_modules.iter().map(String::as_str),
            || {
                if !Command::new(APK).args(args).status()?.success()
                    || !modules::release_versions(&packages)?
                {
                    return Err(invalid("APK did not complete the KedrTM module upgrades"));
                }
                Ok(())
            },
        );
    }

    if maintenance(settings) || installed()? != state.installed {
        return Err(invalid(
            "The installed KedrTM package changed before the update",
        ));
    }
    if modules::release_updates(staged.release.as_ref())?.is_none() {
        state.available = None;
        return Err(invalid(
            "An installed KedrTM module is newer than the GitHub release",
        ));
    }
    verify_transaction(&args, &[(PACKAGE, version)])?;
    verify_install_space(&staged.paths)?;
    let _install = prepare_install(settings, config, LOCK_WAIT)?;
    if settings.package_pending()
        || Path::new(TRANSACTION).exists()
        || installed()? != state.installed
    {
        return Err(invalid(
            "The installed KedrTM package changed before the update",
        ));
    }
    if !Command::new(APK).args(args).status()?.success()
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
    // Transport restart can resolve tunnel endpoints using its own runtime.
    let staged = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .and_then(|runtime| runtime.block_on(stage_upgrade(&mut state)));
    let result = staged.and_then(|candidate| match candidate {
        Some(staged) => install_staged(settings, config, &mut state, staged),
        None => Ok(()),
    });
    state.phase = match (installing, result.is_ok()) {
        (false, _) => Phase::Idle,
        (true, true) => Phase::Complete,
        (true, false) => Phase::Failed,
    };
    state.checked_at = now();
    state.requested_modules.clear();
    state.error = result.as_ref().err().map(ToString::to_string);
    storage::write_json(&path, &state)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_settings(root: &Path) -> io::Result<Settings> {
        let mut settings: Settings =
            serde_json::from_slice(include_bytes!("../../../openwrt/defaults/controller.json"))?;
        settings.jobs_root = root.join("jobs");
        settings.job_lock = root.join("job.lock");
        settings.policy_lock = root.join("policy.lock");
        settings.core_lock = root.join("core.lock");
        settings.package_marker = Some(root.join("pending.json"));
        storage::mkdirs(&directory(&settings))?;
        Ok(settings)
    }

    #[test]
    fn install_waits_for_an_edit_and_leaves_runtime_locks_free_for_apk() -> io::Result<()> {
        let work = tempfile::tempdir()?;
        let settings = test_settings(work.path())?;
        let editing = policy::acquire_lock(&settings.policy_lock, None)?;
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            drop(editing);
        });
        let guard = prepare_install(&settings, work.path(), Duration::from_secs(2))?;
        release.join().unwrap();
        assert!(settings.package_fenced());
        assert!(!settings.package_pending());
        drop(runtime_locks(&settings, Duration::ZERO)?);
        drop(guard);
        assert!(!settings.package_fenced());
        Ok(())
    }

    #[test]
    fn busy_runtime_aborts_before_apk_and_releases_the_install_lock() -> io::Result<()> {
        let work = tempfile::tempdir()?;
        let settings = test_settings(work.path())?;
        for path in [
            &settings.job_lock,
            &settings.policy_lock,
            &settings.core_lock,
        ] {
            let busy = policy::acquire_lock(path, None)?;
            let error = prepare_install(&settings, work.path(), Duration::ZERO).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            assert!(error.to_string().contains(path.to_str().unwrap()));
            assert!(!settings.package_fenced());
            drop(busy);
            drop(prepare_install(&settings, work.path(), Duration::ZERO)?);
        }
        Ok(())
    }

    #[test]
    fn reads_package_size_before_embedded_binary_scripts() {
        let prefix = b"{\n  \"info\": { \"name\": \"luci-app-kedrtm\", \"installed-size\": 19511007 },\n  \"scripts\": {\"pre-upgrade\": \"\x7fELF\xff";
        assert_eq!(apk_installed_size(prefix).unwrap(), 19_511_007);
        assert!(apk_installed_size(b"{\n  \"info\": { \"name\": \"luci-app-kedrtm\" }").is_err());
        assert!(apk_installed_size(b"{\n  \"info\": { \"installed-size\": 100").is_err());
    }

    #[test]
    fn module_update_accepts_only_the_requested_upgrades() {
        let packages = [
            ("kedrtm-module-xray", "0.4.1-r73"),
            ("kedrtm-module-zapret", "0.4.1-r71"),
        ];
        let plan = "(1/2) Upgrading kedrtm-module-xray (0.4.1-r71 -> 0.4.1-r73)\n\
                    (2/2) Upgrading kedrtm-module-zapret (0.4.1-r57 -> 0.4.1-r71)\n";
        assert!(only_upgrades(plan, &packages));
        assert!(!only_upgrades(plan, &packages[..1]));
        assert!(!only_upgrades(
            &plan.replace("-> 0.4.1-r71", "-> 0.4.1-r72"),
            &packages
        ));
        assert!(!only_upgrades(
            &plan.replace("Upgrading", "Downgrading"),
            &packages
        ));
        assert!(!only_upgrades(
            &(plan.to_owned() + "(3/3) Purging kmod-tun (6.12.112-r1)"),
            &packages
        ));
    }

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
        release.assets.push(Asset {
            name: "kedrtm-module-amnezia-0.4.1-r1_aarch64_generic.apk".into(),
            digest: Some(format!("sha256:{}", "a".repeat(64))),
            size: 12,
        });
        let modules = release.modules("aarch64_generic").unwrap();
        assert_eq!(modules.version("kedrtm-module-amnezia"), Some("0.4.1-r1"));
        assert!(
            modules
                .url("kedrtm-module-amnezia")
                .ends_with("/v0.4.1-r73/kedrtm-module-amnezia-0.4.1-r1_aarch64_generic.apk")
        );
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
