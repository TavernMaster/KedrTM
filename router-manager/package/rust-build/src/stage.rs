use crate::{
    EPOCH, Result, USAGE, VERSION, checked_output, digest, file_digest, file_tree,
    historical_source, inputs, invalid, json_bytes,
    payload::{Payload, arm64, normalize_text, safe_member, set_mode},
    read_json, ui, write_atomic,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Cursor,
    path::{Path, PathBuf},
    process::Command,
};

pub(crate) const TARGET: &str = "aarch64-unknown-linux-gnu";
const LICENSE: &str = "LicenseRef-KedrTM-Local AND MPL-2.0 AND GPL-3.0-or-later AND MIT AND Apache-2.0 AND BSD-3-Clause";
pub(crate) const INSTALL: &str = "usr/libexec/kedrtm/";
pub(crate) const LICENSES: &str = "usr/share/kedrtm/licenses/";
pub(crate) const SOURCES: &str = "usr/share/kedrtm/sources/";
pub(crate) const TELEGRAM: &str = "kedrtm-telegram";
const LEGACY_TELEGRAM_DEPS: &[&str] = &["python3", "libopenssl3"];
pub(crate) const DEPENDENCIES: &[&str] = &[
    "luci-base",
    "uhttpd",
    "uhttpd-mod-ubus",
    "rpcd",
    "rpcd-mod-luci",
    "ubus",
    "uci",
    "procd",
    "firewall4",
    "nftables-json",
    "ip-full",
    "ca-bundle",
    "tcpdump",
    "python3",
    "libopenssl3",
    "kmod-tun",
    "kmod-nft-queue",
    "kmod-nft-tproxy",
    "kmod-nft-fib",
    "kmod-amneziawg",
    "amneziawg-tools",
    "!podkop",
    "!luci-app-podkop",
];

fn base_dependencies(native_telegram: bool) -> Vec<&'static str> {
    DEPENDENCIES
        .iter()
        .copied()
        .filter(|name| !native_telegram || !LEGACY_TELEGRAM_DEPS.contains(name))
        .collect()
}

struct Options {
    output: PathBuf,
    architecture: String,
    version: String,
    wrapper: PathBuf,
    xray: PathBuf,
    xray_source: PathBuf,
    compat: PathBuf,
    compat_source: PathBuf,
    telegram: Option<(PathBuf, PathBuf)>,
    builder: String,
    installer: Option<PathBuf>,
}

impl Options {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
        let mut values = BTreeMap::new();
        let mut audit = false;
        while let Some(flag) = args.next() {
            match flag.as_str() {
                "--components-only" if !audit => audit = true,
                "--output" | "--architecture" | "--version" | "--wrapper" | "--xray"
                | "--xray-source" | "--compat" | "--compat-source" | "--builder"
                | "--installer" | "--telegram" | "--telegram-source"
                    if !values.contains_key(&flag) =>
                {
                    let value = args
                        .next()
                        .filter(|v| !v.starts_with("--") && !v.is_empty())
                        .ok_or_else(|| invalid(format!("Missing value for {flag}")))?;
                    values.insert(flag, value);
                }
                _ => return Err(invalid(format!("Unexpected argument {flag}\n{USAGE}")).into()),
            }
        }
        let architecture = values
            .remove("--architecture")
            .unwrap_or_else(|| "aarch64_cortex-a53".into());
        if !matches!(
            architecture.as_str(),
            "aarch64_generic" | "aarch64_cortex-a53"
        ) {
            return Err(invalid("Only ARM64 OpenWrt has been verified").into());
        }
        let version = values.remove("--version").unwrap_or_else(|| VERSION.into());
        if !regex::Regex::new(r"^[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+$")?.is_match(&version) {
            return Err(invalid("Use a numeric APK release version").into());
        }
        let installer = values.remove("--installer").map(PathBuf::from);
        if audit == installer.is_some() {
            return Err(invalid(
                "Provide the Rust --installer or use --components-only for binary audit",
            )
            .into());
        }
        let telegram = match (
            values.remove("--telegram"),
            values.remove("--telegram-source"),
        ) {
            (None, None) => None,
            (Some(binary), Some(source)) => Some((binary.into(), source.into())),
            _ => {
                return Err(
                    invalid("Provide both the Rust Telegram executable and its source").into(),
                );
            }
        };
        let mut take = |key| {
            values
                .remove(key)
                .ok_or_else(|| invalid(format!("Missing {key}")))
        };
        let builder = take("--builder")?;
        if !regex::Regex::new(r"^sha256:[0-9a-f]{64}$")?.is_match(&builder) {
            return Err(invalid("Provide the Rust builder image ID").into());
        }
        Ok(Self {
            output: take("--output")?.into(),
            architecture,
            version,
            builder,
            installer,
            wrapper: take("--wrapper")?.into(),
            xray: take("--xray")?.into(),
            xray_source: take("--xray-source")?.into(),
            compat: take("--compat")?.into(),
            compat_source: take("--compat-source")?.into(),
            telegram,
        })
    }
}

pub fn run(package: &Path, args: impl Iterator<Item = String>) -> Result<()> {
    let options = Options::parse(args)?;
    let manager = package
        .parent()
        .ok_or_else(|| invalid("Missing router-manager directory"))?;
    let (version, revision) = options.version.split_once("-r").unwrap();
    let version: Vec<u32> = version
        .split('.')
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()?;
    let modular = version.as_slice() >= [0, 4, 1].as_slice();
    let revision: u32 = revision.parse()?;
    let native_telegram = options.telegram.is_some();
    if (version.as_slice() > [0, 4, 1].as_slice()
        || (version.as_slice() == [0, 4, 1].as_slice() && revision >= 9))
        && !native_telegram
    {
        return Err(invalid("Provide the Rust Telegram executable and pinned source for releases starting at 0.4.1-r9").into());
    }
    let destination = &options.output;
    fs::create_dir_all(destination)?;
    let mut payload = Payload::default();
    let receipt = add_components(&mut payload, manager, &options)?;
    add_catalogs(&mut payload, manager)?;
    if !native_telegram {
        let project = manager
            .parent()
            .ok_or_else(|| invalid("Missing project directory"))?;
        add_archived_telegram(&mut payload, project)?;
    }
    inputs::add_archives(package, &mut payload, native_telegram)?;
    ui::add(&mut payload, manager, modular)?;
    let (dependencies, modules) = if modular {
        let catalog = manager.join("native/rust/module-catalog.json");
        split(
            &mut payload,
            &catalog,
            destination,
            &options.version,
            native_telegram,
        )?
    } else {
        remove_optional(&destination.join("module-packages"))?;
        (base_dependencies(native_telegram), BTreeMap::new())
    };
    ui::check(&payload, &dependencies)?;
    write_hooks(
        destination,
        &options.version,
        payload
            .files
            .get(&format!("{INSTALL}kedrtm-package"))
            .map(|(data, _)| data.as_slice()),
    )?;
    let manifest = json_bytes(&json!({"version": 1, "files": payload.manifest()}))?;
    payload.add("usr/share/kedrtm/package-files.json", manifest, 0o644)?;
    let tar = destination.join("payload.tar");
    payload.write(&tar)?;
    let mut report = json!({
        "version": options.version, "architecture": options.architecture, "source_date_epoch": EPOCH,
        "payload_sha256": file_digest(&tar)?, "files": payload.files.len(), "license": LICENSE,
        "dependencies": dependencies, "source_lock_sha256": file_digest(&package.join("sources.lock.json"))?,
        "native": receipt,
    });
    if !modules.is_empty() {
        report["modules"] = json!(modules);
    }
    write_atomic(&destination.join("payload.json"), &json_bytes(&report)?)?;
    println!("{report}");
    Ok(())
}

#[derive(Deserialize)]
struct Upstream {
    #[serde(alias = "source")]
    repository: String,
    commit: String,
    cargo_lock_sha256: String,
    license: String,
    patch: Option<String>,
    patch_sha256: Option<String>,
    #[serde(default)]
    features: Vec<String>,
}

fn git(source: &Path, args: &[&str]) -> Result<Vec<u8>> {
    checked_output(Command::new("git").arg("-C").arg(source).args(args))
}

fn verify_upstream(source: &Path, pin: &Upstream, patch: Option<&Path>) -> Result<()> {
    if std::str::from_utf8(&git(source, &["rev-parse", "HEAD"])?)?.trim() != pin.commit {
        return Err(invalid(format!(
            "Unexpected upstream source revision: {}",
            source.display()
        ))
        .into());
    }
    if file_digest(&source.join("Cargo.lock"))? != pin.cargo_lock_sha256 {
        return Err(invalid(format!(
            "Unexpected upstream Rust lock: {}",
            source.display()
        ))
        .into());
    }
    let Some(patch) = patch else {
        if !git(source, &["status", "--porcelain", "--untracked-files=all"])?.is_empty() {
            return Err(
                invalid("xray-rust must be assembled from pristine upstream source").into(),
            );
        }
        return Ok(());
    };
    if pin.patch_sha256.as_deref() != Some(file_digest(patch)?.as_str()) {
        return Err(invalid("Unexpected compatibility patch digest").into());
    }
    let baseline = tempfile::tempdir()?;
    let mut archive = tar::Archive::new(Cursor::new(git(source, &["archive", "HEAD"])?));
    for entry in archive.entries()? {
        let mut entry = entry?;
        let entry_type = entry.header().entry_type();
        if entry_type.is_pax_global_extensions() {
            continue;
        }
        let path = entry.path()?;
        safe_member(
            path.to_str()
                .ok_or_else(|| invalid("Non-UTF-8 compatibility source path"))?,
        )?;
        if !(entry_type.is_file() || entry_type.is_dir()) {
            return Err(invalid(format!(
                "Unexpected compatibility source archive member: {}",
                path.display()
            ))
            .into());
        }
        if !entry.unpack_in(baseline.path())? {
            return Err(invalid("Compatibility source member escapes its root").into());
        }
    }
    checked_output(
        Command::new("git")
            .arg("-C")
            .arg(baseline.path())
            .arg("apply")
            .arg(patch),
    )?;
    let expected = file_tree(baseline.path(), |_| true)?;
    let actual = file_tree(source, |_| true)?;
    if expected.keys().ne(actual.keys()) {
        return Err(
            invalid("The compatibility source inventory differs from its pinned patch").into(),
        );
    }
    for ((name, expected), actual) in expected.iter().zip(actual.values()) {
        if file_digest(expected)? != file_digest(actual)? {
            return Err(invalid(format!(
                "The compatibility source differs from its pinned patch: {name}"
            ))
            .into());
        }
    }
    Ok(())
}

fn native(path: &Path) -> Result<Vec<u8>> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(invalid(format!(
            "Expected regular ARM64 executable: {}",
            path.display()
        ))
        .into());
    }
    let binary = fs::read(path)?;
    arm64(&binary)?;
    let dynamic = checked_output(Command::new("readelf").args(["-dW", "--"]).arg(path))?;
    if dynamic.windows(8).any(|bytes| bytes == b"(NEEDED)") {
        return Err(invalid(format!(
            "ARM64 executable needs a dynamic dependency: {}",
            path.display()
        ))
        .into());
    }
    Ok(binary)
}

fn add_components(payload: &mut Payload, manager: &Path, options: &Options) -> Result<Value> {
    let workspace = manager.join("native/rust");
    let pin_path = workspace.join("upstream.lock.json");
    let adapter_path = workspace.join("compat-upstream.lock.json");
    let pin: Upstream = read_json(&pin_path)?;
    let adapter: Upstream = read_json(&adapter_path)?;
    let patch_name = adapter
        .patch
        .as_deref()
        .ok_or_else(|| invalid("Missing compatibility patch name"))?;
    let patch = workspace.join(safe_member(patch_name)?);
    verify_upstream(&options.xray_source, &pin, None)?;
    verify_upstream(&options.compat_source, &adapter, Some(&patch))?;

    let mut sources = BTreeMap::new();
    for name in ["Cargo.toml", "Cargo.lock", "kedrtm/Cargo.toml"] {
        sources.insert(name.to_owned(), file_digest(&workspace.join(name))?);
    }
    for (name, path) in file_tree(&workspace.join("kedrtm/src"), |name| name.ends_with(".rs"))? {
        sources.insert(format!("kedrtm/src/{name}"), file_digest(&path)?);
    }
    let source_manifest = json_bytes(&sources)?;
    let mut builds = json!({
        "kedrtm-rust": {
            "source_manifest_sha256": digest(&source_manifest),
            "cargo_lock_sha256": sources["Cargo.lock"], "license": "LicenseRef-KedrTM-Local",
        },
        "xray-rust": {
            "upstream": pin.repository, "commit": pin.commit,
            "cargo_lock_sha256": pin.cargo_lock_sha256, "license": pin.license,
        },
        "kedrtm-compat": {
            "upstream": adapter.repository, "commit": adapter.commit,
            "cargo_lock_sha256": adapter.cargo_lock_sha256, "license": adapter.license,
            "patch_sha256": adapter.patch_sha256, "features": adapter.features,
        }
    });
    let mut binaries = vec![
        ("kedrtm-rust", &options.wrapper),
        ("xray-rust", &options.xray),
        ("kedrtm-compat", &options.compat),
    ];
    if let Some(installer) = &options.installer {
        builds["kedrtm-package"] = json!({
            "source_sha256": sources["kedrtm/src/bin/kedrtm-package.rs"],
            "cargo_lock_sha256": sources["Cargo.lock"], "license": "LicenseRef-KedrTM-Local",
        });
        binaries.push(("kedrtm-package", installer));
    }
    if let Some((binary, source)) = &options.telegram {
        let telegram_dir = manager.join("../modules/telegram-proxy");
        let lock = telegram_dir.join("telegram-upstream.lock.json");
        let telegram: Upstream = read_json(&lock)?;
        let patch_name = telegram
            .patch
            .as_deref()
            .ok_or_else(|| invalid("Missing Telegram patch name"))?;
        let patch = telegram_dir.join(safe_member(patch_name)?);
        verify_upstream(source, &telegram, Some(&patch))?;
        let license = fs::read(source.join("LICENSE"))?;
        builds[TELEGRAM] = json!({
            "upstream": telegram.repository, "commit": telegram.commit,
            "cargo_lock_sha256": telegram.cargo_lock_sha256, "license": telegram.license,
            "patch_sha256": telegram.patch_sha256, "license_sha256": digest(&license),
        });
        payload.add(&format!("{LICENSES}{TELEGRAM}-LICENSE"), license, 0o644)?;
        payload.add(
            &format!("{SOURCES}telegram-upstream.lock.json"),
            fs::read(lock)?,
            0o644,
        )?;
        payload.add(&format!("{SOURCES}{patch_name}"), fs::read(patch)?, 0o644)?;
        binaries.push((TELEGRAM, binary));
    }
    for (name, path) in binaries {
        let binary = native(path)?;
        builds[name]["sha256"] = json!(digest(&binary));
        builds[name]["bytes"] = json!(binary.len());
        builds[name]["target"] = json!(TARGET);
        builds[name]["linkage"] = json!("static");
        payload.add(&format!("{INSTALL}{name}"), binary, 0o755)?;
    }
    for (name, source) in [
        ("xray-rust", &options.xray_source),
        ("kedrtm-compat", &options.compat_source),
    ] {
        let data = fs::read(source.join("LICENSE"))?;
        builds[name]["license_sha256"] = json!(digest(&data));
        payload.add(&format!("{LICENSES}{name}-LICENSE"), data, 0o644)?;
    }
    for (name, path) in [
        ("upstream.lock.json", pin_path),
        ("compat-upstream.lock.json", adapter_path),
        (patch_name, patch),
    ] {
        payload.add(&format!("{SOURCES}{name}"), fs::read(path)?, 0o644)?;
    }
    let receipt = json!({"version": 1, "toolchain": "1.96.1", "builder": options.builder, "components": builds});
    payload.add(
        &format!("{SOURCES}rust-inputs.json"),
        source_manifest,
        0o644,
    )?;
    payload.add(
        &format!("{SOURCES}rust-build.json"),
        json_bytes(&receipt)?,
        0o644,
    )?;
    Ok(receipt)
}

pub(crate) fn add_catalogs(payload: &mut Payload, manager: &Path) -> Result<()> {
    for (name, path) in file_tree(&manager.join("assets/catalogs"), |_| true)? {
        payload.add(
            &format!("usr/share/kedrtm/catalogs/{name}"),
            fs::read(path)?,
            0o644,
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn stages_current_ui_and_catalogs_from_the_repository() {
    let manager = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut payload = Payload::default();
    ui::add(&mut payload, &manager, true).unwrap();
    ui::check(&payload, &["!podkop", "!luci-app-podkop"]).unwrap();
    add_catalogs(&mut payload, &manager).unwrap();
    let prefix = "usr/share/kedrtm/catalogs/";
    let inventory: Value =
        serde_json::from_slice(&payload.files[&format!("{prefix}index.json")].0).unwrap();
    for seed in inventory["catalogs"].as_array().unwrap() {
        if let Some(name) = seed["seed_file"].as_str() {
            assert_eq!(
                seed["seed_sha256"],
                digest(&payload.files[&format!("{prefix}{name}")].0)
            );
        }
    }
}

pub(crate) fn add_archived_telegram(
    payload: &mut Payload,
    project: &Path,
) -> Result<()> {
    #[derive(Deserialize)]
    struct Provenance {
        core_files: BTreeMap<String, String>,
    }
    let sources = historical_source::read(project)?;
    let member = |name: &str| {
        historical_source::member(&sources, &format!("telegram-proxy/flowseal/{name}"))
    };
    let provenance: Provenance = serde_json::from_slice(member("provenance.json")?)?;
    for (name, expected) in provenance.core_files {
        let name = safe_member(&name)?;
        let data = member(&format!("upstream/{name}"))?;
        if digest(data) != expected {
            return Err(invalid(format!("Original Flowseal checksum mismatch: {name}")).into());
        }
        payload.add(
            &format!("opt/telegram-proxy/flowseal/upstream/{name}"),
            data.to_vec(),
            0o644,
        )?;
    }
    for name in ["adapter.py", "tg_egress.py"] {
        payload.add(
            &format!("opt/telegram-proxy/flowseal/{name}"),
            normalize_text(std::str::from_utf8(member(name)?)?).into_bytes(),
            0o644,
        )?;
    }
    payload.add(
        &format!("{LICENSES}Flowseal-LICENSE"),
        member("upstream/LICENSE")?.to_vec(),
        0o644,
    )?;
    for name in ["provenance.json", "requirements.lock"] {
        payload.add(
            &format!("{SOURCES}Flowseal-{name}"),
            normalize_text(std::str::from_utf8(member(name)?)?).into_bytes(),
            0o644,
        )?;
    }
    Ok(())
}

fn write_hooks(destination: &Path, version: &str, installer: Option<&[u8]>) -> Result<()> {
    for action in [
        "pre-install",
        "pre-upgrade",
        "pre-deinstall",
        "post-install",
        "post-upgrade",
        "post-deinstall",
    ] {
        let path = destination.join(action);
        let Some(installer) = installer else {
            remove_optional(&path)?;
            continue;
        };
        let mut data = match action {
            "pre-install" | "pre-upgrade" => format!(
                "#!/bin/sh\nset -eu\numask 077\nwork=$(mktemp -d /tmp/kedrtm-package.XXXXXX)\n\
                trap 'rm -f \"$work/installer\"; rmdir \"$work\"' EXIT\ntrap 'exit 1' HUP INT TERM\n\
                tail -c {} \"$0\" > \"$work/installer\"\nchmod 700 \"$work/installer\"\n\
                \"$work/installer\" {version} {action}\nexit 0\n", installer.len()
            ).into_bytes(),
            "post-deinstall" => format!("#!/bin/sh\nset -eu\nexec /etc/kedrtm/.rust-package-uninstall {version} {action}\n").into_bytes(),
            _ => format!("#!/bin/sh\nset -eu\nexec /usr/libexec/kedrtm/kedrtm-package {version} {action}\n").into_bytes(),
        };
        if matches!(action, "pre-install" | "pre-upgrade") {
            data.extend_from_slice(installer);
        }
        write_atomic(&path, &data)?;
        set_mode(&path, 0o755)?;
    }
    Ok(())
}

pub(crate) fn remove_optional(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => Ok(result?),
    }
}

#[derive(Deserialize)]
struct Module {
    id: String,
    package: String,
    dependencies: Vec<String>,
}

fn owner(name: &str) -> Option<&'static str> {
    match name {
        "usr/libexec/kedrtm/xray-rust" | "usr/share/kedrtm/licenses/xray-rust-LICENSE" => {
            Some("xray-rust")
        }
        "usr/libexec/kedrtm/kedrtm-compat" | "usr/share/kedrtm/licenses/kedrtm-compat-LICENSE" => {
            Some("compat")
        }
        "usr/share/kedrtm/licenses/zapret2-LICENSE.txt" => Some("zapret"),
        "usr/bin/usque" | "usr/share/kedrtm/licenses/usque-LICENSE.md" => Some("warp"),
        name if name.starts_with("opt/zapret-discord/") => Some("zapret"),
        "usr/libexec/kedrtm/kedrtm-telegram"
        | "usr/share/kedrtm/licenses/kedrtm-telegram-LICENSE"
        | "usr/share/kedrtm/sources/telegram-upstream.lock.json"
        | "usr/share/kedrtm/sources/telegram-upstream.patch" => Some("telegram_ws"),
        name if name.starts_with("opt/telegram-proxy/")
            || name.starts_with("usr/share/kedrtm/licenses/Flowseal-")
            || name.starts_with("usr/share/kedrtm/sources/Flowseal-") =>
        {
            Some("telegram_ws")
        }
        _ => None,
    }
}

fn split(
    base: &mut Payload,
    catalog: &Path,
    destination: &Path,
    version: &str,
    native_telegram: bool,
) -> Result<(Vec<&'static str>, BTreeMap<String, Value>)> {
    let mut catalog: Vec<Module> = read_json(catalog)?;
    if !native_telegram
        && let Some(telegram) = catalog.iter_mut().find(|module| module.id == "telegram_ws")
    {
        telegram.dependencies = LEGACY_TELEGRAM_DEPS
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
    }
    let mut modules = BTreeMap::new();
    let mut packages = BTreeSet::new();
    for item in &catalog {
        if safe_member(&item.package)? != item.package
            || item.package.is_empty()
            || item.package.contains('/')
            || !packages.insert(&item.package)
            || modules
                .insert(item.id.as_str(), Payload::default())
                .is_some()
        {
            return Err(invalid("Invalid package module catalog").into());
        }
    }
    let paths: Vec<_> = base
        .files
        .keys()
        .filter_map(|name| owner(name).map(|id| (name.clone(), id)))
        .collect();
    for (name, id) in paths {
        let module = modules
            .get_mut(id)
            .ok_or_else(|| invalid(format!("Missing catalog module: {id}")))?;
        let (data, mode) = base.files.remove(&name).unwrap();
        module.add(&name, data, mode)?;
    }
    let mut baseline = BTreeMap::new();
    let mut index = String::new();
    for item in &catalog {
        let id = &item.id;
        let module = modules.get_mut(id.as_str()).unwrap();
        if id != "amnezia" && module.files.is_empty() {
            return Err(invalid(format!("Empty module payload: {id}")).into());
        }
        let release = destination.join("modules").join(&item.package);
        fs::create_dir_all(&release)?;
        module.add(
            &format!("usr/share/kedrtm/modules/{id}.json"),
            json_bytes(&json!({"abi": 1, "id": id, "version": version}))?,
            0o644,
        )?;
        module.write(&release.join("payload.tar"))?;
        write_atomic(
            &release.join("dependencies"),
            format!("{}\n", item.dependencies.join(" ")).as_bytes(),
        )?;
        write_atomic(&release.join("license"), format!("{LICENSE}\n").as_bytes())?;
        let bytes: usize = module.files.values().map(|(data, _)| data.len()).sum();
        baseline.insert(id.clone(), json!({"version": version, "bytes": bytes}));
        index.push_str(&item.package);
        index.push('\n');
    }
    write_atomic(&destination.join("module-packages"), index.as_bytes())?;
    base.add(
        "usr/share/kedrtm/module-catalog.json",
        json_bytes(&baseline)?,
        0o644,
    )?;
    let external: BTreeSet<_> = catalog
        .iter()
        .flat_map(|module| module.dependencies.iter().map(String::as_str))
        .collect();
    let dependencies = base_dependencies(native_telegram)
        .into_iter()
        .filter(|dep| !external.contains(dep))
        .collect();
    Ok((dependencies, baseline))
}
