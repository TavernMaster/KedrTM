use crate::{
    EPOCH, Result, USAGE, VERSION, checked_output, digest, file_digest, file_tree, inputs, invalid,
    json_bytes,
    payload::{Payload, arm64, safe_member, set_mode},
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
pub(crate) const VPN: &str = "xray-lite";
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
    "!kedrtm-module-journal",
    "kmod-tun",
    "kmod-nft-queue",
    "kmod-nft-tproxy",
    "kmod-nft-fib",
    "kmod-amneziawg",
    "amneziawg-tools",
    "!podkop",
    "!luci-app-podkop",
];

struct Options {
    output: PathBuf,
    architecture: String,
    version: String,
    wrapper: PathBuf,
    xray: PathBuf,
    xray_source: PathBuf,
    compat: PathBuf,
    compat_source: PathBuf,
    telegram: (PathBuf, PathBuf),
    vpn: Option<(PathBuf, PathBuf)>,
    usque: Option<(PathBuf, PathBuf)>,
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
                | "--installer" | "--telegram" | "--telegram-source" | "--vpn" | "--vpn-source"
                | "--usque" | "--usque-source"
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
        let vpn = match (values.remove("--vpn"), values.remove("--vpn-source")) {
            (None, None) => None,
            (Some(binary), Some(source)) => Some((binary.into(), source.into())),
            _ => return Err(invalid("Provide both the VPN binary and its pinned source").into()),
        };
        let usque = match (values.remove("--usque"), values.remove("--usque-source")) {
            (None, None) if audit => None,
            (Some(binary), Some(source)) => Some((binary.into(), source.into())),
            _ => return Err(invalid("Provide the usque binary and its pinned source").into()),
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
            telegram: (
                take("--telegram")?.into(),
                take("--telegram-source")?.into(),
            ),
            vpn,
            usque,
        })
    }
}

pub fn run(package: &Path, args: impl Iterator<Item = String>) -> Result<()> {
    let options = Options::parse(args)?;
    let manager = package
        .parent()
        .ok_or_else(|| invalid("Missing router-manager directory"))?;
    let (version, _) = options.version.split_once("-r").unwrap();
    let version: Vec<u32> = version
        .split('.')
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()?;
    let modular = version.as_slice() >= [0, 4, 1].as_slice();
    if !modular && options.vpn.is_some() {
        return Err(invalid("The VPN server requires modular packaging").into());
    }
    let destination = &options.output;
    fs::create_dir_all(destination)?;
    let mut payload = Payload::default();
    let receipt = add_components(&mut payload, manager, &options)?;
    add_catalogs(&mut payload, manager)?;
    if let Some((binary, source)) = &options.usque {
        add_usque(
            &mut payload,
            &manager.join("../modules/warp"),
            binary,
            source,
        )?;
    }
    inputs::add_archives(package, &mut payload, options.usque.is_some())?;
    ui::add(&mut payload, manager, modular)?;
    let (dependencies, modules) = if modular {
        let catalog = manager.join("../modules/catalog.json");
        split(
            &mut payload,
            &catalog,
            destination,
            &options.version,
            options.vpn.is_some(),
        )?
    } else {
        remove_optional(&destination.join("module-packages"))?;
        (DEPENDENCIES.to_vec(), BTreeMap::new())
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
        "dependencies": dependencies, "source_lock_sha256": file_digest(&package.join("../../modules/sources.lock.json"))?,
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
    if file_digest(&source.join("Cargo.lock"))? != pin.cargo_lock_sha256 {
        return Err(invalid(format!(
            "Unexpected upstream Rust lock: {}",
            source.display()
        ))
        .into());
    }
    verify_source(
        source,
        &pin.repository,
        &pin.commit,
        patch,
        pin.patch_sha256.as_deref(),
    )
}

fn verify_source(
    source: &Path,
    repository: &str,
    commit: &str,
    patch: Option<&Path>,
    patch_sha256: Option<&str>,
) -> Result<()> {
    if std::str::from_utf8(&git(source, &["rev-parse", "HEAD"])?)?.trim() != commit {
        return Err(invalid(format!(
            "Unexpected upstream source revision: {}",
            source.display()
        ))
        .into());
    }
    let Some(patch) = patch else {
        if !git(source, &["status", "--porcelain", "--untracked-files=all"])?.is_empty() {
            return Err(invalid("Expected pristine upstream source").into());
        }
        return Ok(());
    };
    if patch_sha256 != Some(file_digest(patch)?.as_str()) {
        return Err(invalid("Unexpected upstream patch digest").into());
    }
    let baseline = tempfile::tempdir()?;
    let mut license_links = BTreeSet::new();
    let mut archive = tar::Archive::new(Cursor::new(git(source, &["archive", "HEAD"])?));
    for entry in archive.entries()? {
        let mut entry = entry?;
        let entry_type = entry.header().entry_type();
        if entry_type.is_pax_global_extensions() {
            continue;
        }
        let path = entry.path()?;
        let name = safe_member(
            path.to_str()
                .ok_or_else(|| invalid("Non-UTF-8 upstream source path"))?,
        )?;
        if entry_type.is_symlink()
            && repository == "https://github.com/undead-undead/xray-lite.git"
            && let Some(license) = name.strip_prefix("rustls-reality/rustls/")
            && matches!(license, "LICENSE-APACHE" | "LICENSE-ISC" | "LICENSE-MIT")
        {
            let expected = PathBuf::from("..").join(license);
            let actual = source.join(&name);
            if entry.link_name()?.as_deref() != Some(expected.as_path())
                || !fs::read_link(&actual).is_ok_and(|link| link == expected)
                    && !(fs::symlink_metadata(&actual)?.is_file()
                        && fs::read_to_string(&actual)? == format!("../{license}"))
            {
                return Err(invalid(format!("Unexpected Rustls license link: {name}")).into());
            }
            license_links.insert(name);
            continue;
        }
        if !(entry_type.is_file() || entry_type.is_dir()) {
            return Err(invalid(format!(
                "Unexpected upstream source archive member: {}",
                path.display()
            ))
            .into());
        }
        if !entry.unpack_in(baseline.path())? {
            return Err(invalid("Upstream source member escapes its root").into());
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
    let actual = file_tree(source, |name| !license_links.contains(name))?;
    if expected.keys().ne(actual.keys()) {
        return Err(invalid("Upstream source inventory differs from its pinned patch").into());
    }
    for ((name, expected), actual) in expected.iter().zip(actual.values()) {
        if file_digest(expected)? != file_digest(actual)? {
            return Err(invalid(format!(
                "Upstream source differs from its pinned patch: {name}"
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

fn add_usque(payload: &mut Payload, module: &Path, binary: &Path, source: &Path) -> Result<()> {
    #[derive(Deserialize, serde::Serialize)]
    struct QuicGo {
        version: String,
        patch: String,
        patch_sha256: String,
        license_sha256: String,
    }
    #[derive(Deserialize)]
    struct Pin {
        repository: String,
        commit: String,
        patch: String,
        patch_sha256: String,
        go_sum_sha256: String,
        builder: String,
        go_version: String,
        quic_go: QuicGo,
    }
    let lock = module.join("usque-upstream.lock.json");
    let pin: Pin = read_json(&lock)?;
    let patch = module.join(safe_member(&pin.patch)?);
    verify_source(
        source,
        &pin.repository,
        &pin.commit,
        Some(&patch),
        Some(&pin.patch_sha256),
    )?;
    if file_digest(&source.join("go.sum"))? != pin.go_sum_sha256 {
        return Err(invalid("Unexpected usque module checksums").into());
    }
    let quic_patch = module.join(safe_member(&pin.quic_go.patch)?);
    let quic_license = module.join("quic-go-LICENSE");
    if file_digest(&quic_patch)? != pin.quic_go.patch_sha256
        || file_digest(&quic_license)? != pin.quic_go.license_sha256
    {
        return Err(invalid("Unexpected quic-go patch or license digest").into());
    }
    let binary = native(binary)?;
    let license = fs::read(source.join("LICENSE.md"))?;
    let receipt = json!({
        "sha256": digest(&binary), "bytes": binary.len(), "target": "linux/arm64",
        "license_sha256": digest(&license), "source_lock_sha256": file_digest(&lock)?,
        "commit": pin.commit, "patch_sha256": pin.patch_sha256, "go_sum_sha256": pin.go_sum_sha256,
        "builder": pin.builder, "go_version": pin.go_version, "quic_go": pin.quic_go,
    });
    payload.add("usr/bin/usque", binary, 0o755)?;
    payload.add(&format!("{LICENSES}usque-LICENSE.md"), license, 0o644)?;
    payload.source(&lock, &format!("{SOURCES}usque-upstream.lock.json"), 0o644)?;
    payload.source(&patch, &format!("{SOURCES}{}", pin.patch), 0o644)?;
    payload.source(
        &quic_patch,
        &format!("{SOURCES}{}", pin.quic_go.patch),
        0o644,
    )?;
    payload.source(&quic_license, &format!("{LICENSES}quic-go-LICENSE"), 0o644)?;
    payload.add(
        &format!("{SOURCES}usque-build.json"),
        json_bytes(&receipt)?,
        0o644,
    )
}

fn add_components(payload: &mut Payload, manager: &Path, options: &Options) -> Result<Value> {
    let workspace = manager.join("native/rust");
    let modules = manager.join("../modules");
    let xray_dir = modules.join("xray-rust");
    let compat_dir = modules.join("compat");
    let pin_path = xray_dir.join("upstream.lock.json");
    let adapter_path = compat_dir.join("compat-upstream.lock.json");
    let pin: Upstream = read_json(&pin_path)?;
    let adapter: Upstream = read_json(&adapter_path)?;
    let xray_patch = pin
        .patch
        .as_deref()
        .map(|name| safe_member(name).map(|name| xray_dir.join(name)))
        .transpose()?;
    let patch_name = adapter
        .patch
        .as_deref()
        .ok_or_else(|| invalid("Missing compatibility patch name"))?;
    let patch = compat_dir.join(safe_member(patch_name)?);
    verify_upstream(&options.xray_source, &pin, xray_patch.as_deref())?;
    verify_upstream(&options.compat_source, &adapter, Some(&patch))?;

    let mut sources = BTreeMap::new();
    for name in [
        "Cargo.toml",
        "Cargo.lock",
        "kedrtm/Cargo.toml",
        "kedrtm/src/capture/capture.nft",
    ] {
        sources.insert(name.to_owned(), file_digest(&workspace.join(name))?);
    }
    for name in ["catalog.json", "xray-rust/upstream.lock.json"] {
        sources.insert(format!("modules/{name}"), file_digest(&modules.join(name))?);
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
    if let (Some(name), Some(path)) = (&pin.patch, xray_patch) {
        builds["xray-rust"]["patch_sha256"] = json!(pin.patch_sha256);
        payload.add(&format!("{SOURCES}{name}"), fs::read(path)?, 0o644)?;
    }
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
    {
        let (binary, source) = &options.telegram;
        let telegram_dir = modules.join("telegram-proxy");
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
    if let Some((binary, source)) = &options.vpn {
        let directory = modules.join("vpn");
        let lock = directory.join("vpn-upstream.lock.json");
        let vpn: Upstream = read_json(&lock)?;
        let patch_name = vpn
            .patch
            .as_deref()
            .ok_or_else(|| invalid("Missing VPN source patch"))?;
        let patch = directory.join(safe_member(patch_name)?);
        verify_upstream(source, &vpn, Some(&patch))?;
        let license = fs::read(source.join("LICENSE"))?;
        builds[VPN] = json!({
            "upstream": vpn.repository, "commit": vpn.commit,
            "cargo_lock_sha256": vpn.cargo_lock_sha256, "license": vpn.license,
            "patch_sha256": vpn.patch_sha256, "license_sha256": digest(&license),
        });
        payload.add(&format!("{LICENSES}{VPN}-LICENSE"), license, 0o644)?;
        payload.source(&lock, &format!("{SOURCES}vpn-upstream.lock.json"), 0o644)?;
        payload.source(&patch, &format!("{SOURCES}{patch_name}"), 0o644)?;
        for name in ["LICENSE-APACHE", "LICENSE-ISC", "LICENSE-MIT"] {
            payload.source(
                &source.join("rustls-reality").join(name),
                &format!("{LICENSES}xray-lite-rustls-{name}.txt"),
                0o644,
            )?;
        }
        for (from, to, mode) in [
            ("init/kedrtm-vpn", "etc/init.d/kedrtm-vpn", 0o755),
            (
                "hotplug/kedrtm-vpn",
                "etc/hotplug.d/iface/85-kedrtm-vpn",
                0o755,
            ),
            (
                "firewall/kedrtm-vpn.nft",
                "usr/share/nftables.d/chain-pre/input_wan/30-kedrtm-vpn.nft",
                0o644,
            ),
            (
                "firewall/output-wan.nft",
                "usr/share/nftables.d/table-post/30-kedrtm-vpn.nft",
                0o644,
            ),
        ] {
            payload.source(&directory.join(from), to, mode)?;
        }
        binaries.push((VPN, binary));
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
    for (name, path) in file_tree(&manager.join("assets/catalogs"), |name| {
        matches!(name, "index.json" | "stats.json")
            || (name.starts_with("seeds/") && name.ends_with(".srs"))
    })? {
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
    let prefix = crate::check::CATALOGS;
    let stats = serde_json::from_slice(&payload.files[&format!("{prefix}stats.json")].0).unwrap();
    crate::check::validate_binary_catalogs(
        &payload.files[&format!("{prefix}index.json")].0,
        &stats,
        |name| Ok(&payload.files[&format!("{prefix}{name}")].0),
    )
    .unwrap();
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
    #[serde(default)]
    built_in: bool,
}

fn owner(name: &str) -> Option<&'static str> {
    match name {
        "usr/libexec/kedrtm/kedrtm-journal.init"
        | "usr/libexec/rpcd/luci.kedrtm-journal"
        | "usr/share/rpcd/acl.d/luci-app-kedrtm-journal.json" => Some("journal"),
        name if name.starts_with("www/luci-static/resources/routermanager/journal/") => {
            Some("journal")
        }
        "usr/libexec/kedrtm/xray-lite"
        | "etc/init.d/kedrtm-vpn"
        | "etc/hotplug.d/iface/85-kedrtm-vpn"
        | "usr/share/nftables.d/chain-pre/input_wan/30-kedrtm-vpn.nft"
        | "usr/share/nftables.d/table-post/30-kedrtm-vpn.nft"
        | "usr/share/kedrtm/sources/vpn-upstream.lock.json"
        | "usr/share/kedrtm/sources/xray-lite-kedrtm.patch" => Some("vpn"),
        name if name.starts_with("usr/share/kedrtm/licenses/xray-lite-") => Some("vpn"),
        "usr/libexec/kedrtm/xray-rust"
        | "usr/share/kedrtm/licenses/xray-rust-LICENSE"
        | "usr/share/kedrtm/sources/socks-udp-burst.patch" => Some("xray-rust"),
        "usr/libexec/kedrtm/kedrtm-compat" | "usr/share/kedrtm/licenses/kedrtm-compat-LICENSE" => {
            Some("compat")
        }
        "usr/share/kedrtm/licenses/zapret2-LICENSE.txt" => Some("zapret"),
        "usr/bin/usque"
        | "usr/share/kedrtm/licenses/usque-LICENSE.md"
        | "usr/share/kedrtm/licenses/quic-go-LICENSE"
        | "usr/share/kedrtm/sources/usque-upstream.lock.json"
        | "usr/share/kedrtm/sources/usque-reconnect.patch"
        | "usr/share/kedrtm/sources/quic-go-datagram-queues.patch"
        | "usr/share/kedrtm/sources/usque-build.json" => Some("warp"),
        name if name.starts_with("opt/zapret-discord/") => Some("zapret"),
        "usr/libexec/kedrtm/kedrtm-telegram"
        | "usr/share/kedrtm/licenses/kedrtm-telegram-LICENSE"
        | "usr/share/kedrtm/sources/telegram-upstream.lock.json"
        | "usr/share/kedrtm/sources/telegram-upstream.patch" => Some("telegram_ws"),
        _ => None,
    }
}

fn split(
    base: &mut Payload,
    catalog: &Path,
    destination: &Path,
    version: &str,
    vpn: bool,
) -> Result<(Vec<&'static str>, BTreeMap<String, Value>)> {
    let sources = catalog.parent().unwrap();
    let mut catalog: Vec<Module> = read_json(catalog)?;
    catalog.retain(|item| vpn || item.id != "vpn");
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
        let mut marker = json!({"abi": 1, "id": id, "version": version});
        if item.built_in {
            marker["built_in"] = json!(true);
        }
        module.add(
            &format!("usr/share/kedrtm/modules/{id}.json"),
            json_bytes(&marker)?,
            0o644,
        )?;
        let bytes: usize = module.files.values().map(|(data, _)| data.len()).sum();
        baseline.insert(id.clone(), json!({"version": version, "bytes": bytes}));
        if item.built_in {
            for (name, (data, mode)) in std::mem::take(&mut module.files) {
                base.add(&name, data, mode)?;
            }
            continue;
        }
        let release = destination.join("modules").join(&item.package);
        fs::create_dir_all(&release)?;
        module.write(&release.join("payload.tar"))?;
        for action in [
            "pre-deinstall",
            "post-install",
            "post-upgrade",
            "post-deinstall",
        ] {
            let source = sources.join(id).join("hooks").join(action);
            if source.is_file() {
                write_atomic(&release.join(action), &fs::read(source)?)?;
            }
        }
        write_atomic(
            &release.join("dependencies"),
            format!("{}\n", item.dependencies.join(" ")).as_bytes(),
        )?;
        write_atomic(&release.join("license"), format!("{LICENSE}\n").as_bytes())?;
        index.push_str(&item.package);
        index.push('\n');
    }
    write_atomic(&destination.join("module-packages"), index.as_bytes())?;
    base.add(
        "usr/share/kedrtm/module-catalog.json",
        json_bytes(&baseline)?,
        0o644,
    )?;
    for item in catalog.iter().filter(|item| item.built_in) {
        baseline.remove(&item.id);
    }
    let external: BTreeSet<_> = catalog
        .iter()
        .filter(|module| !module.built_in)
        .flat_map(|module| module.dependencies.iter().map(String::as_str))
        .collect();
    let dependencies = DEPENDENCIES
        .iter()
        .copied()
        .filter(|dep| !external.contains(dep))
        .collect();
    Ok((dependencies, baseline))
}
