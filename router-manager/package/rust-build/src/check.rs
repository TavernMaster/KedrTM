use crate::{
    Result, USAGE, digest, file_digest, invalid, json_bytes,
    payload::{Payload, arm64, safe_member},
    read_json,
    stage::{DEPENDENCIES, INSTALL, LICENSES, SOURCES, TARGET, TELEGRAM},
    ui,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::Path,
};

pub(crate) const MANIFEST: &str = "usr/share/kedrtm/package-files.json";
pub(crate) const CATALOGS: &str = "usr/share/kedrtm/catalogs/";
const CORE: &str = "usr/libexec/kedrtm/sing-box";
const ARCHIVE_LIMIT: u64 = 256 * 1024 * 1024;
const FORBIDDEN: &[&str] = &[
    "etc/kedrtm/policy.json",
    "etc/kedrtm/credentials",
    "etc/config/network",
    "etc/config/dhcp",
    "etc/config/firewall",
    "opt/router-panel/devices.json",
    "etc/kedrtm/core/autostart.json",
    "etc/rc.d",
];

pub fn run(mut args: impl Iterator<Item = String>) -> Result<()> {
    let option = args.next().ok_or_else(|| invalid(USAGE))?;
    let path = args.next().ok_or_else(|| invalid(USAGE))?;
    if args.next().is_some() {
        return Err(invalid(USAGE).into());
    }
    let path = Path::new(&path);
    let base;
    let mut modules = Payload::default();
    match option.as_str() {
        "--root" => base = read_root(path, false)?,
        "--tar" => base = read_archive(path, false)?,
        "--stage" => {
            let receipt: Value = read_json(&path.join("payload.json"))?;
            if receipt["dependencies"]
                .as_array()
                .is_none_or(|dependencies| {
                    dependencies
                        .iter()
                        .any(|name| name.as_str().is_none_or(python_dependency))
                })
            {
                return Err(
                    invalid("Invalid or Python-dependent base package dependencies").into(),
                );
            }
            let tar = path.join("payload.tar");
            if receipt["payload_sha256"].as_str() != Some(file_digest(&tar)?.as_str()) {
                return Err(invalid("Staged payload differs from its receipt").into());
            }
            base = read_archive(&tar, false)?;
            if receipt["files"].as_u64() != Some(base.files.len() as u64) {
                return Err(invalid("Staged payload file count differs from its receipt").into());
            }
            if let Some(catalog) = receipt["modules"].as_object() {
                let index = fs::read_to_string(path.join("module-packages"))?;
                let mut checked = BTreeSet::new();
                for package in index.lines() {
                    if package.is_empty()
                        || safe_member(package)? != package
                        || package.contains('/')
                    {
                        return Err(invalid("Invalid staged module package name").into());
                    }
                    let module = read_archive(
                        &path.join("modules").join(package).join("payload.tar"),
                        false,
                    )?;
                    let mut records = module.files.iter().filter(|(name, _)| {
                        name.starts_with("usr/share/kedrtm/modules/") && name.ends_with(".json")
                    });
                    let (marker, (data, _)) = records
                        .next()
                        .ok_or_else(|| invalid(format!("Missing module marker: {package}")))?;
                    let record: Value = serde_json::from_slice(data)?;
                    let id = record["id"]
                        .as_str()
                        .ok_or_else(|| invalid("Missing module ID"))?;
                    let expected = catalog
                        .get(id)
                        .ok_or_else(|| invalid(format!("Unexpected staged module ID: {id}")))?;
                    let dependencies = fs::read_to_string(
                        path.join("modules").join(package).join("dependencies"),
                    )?;
                    if dependencies.split_whitespace().any(python_dependency)
                        || id == "telegram_ws" && !dependencies.trim().is_empty()
                    {
                        return Err(invalid(format!(
                            "Invalid or Python-dependent module dependencies: {package}"
                        ))
                        .into());
                    }
                    let bytes = module
                        .files
                        .values()
                        .map(|(data, _)| data.len())
                        .sum::<usize>() as u64;
                    if records.next().is_some()
                        || record["abi"] != 1
                        || marker != &format!("usr/share/kedrtm/modules/{id}.json")
                        || record["version"] != receipt["version"]
                        || record["version"] != expected["version"]
                        || expected["bytes"].as_u64() != Some(bytes)
                        || !checked.insert(id.to_owned())
                    {
                        return Err(invalid(format!(
                            "Staged module differs from its receipt: {package}"
                        ))
                        .into());
                    }
                    for (name, (data, mode)) in module.files {
                        if base.files.contains_key(&name) {
                            return Err(invalid(format!(
                                "Staged module overlaps the base package: {name}"
                            ))
                            .into());
                        }
                        modules.add(&name, data, mode)?;
                    }
                }
                if checked.len() != catalog.len() {
                    return Err(invalid("Staged module index differs from its receipt").into());
                }
            }
        }
        _ => return Err(invalid(USAGE).into()),
    }
    println!("{}", validate(&base, &modules)?);
    Ok(())
}

#[cfg(unix)]
pub(crate) fn read_root(path: &Path, historical: bool) -> Result<Payload> {
    use std::os::unix::fs::PermissionsExt;
    for name in FORBIDDEN {
        let metadata = path.join(name).symlink_metadata();
        match metadata {
            Ok(_) => check_public_path(name)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }
    let core = path.join(CORE);
    let core_link = historical
        && core
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.is_symlink());
    let mut payload = Payload::default();
    for (name, source) in crate::file_tree(path, |name| !(core_link && name == CORE))? {
        check_public_path(&name)?;
        let mode = source.metadata()?.permissions().mode() & 0o7777;
        payload.add(&name, fs::read(source)?, mode)?;
    }
    if core_link {
        let target = fs::read_link(core)?;
        payload.link(
            CORE,
            target
                .to_str()
                .ok_or_else(|| invalid("Non-UTF-8 core symlink"))?,
        )?;
    }
    Ok(payload)
}

#[cfg(not(unix))]
pub(crate) fn read_root(_: &Path, _: bool) -> Result<Payload> {
    Err(invalid("Use WSL or pass a tar archive to verify Unix file permissions").into())
}

fn check_public_path(name: &str) -> Result<()> {
    if FORBIDDEN.iter().any(|bad| {
        name == *bad
            || name
                .strip_prefix(bad)
                .is_some_and(|tail| tail.starts_with('/'))
    }) {
        return Err(invalid(format!(
            "Package includes user data or activates routing: {name}"
        ))
        .into());
    }
    Ok(())
}

pub(crate) fn read_archive(path: &Path, historical: bool) -> Result<Payload> {
    let source = File::open(path)?;
    if source.metadata()?.len() > ARCHIVE_LIMIT {
        return Err(invalid("Payload archive exceeds the size limit").into());
    }
    let mut archive = tar::Archive::new(source);
    let mut payload = Payload::default();
    let mut core_link = None;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = safe_member(
            entry
                .path()?
                .to_str()
                .ok_or_else(|| invalid("Non-UTF-8 payload path"))?,
        )?;
        check_public_path(&name)?;
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            continue;
        }
        if historical && name == CORE && kind.is_symlink() && core_link.is_none() {
            let target = entry
                .link_name()?
                .ok_or_else(|| invalid("Missing core symlink target"))?;
            core_link = Some(
                target
                    .to_str()
                    .ok_or_else(|| invalid("Non-UTF-8 core symlink"))?
                    .to_owned(),
            );
            continue;
        }
        if !kind.is_file() || entry.size() > ARCHIVE_LIMIT {
            return Err(invalid(format!("Unexpected tar member: {name}")).into());
        }
        let mode = entry.header().mode()?;
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        if data.len() as u64 != entry.size() {
            return Err(invalid(format!("Truncated tar member: {name}")).into());
        }
        payload.add(&name, data, mode)?;
    }
    if let Some(target) = core_link {
        payload.link(CORE, &target)?;
    }
    Ok(payload)
}

fn python_dependency(name: &str) -> bool {
    name.starts_with("python") || name.starts_with("libpython") || name.starts_with("py3-")
}

fn validate(base: &Payload, modules: &Payload) -> Result<Value> {
    let entry = |name: &str| {
        base.files
            .get(name)
            .or_else(|| modules.files.get(name))
            .ok_or_else(|| invalid(format!("Missing payload file: {name}")))
    };
    let parse = |name: &str| -> Result<Value> { Ok(serde_json::from_slice(&entry(name)?.0)?) };
    let manifest = parse(MANIFEST)?;
    let files = manifest["files"]
        .as_object()
        .filter(|files| !files.is_empty())
        .ok_or_else(|| invalid("Missing package file inventory"))?;
    if manifest["version"] != 1 {
        return Err(invalid("Unsupported package file inventory").into());
    }
    for (name, record) in files {
        let (data, mode) = entry(name)?;
        if record["sha256"].as_str() != Some(digest(data).as_str())
            || record["mode"].as_str() != Some(format!("0o{mode:o}").as_str())
            || record["bytes"].as_u64() != Some(data.len() as u64)
        {
            return Err(invalid(format!("File checksum, size or mode differs: {name}")).into());
        }
    }
    let interpreter =
        regex::bytes::Regex::new(r"(?m)(?:^|[\t /])python(?:[23](?:\.[0-9]+)?)?(?:[\t \r]|$)")?;
    for (name, (data, _)) in base.files.iter().chain(&modules.files) {
        if [".py", ".pyc", ".whl", ".go"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
            || name.starts_with("opt/telegram-proxy/flowseal/")
            || data.starts_with(b"#!") && interpreter.is_match(data)
        {
            return Err(invalid(format!("Legacy runtime file in package: {name}")).into());
        }
        if data.starts_with(b"\x7fELF") {
            arm64(data).map_err(|error| invalid(format!("{name}: {error}")))?;
        }
    }
    ui::check(base, DEPENDENCIES)?;
    ui::check(modules, DEPENDENCIES)?;
    let receipt = parse(&format!("{SOURCES}rust-build.json"))?;
    let components = receipt["components"]
        .as_object()
        .ok_or_else(|| invalid("Missing Rust component inventory"))?;
    let required = ["kedrtm-rust", "xray-rust", "kedrtm-compat", TELEGRAM];
    let optional = ["kedrtm-package", crate::stage::VPN];
    if receipt["version"] != 1
        || !required.iter().all(|name| components.contains_key(*name))
        || components
            .keys()
            .any(|name| !required.contains(&name.as_str()) && !optional.contains(&name.as_str()))
    {
        return Err(invalid("Unexpected Rust component inventory").into());
    }
    for (name, component) in components {
        let (bytes, mode) = entry(&format!("{INSTALL}{name}"))?;
        if *mode != 0o755
            || component["target"] != TARGET
            || component["linkage"] != "static"
            || component["sha256"].as_str() != Some(digest(bytes).as_str())
            || component["bytes"].as_u64() != Some(bytes.len() as u64)
        {
            return Err(invalid(format!("Rust executable receipt mismatch: {name}")).into());
        }
    }
    let source_hashes = parse(&format!("{SOURCES}rust-inputs.json"))?;
    let wrapper = &components["kedrtm-rust"];
    if wrapper["source_manifest_sha256"].as_str()
        != Some(digest(&json_bytes(&source_hashes)?).as_str())
        || wrapper["cargo_lock_sha256"] != source_hashes["Cargo.lock"]
    {
        return Err(invalid("Rust workspace source receipt mismatch").into());
    }
    for (name, filename) in [
        ("xray-rust", "upstream.lock.json"),
        ("kedrtm-compat", "compat-upstream.lock.json"),
        (TELEGRAM, "telegram-upstream.lock.json"),
        (crate::stage::VPN, "vpn-upstream.lock.json"),
    ] {
        if !components.contains_key(name) {
            continue;
        }
        let pin = parse(&format!("{SOURCES}{filename}"))?;
        let component = &components[name];
        let license = &entry(&format!("{LICENSES}{name}-LICENSE"))?.0;
        if ["commit", "cargo_lock_sha256", "license"]
            .iter()
            .any(|key| component[key] != pin[key])
            || component["license_sha256"].as_str() != Some(digest(license).as_str())
        {
            return Err(invalid(format!(
                "Upstream source or license receipt mismatch: {name}"
            ))
            .into());
        }
        if let Some(patch) = pin["patch"].as_str() {
            let path = safe_member(patch)?;
            if pin["patch_sha256"].as_str()
                != Some(digest(&entry(&format!("{SOURCES}{path}"))?.0).as_str())
                || component["patch_sha256"] != pin["patch_sha256"]
            {
                return Err(invalid("Upstream patch receipt mismatch").into());
            }
        }
    }
    let usque_receipt = format!("{SOURCES}usque-build.json");
    if base.files.contains_key(&usque_receipt) || modules.files.contains_key(&usque_receipt) {
        let receipt = parse(&usque_receipt)?;
        let lock_path = format!("{SOURCES}usque-upstream.lock.json");
        let pin = parse(&lock_path)?;
        let patch = safe_member(
            pin["patch"]
                .as_str()
                .ok_or_else(|| invalid("Missing usque patch"))?,
        )?;
        let (binary, mode) = entry("usr/bin/usque")?;
        let license = &entry(&format!("{LICENSES}usque-LICENSE.md"))?.0;
        if *mode != 0o755
            || receipt["target"] != "linux/arm64"
            || receipt["sha256"].as_str() != Some(digest(binary).as_str())
            || receipt["bytes"].as_u64() != Some(binary.len() as u64)
            || receipt["license_sha256"].as_str() != Some(digest(license).as_str())
            || receipt["source_lock_sha256"].as_str()
                != Some(digest(&entry(&lock_path)?.0).as_str())
            || pin["patch_sha256"].as_str()
                != Some(digest(&entry(&format!("{SOURCES}{patch}"))?.0).as_str())
            || [
                "commit",
                "patch_sha256",
                "go_sum_sha256",
                "builder",
                "go_version",
            ]
            .iter()
            .any(|key| receipt[key] != pin[key])
        {
            return Err(invalid("WARP executable or source receipt mismatch").into());
        }
        if let Some(quic) = pin.get("quic_go") {
            let patch = safe_member(
                quic["patch"]
                    .as_str()
                    .ok_or_else(|| invalid("Missing quic-go patch"))?,
            )?;
            let license = &entry(&format!("{LICENSES}quic-go-LICENSE"))?.0;
            if receipt["quic_go"] != *quic
                || quic["patch_sha256"].as_str()
                    != Some(digest(&entry(&format!("{SOURCES}{patch}"))?.0).as_str())
                || quic["license_sha256"].as_str() != Some(digest(license).as_str())
            {
                return Err(invalid("WARP quic-go patch or license receipt mismatch").into());
            }
        }
    }
    let inventory = &entry(&format!("{CATALOGS}index.json"))?.0;
    let seed = |name: &str| Ok(entry(&format!("{CATALOGS}{name}"))?.0.as_slice());
    let editor_path = format!("{CATALOGS}editor/index.json");
    let source_path = format!("{CATALOGS}editor/sources.jsonl");
    let historical = base.files.contains_key(&editor_path) || base.files.contains_key(&source_path);
    let (catalog_count, seed_count) = if historical {
        validate_catalogs(
            inventory,
            &parse(&editor_path)?,
            &entry(&source_path)?.0,
            seed,
        )?
    } else {
        validate_binary_catalogs(inventory, &parse(&format!("{CATALOGS}stats.json"))?, seed)?
    };
    let mut report = json!({
        "file_hashes": files.len(), "rust_components": components.len(), "default_catalogs": catalog_count,
        "module_payload_files": modules.files.len(),
        "no_user_profiles_or_routing_activation": true,
    });
    report[if historical {
        "editor_seed_sources"
    } else {
        "binary_catalogs"
    }] = json!(seed_count);
    Ok(report)
}

pub(crate) fn validate_binary_catalogs<'a>(
    inventory: &[u8],
    stats: &Value,
    seed: impl Fn(&str) -> Result<&'a [u8]>,
) -> Result<(usize, usize)> {
    let inventory: Value = serde_json::from_slice(inventory)?;
    let unknown = || invalid("Invalid binary catalog inventory");
    let defaults = inventory["catalogs"].as_array().ok_or_else(unknown)?;
    let legacy = inventory["legacy_catalogs"]
        .as_array()
        .ok_or_else(unknown)?;
    let statistics = stats["catalogs"].as_object().ok_or_else(unknown)?;
    if inventory["version"] != 1
        || stats["version"] != 1
        || defaults.is_empty()
        || defaults.len() != statistics.len()
    {
        return Err(unknown().into());
    }

    let mut ids = BTreeSet::new();
    for (catalogs, current) in [(defaults, true), (legacy, false)] {
        for catalog in catalogs {
            let id = catalog["id"].as_str().ok_or_else(unknown)?;
            let remote = catalog["url"].is_string();
            let name = catalog[if remote { "seed_file" } else { "file" }]
                .as_str()
                .ok_or_else(unknown)?;
            let checksum = &catalog[if remote { "seed_sha256" } else { "sha256" }];
            if catalog["format"] != "binary"
                || !ids.insert(id)
                || name != format!("seeds/{id}.srs")
                || safe_member(name)? != name
            {
                return Err(invalid(format!("Invalid binary catalog entry: {id}")).into());
            }
            let data = seed(name)?;
            if !data.starts_with(b"SRS") || checksum != &json!(digest(data)) {
                return Err(invalid(format!("SRS checksum or header differs: {id}")).into());
            }
            if current
                && (stats["catalogs"][id]["source_sha256"] != *checksum
                    || ["patterns", "domains", "subnets", "rules"]
                        .iter()
                        .any(|field| {
                            stats["catalogs"][id]["statistics"][*field]
                                .as_u64()
                                .is_none()
                        }))
            {
                return Err(invalid(format!("Catalog statistics differ: {id}")).into());
            }
        }
    }
    Ok((defaults.len(), ids.len()))
}

pub(crate) fn validate_catalogs<'a>(
    inventory: &[u8],
    editor: &Value,
    source: &[u8],
    seed: impl Fn(&str) -> Result<&'a [u8]>,
) -> Result<(usize, usize)> {
    #[derive(Deserialize)]
    struct Inventory {
        version: u32,
        catalogs: Vec<Catalog>,
    }
    #[derive(Deserialize)]
    struct Catalog {
        id: String,
        seed_file: Option<String>,
    }
    let index: Inventory = serde_json::from_slice(inventory)?;
    let catalog_count = index.catalogs.len();
    if index.version != 1 || catalog_count == 0 {
        return Err(invalid("Default catalog inventory missing at its runtime path").into());
    }
    if editor["version"] != 1
        || editor["bytes"].as_u64() != Some(source.len() as u64)
        || editor["sha256"].as_str() != Some(digest(source).as_str())
        || editor["index_sha256"].as_str() != Some(digest(inventory).as_str())
    {
        return Err(invalid("Editor seed source data is stale or corrupt").into());
    }
    let records = editor["catalogs"]
        .as_object()
        .ok_or_else(|| invalid("Missing editor catalog inventory"))?;
    let expected: BTreeMap<_, _> = index
        .catalogs
        .into_iter()
        .filter_map(|item| item.seed_file.map(|file| (item.id, file)))
        .collect();
    if records.keys().ne(expected.keys()) {
        return Err(invalid("Editor source inventory differs").into());
    }
    for (id, record) in records {
        let name = safe_member(&expected[id])?;
        if record["seed_sha256"].as_str() != Some(digest(seed(&name)?).as_str()) {
            return Err(invalid(format!("Editor seed binding changed: {id}")).into());
        }
        let number = |key| {
            record[key]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| invalid(format!("Missing editor seed segment {key}: {id}")))
        };
        let start = number("offset")?;
        let end = start
            .checked_add(number("bytes")?)
            .ok_or_else(|| invalid("Editor seed segment is too large"))?;
        let segment = source
            .get(start..end)
            .ok_or_else(|| invalid("Editor seed segment is outside its source"))?;
        let rules: Value = serde_json::from_slice(segment)?;
        if record["sha256"].as_str() != Some(digest(segment).as_str())
            || !matches!(rules["version"].as_u64(), Some(2 | 3))
            || !rules["rules"].is_array()
        {
            return Err(invalid(format!("Editor source segment changed: {id}")).into());
        }
    }
    Ok((catalog_count, records.len()))
}
