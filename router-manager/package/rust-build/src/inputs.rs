use crate::{
    Result, digest, file_digest, historical_source, invalid, json_bytes,
    payload::{Payload, arm64, safe_member},
    read_json, write_atomic,
};
use flate2::read::GzDecoder;
use reqwest::Client;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Seek},
    path::{Path, PathBuf},
    time::Duration,
};
use zip::ZipArchive;

const LIMIT: usize = 96 * 1024 * 1024;
const ZAPRET_ROOT: &str = "zapret2-v1.0.7/";

#[derive(Deserialize)]
struct Lock {
    version: u32,
    target: String,
    inputs: Vec<Source>,
}

#[derive(Deserialize)]
struct Source {
    #[serde(default)]
    name: String,
    file: String,
    url: String,
    sha256: String,
    #[serde(default)]
    published_members: BTreeMap<String, String>,
}

impl Source {
    fn path(&self, package: &Path) -> PathBuf {
        package.join(".cache").join(&self.file)
    }

    fn verify(&self, path: &Path) -> Result<()> {
        if file_digest(path)? != self.sha256 {
            return Err(invalid(format!("Cached build input changed: {}", self.file)).into());
        }
        Ok(())
    }
}

fn parse_lock(value: &Value, target: &str) -> Result<Lock> {
    let lock: Lock = serde_json::from_value(value.clone())?;
    if lock.version != 1 || lock.target != target || lock.inputs.is_empty() {
        return Err(invalid("Unsupported source lock").into());
    }
    let mut seen = BTreeSet::new();
    for input in &lock.inputs {
        if input.file.is_empty()
            || safe_member(&input.file)? != input.file
            || input.file.contains('/')
            || !seen.insert(&input.file)
            || input.sha256.len() != 64
            || !input
                .sha256
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            || !input.url.starts_with("https://")
        {
            return Err(invalid(format!("Invalid source lock entry: {}", input.file)).into());
        }
    }
    Ok(lock)
}

pub fn fetch(package: &Path, refresh: bool, native_telegram: bool) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let client = client(Duration::from_secs(60))?;
            let lock_path = package.join("sources.lock.json");
            let value = if refresh {
                refresh_lock(package, &client, native_telegram).await?
            } else {
                read_json(&lock_path)?
            };
            let mut lock = parse_lock(&value, "linux/arm64")?;
            if native_telegram {
                lock.inputs.retain(|source| !source.file.ends_with(".whl"));
            }
            acquire(&client, lock, &package.join(".cache")).await?;
            if refresh {
                write_atomic(&lock_path, &json_bytes(&value)?)?;
            }
            Ok(())
        })
}

fn client(timeout: Duration) -> reqwest::Result<Client> {
    Client::builder()
        .https_only(true)
        .timeout(timeout)
        .user_agent("KedrTM-Package/0.1")
        .build()
}

pub fn fetch_lab(package: &Path, destination: &Path) -> Result<()> {
    let path = package.join("lab-inputs.lock.json");
    let lock = parse_lock(&read_json(&path)?, "OpenWrt 25.12.6 armsr/armv8")?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { acquire(&client(Duration::from_secs(45))?, lock, destination).await })
}

async fn acquire(client: &Client, lock: Lock, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination)?;
    for input in lock.inputs {
        let path = destination.join(&input.file);
        if path.try_exists()? {
            input.verify(&path)?;
        } else {
            let data = get(client, &input.url).await?;
            if digest(&data) != input.sha256 {
                return Err(invalid(format!(
                    "Downloaded build input hash mismatch: {}",
                    input.file
                ))
                .into());
            }
            write_atomic(&path, &data)?;
        }
        println!("Verified {}", input.file);
    }
    Ok(())
}

async fn get(client: &Client, url: &str) -> Result<Vec<u8>> {
    let mut response = client.get(url).send().await?.error_for_status()?;
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > LIMIT - data.len() {
            return Err(invalid("Build input exceeds the limit").into());
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

async fn refresh_lock(package: &Path, client: &Client, native_telegram: bool) -> Result<Value> {
    let mut inputs = Vec::new();
    let pattern = regex::Regex::new(r"^([a-fA-F0-9]{64})\s+\*?(.+)$")?;
    for (project, version, file, checksums) in [
        (
            "Diniboy1123/usque",
            "v4.2.1",
            "usque_4.2.1_linux_arm64.zip",
            "checksums.txt",
        ),
        (
            "bol-van/zapret2",
            "v1.0.7",
            "zapret2-v1.0.7.tar.gz",
            "sha256sum.txt",
        ),
    ] {
        let repository = format!("https://github.com/{project}");
        let base = format!("{repository}/releases/download/{version}/");
        let url = format!("{base}{file}");
        let checksum_source = format!("{base}{checksums}");
        let published = String::from_utf8(get(client, &checksum_source).await?)?;
        let mut sums = published
            .lines()
            .filter_map(|line| pattern.captures(line.trim()));
        let name = project.split_once('/').unwrap().1;
        let mut input = json!({
            "name": name, "version": version, "repository": repository, "file": file,
            "url": url, "checksum_source": checksum_source,
        });
        if name == "zapret2" {
            let members: BTreeMap<_, _> = sums
                .filter(|entry| entry[2].contains("/linux-arm64/") && entry[2].ends_with("/nfqws2"))
                .map(|entry| (entry[2].to_owned(), entry[1].to_ascii_lowercase()))
                .collect();
            if members.len() != 1 {
                return Err(invalid("ARM64 nfqws2 publisher checksum missing").into());
            }
            let archive = get(client, &url).await?;
            input["sha256"] = json!(digest(&archive));
            input["published_members"] = json!(members);
        } else {
            let checksum = sums
                .find(|entry| &entry[2] == file)
                .ok_or_else(|| invalid(format!("Published checksum missing: {file}")))?;
            input["sha256"] = json!(checksum[1].to_ascii_lowercase());
        }
        inputs.push(input);
    }
    if native_telegram {
        let lock_path = package.join("sources.lock.json");
        if lock_path.try_exists()? {
            let previous: Value = read_json(&lock_path)?;
            inputs.extend(
                previous["inputs"].as_array().into_iter().flatten()
                    .filter(|entry| entry["file"].as_str().is_some_and(|name| name.ends_with(".whl")))
                    .cloned(),
            );
        }
        return Ok(json!({"version": 1, "target": "linux/arm64", "inputs": inputs}));
    }
    let project = package
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| invalid("Missing project directory"))?;
    let requirements = "telegram-proxy/flowseal/requirements.lock";
    let archive = historical_source::read(project)?;
    let requirements = std::str::from_utf8(historical_source::member(&archive, requirements)?)?;
    for line in requirements.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, version) = line
            .split_once("==")
            .ok_or_else(|| invalid("Invalid Flowseal requirement"))?;
        let url = format!("https://pypi.org/pypi/{name}/{version}/json");
        let metadata: Value = serde_json::from_slice(&get(client, &url).await?)?;
        let files = metadata["urls"]
            .as_array()
            .ok_or_else(|| invalid("Missing PyPI artifacts"))?;
        let mut wheels = files.iter().filter(|file| {
            file["filename"]
                .as_str()
                .is_some_and(|name| name.ends_with("-none-any.whl"))
        });
        let wheel = wheels
            .next()
            .filter(|_| wheels.next().is_none())
            .ok_or_else(|| invalid(format!("Expected one pure-Python wheel: {name}")))?;
        inputs.push(json!({
            "name": name, "version": version, "file": wheel["filename"], "url": wheel["url"],
            "sha256": wheel["digests"]["sha256"], "metadata_source": url,
        }));
    }
    Ok(json!({"version": 1, "target": "linux/arm64", "inputs": inputs}))
}

fn zip_member(archive: &mut ZipArchive<impl Read + Seek>, name: &str) -> Result<Vec<u8>> {
    let mut member = archive.by_name(name)?;
    if !member.is_file() {
        return Err(invalid(format!("Expected regular ZIP member: {name}")).into());
    }
    read_member(&mut member)
}

fn read_member(reader: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > LIMIT {
        return Err(invalid("Archive member exceeds the build input limit").into());
    }
    Ok(bytes)
}

pub fn add_archives(package: &Path, payload: &mut Payload, native_telegram: bool) -> Result<()> {
    let mut lock: Value = read_json(&package.join("sources.lock.json"))?;
    let parsed = parse_lock(&lock, "linux/arm64")?;
    if native_telegram {
        lock["inputs"].as_array_mut().unwrap().retain(|source| {
            source["file"]
                .as_str()
                .is_some_and(|name| !name.ends_with(".whl"))
        });
    }
    for input in parsed.inputs {
        if native_telegram && input.file.ends_with(".whl") {
            continue;
        }
        let path = input.path(package);
        input.verify(&path)?;
        let source = File::open(path)?;
        match input.name.as_str() {
            "usque" => {
                let mut archive = ZipArchive::new(source)?;
                let binary = zip_member(&mut archive, "usque")?;
                arm64(&binary)?;
                payload.add("usr/bin/usque", binary, 0o755)?;
                payload.add(
                    "usr/share/kedrtm/licenses/usque-LICENSE.md",
                    zip_member(&mut archive, "LICENSE.md")?,
                    0o644,
                )?;
            }
            "zapret2" => add_zapret(source, &input, payload)?,
            _ if input.file.ends_with("-none-any.whl") => {
                let mut archive = ZipArchive::new(source)?;
                for index in 0..archive.len() {
                    let mut entry = archive.by_index(index)?;
                    let name = safe_member(&entry.name()?)?;
                    if entry.is_dir() {
                        continue;
                    }
                    if !entry.is_file()
                        || name.ends_with(".so")
                        || name.ends_with(".pyd")
                        || name.contains(".data/")
                    {
                        return Err(invalid("Expected only pure-Python wheel contents").into());
                    }
                    if !name.ends_with(".pyc") && !name.contains("/__pycache__/") {
                        payload.add(
                            &format!("opt/telegram-proxy/flowseal/deps/{name}"),
                            read_member(&mut entry)?,
                            0o644,
                        )?;
                    }
                }
            }
            _ => return Err(invalid(format!("Unsupported build archive: {}", input.file)).into()),
        }
    }
    payload.add(
        "usr/share/kedrtm/sources.lock.json",
        json_bytes(&lock)?,
        0o644,
    )
}

fn add_zapret(source: File, input: &Source, payload: &mut Payload) -> Result<()> {
    let mut archive = tar::Archive::new(GzDecoder::new(source));
    let mut verified = BTreeSet::new();
    let mut required = BTreeSet::from([
        "binaries/linux-arm64/nfqws2",
        "docs/LICENSE.txt",
        "files/fake/quic_initial_www_google_com.bin",
    ]);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = safe_member(
            entry
                .path()?
                .to_str()
                .ok_or_else(|| invalid("Non-UTF-8 tar member"))?,
        )?;
        let relative = name.strip_prefix(ZAPRET_ROOT).unwrap_or_default();
        let destination = match relative {
            "binaries/linux-arm64/nfqws2" => Some(("opt/zapret-discord/nfqws2".into(), 0o755)),
            "docs/LICENSE.txt" => Some((
                "usr/share/kedrtm/licenses/zapret2-LICENSE.txt".into(),
                0o644,
            )),
            "files/fake/quic_initial_www_google_com.bin" => Some((
                "opt/zapret-discord/fake/quic_initial_www_google_com.bin".into(),
                0o644,
            )),
            path if path.starts_with("lua/")
                && path.ends_with(".lua")
                && entry.header().entry_type().is_file() =>
            {
                let basename = path.rsplit('/').next().unwrap();
                Some((format!("opt/zapret-discord/lua/{basename}"), 0o644))
            }
            _ => None,
        };
        let checksum = input.published_members.get(&name);
        if destination.is_none() && checksum.is_none() {
            continue;
        }
        if !entry.header().entry_type().is_file() {
            return Err(invalid(format!("Expected regular tar member: {name}")).into());
        }
        let data = read_member(&mut entry)?;
        if let Some(checksum) = checksum {
            if &digest(&data) != checksum {
                return Err(invalid("Publisher nfqws2 member checksum mismatch").into());
            }
            verified.insert(name.clone());
        }
        if let Some((destination, mode)) = destination {
            if mode == 0o755 {
                arm64(&data)?;
            }
            required.remove(relative);
            payload.add(&destination, data, mode)?;
        }
    }
    if !required.is_empty()
        || verified.len() != input.published_members.len()
        || !verified.contains(&format!("{ZAPRET_ROOT}binaries/linux-arm64/nfqws2"))
    {
        return Err(invalid("Missing pinned Zapret archive members").into());
    }
    Ok(())
}
