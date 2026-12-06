use crate::{Result, USAGE, checked_output, inputs, invalid};
use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::read::GzDecoder;
use reqwest::{
    Client, Method,
    header::{HeaderName, HeaderValue},
    redirect::Policy,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

const ROOTFS: &str = "openwrt-25.12.6-armsr-armv8-generic-ext4-rootfs.img.gz";
const DISK_SIZE: u64 = 512 * 1024 * 1024;
const NETWORK: &str = concat!(
    "config interface 'loopback'\n",
    " option device 'lo'\n option proto 'static'\n",
    " option ipaddr '127.0.0.1'\n option netmask '255.0.0.0'\n",
    "config interface 'lan'\n",
    " option device 'eth0'\n option proto 'static'\n",
    " option ipaddr '10.0.2.15'\n option netmask '255.255.255.0'\n",
    "config interface 'wan'\n option device 'eth1'\n option proto 'dhcp'\n",
);
const LIMIT_REQUEST: usize = 2 * 1024 * 1024;
const LIMIT_RESPONSE: usize = 16 * 1024 * 1024;

pub fn prepare(package: &Path, mut args: impl Iterator<Item = String>) -> Result<()> {
    let root = match args.next().as_deref() {
        None => package.join(".cache/vm"),
        Some("--directory") => args
            .next()
            .filter(|_| args.next().is_none())
            .map(PathBuf::from)
            .ok_or_else(|| invalid(USAGE))?,
        _ => return Err(invalid(USAGE).into()),
    };
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&root)?;
    let root = root.canonicalize()?;
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(".prepare-lock"))?;
    lock.try_lock()
        .map_err(|error| invalid(format!("Cannot lock the lab directory: {error}")))?;
    let disk_path = root.join("rootfs.img");
    match disk_path.symlink_metadata() {
        Ok(_) => {
            return Err(invalid(
                "Refusing to overwrite an existing lab disk; choose a new directory",
            )
            .into());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    inputs::fetch_lab(package, &root)?;

    let staging = tempfile::tempdir_in(&root)?;
    let disk = tempfile::NamedTempFile::new_in(staging.path())?;
    let mut gzip = GzDecoder::new(File::open(root.join(ROOTFS))?).take(DISK_SIZE + 1);
    if io::copy(&mut gzip, &mut disk.as_file())? > DISK_SIZE {
        return Err(invalid("Lab filesystem image exceeds the disk size").into());
    }
    disk.as_file().set_len(DISK_SIZE)?;
    let check = Command::new("/usr/sbin/e2fsck")
        .args(["-f", "-y"])
        .arg(disk.path())
        .output()?;
    if !matches!(check.status.code(), Some(0..=2)) {
        return Err(invalid(format!(
            "Lab disk consistency check failed: {}",
            String::from_utf8_lossy(&check.stderr)
        ))
        .into());
    }
    checked_output(Command::new("/usr/sbin/resize2fs").arg(disk.path()))?;
    checked_output(
        Command::new("ssh-keygen")
            .current_dir(staging.path())
            .args(["-q", "-t", "ed25519", "-N", "", "-f", "id_ed25519"]),
    )?;
    fs::write(staging.path().join("lab-network"), NETWORK)?;
    for command in [
        "mkdir /etc/dropbear",
        "write id_ed25519.pub /etc/dropbear/authorized_keys",
        "set_inode_field /etc/dropbear/authorized_keys mode 0100600",
        "rm /etc/config/network",
        "write lab-network /etc/config/network",
    ] {
        let result = Command::new("/usr/sbin/debugfs")
            .current_dir(staging.path())
            .args(["-w", "-R", command])
            .arg(disk.path())
            .output()?;
        let stderr = String::from_utf8_lossy(&result.stderr);
        if !result.status.success()
            || stderr.contains("write:")
            || (stderr.contains("File not found") && !command.starts_with("rm "))
        {
            return Err(invalid(format!(
                "Lab image injection failed for {command}: {stderr}"
            ))
            .into());
        }
    }
    for name in ["id_ed25519", "id_ed25519.pub", "lab-network"] {
        fs::rename(staging.path().join(name), root.join(name))?;
    }
    disk.persist_noclobber(disk_path)?;
    println!("Prepared private lab disk and ephemeral key");
    Ok(())
}

#[cfg(unix)]
pub fn console(command: &str) -> Result<()> {
    const MARKER: &str = "__KEDRTM_CONSOLE_FINISHED__";
    let mut connection = std::os::unix::net::UnixStream::connect("/tmp/kedrtm-console.sock")?;
    let timeout = Some(Duration::from_secs(1));
    connection.set_read_timeout(timeout)?;
    connection.set_write_timeout(timeout)?;
    connection.write_all(b"\n")?;
    std::thread::sleep(Duration::from_millis(300));
    writeln!(connection, "{command}\necho {MARKER}")?;
    let mut output = Vec::new();
    let mut fragment = [0; 8192];
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(40) {
        match connection.read(&mut fragment) {
            Ok(0) => break,
            Ok(count) => output.extend_from_slice(&fragment[..count]),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error.into()),
        }
        if output.len() > LIMIT_RESPONSE {
            return Err(invalid("Lab console output exceeds the limit").into());
        }
        // A command echoed by the TTY contains the marker but has a prefix.
        if output
            .split(|byte| *byte == b'\n')
            .any(|line| line.strip_suffix(b"\r").unwrap_or(line) == MARKER.as_bytes())
        {
            break;
        }
    }
    println!("{}", String::from_utf8_lossy(&output));
    Ok(())
}

#[cfg(not(unix))]
pub fn console(_: &str) -> Result<()> {
    Err(invalid("The lab console runs in the Linux VM container").into())
}

#[derive(Deserialize)]
struct BridgeRequest {
    id: Value,
    path: String,
    method: String,
    headers: BTreeMap<String, String>,
    body: String,
}

#[derive(Serialize)]
struct BridgeResponse {
    id: Value,
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

pub fn http_bridge() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .http1_only()
        .timeout(Duration::from_secs(30))
        .build()?;
    let mut exchanges = tokio::task::JoinSet::new();
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line?)?;
        while exchanges.len() >= 8 {
            if let Some(result) = runtime.block_on(exchanges.join_next()) {
                result??;
            }
        }
        let client = client.clone();
        exchanges.spawn_on(
            async move {
                let id = request["id"].clone();
                let result = match serde_json::from_value(request) {
                    Ok(request) => exchange(&client, &request).await.ok(),
                    Err(_) => None,
                }
                .unwrap_or_else(|| BridgeResponse {
                    id,
                    status: 502,
                    headers: Vec::new(),
                    body: String::new(),
                });
                let mut output = io::stdout().lock();
                serde_json::to_writer(&mut output, &result).map_err(io::Error::other)?;
                output.write_all(b"\n")?;
                output.flush()
            },
            runtime.handle(),
        );
    }
    while let Some(result) = runtime.block_on(exchanges.join_next()) {
        result??;
    }
    Ok(())
}

async fn exchange(client: &Client, request: &BridgeRequest) -> Result<BridgeResponse> {
    const ADDRESS: &str = "http://127.0.0.1:10080";
    if !request.path.starts_with('/')
        || request.path.len() > 8192
        || request.path.contains(|c: char| c.is_ascii_control())
    {
        return Err(invalid("Invalid guest HTTP path").into());
    }
    if request.body.len() > LIMIT_REQUEST.div_ceil(3) * 4 {
        return Err(invalid("Lab HTTP request is too large").into());
    }
    let body = STANDARD.decode(&request.body)?;
    if body.len() > LIMIT_REQUEST {
        return Err(invalid("Lab HTTP request is too large").into());
    }
    let method = Method::from_bytes(request.method.as_bytes())?;
    let mut outbound = client
        .request(method, format!("{ADDRESS}{}", request.path))
        .body(body);
    for (name, value) in &request.headers {
        outbound = outbound.header(
            HeaderName::from_bytes(name.as_bytes())?,
            HeaderValue::from_str(value)?,
        );
    }
    let mut response = outbound.send().await?;
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                value.as_bytes().iter().copied().map(char::from).collect(),
            )
        })
        .collect();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > LIMIT_RESPONSE - body.len() {
            return Err(invalid("Lab HTTP response is too large").into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(BridgeResponse {
        id: request.id.clone(),
        status,
        headers,
        body: STANDARD.encode(body),
    })
}
