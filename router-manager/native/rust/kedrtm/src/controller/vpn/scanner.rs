use super::{account, host, invalid, owner};
use crate::{catalog::storage, controller::jobs, policy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Write},
    net::IpAddr,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{OpenOptionsExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const ROOT: &str = "/var/run/kedrtm-sni";
const BINARY: &str = "RealiTLScanner";
const VERSION: &str = "v0.2.3";
const SIZE: u64 = 8_948_389;
const SHA256: &str = "27bdd3e53d4391c66c8df3391d3c3fb5eb2dc356125f2fb33ac58fcaaf8f88b3";
const URL: &str =
    "https://github.com/XTLS/RealiTLScanner/releases/download/v0.2.3/RealiTLScanner-linux-arm64";
const DEFAULTS: [&str; 5] = [
    "www.cloudflare.com",
    "www.microsoft.com",
    "www.apple.com",
    "www.ubuntu.com",
    "www.wikipedia.org",
];

pub(super) fn status() -> Value {
    json!({"supported":cfg!(target_arch="aarch64"), "version":VERSION})
}

fn domains(value: &str) -> io::Result<BTreeSet<String>> {
    let mut domains = BTreeSet::new();
    if !value.trim().is_empty() {
        for item in value.split_ascii_whitespace() {
            domains.insert(host(item, true)?);
            if domains.len() > 8 {
                return Err(invalid("Enter up to eight DNS names"));
            }
        }
    } else {
        domains.extend(DEFAULTS.map(str::to_owned));
    }
    Ok(domains)
}

fn save(state: &Value) -> io::Result<()> {
    storage::write_json(&Path::new(ROOT).join("status.json"), state)
}

pub(super) fn start(value: &str) -> io::Result<Value> {
    if !cfg!(target_arch = "aarch64") {
        return Err(invalid("The SNI scanner release requires ARM64"));
    }
    let targets = domains(value)?.into_iter().collect::<Vec<_>>().join(" ");
    let root = Path::new(ROOT);
    fs::create_dir_all(root)?;
    fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
    let lock = policy::acquire_lock(&root.join("scan.lock"), None)?;
    let id = super::random::<16>()?;
    let state = json!({"id":id,"phase":"downloading"});
    save(&state)?;
    jobs::launch_worker(&root.join("worker.log"), &lock, |command| {
        command.args(["sni-worker", &id, &targets]);
    })?;
    Ok(state)
}

pub(super) fn progress(id: &str) -> io::Result<Value> {
    if !storage::version(id) {
        return Err(invalid("Invalid SNI job identifier"));
    }
    let root = Path::new(ROOT);
    let read = || {
        jobs::optional::<Value>(&root.join("status.json"))?
            .filter(|state| state["id"].as_str() == Some(id))
            .ok_or_else(|| invalid("Unknown SNI job"))
    };
    let finished = |state: &Value| matches!(state["phase"].as_str(), Some("done" | "failed"));
    let mut state = read()?;
    let lock_path = root.join("scan.lock");
    if !finished(&state) && !jobs::held(&lock_path)? {
        let _lock = policy::acquire_lock(&lock_path, None)?;
        state = read()?;
        if !finished(&state) {
            let error = cleanup(&root.join("work")).err().map_or_else(
                || "SNI analysis was interrupted".to_owned(),
                |error| error.to_string(),
            );
            state = json!({"id":id,"phase":"failed","message":error});
            save(&state)?;
        }
    }
    Ok(state)
}

fn cleanup(work: &Path) -> io::Result<()> {
    match fs::remove_dir_all(work) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

pub(crate) fn worker(id: &str, value: &str, fd: i32) -> io::Result<()> {
    let root = Path::new(ROOT);
    let _lock = policy::acquire_lock(&root.join("scan.lock"), Some(fd))?;
    // SAFETY: The lock helper has validated and duplicated this inherited descriptor.
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
    let work = root.join("work");
    let binary = work.join(BINARY);
    let result = (|| {
        cleanup(&work)?;
        super::remove(root, BINARY)?;
        fs::create_dir(&work)?;
        fs::set_permissions(&work, fs::Permissions::from_mode(0o755))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(download(&binary))?;
        save(&json!({"id":id,"phase":"analyzing"}))?;
        let domains = domains(value)?;
        let csv = scan(&binary, &domains, &super::base())?;
        Ok::<_, io::Error>(runtime.block_on(rank(&String::from_utf8_lossy(&csv), &domains)))
    })();
    let phase = save(&json!({"id":id,"phase":"cleaning"}));
    let cleaned = cleanup(&work);
    let state = match cleaned.and(phase).and(result) {
        Ok(results) => json!({"id":id,"phase":"done","results":results}),
        Err(error) => json!({"id":id,"phase":"failed","message":error.to_string()}),
    };
    save(&state)
}

fn scan(binary: &Path, domains: &BTreeSet<String>, root: &Path) -> io::Result<Vec<u8>> {
    let gid = account(root)?;
    let uid = String::from_utf8_lossy(&super::command(
        "/usr/bin/id",
        &["-u", "kedrtm-vpn"],
        "Read VPN account",
    )?)
    .trim()
    .parse::<u32>()
    .ok()
    .filter(|uid| *uid != 0)
    .ok_or_else(|| invalid("VPN service account not available"))?;
    let directory = tempfile::tempdir_in(binary.parent().unwrap())?;
    owner(fs::File::open(directory.path())?.as_raw_fd(), gid)?;
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o770))?;
    let output = directory.path().join("results.csv");
    let mut input = fs::File::create(directory.path().join("targets"))?;
    owner(input.as_raw_fd(), gid)?;
    input.set_permissions(fs::Permissions::from_mode(0o640))?;
    for domain in domains {
        writeln!(input, "{domain}")?;
    }
    drop(input);
    let mut child = Command::new(binary)
        .args([
            "-in",
            "targets",
            "-out",
            "results.csv",
            "-thread",
            "2",
            "-timeout",
            "2",
        ])
        .current_dir(directory.path())
        .env("GOMAXPROCS", "2")
        .env("GOMEMLIMIT", "24MiB")
        .uid(uid)
        .gid(gid)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(io::Error::other(format!("SNI scanner failed: {status}")));
            }
            break;
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "SNI scan timed out",
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(output)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("Invalid SNI scanner output"));
    }
    policy::read_bounded(file, 64 << 10)
}

async fn download(binary: &Path) -> io::Result<()> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(22))
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
        .map_err(io::Error::other)?;
    let mut response = client
        .get(URL)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(io::Error::other)?;
    let mut file = fs::File::create(binary)?;
    let mut digest = Sha256::new();
    let mut size = 0;
    while let Some(chunk) = response.chunk().await.map_err(io::Error::other)? {
        size += chunk.len() as u64;
        if size > SIZE {
            return Err(invalid("Unexpected SNI scanner file size"));
        }
        digest.update(&chunk);
        file.write_all(&chunk)?;
    }
    if size != SIZE || hex::encode(digest.finalize()) != SHA256 {
        return Err(invalid("SNI scanner checksum mismatch"));
    }
    file.set_permissions(fs::Permissions::from_mode(0o755))?;
    Ok(())
}

async fn rank(csv: &str, domains: &BTreeSet<String>) -> Vec<Value> {
    use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
    use std::sync::Arc;
    use tokio::{net::TcpStream, task::JoinSet, time::timeout};
    use tokio_rustls::TlsConnector;

    let mut builder = rustls::crypto::ring::default_provider();
    builder.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let roots: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let Ok(config) = ClientConfig::builder_with_provider(Arc::new(builder))
        .with_protocol_versions(&[&rustls::version::TLS13])
    else {
        return Vec::new();
    };
    let mut config = config.with_root_certificates(roots).with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let mut seen = BTreeSet::new();
    let mut checks = JoinSet::new();
    for line in csv.lines() {
        let mut columns = line.split(',');
        let Some(ip) = columns
            .next()
            .and_then(|value| value.parse::<IpAddr>().ok())
        else {
            continue;
        };
        let Some(domain) = columns.next().filter(|name| domains.contains(*name)) else {
            continue;
        };
        if !seen.insert(domain) {
            continue;
        }
        let connector = connector.clone();
        let domain = domain.to_owned();
        checks.spawn(async move {
            let start = Instant::now();
            let stream = timeout(Duration::from_secs(3), async {
                let name = ServerName::try_from(domain.clone()).ok()?;
                connector
                    .connect(name, TcpStream::connect((ip, 443)).await.ok()?)
                    .await
                    .ok()
            })
            .await
            .ok()??;
            (stream.get_ref().1.alpn_protocol() == Some(b"h2")).then(|| (start.elapsed(), domain))
        });
    }
    let mut results = Vec::new();
    while let Some(result) = checks.join_next().await {
        if let Ok(Some(result)) = result {
            results.push(result);
        }
    }
    results.sort_unstable();
    results
        .into_iter()
        .map(|(elapsed, domain)| json!({"domain":domain,"milliseconds":elapsed.as_millis()}))
        .collect()
}
