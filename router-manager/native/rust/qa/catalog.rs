//! Check the controller's framed catalog helpers through their normal CLI.

mod catalog_wire;
#[path = "catalog/download.rs"]
mod download;
#[path = "http_fixture.rs"]
mod http;
mod process;
#[path = "catalog/publication.rs"]
mod publication;
mod tls;

use catalog_wire::{Reply, compile, encode, frame, parse, sha};
use serde_json::{Value, json};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::{fs::OpenOptionsExt, process::CommandExt};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const LOOPBACK: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

fn check(valid: bool, problem: impl FnOnce() -> String) -> io::Result<()> {
    if valid {
        Ok(())
    } else {
        Err(io::Error::other(problem()))
    }
}

fn read(path: &Path) -> io::Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn write(path: &Path, value: &Value) -> io::Result<()> {
    fs::write(path, encode(value))
}

impl Reply {
    fn value(&self) -> io::Result<Value> {
        check(self.header == json!({"ok":true}), || {
            format!("Helper declined request: {}", self.header)
        })?;
        Ok(serde_json::from_slice(&self.body)?)
    }
}

fn call(
    wrapper: &Path,
    name: &str,
    request: &Value,
    parts: &[&[u8]],
    locks: Option<&Locks>,
) -> io::Result<Reply> {
    let mut command = Command::new(wrapper);
    command.arg(name);
    if let Some(locks) = locks {
        locks.inherit(&mut command);
    }
    let output = process::with_input(&mut command, 30, &frame(request, parts))?;
    parse(&output)
}

struct Locks {
    files: Vec<File>,
    request: Value,
}

impl Locks {
    fn take(root: &Path) -> io::Result<Self> {
        let mut files = Vec::new();
        let mut rows = Vec::new();
        for index in 0..5 {
            let path = root.join(format!("lock-{index}"));
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .mode(0o600)
                .open(&path)?;
            let fd = file.as_raw_fd();
            if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(io::Error::last_os_error());
            }
            rows.push(json!({"path":path,"fd":fd}));
            files.push(file);
        }
        Ok(Self {
            files,
            request: json!(rows),
        })
    }

    fn inherit(&self, command: &mut Command) {
        let fds: Vec<_> = self.files.iter().map(AsRawFd::as_raw_fd).collect();
        // Only the spawned helper inherits the held locks.
        unsafe {
            command.pre_exec(move || {
                for &fd in &fds {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
    }
}

fn codec(wrapper: &Path, oracle: &Path, root: &Path) -> io::Result<()> {
    let source_path = root.join("original.json");
    let candidate = root.join("candidate.srs");
    let reference = root.join("reference.srs");
    let text = root.join("check.json");
    for version in 1..=4_u8 {
        let source = json!({"version":version,"rules":[
            {"domain":["exact.example.test","мир.example.test","api.example.test"],
             "domain_suffix":[".strict.example.test","open.example.test","strict.example.test"]},
            {"ip_cidr":["192.0.2.0/25","192.0.2.128/25","2001:db8:1::/48","2001:db8::/48"]},
            {"type":"logical","mode":"and","rules":[
                {"network":["tcp"],"port":[22,443],"source_port_range":[":1024"]},
                {"domain_regex":"^abc-","domain_keyword":"cde","invert":true},
            ]},
        ]});
        for variant in [source, json!({"version":version,"rules":[]})] {
            let bytes = compile(wrapper, &variant)?;
            check(bytes.starts_with(&[b'S', b'R', b'S', version]), || {
                format!("Wrong SRS version {version}")
            })?;
            fs::write(&candidate, &bytes)?;
            write(&source_path, &variant)?;
            process::run(
                Command::new(oracle)
                    .args(["rule-set", "compile", "-o"])
                    .args([&reference, &source_path]),
                15,
            )?;
            let mut decoded = Vec::new();
            for path in [&candidate, &reference] {
                process::run(
                    Command::new(oracle)
                        .args(["rule-set", "decompile", "-o"])
                        .args([&text, path]),
                    15,
                )?;
                decoded.push(
                    read(&text)?
                        .get("rules")
                        .cloned()
                        .unwrap_or_else(|| json!([])),
                );
                fs::remove_file(&text)?;
            }
            check(decoded[0] == decoded[1], || {
                format!("SRS version {version} decoded differently: {decoded:?}")
            })?;
            let request = json!({"operation":"check"});
            let ok = call(wrapper, "catalog-codec", &request, &[&bytes], None)?;
            let broken = call(
                wrapper,
                "catalog-codec",
                &request,
                &[&bytes[..bytes.len() - 1]],
                None,
            )?;
            check(
                ok.header == json!({"ok":true}) && broken.header.get("error").is_some(),
                || format!("SRS validation disagreed for version {version}"),
            )?;
        }
    }
    let utf16: Vec<_> = [0xff, 0xfe]
        .into_iter()
        .chain("{\"rules\":[]}\n".encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    let source = call(
        wrapper,
        "catalog-codec",
        &json!({"operation":"source"}),
        &[&utf16],
        None,
    )?;
    check(
        source.header == json!({"ok":true}) && source.body == utf16,
        || "UTF-16 source bytes changed".into(),
    )
}

fn collection(wrapper: &Path, root: &Path) -> io::Result<()> {
    let catalog_root = root.join("catalogs");
    let documents = catalog_root.join("demo");
    let versions = ["1", "2", "3", "4"].map(|id| documents.join(id.repeat(32)));
    for version in &versions {
        fs::create_dir_all(version)?;
        fs::write(version.join("rules.srs"), b"AAAA")?;
        std::thread::sleep(Duration::from_millis(15));
    }
    let policy = root.join("policy.json");
    write(&policy, &json!({"owned":versions[0].join("rules.srs")}))?;
    let remote = catalog_root.join("_remote");
    fs::create_dir(&remote)?;
    write(
        &remote.join("demo.json"),
        &json!({"path":versions[1].join("rules.srs")}),
    )?;
    let jobs = root.join("jobs");
    let sync = root.join("sync");
    fs::create_dir(&jobs)?;
    fs::create_dir(&sync)?;
    let locks = Locks::take(root)?;
    let request = json!({
        "policy":policy,"root":sync,"catalogs":catalog_root,"core":root.join("core"),"jobs":jobs,
        "backups":sync.join("policy-backups"),"keep":1,"grace":0,"now":SystemTime::now().duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?.as_secs_f64()+200.0,"scanBytes":2<<20,"scanFiles":256,
        "deleteBytes":2<<20,"deleteObjects":4,"locks":locks.request
    });
    let corrupt = jobs.join("corrupt.json");
    fs::write(&corrupt, b"{invalid")?;
    let refusal = call(wrapper, "catalog-gc", &request, &[], Some(&locks))?;
    check(
        refusal.header.get("recovery").is_some() && versions.iter().all(|path| path.exists()),
        || format!("Invalid job data allowed collection: {}", refusal.header),
    )?;
    fs::remove_file(corrupt)?;
    let result = call(wrapper, "catalog-gc", &request, &[], Some(&locks))?.value()?;
    check(
        result["removed"] == 1 && versions.map(|path| path.exists()) == [true, true, false, true],
        || format!("Collection did not preserve references and latest version: {result}"),
    )
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [wrapper, oracle] = args.as_slice() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Usage: kedrtm-catalog-qa WRAPPER SING_BOX",
        ));
    };
    let (wrapper, oracle) = (Path::new(wrapper), Path::new(oracle));
    let root = tempfile::Builder::new()
        .prefix("kedrtm-catalog-qa-")
        .tempdir()?;
    for directory in ["codec", "publication", "collection", "https"] {
        fs::create_dir(root.path().join(directory))?;
    }
    codec(wrapper, oracle, &root.path().join("codec"))?;
    publication::verify(wrapper, &root.path().join("publication"))?;
    collection(wrapper, &root.path().join("collection"))?;
    download::verify(wrapper, &root.path().join("https"))?;
    println!(
        "SRS, atomic publication and SIGKILL recovery, referenced history, HTTPS and scheduled publication passed"
    );
    Ok(())
}
