//! Prove that live DNS and conntrack reach the journal RPC over an isolated LAN.

mod dns;
mod process;

use serde_json::{Value, json};
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket as AsyncUdp};

const ROUTER: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const ECHO: u16 = 31026;
const REJECT: u16 = 31028;
const DNS: SocketAddrV4 = SocketAddrV4::new(ROUTER, 53);
const REQUEST: &[u8] = b"journal bytes";
const REPLY: &[u8; 13] = b"Ajournal byte";
const NAMES: [&str; 2] = ["udp.journal.example.net", "tcp.journal.example.net"];

fn require(condition: bool, error: impl FnOnce() -> String) -> io::Result<()> {
    if !condition {
        return Err(io::Error::other(error()));
    }
    Ok(())
}

fn client() -> io::Result<()> {
    dns::check(DNS, false, NAMES[0], ROUTER)?;
    dns::check(DNS, true, NAMES[1], ROUTER)?;
    let target = |port| SocketAddr::from((ROUTER, port));
    {
        let mut stream = dns::connect(target(ECHO), Duration::from_secs(5))?;
        stream.write_all(REQUEST)?;
        let mut reply = [0; REPLY.len()];
        stream.read_exact(&mut reply)?;
        require(&reply == REPLY, || {
            format!("Unexpected TCP echo: {reply:?}")
        })?;
        std::thread::sleep(Duration::from_millis(100));
    }
    match dns::connect(target(REJECT), Duration::from_secs(3)) {
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::other(
            "Closed fixture port accepted a connection",
        )),
    }
}

struct Collector(Child);

impl Collector {
    async fn stop(&mut self) -> io::Result<()> {
        if self.0.try_wait()?.is_none() {
            // The child remains ours until wait or try_wait reaps it.
            if unsafe { libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM) } == -1 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
        }
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if let Some(status) = self.0.try_wait()? {
                return require(status.success(), || {
                    format!("Journal collector exited with {status}")
                });
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Journal shutdown timed out",
        ))
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn configure(root: &Path, interface: &str) -> io::Result<PathBuf> {
    let rule_path = root.join("rules.json");
    let policy_path = root.join("policy.json");
    let labels = root.join("devices.json");
    fs::write(
        &rule_path,
        br#"{"version":3,"rules":[{"domain_suffix":"fixture.test"}]}"#,
    )?;
    fs::write(
        &labels,
        serde_json::to_vec(&json!([{"ip":CLIENT,"name":"LAN Client"}]))?,
    )?;
    let baseline: Value = serde_json::from_str(include_str!("fixtures/baseline-r103.json"))?;
    let mut policy = baseline["policy"].clone();
    policy["network"]["wan"] = json!("lo");
    policy["network"]["lan_devices"] = json!([interface]);
    policy["network"]["lan_ipv4"] = json!(["10.77.0.0/24"]);
    policy["methods"] = json!([]);
    policy["catalogs"] = json!([{"id":"local","format":"source","path":rule_path,"fakeip":false}]);
    policy["assignments"] = json!([{"catalog":"local","method":"direct"}]);
    fs::write(&policy_path, serde_json::to_vec(&policy)?)?;
    let mut config = json!({
        "policy":policy_path,
        "journal":{"socket":root.join("journal.sock"),"history":root.join("history.json"),
            "labels":labels,"legacy_restore":root.join("unused.json"),
            "device_hints":false,"capture_device":interface}
    });
    for (key, path) in [
        ("core_root", "core"),
        ("jobs_root", "jobs"),
        ("backup_root", "backups"),
        ("policy_lock", "policy.lock"),
        ("job_lock", "job.lock"),
        ("core_lock", "core.lock"),
        ("assets", "assets"),
        ("vault", "vault"),
        ("xray", "xray-rust"),
        ("compatibility", "compatibility"),
        ("fakeip_cache", "core/cache.db"),
    ] {
        config[key] = json!(root.join(path));
    }
    let path = root.join("controller.json");
    fs::write(&path, serde_json::to_vec(&config)?)?;
    Ok(path)
}

struct Journal<'a> {
    wrapper: &'a Path,
    configuration: &'a Path,
}

impl Journal<'_> {
    async fn wait(
        &self,
        tab: &str,
        params: Value,
        check: impl Fn(&Value) -> bool,
    ) -> io::Result<Value> {
        let input = serde_json::to_vec(&json!({"tab":tab,"params":params.to_string()}))?;
        let until = Instant::now() + Duration::from_secs(14);
        loop {
            let mut command = Command::new(self.wrapper);
            command
                .arg("journal-rpc")
                .arg(self.configuration)
                .args(["call", "query"]);
            let value = serde_json::from_slice(&process::with_input(&mut command, 12, &input)?)?;
            if check(&value) {
                return Ok(value);
            }
            if Instant::now() >= until {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("Journal {tab}: {value}"),
                ));
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }
}

fn rows(value: &Value) -> &[Value] {
    value["rows"].as_array().map_or(&[], Vec::as_slice)
}

async fn verify(journal: Journal<'_>, namespace: &str) -> io::Result<()> {
    journal
        .wait("connections", json!({"scope":"all"}), |value| {
            value["health"]["capture"] == true && value["health"]["conntrack"] == true
        })
        .await?;
    let mut client_command = Command::new("ip");
    client_command
        .args(["netns", "exec", namespace])
        .arg(env::current_exe()?)
        .arg("client");
    tokio::task::spawn_blocking(move || process::run(&mut client_command, 20)).await??;
    let dns = journal
        .wait("dns", json!({"device":"LAN Client"}), |value| {
            value["total"] == 2
                && rows(value).len() == 2
                && rows(value).iter().all(|row| row["status"] == "OK")
        })
        .await?;
    require(
        NAMES
            .iter()
            .all(|name| rows(&dns).iter().any(|row| row["host"] == *name)),
        || format!("Unexpected DNS names: {dns}"),
    )?;
    for row in rows(&dns) {
        require(
            row["answers"] == json!([ROUTER])
                && row["resolver"] == json!(ROUTER)
                && row["latency"]
                    .as_f64()
                    .is_some_and(|latency| (0.0..1000.0).contains(&latency)),
            || format!("Unexpected captured DNS reply: {row}"),
        )?;
    }
    let flow = journal
        .wait(
            "connections",
            json!({"scope":"all","device":"LAN Client","q":ECHO.to_string()}),
            |value| rows(value).iter().any(|row| row["origin"] == "conntrack"),
        )
        .await?;
    require(
        rows(&flow)
            .iter()
            .any(|row| row["route"] == "LAN" && row["destination_port"] == ECHO),
        || format!("Live TCP was not attributed to LAN: {flow}"),
    )?;
    let failed = journal.wait("connections", json!({"scope":"all","connection_state":"failed","device":"LAN Client","q":REJECT.to_string()}), |value| {
        value["total"].as_u64().unwrap_or(0) > 0
    }).await?;
    require(
        rows(&failed)
            .iter()
            .any(|row| row["tcp_reset"] == true && row["destination_port"] == REJECT),
        || format!("The closed port did not report TCP RST: {failed}"),
    )
}

async fn scenario(wrapper: &Path, namespace: &str, interface: &str) -> io::Result<()> {
    let root = tempfile::Builder::new().prefix("kjn-scenario-").tempdir()?;
    let configuration = configure(root.path(), interface)?;
    let tcp = TcpListener::bind(DNS).await?;
    let udp = AsyncUdp::bind(DNS).await?;
    let echo = TcpListener::bind((ROUTER, ECHO)).await?;
    let mut collector = Collector(
        Command::new(wrapper)
            .arg("journal-run")
            .arg(&configuration)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()?,
    );
    let echo_once = async {
        let (mut stream, _) = echo.accept().await?;
        let mut data = [0; REPLY.len() - 1];
        stream.read_exact(&mut data).await?;
        let mut response = *REPLY;
        response[1..].copy_from_slice(&data);
        stream.write_all(&response).await?;
        std::future::pending::<io::Result<()>>().await
    };
    let result = tokio::select! {
        result = dns::tcp(tcp, ROUTER) => result,
        result = dns::udp(udp, ROUTER) => result,
        result = echo_once => result,
        result = verify(Journal { wrapper, configuration: &configuration }, namespace) => result,
    };
    let shutdown = collector.stop().await;
    result.and(shutdown)?;
    println!("Real LAN TCP, RST, and TCP/UDP DNS were captured and returned by journal RPC.");
    Ok(())
}

#[tokio::main]
async fn main() -> io::Result<()> {
    require(
        Path::new("/etc/openwrt_release").is_file()
            && fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?,
        || "Run the journal check in a separate network namespace on OpenWrt".to_owned(),
    )?;
    let arguments: Vec<_> = env::args().skip(1).collect();
    match arguments.as_slice() {
        [action] if action == "client" => client(),
        [wrapper, namespace, interface] => scenario(Path::new(wrapper), namespace, interface).await,
        _ => Err(io::Error::other(
            "Usage: kedrtm-journal-openwrt WRAPPER CLIENT_NAMESPACE INTERFACE",
        )),
    }
}
