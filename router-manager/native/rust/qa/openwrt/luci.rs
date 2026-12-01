use super::{CONFIG, flows, private_json, process};
use serde_json::{Value, json};
use std::env;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::os::unix::{
    fs::{DirBuilderExt, OpenOptionsExt},
    process::CommandExt,
};
use std::path::Path;
use std::process::{Child, Command, Stdio};

pub(super) const MARKER: (&str, &str) = (
    "/root/kedrtm-rust-ui-guest",
    "KedrTM Rust disposable UI guest",
);
const ROOT: &str = "/root/kedrtm-rust-ui-fixture";
const BINARY: &str = "/usr/libexec/kedrtm/kedrtm-rust";
const DNS: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17095);

fn seed() -> io::Result<Value> {
    let root = Path::new(ROOT);
    let vault = root.join("vault");
    let policy_path = root.join("policy.json");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&vault)?;
    let mut config = json!({
        "policy":policy_path, "vault":vault, "xray":Path::new("/usr/libexec/kedrtm/xray-rust-qa").canonicalize()?,
        "dns_check_name":"canary.fixture.test", "transparent":true, "openwrt":{"service":"kedrtm-rust-ui"},
        "journal":{"socket":root.join("journal.sock"),"history":root.join("journal.json"),
            "capture_device":"eth0","device_hints":false}
    });
    for (key, name) in [
        ("core_root", "core"),
        ("jobs_root", "jobs"),
        ("policy_lock", "policy.lock"),
        ("job_lock", "job.lock"),
        ("core_lock", "core.lock"),
        ("backup_root", "backups"),
        ("assets", "assets"),
        ("compatibility", "compatibility"),
        ("fakeip_cache", "core/cache.db"),
    ] {
        config[key] = json!(root.join(name));
    }
    let baseline: Value = serde_json::from_str(include_str!("../fixtures/baseline-r103.json"))?;
    let mut policy = baseline["policy"].clone();
    let network = &mut policy["network"];
    network["wan"] = json!("lo");
    network["lan_devices"] = json!(["eth0"]);
    network["lan_ipv4"] = json!(["10.0.2.0/24"]);
    network["dns_address"] = json!("127.0.0.1");
    network["api_address"] = json!("192.0.2.1");
    network["dns"] = json!({"upstream":{"type":"udp","server":DNS.ip(),"server_port":DNS.port()}});
    let mut ports = Vec::new();
    for key in ["dns_port", "api_port", "probe_port", "tproxy_port"] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        network[key] = json!(listener.local_addr()?.port());
        ports.push(listener);
    }
    let dns_port = network["dns_port"].clone();
    let mut methods = Vec::new();
    let mut ids = Vec::new();
    for number in 1..=3 {
        let id = format!("m_{}", number.to_string().repeat(12));
        let credential = format!("c_{}", number.to_string().repeat(32));
        private_json(
            &vault.join(format!("{credential}.json")),
            &json!({
                "kind":"socks","proxy":{"server":"127.0.0.1","server_port":17096}
            }),
        )?;
        methods.push(json!({"id":id,"label":format!("Fixture SOCKS {number}"),
            "kind":"socks","managed":true,"credential_ref":credential}));
        ids.push(id);
    }
    let mut catalogs = Vec::new();
    let mut assignments = Vec::new();
    for (id, label) in [("list_alpha", "A Route"), ("list_beta", "B Route")] {
        let source = root.join(format!("{id}.json"));
        private_json(
            &source,
            &json!({"version":3,"rules":[{"domain":format!("{id}.fixture.test")}]}),
        )?;
        catalogs
            .push(json!({"id":id,"label":label,"path":source,"format":"source","fakeip":false}));
        assignments.push(json!({"catalog":id,"network":"tcp","method":ids[0],"failover":ids[..2],"kill_switch":true}));
    }
    policy["methods"] = json!(methods);
    policy["catalogs"] = json!(catalogs);
    policy["assignments"] = json!(assignments);
    private_json(&policy_path, &policy)?;
    private_json(Path::new(CONFIG), &config)?;
    drop(ports);
    let prepared: Value = serde_json::from_slice(&process::run(
        Command::new(BINARY).args(["core-prepare", CONFIG]),
        45,
    )?)?;
    Ok(json!({"revision":prepared["revision"],"config":CONFIG,"dns_port":dns_port}))
}

fn launch(name: &str, command: &mut Command) -> io::Result<Child> {
    let root = Path::new(ROOT);
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(root.join(format!("{name}.log")))?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .process_group(0)
        .spawn()?;
    if let Err(error) = fs::write(root.join(format!("{name}.pid")), child.id().to_string()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    Ok(child)
}

fn listen() -> io::Result<()> {
    let mut resolver = launch(
        "fixture",
        Command::new(env::current_exe()?).args(["luci", "serve"]),
    )?;
    if let Err(error) = launch(
        "journal",
        Command::new(BINARY).args(["journal-run", CONFIG]),
    ) {
        let _ = resolver.kill();
        let _ = resolver.wait();
        let _ = fs::remove_file(Path::new(ROOT).join("fixture.pid"));
        return Err(error);
    }
    Ok(())
}

pub(super) async fn run(action: &str) -> io::Result<Option<Value>> {
    match action {
        "seed" => return Ok(Some(seed()?)),
        "listen" => listen()?,
        "serve" => {
            flows::resolver(DNS, Ipv4Addr::LOCALHOST, &Path::new(ROOT).join("dns.ready")).await?
        }
        _ => return Err(io::Error::other("Unknown OpenWrt LuCI fixture action")),
    }
    Ok(None)
}
