use super::{
    Controller, LOCAL, check_dns, command, dns, ensure, process, read_json, require_openwrt,
    resolver_fixture, string, write_json,
};
use serde_json::{Value, json};
use std::env;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, UdpSocket};

const SERVICE: &str = "kedrtm-rust-qa";
const WATCH: &str = "/etc/init.d/kedrtm-rust-qa-boot";
const RESOLVER: &str = "/etc/init.d/kedrtm-rust-qa-dns";
const SECTION: &str = "kedrtm_qa_dns";
const LAN: SocketAddrV4 = SocketAddrV4::new(LOCAL, 27056);
const UPSTREAM: SocketAddrV4 = SocketAddrV4::new(LOCAL, 27085);
const ANSWER: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const CURRENT_TABLE: &[&str] = &["nft", "list", "table", "inet", "kedrtm"];
const OTHER_TABLE: &str = "kedrtm_qa_unrelated";

fn guard_guest() -> io::Result<()> {
    require_openwrt()?;
    ensure(
        [
            ("/root/kedrtm-package-lab-only", "KedrTM disposable lab"),
            (
                "/root/kedrtm-rust-r103-guest",
                "KedrTM Rust isolated r103 fixture",
            ),
        ]
        .iter()
        .any(|(path, marker)| fs::read_to_string(path).is_ok_and(|value| value.trim() == *marker)),
        || "Expected the marked disposable controller guest".into(),
    )
}

fn ubus(object: &str, method: &str, data: Value) -> io::Result<Value> {
    Ok(serde_json::from_slice(&command(&[
        "ubus",
        "call",
        object,
        method,
        &data.to_string(),
    ])?)?)
}

fn uci() -> io::Result<Value> {
    Ok(ubus("uci", "get", json!({"config":"dhcp"}))?["values"].clone())
}

fn procd(service: &str, instance: &str) -> io::Result<Value> {
    Ok(ubus("service", "list", json!({"name":service}))?[service]["instances"][instance].clone())
}

fn boot_id() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}

fn structural(controller: &Controller, generation: &str) -> io::Result<u64> {
    let state = controller.runtime(&["status"])?;
    ensure(
        state["generation"] == generation
            && state["running"] == true
            && state["dns_owned"] == true
            && state["capture_applied"] == true
            && state["pending_switch"] == false,
        || format!("Generation has not restored its DNS and capture: {state}"),
    )?;
    let service = procd(SERVICE, "main")?;
    let pid = service["pid"].as_u64().unwrap_or(0);
    ensure(service["running"] == true && pid != 0, || {
        format!("Invalid procd instance: {service}")
    })?;
    Ok(pid)
}

fn wait_process(previous: u64) -> io::Result<u64> {
    let deadline = Instant::now() + Duration::from_secs(22);
    loop {
        let current = procd(SERVICE, "main")?;
        if let Some(pid) = current["pid"].as_u64()
            && current["running"] == true
            && pid > 0
            && pid != previous
        {
            return Ok(pid);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("Procd did not replace {previous}: {current}"),
            ));
        }
        thread::sleep(Duration::from_millis(150));
    }
}

fn wait_ready(controller: &Controller, generation: &str) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        let state = controller.runtime(&["status"])?;
        if state["running"] == true
            && state["generation"] == generation
            && state["capture_applied"] == true
            && state["dns_owned"] == true
            && state["pending_switch"] == false
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("Procd service did not become ready: {state}"),
            ));
        }
        thread::sleep(Duration::from_millis(200));
    }
}

fn settled_runtime(controller: &Controller, arguments: &[&str]) -> io::Result<Value> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let result = controller.runtime(arguments);
        if Instant::now() >= deadline
            || !result.as_ref().is_err_and(|error| {
                error
                    .to_string()
                    .contains("Another KedrTM policy edit is running")
            })
        {
            return result;
        }
        thread::sleep(Duration::from_millis(120));
    }
}

fn shell(path: &Path) -> io::Result<String> {
    let path = path
        .to_str()
        .ok_or_else(|| io::Error::other("Init paths must be UTF-8"))?;
    ensure(!path.contains(['\r', '\n']), || {
        "Init paths cannot contain line breaks".into()
    })?;
    Ok(format!("'{}'", path.replace('\'', "'\\''")))
}

fn install_init(controller: &Controller) -> io::Result<()> {
    let template = fs::read_to_string(controller.root.join("kedrtm-core-boot"))?;
    let boot = template
        .replace(
            "/usr/libexec/kedrtm/kedrtm-rust",
            &shell(&controller.wrapper)?,
        )
        .replace("/etc/kedrtm/controller.json", &shell(&controller.config)?);
    let executable = shell(&env::current_exe()?)?;
    let resolver = format!(
        "#!/bin/sh /etc/rc.common\nSTART=91\nSTOP=11\nUSE_PROCD=1\n\
        start_service() {{\n\
            procd_open_instance main\n\
            procd_set_param command {executable} openwrt stub\n\
            procd_set_param respawn 3600 2 5\n\
            procd_close_instance\n\
        }}\n"
    );
    for (path, content) in [(WATCH, boot), (RESOLVER, resolver)] {
        fs::write(path, content)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    command(&[RESOLVER, "enable"])?;
    command(&[RESOLVER, "start"])?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if dns::check(UPSTREAM, false, "stub.fixture.test", ANSWER).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "Local procd resolver did not start",
    ))
}

fn setup(controller: &Controller) -> io::Result<Value> {
    let initial = uci()?;
    ensure(
        initial.get(SECTION).is_none()
            && procd(SERVICE, "main")?.is_null()
            && procd("kedrtm-rust-qa-boot", "watchdog")?.is_null()
            && command(CURRENT_TABLE).is_err()
            && !Path::new(WATCH).exists()
            && !Path::new(RESOLVER).exists(),
        || {
            "Expected a disposable guest without an active KedrTM capture or an earlier controller fixture".into()
        },
    )?;
    let script = format!(
        "set dhcp.{SECTION}=dnsmasq\nset dhcp.{SECTION}.port={}\n\
         add_list dhcp.{SECTION}.listen_address={}\nset dhcp.{SECTION}.nonwildcard=1\ncommit dhcp\n",
        LAN.port(),
        LAN.ip()
    );
    process::with_input(Command::new("uci").arg("batch"), 40, script.as_bytes())?;
    let baseline = uci()?;
    let mut unchanged = baseline.clone();
    unchanged
        .as_object_mut()
        .ok_or_else(|| io::Error::other("Invalid UCI state"))?
        .remove(SECTION);
    ensure(unchanged == initial, || {
        "An existing DHCP section changed during setup".into()
    })?;
    let (mut settings, mut policy, _) =
        controller.configure(&controller.root.join("xray-rust"), UPSTREAM)?;
    settings["transparent"] = json!(true);
    settings["lan_dns"] = json!(LAN.to_string());
    settings["dns_check_name"] = json!("canary.fixture.example.net");
    settings["openwrt"] = json!({"service":SERVICE,"dnsmasq_section":SECTION});
    write_json(&controller.config, &settings)?;
    policy["network"]["lan_devices"] = json!(["kqa_lan"]);
    policy["network"]["dns_address"] = json!("127.0.0.43");
    write_json(controller.policy(), &policy)?;
    install_init(controller)?;
    let proof =
        json!({"boot":boot_id()?,"uci":baseline,"config":controller.config,"generation":null});
    write_json(controller.root.join("openwrt-proof.json"), &proof)?;
    Ok(proof)
}

fn collision(controller: &Controller, generation: &str, proof: &Value) -> io::Result<()> {
    let rule = |operation| {
        command(&[
            "ip",
            "-4",
            "rule",
            operation,
            "priority",
            "103",
            "from",
            "198.51.100.0/24",
            "lookup",
            "main",
        ])
    };
    rule("add")?;
    let result = (|| {
        let blocked = controller.runtime(&["apply", generation]);
        ensure(
            blocked.is_err_and(|error| error.to_string().contains("belongs to another owner")),
            || "The controller succeeded or did not identify the foreign priority-103 rule".into(),
        )?;
        let rules: Vec<Value> =
            serde_json::from_slice(&command(&["ip", "-4", "-j", "rule", "show"])?)?;
        ensure(
            rules.iter().any(|row| {
                row["priority"] == 103
                    && row["src"]
                        .as_str()
                        .is_some_and(|src| src.starts_with("198.51.100.0"))
            }) && proof["uci"] == uci()?
                && procd(SERVICE, "main")?.is_null(),
            || "The failed apply changed the foreign IP rule, DHCP configuration or procd".into(),
        )
    })();
    result.and(rule("del").map(|_| ()))
}

fn before(controller: &Controller) -> io::Result<()> {
    let mut proof = setup(controller)?;
    let generation = controller.prepared()?;
    collision(controller, &generation, &proof)?;
    command(&["nft", "create", "table", "inet", OTHER_TABLE])?;
    let result = (|| {
        controller.runtime(&["apply", &generation])?;
        let first = structural(controller, &generation)?;
        check_dns(LAN, "first.fixture.example.net", ANSWER)?;
        command(&[WATCH, "enable"])?;
        command(&[WATCH, "start"])?;
        let root = controller.root.join("core/services").join(&generation);
        let owner = read_json(root.join("owner.json"))?;
        let pid = owner["core"]["pid"]
            .as_i64()
            .and_then(|pid| libc::pid_t::try_from(pid).ok())
            .filter(|&pid| pid > 0)
            .ok_or_else(|| io::Error::other("The fixture has no core PID"))?;
        ensure(owner["worker"]["pid"] == first, || {
            "The procd worker does not own this core".into()
        })?;
        if unsafe { libc::kill(pid, libc::SIGKILL) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let second = wait_process(first)?;
        wait_ready(controller, &generation)?;
        ensure(structural(controller, &generation)? == second, || {
            "Respawned worker changed before DNS proof".into()
        })?;
        check_dns(LAN, "respawn.fixture.example.net", ANSWER)?;
        command(&[
            "ubus",
            "call",
            "service",
            "delete",
            &json!({"name":SERVICE,"instance":"main"}).to_string(),
        ])?;
        let third = wait_process(second)?;
        wait_ready(controller, &generation)?;
        ensure(structural(controller, &generation)? == third, || {
            "Watchdog worker changed before DNS proof".into()
        })?;
        check_dns(LAN, "watch.fixture.example.net", ANSWER)?;
        command(&["nft", "list", "table", "inet", OTHER_TABLE])?;
        proof["generation"] = json!(generation);
        proof["before_reboot_runtime_pid"] = json!(third);
        write_json(controller.root.join("openwrt-proof.json"), &proof)?;
        unsafe { libc::sync() };
        Ok(())
    })();
    result.and(command(&["nft", "delete", "table", "inet", OTHER_TABLE]).map(|_| ()))?;
    println!(
        "Procd recovered after SIGKILL and the watchdog restored the removed instance; LAN DNS and scope checks passed."
    );
    Ok(())
}

fn after(controller: &Controller) -> io::Result<()> {
    let proof = read_json(controller.root.join("openwrt-proof.json"))?;
    ensure(
        proof["boot"] != boot_id()? && proof["config"] == json!(controller.config),
        || "Expected a reboot with the same controller fixture".into(),
    )?;
    let generation = string(&proof, "generation")?;
    wait_ready(controller, generation)?;
    structural(controller, generation)?;
    check_dns(LAN, "reboot.fixture.example.net", ANSWER)?;
    let stopped = settled_runtime(controller, &["stop"])?;
    ensure(
        stopped["phase"] == "stopped"
            && stopped["running"] == false
            && procd(SERVICE, "main")?.is_null()
            && command(CURRENT_TABLE).is_err()
            && proof["uci"] == uci()?,
        || format!("The stopped runtime did not restore the guest state: {stopped}"),
    )?;
    let result = (|| {
        settled_runtime(controller, &["apply", generation])?;
        structural(controller, generation)?;
        check_dns(LAN, "restart.fixture.example.net", ANSWER)
    })();
    result.and(settled_runtime(controller, &["stop"]).map(|_| ()))?;
    ensure(proof["uci"] == uci()?, || {
        "The final restart did not restore scoped UCI".into()
    })?;
    println!(
        "The reboot restored the same generation and LAN DNS; stop and restart restored the scoped UCI baseline."
    );
    Ok(())
}

fn cleanup(controller: &Controller) -> io::Result<()> {
    if controller.config.is_file() {
        let _ = settled_runtime(controller, &["stop"]);
    }
    for path in [WATCH, RESOLVER] {
        if Path::new(path).exists() {
            let _ = command(&[path, "disable"]);
            let _ = command(&[path, "stop"]);
            fs::remove_file(path)?;
        }
    }
    let config = uci()?;
    if config[SECTION][".type"] == "dnsmasq"
        && config[SECTION]["port"]
            .as_str()
            .and_then(|port| port.parse().ok())
            == Some(LAN.port())
    {
        let _ = command(&["/etc/init.d/dnsmasq", "stop", SECTION]);
        command(&["uci", "delete", &format!("dhcp.{SECTION}")])?;
        command(&["uci", "commit", "dhcp"])?;
    }
    Ok(())
}

pub(super) fn run(action: &str, wrapper: &Path, root: &Path) -> io::Result<()> {
    guard_guest()?;
    let controller = Controller::new(wrapper.canonicalize()?, root.canonicalize()?);
    match action {
        "before" => before(&controller),
        "after" => after(&controller),
        "cleanup" => cleanup(&controller),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unknown OpenWrt controller fixture action",
        )),
    }
}

pub(super) async fn stub() -> io::Result<()> {
    guard_guest()?;
    resolver_fixture::serve(
        TcpListener::bind(UPSTREAM).await?,
        UdpSocket::bind(UPSTREAM).await?,
        ANSWER,
    )
    .await
}
