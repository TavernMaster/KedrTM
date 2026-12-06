use super::{Controller, LOCAL, command, dns, ensure, process, string};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

fn rpc(controller: &Controller, method: &str, body: Value) -> io::Result<Value> {
    let output = process::with_input(
        &mut controller.command("luci-rpc", &["call", method]),
        34,
        &serde_json::to_vec(&body)?,
    )?;
    let reply: Value = serde_json::from_slice(&output)?;
    ensure(reply.get("error").is_none(), || {
        format!("Transport RPC {method} failed: {reply}")
    })?;
    Ok(reply)
}

fn create(controller: &Controller, settings: Value) -> io::Result<Value> {
    let serialized = settings.to_string();
    let preview = rpc(
        controller,
        "method_preview",
        json!({"id":"","settings":serialized}),
    )?;
    let result = rpc(
        controller,
        "method_save",
        json!({"id":"","settings":serialized,"revision":preview["base_revision"]}),
    )?;
    let id = string(&result, "id")?;
    let view = rpc(controller, "read", json!({}))?;
    view["methods"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|row| row["id"] == id)
        .cloned()
        .ok_or_else(|| io::Error::other("Saved method does not appear in LuCI"))
}

fn status(controller: &Controller, id: &str) -> io::Result<Value> {
    Ok(rpc(controller, "read", json!({}))?["runtime"][id].clone())
}

fn tail(path: PathBuf) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes[bytes.len().saturating_sub(4096)..]).into_owned())
}

fn change(controller: &Controller, id: &str, action: &str) -> io::Result<Value> {
    let view = rpc(controller, "read", json!({}))?;
    let submitted = rpc(
        controller,
        "method_action",
        json!({"id":id,"action":action,"revision":view["revision"]}),
    )?;
    ensure(submitted["phase"] == "queued", || {
        format!("Method job did not queue: {submitted}")
    })?;
    let deadline = Instant::now() + Duration::from_secs(63);
    while Instant::now() < deadline {
        let current = status(controller, id)?;
        if current["job_running"] == false {
            if current["error"]
                .as_str()
                .is_some_and(|value| !value.is_empty())
            {
                let root = controller.root.join("core/method-runtime").join(id);
                let action_log = tail(root.join("method-action.log"));
                let runner_log = tail(root.join("runner.log"));
                return Err(io::Error::other(format!(
                    "{current}; action: {action_log:?}; runner: {runner_log:?}"
                )));
            }
            return Ok(current);
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("Managed method {id} did not finish {action}"),
    ))
}

fn transition(controller: &Controller, id: &str, action: &str, running: bool) -> io::Result<Value> {
    let state = change(controller, id, action)?;
    ensure(state["running"] == running, || {
        format!("Unexpected runtime after {action} {id}: {state}")
    })?;
    Ok(state)
}

fn socks(profile: &Value) -> io::Result<()> {
    let port = profile["socks_port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .ok_or_else(|| io::Error::other("Missing SOCKS fixture port"))?;
    let mut stream = dns::connect(SocketAddr::from((LOCAL, port)), Duration::from_secs(3))?;
    stream.write_all(b"\x05\x01\x00")?;
    let mut response = [0; 2];
    stream.read_exact(&mut response)?;
    ensure(response == [5, 0], || {
        format!("Invalid SOCKS negotiation: {response:?}")
    })
}

fn owns_queue(queue: u64) -> io::Result<bool> {
    let queues = fs::read_to_string("/proc/net/netfilter/nfnetlink_queue")?;
    let expected = queue.to_string();
    Ok(queues
        .lines()
        .any(|line| line.split_whitespace().next() == Some(expected.as_str())))
}

fn extra_transports(
    controller: &Controller,
    ids: &mut Vec<String>,
    awg: &str,
    awg_pid: &Value,
) -> io::Result<()> {
    let vless = create(
        controller,
        json!({"kind":"vless","label":"Fixture XHTTP","proxy":{
            "server":"127.0.0.1","server_port":22244,"uuid":"11111111-1111-4111-8111-111111111111",
            "transport":"xhttp","path":"/fixture","xhttp_mode":"auto","transport_security":"tls","sni":"fixture.test",
        }}),
    )?;
    let vless_id = string(&vless, "id")?;
    ids.push(vless_id.to_owned());
    transition(controller, vless_id, "start", true)?;
    socks(&vless)?;
    let telegram = create(
        controller,
        json!({"kind":"telegram_ws","label":"Fixture Telegram","underlay":"direct","fallback":"direct"}),
    )?;
    let telegram_id = string(&telegram, "id")?;
    ids.push(telegram_id.to_owned());
    transition(controller, telegram_id, "start", true)?;
    socks(&telegram)?;
    let state = transition(controller, telegram_id, "restart", true)?;
    ensure(
        state["pid"].as_u64().is_some_and(|pid| pid > 0)
            && status(controller, awg)?["pid"] == *awg_pid,
        || "Telegram restart did not preserve the AWG process".into(),
    )?;
    transition(controller, telegram_id, "stop", false)?;
    ensure(status(controller, vless_id)?["running"] == true, || {
        "Telegram stop interrupted VLESS".into()
    })?;
    transition(controller, vless_id, "stop", false)?;
    Ok(())
}

fn exercise(controller: &Controller, ids: &mut Vec<String>, xray: bool) -> io::Result<()> {
    let keys: Vec<_> = (1..=3).map(|value| STANDARD.encode([value; 32])).collect();
    let raw = format!(
        "[Interface]\nAddress = 10.250.6.41/32\nMTU = 1400\nTable = off\nPrivateKey = {}\n# {}\n\n[Peer]\nPublicKey = {}\nPresharedKey = {}\nAllowedIPs = 0.0.0.0/0\n",
        keys[0], keys[0], keys[1], keys[2]
    );
    let awg = create(
        controller,
        json!({"kind":"amnezia","label":"Fixture AWG","profile":raw}),
    )?;
    let awg_id = string(&awg, "id")?;
    ids.push(awg_id.to_owned());
    let zapret = create(
        controller,
        json!({"kind":"zapret","label":"Fixture Zapret","strategy":"multisplit"}),
    )?;
    let zapret_id = string(&zapret, "id")?;
    ids.push(zapret_id.to_owned());
    let saved = rpc(controller, "method_profile_read", json!({"id":awg_id}))?;
    let text = string(&saved, "profile")?;
    ensure(
        !text.contains(&keys[0])
            && !text.contains(&keys[2])
            && text.contains(&keys[1])
            && text.matches("<saved>").count() == 3,
        || "AWG profile did not redact the private and preshared keys".into(),
    )?;
    rpc(
        controller,
        "method_save",
        json!({"id":awg_id,"revision":saved["revision"],
        "settings":json!({"kind":"amnezia","label":"Renewed AWG","profile":text}).to_string()}),
    )?;

    transition(controller, awg_id, "start", true)?;
    let original = status(controller, awg_id)?;
    ensure(
        original["running"] == true && original["phase"] == "running",
        || "AWG did not run".into(),
    )?;
    let interface = string(&awg, "interface")?;
    let addresses: Value = serde_json::from_slice(&command(&[
        "ip", "-j", "-4", "addr", "show", "dev", interface,
    ])?)?;
    ensure(
        addresses[0]["addr_info"][0]["local"] == "10.250.6.41",
        || "AWG address did not match the fixture".into(),
    )?;
    transition(controller, zapret_id, "start", true)?;
    let before = status(controller, zapret_id)?;
    let queue = zapret["queue_num"]
        .as_u64()
        .ok_or_else(|| io::Error::other("No Zapret fixture queue"))?;
    ensure(before["running"] == true && owns_queue(queue)?, || {
        "Zapret did not open its NFQUEUE".into()
    })?;
    transition(controller, zapret_id, "restart", true)?;
    ensure(
        status(controller, zapret_id)?["pid"] != before["pid"]
            && status(controller, awg_id)?["pid"] == original["pid"],
        || "Restarting Zapret did not preserve the neighboring AWG runner".into(),
    )?;
    if xray {
        extra_transports(controller, ids, awg_id, &original["pid"])?;
    }
    transition(controller, zapret_id, "stop", false)?;
    ensure(status(controller, awg_id)?["running"] == true, || {
        "Stopping Zapret interrupted AWG".into()
    })?;
    transition(controller, awg_id, "stop", false)?;
    ensure(
        command(&["ip", "link", "show", "dev", interface]).is_err() && !owns_queue(queue)?,
        || "Stopped methods retained a device or NFQUEUE".into(),
    )
}

pub(super) fn run(wrapper: &Path, xray: Option<PathBuf>) -> io::Result<()> {
    let root = tempfile::Builder::new()
        .prefix("kedrtm-luci-methods-")
        .tempdir()?;
    let controller = Controller::new(wrapper.canonicalize()?, root.path().to_owned());
    let upstream = SocketAddrV4::new(LOCAL, 27085);
    let default_xray = controller.root.join("xray-rust");
    controller.configure(xray.as_deref().unwrap_or(&default_xray), upstream)?;
    let mut ids = Vec::new();
    let result = exercise(&controller, &mut ids, xray.is_some());
    let mut cleanup = Ok(());
    for id in ids.into_iter().rev() {
        let stopped = status(&controller, &id).and_then(|state| {
            if state["running"] == true {
                transition(&controller, &id, "stop", false)?;
            }
            Ok(())
        });
        cleanup = cleanup.and(stopped);
    }
    result.and(cleanup)?;
    println!(
        "LuCI RPC imported and redacted AWG, started the scoped interface, and restarted Zapret independently."
    );
    if xray.is_some() {
        println!("VLESS XHTTP and Telegram negotiated SOCKS and preserved neighboring runners.");
    }
    Ok(())
}
