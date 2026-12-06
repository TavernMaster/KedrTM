use super::{ensure, fixtures::*, process};
use serde::Deserialize;
use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener},
    os::unix::process::ExitStatusExt,
    path::Path,
    process::Command,
};

#[derive(Deserialize)]
struct Identity {
    pid: u32,
    start_ticks: u64,
}

#[derive(Deserialize)]
struct OwnedProcess {
    id: String,
    identity: Identity,
}

fn start_ticks(pid: u32) -> io::Result<Option<u64>> {
    let data = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(data) => data,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let (_, fields) = data
        .rsplit_once(')')
        .ok_or_else(|| io::Error::other("Malformed proc stat"))?;
    let mut fields = fields.split_whitespace();
    if matches!(fields.next(), Some("Z" | "X" | "x")) {
        return Ok(None);
    }
    let ticks = fields
        .nth(18)
        .ok_or_else(|| io::Error::other("Missing process start ticks"))?;
    Ok(Some(ticks.parse().map_err(io::Error::other)?))
}

fn gone(processes: &[OwnedProcess]) -> io::Result<()> {
    for child in processes {
        let Identity {
            pid,
            start_ticks: recorded,
        } = child.identity;
        poll(
            5,
            || Ok((start_ticks(pid)? != Some(recorded)).then_some(())),
        )
        .map_err(|err| {
            io::Error::other(format!(
                "Owned process {pid} ({}) survived: {err}",
                child.id
            ))
        })?;
    }
    Ok(())
}

fn ready(runner: &mut Service, status: &mut Command) -> io::Result<(Value, Vec<OwnedProcess>)> {
    let snapshot = poll(8, || {
        runner.running()?;
        let snapshot = json_command(status)?;
        Ok((snapshot["running"] == true).then_some(snapshot))
    })?;
    let owned = serde_json::from_value(snapshot["processes"].clone())?;
    Ok((snapshot, owned))
}

pub(super) fn verify(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    adapter: &Path,
    sing: &Path,
) -> io::Result<()> {
    let root = fixture.root();
    let echo = fixture.echo()?;
    let native = fixture.port()?;
    let legacy = fixture.port()?;
    let (policy, vault) = fixture.policy(&[
        Profile::new("native", "socks", json!({}), native),
        Profile::new(
            "legacy",
            "shadowsocks",
            json!({"method":"aes-192-gcm","password":"fixture"}),
            legacy,
        ),
    ])?;
    let config = root.join("target.json");
    write_json(
        &config,
        &json!({"log":{"level":"warn"},"inbounds":[
        {"type":"socks","tag":"native","listen":HOST,"listen_port":native},
        {"type":"shadowsocks","tag":"legacy","listen":HOST,"listen_port":legacy,
         "method":"aes-192-gcm","password":"fixture"}],
        "outbounds":[{"type":"direct"}]}),
    )?;
    let mut server = fixture.start("target", Command::new(sing).args(["run", "-c"]).arg(config))?;
    server.ready([native, legacy])?;

    let bundle = root.join("bundle");
    let manifest = json_command(
        Command::new(wrapper)
            .arg("xray-bundle")
            .args([&policy, &vault, xray, adapter, &bundle]),
    )?;
    let ports = listeners(&manifest, "listeners")?;
    ensure(
        ports.keys().map(String::as_str).collect::<BTreeSet<_>>()
            == BTreeSet::from(["legacy", "native"]),
        || format!("Unexpected supervisor listeners {ports:?}"),
    )?;
    let exchange = || {
        for &port in ports.values() {
            tcp(port, echo, DATA)?;
            udp(port, echo)?;
        }
        Ok::<_, io::Error>(())
    };
    let mut run = Command::new(wrapper);
    run.arg("supervise-proxies").args([&bundle, xray, adapter]);
    let mut status = Command::new(wrapper);
    status.arg("proxy-status").arg(&bundle);
    let mut stop = Command::new(wrapper);
    stop.arg("proxy-stop").arg(&bundle);
    ensure(json_command(&mut status)?["phase"] == "stopped", || {
        "New supervisor bundle is not stopped".into()
    })?;

    let mut first = fixture.start("first", &mut run)?;
    let (original, owned) = ready(&mut first, &mut status)?;
    ensure(
        original["pid"] == first.0.id()
            && owned
                .iter()
                .map(|child| child.id.as_str())
                .collect::<BTreeSet<_>>()
                == BTreeSet::from(["legacy", "xray-rust"]),
        || format!("Unexpected supervisor state: {original}"),
    )?;
    rejected(&mut run, 5)?;
    ensure(json_command(&mut status)? == original, || {
        "Duplicate start changed supervisor state".into()
    })?;
    exchange()?;

    first.0.kill()?;
    ensure(first.wait(3)?.signal() == Some(libc::SIGKILL), || {
        "Missing SIGKILL exit status".into()
    })?;
    gone(&owned)?;
    ensure(json_command(&mut status)?["phase"] == "interrupted", || {
        "Missing interrupted phase after SIGKILL".into()
    })?;
    let mut second = fixture.start("second", &mut run)?;
    let (recovered, owned) = ready(&mut second, &mut status)?;
    ensure(recovered["pid"] != original["pid"], || {
        "Recovery reused the original supervisor PID".into()
    })?;
    exchange()?;
    process::run(&mut stop, 15)?;
    second.wait(3)?;
    gone(&owned)?;
    ensure(json_command(&mut status)?["phase"] == "stopped", || {
        "Normal stop did not clear the runtime".into()
    })?;

    {
        let port = ports["native"];
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_reuse_address(true)?;
        socket.bind(&SocketAddr::from((HOST, port)).into())?;
        socket.listen(8)?;
        let foreign: TcpListener = socket.into();
        let mut collision = fixture.start("occupied", &mut run)?;
        ensure(
            !collision.wait(15)?.success() && json_command(&mut status)?["phase"] == "error",
            || "Supervisor did not report a port collision".into(),
        )?;
        let mut client = connect(port)?;
        client.write_all(b"neighbor")?;
        foreign.set_nonblocking(true)?;
        let mut connection = poll(2, || match foreign.accept() {
            Ok((stream, _)) => Ok(Some(stream)),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(err),
        })?;
        connection.set_nonblocking(false)?;
        connection.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
        let mut heard = [0; 8];
        connection.read_exact(&mut heard)?;
        ensure(heard == *b"neighbor", || {
            "Port collision disrupted the unrelated listener".into()
        })?;
    }
    process::run(&mut stop, 5)?;

    let mut third = fixture.start("third", &mut run)?;
    let (_, owned) = ready(&mut third, &mut status)?;
    let ownership = bundle.join("supervisor.json");
    let genuine = fs::read(&ownership)?;
    let mut neighbor = fixture.start("neighbor", Command::new("sleep").arg("30"))?;
    let mut forged: Value = serde_json::from_slice(&genuine)?;
    let pid = neighbor.0.id();
    forged["runner"] = json!({"pid":pid,"start_ticks":start_ticks(pid)?.ok_or_else(|| io::Error::other("Neighbor exited"))?});
    write_json(&ownership, &forged)?;
    let still_running = rejected(&mut stop, 3).and_then(|_| neighbor.running());
    fs::write(&ownership, genuine)?;
    still_running?;
    process::run(&mut stop, 15)?;
    third.wait(3)?;
    gone(&owned)?;
    println!("TCP, UDP, exclusive startup, SIGKILL recovery, port collision and ownership passed");
    Ok(())
}
