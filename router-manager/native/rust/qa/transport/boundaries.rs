use super::{
    catalog_wire::{encode, sha},
    client::{self, DEST, GENERATION, Lab, SLOW, STICKY},
    client_fixture::{Flow, Mode, Pause, client_tls, refused, send},
    dns, ensure,
    fixtures::{Fixture, HOST, read_json, write_json},
    probe,
    runtime::{Runtime, config, replace},
};
use serde_json::{Value, json};
use std::{
    fs, io,
    net::{SocketAddr, SocketAddrV4},
    path::Path,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
};

const CATALOG_GENERATION: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HEALTH: &str = "/kedrtm/health";
const ROUTES: (&str, u16) = ("192.0.2.90", 12000);

struct PausedDns {
    address: SocketAddrV4,
    target: Arc<OnceLock<SocketAddrV4>>,
    pause: Pause,
    tasks: [JoinHandle<()>; 2],
}

impl PausedDns {
    async fn start() -> io::Result<Self> {
        let listener = TcpListener::bind((HOST, 0)).await?;
        let SocketAddr::V4(address) = listener.local_addr()? else {
            return Err(io::Error::other("LAN fixture expected IPv4"));
        };
        let udp = UdpSocket::bind(address).await?;
        let pause = Pause::new();
        let target = Arc::new(OnceLock::new());
        let tcp_pause = pause.clone();
        let tcp_target = Arc::clone(&target);
        let tcp = tokio::spawn(async move {
            while let Ok((mut peer, _)) = listener.accept().await {
                let pause = tcp_pause.clone();
                let target = Arc::clone(&tcp_target);
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(7), async {
                        let len = peer.read_u16().await?;
                        let mut packet = vec![0; usize::from(len)];
                        peer.read_exact(&mut packet).await?;
                        let reply = forward(&pause, &target, packet, true).await?;
                        peer.write_u16(reply.len() as u16).await?;
                        peer.write_all(&reply).await
                    })
                    .await;
                });
            }
        });
        let udp_pause = pause.clone();
        let udp_target = Arc::clone(&target);
        let udp = tokio::spawn(async move {
            let mut packet = [0; 4096];
            while let Ok((size, peer)) = udp.recv_from(&mut packet).await {
                if let Ok(reply) =
                    forward(&udp_pause, &udp_target, packet[..size].to_vec(), false).await
                {
                    let _ = udp.send_to(&reply, peer).await;
                }
            }
        });
        Ok(Self {
            address,
            target,
            pause,
            tasks: [tcp, udp],
        })
    }
}

impl Drop for PausedDns {
    fn drop(&mut self) {
        self.pause.release();
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn forward(
    pause: &Pause,
    target: &OnceLock<SocketAddrV4>,
    packet: Vec<u8>,
    tcp: bool,
) -> io::Result<Vec<u8>> {
    pause.hold(6).await?;
    let address = *target
        .get()
        .ok_or_else(|| io::Error::other("Missing LAN DNS target"))?;
    tokio::task::spawn_blocking(move || dns::exchange(address, &packet, tcp)).await?
}

fn rules(suffix: &str) -> Vec<u8> {
    encode(&json!({"version":3,"rules":[{"domain_suffix":suffix}]}))
}

async fn concurrent(fixture: &Fixture, wrapper: &Path) -> io::Result<()> {
    let root = fixture.root().join("concurrent");
    fs::create_dir(&root)?;
    let upstream = probe::resolver().await?;
    let lan = PausedDns::start().await?;
    let first = root.join("local.json");
    let second = root.join("later.json");
    let initial = rules("real.test");
    let retained = rules("keep.test");
    fs::write(&first, &initial)?;
    fs::write(&second, &retained)?;
    let mut baseline: Value = serde_json::from_str(include_str!("../baseline-r103.json"))?;
    let policy = &mut baseline["policy"];
    policy["network"]["wan"] = json!("lo");
    policy["network"]["dns"]["upstream"] =
        json!({"type":"udp","server":upstream.address.ip(),"server_port":upstream.address.port()});
    policy["methods"] = json!([]);
    policy["catalogs"] = json!([
        {"id":"local","path":first,"format":"source","fakeip":false},
        {"id":"later","path":second,"format":"source","fakeip":false},
    ]);
    policy["assignments"] = json!([{"catalog":"local","method":"direct"}]);
    let path = config(
        &root,
        CATALOG_GENERATION,
        policy,
        &json!({}),
        &json!({"local":first,"later":second}),
        &json!({"local":sha(&initial),"later":sha(&retained)}),
    )?;
    let mut inputs = read_json(&path)?;
    inputs.as_object_mut().unwrap().remove("control_token");
    inputs["dns"] = json!("127.0.0.1:0");
    inputs["dns_check_name"] = json!("probe.real.test");
    inputs["lan_dns"] = json!(lan.address.to_string());
    write_json(&path, &inputs)?;
    let runtime = Arc::new(Runtime::start(fixture, wrapper, &path, "concurrent", None)?);
    let dns = runtime
        .dns
        .ok_or_else(|| io::Error::other("Runtime did not start DNS"))?;
    lan.target.set(dns).unwrap();
    let next_first = rules("first.test");
    let next_second = rules("second.test");
    replace(&first, &next_first)?;
    let a = {
        let runtime = Arc::clone(&runtime);
        let bytes = next_first.clone();
        tokio::spawn(async move { runtime.reload(CATALOG_GENERATION, "local", &bytes).await })
    };
    lan.pause.wait(3).await?;
    replace(&second, &next_second)?;
    let b = {
        let runtime = Arc::clone(&runtime);
        let bytes = next_second.clone();
        tokio::spawn(async move { runtime.reload(CATALOG_GENERATION, "later", &bytes).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let state = runtime.call(HEALTH, None, false).await;
    let paused = !a.is_finished() && !b.is_finished();
    lan.pause.release();
    let (status, body) = state?;
    ensure(
        paused
            && status == 200
            && body["catalogs"] == json!({"local":sha(&next_first),"later":sha(&retained)}),
        || format!("Two publications did not serialize around LAN DNS: {status} {body}"),
    )?;
    for task in [a, b] {
        let (code, reply) = task.await??;
        ensure(code == 200 && reply["dns_checks"] == 4, || {
            format!("Publication missed a DNS check: {code} {reply}")
        })?;
    }
    let (status, body) = runtime.call(HEALTH, None, false).await?;
    ensure(
        status == 200
            && body["catalogs"] == json!({"local":sha(&next_first),"later":sha(&next_second)}),
        || format!("Concurrent publication lost a committed catalog: {body}"),
    )?;
    println!(
        "Concurrent publication committed both hashes in order and checked each of four DNS paths."
    );
    Ok(())
}

fn rss(pid: u32) -> io::Result<u64> {
    let snapshot = fs::read_to_string(format!("/proc/{pid}/status"))?;
    snapshot
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|line| line.split_whitespace().next())
        .ok_or_else(|| io::Error::other("Runtime has no resident memory record"))?
        .parse()
        .map_err(io::Error::other)
}

fn limits(runtime: &Runtime) -> io::Result<()> {
    let before = rss(runtime.pid())?;
    let _idle: Vec<_> = (0..15)
        .map(|_| Flow::start(runtime.socks))
        .collect::<io::Result<_>>()?;
    let active = Flow::start(runtime.socks)?;
    ensure(
        Flow::start(runtime.socks).is_err_and(|err| err.kind() == io::ErrorKind::ConnectionRefused),
        || "Runtime accepted a 17th UDP association".into(),
    )?;
    for port in ROUTES.1..ROUTES.1 + 256 {
        active.send((ROUTES.0, port), b"X")?;
    }
    active
        .socket
        .set_read_timeout(Some(Duration::from_millis(550)))?;
    let extra = (ROUTES.0, ROUTES.1 + 256);
    let result = active.send(extra, b"X");
    ensure(
        result.is_err_and(|err| {
            matches!(
                err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            )
        }),
        || "Runtime accepted a 257th routed UDP session".into(),
    )?;
    let after = rss(runtime.pid())?;
    ensure(after.saturating_sub(before) <= 48 * 1024, || {
        format!("UDP associations grew RSS from {before} to {after} KiB")
    })?;
    drop(active);
    Flow::start(runtime.socks)?.send(extra, b"X")?;
    println!(
        "The runtime bounded 16 associations and 256 routed UDP sessions, then reused capacity."
    );
    Ok(())
}

async fn retired(fixture: &Fixture, lab: &mut Lab) -> io::Result<()> {
    let mut old = client_tls(lab.runtime.socks, &lab.tls, STICKY)?;
    send(&mut old, b"before", b'A')?;
    lab.first.mode(DEST, Mode::Refuse);
    let pause = Pause::new();
    lab.reserve.mode(DEST, Mode::Hold(pause.clone()));
    lab.failures(DEST, 3)?;
    pause.wait(3).await?;
    let updated = async {
        let selected = fixture.root().join("client.json");
        let mut catalog = read_json(&selected)?;
        catalog["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({"domain":"added.example.test"}));
        let bytes = encode(&catalog);
        replace(&selected, &bytes)?;
        let (status, receipt) = lab.runtime.reload(GENERATION, "client", &bytes).await?;
        ensure(
            status == 200 && lab.group("tcp-client").await?["measurements"] == json!([]),
            || format!("Replacing a catalog kept retired measurements: {receipt}"),
        )
    }
    .await;
    pause.release();
    updated?;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let group = lab.group("tcp-client").await?;
    ensure(
        lab.reserve.traffic(DEST) == (1, Vec::new())
            && group["selected"] == "first"
            && group["measurements"] == json!([]),
        || format!("Retired probe result affected the new catalog: {group}"),
    )?;
    send(&mut old, b"after", b'A')?;
    lab.first.mode(DEST, Mode::Pass);
    lab.client(DEST, b"new snapshot", b'A')?;
    println!(
        "Catalog replacement discarded a late reserve result while the open TCP stream stayed on its path."
    );
    drop(old);
    limits(&lab.runtime)?;

    let pause = Pause::new();
    lab.first.mode(SLOW, Mode::Hold(pause.clone()));
    let edge = lab.runtime.socks;
    let active = Flow::start(edge)?;
    active.send(ROUTES, b"active")?;
    let tls = Arc::clone(&lab.tls);
    let pending = tokio::task::spawn_blocking(move || refused(edge, &tls, SLOW));
    pause.wait(3).await?;
    let start = Instant::now();
    let outcome = lab.runtime.stop(2);
    pause.release();
    outcome?;
    ensure(start.elapsed() < Duration::from_secs(2), || {
        "SIGTERM took two seconds or longer".into()
    })?;
    tokio::time::timeout(Duration::from_secs(2), pending).await???;
    println!("SIGTERM stopped the runtime with a pending TCP response and an active UDP flow.");
    Ok(())
}

pub(super) async fn verify(fixture: &Fixture, wrapper: &Path, xray: &Path) -> io::Result<()> {
    concurrent(fixture, wrapper).await?;
    let mut lab = client::start(fixture, wrapper, xray, true).await?;
    retired(fixture, &mut lab).await
}
