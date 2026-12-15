use super::{
    catalog_wire::encode,
    client_fixture::{Flow, Pause, client_config, client_tls},
    ensure,
    fixtures::{Fixture, HOST, read_json, write_json},
    http,
    probe::{self, Catalog},
    runtime::{PathKind, Runtime, Transport, destination, echo_stream, exchange, replace, socks},
    tls,
};
use rustls::ServerConfig;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    time::{Instant, sleep, timeout},
};
use tokio_rustls::LazyConfigAcceptor;

const GENERATION: &str = "99999999999999999999999999999999";
const METHODS: [&str; 3] = ["first", "second", "third"];

type Delays = Arc<RwLock<BTreeMap<&'static str, BTreeMap<String, u64>>>>;

fn path(
    port: u16,
    name: &'static str,
    marker: u8,
    config: Arc<ServerConfig>,
    delays: &Delays,
    completed: Option<mpsc::UnboundedSender<Instant>>,
) -> io::Result<http::Server> {
    let delays = Arc::clone(delays);
    http::spawn((HOST, port).into(), move |peer| {
        let config = Arc::clone(&config);
        let delays = Arc::clone(&delays);
        let completed = completed.clone();
        async move {
            let mut first = [0];
            let size =
                tokio::time::timeout(Duration::from_secs(5), peer.peek(&mut first)).await??;
            if size == 0 {
                return Ok(());
            }
            if first != [0x16] {
                return echo_stream(peer, marker).await;
            }
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                let start =
                    LazyConfigAcceptor::new(rustls::server::Acceptor::default(), peer).await?;
                let delay = start.client_hello().server_name().and_then(|host| {
                    delays
                        .read()
                        .unwrap()
                        .get(name)
                        .and_then(|paths| paths.get(host))
                        .copied()
                });
                let Some(delay) = delay else { return Ok(()) };
                tokio::time::sleep(Duration::from_millis(delay)).await;
                let mut peer = start.into_stream(config).await?;
                let request = http::request(&mut peer).await?;
                ensure(request.method == "HEAD" && request.target == "/", || {
                    "Unexpected selector HEAD request".into()
                })?;
                let mut response = http::Response::ok(Vec::new());
                response.status = "204 No Content";
                response.send(&mut peer).await?;
                if let Some(done) = completed {
                    let _ = done.send(Instant::now());
                }
                Ok::<_, io::Error>(())
            })
            .await;
            Ok(())
        }
    })
}

fn domains(names: &[String]) -> Value {
    Value::Array(names.iter().map(|name| json!({"domain":name})).collect())
}

struct HeldReplies {
    socket: Arc<UdpSocket>,
    packets: tokio::sync::mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    dns_requests: Arc<AtomicUsize>,
}

async fn udp_path(address: SocketAddr, marker: u8) -> io::Result<HeldReplies> {
    udp_path_with_resolver(address, marker, None).await
}

async fn udp_path_with_resolver(
    address: SocketAddr,
    marker: u8,
    resolver: Option<Arc<AtomicBool>>,
) -> io::Result<HeldReplies> {
    let socket = Arc::new(UdpSocket::bind(address).await?);
    let (hold, packets) = tokio::sync::mpsc::channel(16);
    let dns_requests = Arc::new(AtomicUsize::new(0));
    let held = HeldReplies {
        socket: socket.clone(),
        packets,
        dns_requests: dns_requests.clone(),
    };
    tokio::spawn(async move {
        let mut packet = [0; 1024];
        packet[0] = marker;
        while let Ok((size, peer)) = socket.recv_from(&mut packet[1..]).await {
            let reply = &packet[..size + 1];
            if reply[1..].starts_with(b"hold/") {
                let _ = hold.send((reply.to_vec(), peer)).await;
            } else if reply[1..].starts_with(b"drop/") {
                continue;
            } else if let Some(alive) = &resolver
                && let Ok(dns) = super::dns::resolve(&reply[1..], HOST, false)
            {
                dns_requests.fetch_add(1, Relaxed);
                if alive.load(Relaxed) {
                    let _ = socket.send_to(&dns, peer).await;
                }
            } else {
                let _ = socket.send_to(reply, peer).await;
            }
        }
    });
    Ok(held)
}

async fn selected(runtime: &Runtime, catalog: &str, expected: Value) -> io::Result<Value> {
    let state = probe::wait(runtime, GENERATION, 25, |groups| {
        groups.get(catalog).is_some_and(|group| {
            group.get("selected") == Some(&expected)
                && group["measurements"]
                    .as_array()
                    .is_some_and(|rows| !rows.is_empty())
        })
    })
    .await?;
    Ok(state[catalog].clone())
}

fn methods(sample: &Value) -> io::Result<BTreeMap<&str, &Value>> {
    let rows = sample["measurements"]
        .as_array()
        .ok_or_else(|| io::Error::other(format!("Missing samples: {sample}")))?;
    rows.iter()
        .map(|row| {
            let name = row["method"]
                .as_str()
                .ok_or_else(|| io::Error::other(format!("Missing sample method: {row}")))?;
            Ok((name, row))
        })
        .collect()
}

pub(super) async fn udp_recovery(fixture: &Fixture, wrapper: &Path, xray: &Path) -> io::Result<()> {
    const HOSTNAME: &str = "udp.recovery.test";
    let root = fixture.root();
    let members = ["first", "second"];
    let cert = Arc::new(tls::server(root, &[HOSTNAME])?);
    let ready = BTreeMap::from([(HOSTNAME.to_owned(), 5)]);
    let delays = Arc::new(RwLock::new(BTreeMap::from([
        ("first", ready.clone()),
        ("second", ready.clone()),
    ])));
    let mut servers = Vec::new();
    let mut paths = Vec::new();
    let (complete, mut reports) = mpsc::unbounded_channel();
    for (name, marker) in members.into_iter().zip([b'A', b'B']) {
        let server = path(
            0,
            name,
            marker,
            cert.clone(),
            &delays,
            (name == "second").then(|| complete.clone()),
        )?;
        udp_path(server.address, marker).await?;
        paths.push((name.to_owned(), PathKind::Redirect(server.address)));
        servers.push(server);
    }
    let port = fixture.port()?;
    let _direct = udp_path(SocketAddr::from((HOST, port)), b'D').await?;
    let (_transport, listeners) = Transport::start_paths(fixture, wrapper, xray, &paths)?;
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("recovery", json!([{"domain":HOSTNAME}]), "first")
                .network("udp")
                .failover(&members, true),
        ],
        &[],
        &[],
    )?;
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &config,
        "udp-recovery",
        Some(&root.join("ca.pem")),
    )?;
    selected(&runtime, "recovery", json!("first")).await?;
    let client = Flow::start(runtime.socks)?;
    let dest = (HOSTNAME, port);
    client.send_via(dest, b"before", b'A')?;

    delays
        .write()
        .unwrap()
        .values_mut()
        .for_each(BTreeMap::clear);
    selected(&runtime, "recovery", Value::Null).await?;
    let new_client = Flow::start(runtime.socks)?;
    for sequence in 0..32_u8 {
        client.send_only(dest, &[sequence])?;
    }
    new_client.send_only(dest, b"first packet")?;
    for flow in [&client, &new_client] {
        flow.socket
            .set_read_timeout(Some(Duration::from_millis(250)))?;
        ensure(
            flow.socket.recv(&mut [0; 128]).is_err_and(|error| {
                matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                )
            }),
            || "A UDP datagram escaped KillSwitch before a proxy recovered".into(),
        )?;
        flow.socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    }

    while reports.try_recv().is_ok() {}
    let started = Instant::now();
    {
        let mut delays = delays.write().unwrap();
        delays.insert("first", BTreeMap::from([(HOSTNAME.to_owned(), 2500)]));
        delays.insert("second", ready);
    }
    let confirmed = timeout(Duration::from_secs(8), reports.recv())
        .await?
        .ok_or_else(|| io::Error::other("Recovered proxy did not confirm reachability"))?;
    let recovered = timeout(
        Duration::from_secs(1),
        selected(&runtime, "recovery", json!("second")),
    )
    .await
    .map_err(|_| io::Error::other("KillSwitch stayed blocked after a full successful probe"))??;
    let rows = methods(&recovered)?;
    ensure(
        rows["second"]["attempts"] == 1
            && rows["second"]["failed"] == 0
            && rows["second"]["stale"] != true
            && rows["first"]["stale"] == true,
        || format!("Expected recovery while the first proxy was still being checked: {recovered}"),
    )?;
    for sequence in 0..32_u8 {
        client.expect_reply(dest, &[sequence], b'B')?;
    }
    new_client.expect_reply(dest, b"first packet", b'B')?;
    println!(
        "KillSwitch delivered 33 queued UDP replies in {:?} after the recovered proxy's first complete successful check ({:?} from restoring reachability).",
        confirmed.elapsed(),
        started.elapsed(),
    );
    Ok(())
}

pub(super) async fn active_tls_stall(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
) -> io::Result<()> {
    let root = fixture.root();
    let video = "video.stall.test";
    let names = ["a.stall.test", "b.stall.test", "c.stall.test", video].map(str::to_owned);
    let cert = Arc::new(tls::server(root, &["*.stall.test"])?);
    let delays = Arc::new(RwLock::new(BTreeMap::new()));
    for method in ["first", "second"] {
        delays
            .write()
            .unwrap()
            .insert(method, names.iter().map(|name| (name.clone(), 5)).collect());
    }
    let first = path(0, "first", b'A', cert.clone(), &delays, None)?;
    let second = path(0, "second", b'B', cert, &delays, None)?;
    let (_transport, listeners) = Transport::start_paths(
        fixture,
        wrapper,
        xray,
        &[
            ("first".into(), PathKind::Redirect(first.address)),
            ("second".into(), PathKind::Redirect(second.address)),
        ],
    )?;
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("stable", domains(&names), "first")
                .network("tcp")
                .failover(&["first", "second"], false)
                .balance("stability"),
        ],
        &[],
        &[],
    )?;
    let ca = root.join("ca.pem");
    let runtime = Runtime::start(fixture, wrapper, &config, "active-tls-stall", Some(&ca))?;
    probe::wait(&runtime, GENERATION, 5, |groups| {
        groups["stable"]["selected"] == "first"
            && groups["stable"]["measurements"]
                .as_array()
                .is_some_and(|rows| {
                    rows.len() == 2
                        && rows
                            .iter()
                            .all(|row| row["attempts"] == 3 && row["failed"] == 0)
                })
    })
    .await?;
    let mut working = socks(runtime.socks, &names[0], 443)?;
    exchange(&mut working, b'A', b"before the stall")?;

    delays
        .write()
        .unwrap()
        .get_mut("first")
        .unwrap()
        .insert(video.into(), 5000);
    let edge = runtime.socks;
    let tls = client_config(&ca)?;
    let started = Instant::now();
    let replied = tokio::task::spawn_blocking(move || {
        let mut stalled = client_tls(edge, &tls, (video, 443))?;
        std::io::Write::write_all(
            &mut stalled,
            b"HEAD / HTTP/1.1\r\nHost: video.stall.test\r\nConnection: close\r\n\r\n",
        )?;
        let mut status = [0; 12];
        std::io::Read::read_exact(&mut stalled, &mut status)?;
        ensure(&status == b"HTTP/1.1 204", || {
            format!("Unexpected TLS reply: {status:?}")
        })
    });
    timeout(Duration::from_secs(3), replied)
        .await
        .map_err(|_| {
            io::Error::other("The original TLS connection did not receive a reserve reply")
        })???;
    let address = format!("{video}:443");
    let switched = timeout(
        Duration::from_millis(4500),
        probe::wait(&runtime, GENERATION, 6, |groups| {
            let group = &groups["stable"];
            group["selected"] == "second"
                && group["traffic"].as_array().is_some_and(|rows| {
                    rows.iter().any(|row| {
                        row["method"] == "first" && row["attempts"] == 2 && row["failed"] == 1
                    })
                })
                && group["measurements"].as_array().is_some_and(|rows| {
                    rows.iter().any(|row| {
                        row["method"] == "first" && row["failures"][0]["address"] == address
                    })
                })
        }),
    )
    .await
    .map_err(|_| {
        io::Error::other("Missing client TLS timeout or failover on the affected host")
    })??;
    ensure(
        methods(&switched["stable"])?["second"]["failed"] == 0,
        || format!("Reserve did not pass the host checks: {switched:?}"),
    )?;
    exchange(
        &mut socks(runtime.socks, video, 443)?,
        b'B',
        b"after the stall",
    )?;
    exchange(&mut working, b'A', b"existing connection")?;
    println!(
        "The original TLS connection received a reply through the reserve. New connections then switched in {:?}.",
        started.elapsed()
    );
    Ok(())
}

async fn distribution(runtime: &Runtime, delays: &Delays, name: &str, port: u16) -> io::Result<()> {
    let group = selected(runtime, "pool", json!("first")).await?;
    ensure(group["balanced"] == true, || {
        format!("Inactive pool: {group}")
    })?;
    let mut a = socks(runtime.socks, name, 443)?;
    let mut b = socks(runtime.socks, name, 443)?;
    exchange(&mut a, b'A', b"first")?;
    exchange(&mut b, b'B', b"second")?;
    let udp = Flow::start(runtime.socks)?;
    let dest = (name, port);
    udp.send_via(dest, b"bound to first", b'A')?;

    delays
        .write()
        .unwrap()
        .get_mut("second")
        .unwrap()
        .remove(name);
    probe::wait(runtime, GENERATION, 15, |groups| {
        groups["pool"]["measurements"][1]["unavailable"] == true
    })
    .await?;
    let mut extra = socks(runtime.socks, name, 443)?;
    exchange(&mut extra, b'A', b"skip failed proxy")?;
    exchange(&mut b, b'B', b"keep established stream")?;

    delays
        .write()
        .unwrap()
        .get_mut("second")
        .unwrap()
        .insert(name.to_owned(), 5);
    probe::wait(runtime, GENERATION, 15, |groups| {
        let row = &groups["pool"]["measurements"][1];
        row["failed"] == 0 && row["unavailable"] != true
    })
    .await?;
    // Two TCP streams and one UDP session on A, only one TCP stream on B.
    // The second new stream would go to A under plain round robin.
    let mut first = socks(runtime.socks, name, 443)?;
    let mut second = socks(runtime.socks, name, 443)?;
    exchange(&mut first, b'B', b"recovered")?;
    exchange(&mut second, b'B', b"least loaded")?;
    udp.send_via(dest, b"same association", b'A')?;
    exchange(&mut a, b'A', b"same stream")?;
    println!(
        "Distribution balanced live TCP and UDP sessions, excluded a failing proxy and reused it after recovery."
    );
    Ok(())
}

pub(super) async fn balance(fixture: &Fixture, wrapper: &Path, xray: &Path) -> io::Result<()> {
    let root = fixture.root();
    let names = ["lag", "round", "s1", "s2", "s3", "p1", "p2", "pool"]
        .map(|host| format!("{host}.balance.test"));
    let cert = Arc::new(tls::server(root, &["*.balance.test"])?);
    let delays = Arc::new(RwLock::new(BTreeMap::new()));
    let mut servers = Vec::new();
    let mut paths = Vec::new();
    let members = ["first", "second"];
    let mut held = None;
    for (name, marker, latency) in [("first", b'A', 130), ("second", b'B', 5)] {
        delays
            .write()
            .unwrap()
            .insert(name, names.iter().map(|n| (n.clone(), latency)).collect());
        let server = path(0, name, marker, cert.clone(), &delays, None)?;
        let replies = udp_path(server.address, marker).await?;
        if marker == b'A' {
            held = Some(replies);
        }
        paths.push((name.to_owned(), PathKind::Redirect(server.address)));
        servers.push(server);
    }
    let (_transport, listeners) = Transport::start_paths(fixture, wrapper, xray, &paths)?;
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("lag", domains(&names[..1]), "first")
                .failover(&members, true)
                .balance("latency"),
            Catalog::new("turn", domains(&names[1..2]), "first")
                .failover(&members, true)
                .balance("round_robin"),
            Catalog::new("stable", domains(&names[2..5]), "first")
                .failover(&members, true)
                .balance("stability"),
            Catalog::new("ordered", domains(&names[5..7]), "first").failover(&members, true),
            Catalog::new("pool", domains(&names[7..]), "first")
                .failover(&members, true)
                .balance("distribution"),
        ],
        &[],
        &[],
    )?;
    let runtime =
        probe::start_unassigned(fixture, wrapper, &config, "balance", &root.join("ca.pem")).await?;
    distribution(&runtime, &delays, &names[7], fixture.port()?).await?;
    selected(&runtime, "lag", json!("second")).await?;
    exchange(
        &mut socks(runtime.socks, &names[0], 443)?,
        b'B',
        b"lowest latency",
    )?;
    selected(&runtime, "turn", json!("first")).await?;
    for marker in [b'A', b'B', b'A', b'B'] {
        exchange(
            &mut socks(runtime.socks, &names[1], 443)?,
            marker,
            b"rotate",
        )?;
    }
    selected(&runtime, "stable", json!("first")).await?;
    let mut open = socks(runtime.socks, &names[2], 443)?;
    exchange(&mut open, b'A', b"before")?;
    let udp = Flow::start(runtime.socks)?;
    let dest = (names[2].as_str(), fixture.port()?);
    udp.send_via(dest, b"before", b'A')?;
    let mut held = held.unwrap();
    let mut in_flight = Vec::new();
    for sequence in 0..16 {
        let request = format!("hold/{sequence}");
        udp.send_only(dest, request.as_bytes())?;
        let packet = tokio::time::timeout(Duration::from_secs(3), held.packets.recv())
            .await?
            .ok_or_else(|| io::Error::other("Old UDP path closed before failover"))?;
        in_flight.push((request, packet));
    }
    let started = std::time::Instant::now();
    delays
        .write()
        .unwrap()
        .get_mut("first")
        .unwrap()
        .remove(&names[4]);
    let moved = selected(&runtime, "stable", json!("second")).await?;
    let elapsed = started.elapsed();
    let rows = methods(&moved)?;
    ensure(
        rows["first"]["failed"] == 1
            && (rows["first"]["attempts"] == 3 || rows["first"]["stale"] == true)
            && rows["second"]["failed"] == 0,
        || format!("Partial loss was not observed on the first path: {moved}"),
    )?;
    exchange(&mut socks(runtime.socks, &names[2], 443)?, b'B', b"after")?;
    exchange(&mut open, b'A', b"retained")?;
    udp.send_via(dest, b"after", b'B')?;
    tokio::time::sleep(Duration::from_millis(650)).await;
    for (request, (packet, peer)) in in_flight {
        held.socket.send_to(&packet, peer).await?;
        udp.expect_reply(dest, request.as_bytes(), b'A')?;
    }
    udp.send_via(dest, b"still on reserve", b'B')?;
    probe::wait(&runtime, GENERATION, 10, |groups| {
        let first = &groups["stable"]["measurements"][0];
        first["attempts"] == 3 && first["failed"] == 1 && first["stale"] != true
    })
    .await?;
    println!(
        "All 16 old-path UDP replies held until 650 ms after traffic reached the reserve were delivered."
    );
    println!(
        "Latency, four rotating connections and stability passed. One failed TLS probe out of three moved new TCP and the live UDP flow in {elapsed:?}; established TCP remained usable."
    );
    selected(&runtime, "ordered", json!("first")).await?;
    let started = std::time::Instant::now();
    delays
        .write()
        .unwrap()
        .get_mut("first")
        .unwrap()
        .remove(&names[6]);
    let moved = selected(&runtime, "ordered", json!("second")).await?;
    let elapsed = started.elapsed();
    ensure(methods(&moved)?["first"]["failed"] == 1, || {
        format!("Missing loss in automatic mode: {moved}")
    })?;
    exchange(
        &mut socks(runtime.socks, &names[5], 443)?,
        b'B',
        b"priority failover",
    )?;
    println!(
        "An existing automatic TCP/UDP rule switched after one failed check out of two in {elapsed:?}."
    );
    {
        let mut delays = delays.write().unwrap();
        let second = delays.get_mut("second").unwrap();
        for name in &names[2..5] {
            second.remove(name);
        }
    }
    let started = std::time::Instant::now();
    let status = probe::wait(&runtime, GENERATION, 15, |groups| {
        let paths = &groups["stable"]["measurements"];
        paths[0]["failed"] == 1 && paths[1]["failed"] == 3
    });
    tokio::pin!(status);
    let mut tick = tokio::time::interval(Duration::from_millis(40));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut sequence = 0u32;
    let status = loop {
        tokio::select! {
            report = &mut status => break report?,
            _ = tick.tick() => {
                let packet = sequence.to_be_bytes();
                udp.send_only(dest, &packet)?;
                let path = udp.reply_marker(dest, &packet)?;
                ensure(matches!(path, b'A' | b'B'), || format!("Unexpected UDP path {path}"))?;
                sequence += 1;
            }
        }
    };
    let stable = &status["stable"];
    ensure(stable["selected"] == "first", || {
        format!("Still routing to the dead path after the reserve confirmed two targets: {stable}")
    })?;
    udp.send_via(dest, b"partly available reserve", b'A')?;
    exchange(&mut socks(runtime.socks, &names[2], 443)?, b'A', b"reserve")?;
    exchange(&mut open, b'A', b"retained stream")?;
    println!(
        "A reserve reaching two of three targets took over TCP and live UDP in the first round after total incumbent loss ({:?}). All {sequence} periodic UDP requests during detection were answered.",
        started.elapsed()
    );
    {
        let mut delays = delays.write().unwrap();
        let second = delays.get_mut("second").unwrap();
        for name in &names[2..5] {
            second.insert(name.clone(), 5);
        }
    }
    selected(&runtime, "stable", json!("second")).await?;
    if std::env::var_os("KEDRTM_QA_DROP_SYN").is_some() {
        delays
            .write()
            .unwrap()
            .get_mut("first")
            .unwrap()
            .insert(names[4].clone(), 130);
        probe::wait(&runtime, GENERATION, 15, |groups| {
            let first = &groups["stable"]["measurements"][0];
            first["failed"] == 0 && first["unavailable"] != true
        })
        .await?;
        let table = format!("kedrtm_balance_{}", std::process::id());
        let script = root.join("loss.nft");
        let nft = |args: &[&str]| -> io::Result<String> {
            let output = std::process::Command::new("nft").args(args).output()?;
            ensure(output.status.success(), || {
                String::from_utf8_lossy(&output.stderr).into_owned()
            })?;
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        };
        let drop_syn = |port| -> io::Result<()> {
            std::fs::write(
                &script,
                format!(
                    "create table inet {table}\nadd chain inet {table} output {{ type filter hook output priority 0; policy accept; }}\nadd rule inet {table} output oifname \"lo\" ip daddr {HOST} tcp dport {port} tcp flags & syn == syn counter drop\n",
                ),
            )?;
            nft(&["-f", script.to_str().unwrap()]).map(drop)
        };
        drop_syn(servers[1].address.port())?;
        let started = std::time::Instant::now();
        let client = {
            let gateway = runtime.socks;
            let name = names[2].clone();
            tokio::task::spawn_blocking(move || {
                let begin = std::time::Instant::now();
                let mut stream = socks(gateway, &name, 443)?;
                exchange(&mut stream, b'A', b"new TCP during remote SYN loss")?;
                Ok::<_, io::Error>(begin.elapsed())
            })
        };
        let switched = selected(&runtime, "stable", json!("first")).await;
        let elapsed = started.elapsed();
        let counts = nft(&["list", "table", "inet", &table]);
        nft(&["delete", "table", "inet", &table])?;
        switched?;
        let client_elapsed = client.await.map_err(io::Error::other)??;
        let counts = counts?;
        ensure(
            !counts.contains("counter packets 0 ") && counts.contains("counter packets "),
            || counts.clone(),
        )?;
        ensure(client_elapsed < Duration::from_secs(1), || {
            format!("New TCP waited {client_elapsed:?} for remote SYN loss")
        })?;
        println!("New TCP reached the reserve in {client_elapsed:?} during remote SYN loss.");
        for sequence in 0u32..64 {
            udp.send_via(dest, &sequence.to_be_bytes(), b'A')?;
        }
        exchange(&mut open, b'A', b"after packet loss")?;
        println!(
            "Kernel SYN drops triggered a switch in {elapsed:?}. All 64 sequenced UDP replies after failover verified. {}",
            counts
                .lines()
                .find(|line| line.contains("counter packets"))
                .unwrap()
                .trim()
        );
        ensure(elapsed < Duration::from_millis(2700), || {
            format!(
                "The active group took {elapsed:?} to confirm remote SYN loss after the client switched"
            )
        })?;
        drop_syn(listeners["first"])?;
        let started = std::time::Instant::now();
        let delivered = socks(runtime.socks, &names[2], 443)
            .and_then(|mut connection| exchange(&mut connection, b'B', b"after local SYN loss"));
        let elapsed = started.elapsed();
        let counts = nft(&["list", "table", "inet", &table]);
        nft(&["delete", "table", "inet", &table])?;
        delivered?;
        let counts = counts?;
        ensure(
            !counts.contains("counter packets 0 ") && counts.contains("counter packets "),
            || format!("The first proxy's loopback SYN was not dropped: {counts}"),
        )?;
        ensure(elapsed < Duration::from_secs(1), || {
            format!(
                "The client waited {elapsed:?} for a dropped loopback SYN before using the reserve"
            )
        })?;
        exchange(&mut open, b'A', b"same stream after local SYN loss")?;
        println!("A new TCP request reached the reserve in {elapsed:?} after local SYN loss.");
    }
    Ok(())
}

pub(super) async fn udp_failure(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    unavailable_reserve: bool,
) -> io::Result<()> {
    let name = "udp.balance.test".to_owned();
    let cert = Arc::new(tls::server(fixture.root(), &["*.balance.test"])?);
    let (reserve_name, reserve_marker, reserve_delay, mode) = if unavailable_reserve {
        ("third", b'C', 950, "udp-reserve")
    } else {
        ("second", b'B', 5, "udp-failure")
    };
    let delays = Arc::new(RwLock::new(BTreeMap::from([
        ("first", BTreeMap::from([(name.clone(), 20)])),
        (
            reserve_name,
            BTreeMap::from([(name.clone(), reserve_delay)]),
        ),
    ])));
    let (completed, mut checks) = mpsc::unbounded_channel();
    let primary = path(
        0,
        "first",
        b'A',
        cert.clone(),
        &delays,
        (!unavailable_reserve).then(|| completed.clone()),
    )?;
    let reserve = path(
        0,
        reserve_name,
        reserve_marker,
        cert.clone(),
        &delays,
        unavailable_reserve.then_some(completed),
    )?;
    let _primary_udp = udp_path(primary.address, b'A').await?;
    let _reserve_udp = udp_path(reserve.address, reserve_marker).await?;
    let mut reserve_paths = vec![(reserve_name.into(), PathKind::Redirect(reserve.address))];
    let blocked = if unavailable_reserve {
        let server = path(0, "second", b'B', cert, &delays, None)?;
        let socket = UdpSocket::bind(server.address).await?;
        reserve_paths.push(("second".into(), PathKind::Redirect(server.address)));
        Some((server, socket))
    } else {
        None
    };
    let primary_fixture = Fixture::new()?;
    let reserve_fixture = Fixture::new()?;
    let (mut failed, mut listeners) = Transport::start_paths(
        &primary_fixture,
        wrapper,
        xray,
        &[("first".into(), PathKind::Redirect(primary.address))],
    )?;
    let (_transport, second) =
        Transport::start_paths(&reserve_fixture, wrapper, xray, &reserve_paths)?;
    listeners.extend(second);
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        fixture.root(),
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("udp", domains(std::slice::from_ref(&name)), "first")
                .failover(&METHODS[..reserve_paths.len() + 1], true)
                .network("udp"),
        ],
        &[],
        &[],
    )?;
    let runtime = probe::start_unassigned(
        fixture,
        wrapper,
        &config,
        mode,
        &fixture.root().join("ca.pem"),
    )
    .await?;
    let healthy = selected(&runtime, "udp", json!("first")).await?;
    if unavailable_reserve {
        let rows = methods(&healthy)?;
        ensure(
            rows["second"]["unavailable"] == true && rows["third"]["failed"] == 0,
            || format!("Expected an unavailable proxy before the clean reserve: {healthy}"),
        )?;
    }
    let udp = Flow::start(runtime.socks)?;
    let destination = (name.as_str(), fixture.port()?);
    udp.send_via(destination, b"established UDP", b'A')?;
    while checks.try_recv().is_ok() {}
    timeout(Duration::from_secs(5), checks.recv())
        .await?
        .ok_or_else(|| io::Error::other("Missing a healthy round before UDP failure"))?;
    // Let this round publish before stopping the proxy, so the control is
    // waiting for its next periodic round when the association closes.
    sleep(Duration::from_millis(125)).await;

    let started = Instant::now();
    failed.crash()?;
    let udp = if let Some((_server, socket)) = blocked {
        // The socket failure triggers recovery before the next TLS round completes.
        sleep(Duration::from_millis(100)).await;
        let target = name.clone();
        let port = destination.1;
        let probe = tokio::task::spawn_blocking(move || {
            udp.send_via((&target, port), b"first after failure", reserve_marker)?;
            Ok::<_, io::Error>(udp)
        });
        let mut dropped = [0; 128];
        let udp = tokio::select! {
            result = probe => result.map_err(io::Error::other)??,
            result = socket.recv_from(&mut dropped) => {
                result?;
                return Err(io::Error::other("A UDP datagram after failure went to the known unavailable reserve"));
            }
        };
        println!(
            "The next UDP datagram reached the healthy reserve in {:?}.",
            started.elapsed()
        );
        udp
    } else {
        udp
    };
    selected(&runtime, "udp", json!(reserve_name)).await?;
    let elapsed = started.elapsed();
    for sequence in 0u32..32 {
        udp.send_via(destination, &sequence.to_be_bytes(), reserve_marker)?;
    }
    let limit = if unavailable_reserve { 2500 } else { 1200 };
    ensure(elapsed < Duration::from_millis(limit), || {
        format!("An established UDP association closed, but the group took {elapsed:?} to move")
    })?;
    println!(
        "A closed upstream association moved the UDP group in {elapsed:?}. All 32 sequenced replies reached the existing client."
    );
    Ok(())
}

pub(super) async fn udp_silent_path(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
) -> io::Result<()> {
    let name = "udp.balance.test".to_owned();
    let cert = Arc::new(tls::server(fixture.root(), &["*.balance.test"])?);
    let delays = Arc::new(RwLock::new(BTreeMap::from([
        ("first", BTreeMap::from([(name.clone(), 5)])),
        ("second", BTreeMap::from([(name.clone(), 20)])),
    ])));
    let (completed, mut checks) = mpsc::unbounded_channel();
    let primary = path(0, "first", b'A', cert.clone(), &delays, Some(completed))?;
    let reserve = path(0, "second", b'B', cert, &delays, None)?;
    let mut primary_udp = udp_path(primary.address, b'A').await?;
    let mut reserve_udp = udp_path(reserve.address, b'B').await?;
    let (_transport, listeners) = Transport::start_paths(
        fixture,
        wrapper,
        xray,
        &[
            ("first".into(), PathKind::Redirect(primary.address)),
            ("second".into(), PathKind::Redirect(reserve.address)),
        ],
    )?;
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        fixture.root(),
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("udp", domains(std::slice::from_ref(&name)), "first")
                .failover(&METHODS[..2], true)
                .network("udp"),
        ],
        &[],
        &[],
    )?;
    let runtime = probe::start_unassigned(
        fixture,
        wrapper,
        &config,
        "udp-silent-path",
        &fixture.root().join("ca.pem"),
    )
    .await?;
    selected(&runtime, "udp", json!("first")).await?;
    let destination = (name.as_str(), fixture.port()?);
    let udp = Flow::start(runtime.socks)?;
    udp.send_via(destination, b"established", b'A')?;

    udp.send_only(destination, b"hold/slow")?;
    let (reply, peer) = timeout(Duration::from_secs(2), primary_udp.packets.recv())
        .await?
        .ok_or_else(|| io::Error::other("Primary UDP listener closed"))?;
    sleep(Duration::from_millis(700)).await;
    primary_udp.socket.send_to(&reply, peer).await?;
    ensure(udp.reply_marker(destination, b"hold/slow")? == b'A', || {
        "A slow UDP reply failed on the healthy proxy".into()
    })?;
    udp.send_via(destination, b"same proxy after slow reply", b'A')?;

    // Let the earlier hint's cooldown elapse while the same association remains open.
    sleep(Duration::from_secs(2)).await;
    while checks.try_recv().is_ok() {}
    timeout(Duration::from_secs(5), checks.recv())
        .await?
        .ok_or_else(|| io::Error::other("Missing a healthy round before the UDP outage"))?;
    // Start just after a healthy round, with most of the periodic interval left.
    sleep(Duration::from_millis(125)).await;
    delays.write().unwrap().get_mut("first").unwrap().clear();
    let started = Instant::now();
    udp.send_only(destination, b"hold/during outage")?;
    let (reply, peer) = timeout(Duration::from_secs(2), primary_udp.packets.recv())
        .await?
        .ok_or_else(|| io::Error::other("Primary UDP listener closed during the outage"))?;
    let status = timeout(
        Duration::from_secs(4),
        selected(&runtime, "udp", json!("second")),
    )
    .await??;
    let elapsed = started.elapsed();
    ensure(elapsed < Duration::from_millis(1400), || {
        format!("A silent live UDP path waited {elapsed:?} for the periodic check")
    })?;
    let rows = methods(&status)?;
    ensure(
        rows["first"]["failed"] == 1 && rows["second"]["failed"] == 0,
        || format!("Expected active confirmation before switching the UDP path: {status}"),
    )?;
    for sequence in 0u32..32 {
        let payload = sequence.to_be_bytes();
        udp.send_only(destination, &payload)?;
        let marker = udp.reply_marker(destination, &payload)?;
        if marker != b'B' {
            ensure(
                marker == b'A' && started.elapsed() < Duration::from_secs(2),
                || "UDP traffic did not reach the reserve after the check".into(),
            )?;
            sleep(Duration::from_millis(10)).await;
            continue;
        }
        primary_udp.socket.send_to(&reply, peer).await?;
        ensure(
            udp.reply_marker(destination, b"hold/during outage")? == b'A',
            || "The old UDP path lost an in-flight reply after the switch".into(),
        )?;
        for sequence in 32u32..64 {
            udp.send_via(destination, &sequence.to_be_bytes(), b'B')?;
        }
        ensure(
            primary_udp.packets.try_recv().is_err() && reserve_udp.packets.try_recv().is_err(),
            || "An accepted UDP datagram was replayed during failover".into(),
        )?;
        println!(
            "Silent UDP triggered active confirmation in {elapsed:?}. A slow reply kept its route; a late old-path reply and all 32 reserve replies arrived without replay."
        );
        return Ok(());
    }
    Err(io::Error::other(
        "The live UDP session did not reach the reserve",
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum UdpOutageCase {
    Ordinary,
    LateReply,
    Cooldown,
    ReloadDns,
    Recheck,
    ReloadBalance,
}

pub(super) async fn udp_only_failover(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    case: UdpOutageCase,
) -> io::Result<()> {
    let late_reply = case == UdpOutageCase::LateReply;
    let reload_dns = case == UdpOutageCase::ReloadDns;
    let recheck = case == UdpOutageCase::Recheck;
    let reload_balance = case == UdpOutageCase::ReloadBalance;
    let name = "udp.balance.test".to_owned();
    let cert = Arc::new(tls::server(fixture.root(), &["*.balance.test"])?);
    let delays = Arc::new(RwLock::new(BTreeMap::from([
        ("first", BTreeMap::from([(name.clone(), 5)])),
        (
            "second",
            BTreeMap::from([(name.clone(), if reload_balance { 55 } else { 20 })]),
        ),
    ])));
    let primary = path(0, "first", b'A', cert.clone(), &delays, None)?;
    let reserve = path(0, "second", b'B', cert, &delays, None)?;
    let primary_dns = Arc::new(AtomicBool::new(true));
    let mut primary_udp =
        udp_path_with_resolver(primary.address, b'A', Some(primary_dns.clone())).await?;
    let mut reserve_udp =
        udp_path_with_resolver(reserve.address, b'B', Some(Arc::new(AtomicBool::new(true))))
            .await?;
    let (_transport, listeners) = Transport::start_paths(
        fixture,
        wrapper,
        xray,
        &[
            ("first".into(), PathKind::Redirect(primary.address)),
            ("second".into(), PathKind::Redirect(reserve.address)),
        ],
    )?;
    let resolver = probe::resolver().await?;
    let destination = ("127.0.0.1", fixture.port()?);
    let rule_dns =
        json!({"type":"udp","server":resolver.address.ip(),"server_port":resolver.address.port()});
    let mut catalog = Catalog::new(
        "udp_only",
        json!([{"domain":name}, {"port":destination.1}]),
        "first",
    )
    .failover(&METHODS[..2], true);
    if reload_balance {
        catalog = catalog.balance("latency");
    }
    let config = probe::settings(
        fixture.root(),
        GENERATION,
        &listeners,
        resolver.address,
        vec![if reload_dns {
            catalog
        } else {
            catalog.dns(rule_dns.clone())
        }],
        &[],
        &[],
    )?;
    let runtime = probe::start_unassigned(
        fixture,
        wrapper,
        &config,
        "udp-only-failover",
        &fixture.root().join("ca.pem"),
    )
    .await?;
    selected(&runtime, "udp_only", json!("first")).await?;
    let client = Flow::start(runtime.socks)?;
    let other = Flow::start(runtime.socks)?;
    client.send_via(destination, b"first session", b'A')?;
    other.send_via(destination, b"second session", b'A')?;
    let mut tcp = socks(runtime.socks, destination.0, destination.1)?;
    exchange(&mut tcp, b'A', b"before UDP outage")?;

    let before_slow = primary_udp.dns_requests.load(Relaxed);
    client.send_only(destination, b"hold/slow")?;
    let (reply, peer) = timeout(Duration::from_secs(2), primary_udp.packets.recv())
        .await?
        .ok_or_else(|| io::Error::other("Primary UDP listener closed"))?;
    sleep(Duration::from_millis(850)).await;
    let healthy_peer = peer;
    primary_udp.socket.send_to(&reply, peer).await?;
    client.expect_reply(destination, b"hold/slow", b'A')?;
    client.send_via(destination, b"healthy after delayed UDP", b'A')?;
    if case == UdpOutageCase::Cooldown {
        ensure(
            primary_udp.dns_requests.load(Relaxed) == before_slow + 1,
            || "The healthy UDP check did not start the proxy's cooldown".into(),
        )?;
        return udp_cooldown_failure(&runtime, destination, &mut primary_udp, &primary_dns).await;
    }
    let generation = if reload_dns {
        let next = "88888888888888888888888888888888";
        let mut candidate = read_json(&config)?;
        let mut policy = read_json(Path::new(candidate["policy"].as_str().unwrap()))?;
        policy["assignments"][0]["dns"] = rule_dns;
        let updated = fixture.root().join("udp-resolver-policy.json");
        write_json(&updated, &policy)?;
        candidate["policy"] = json!(updated);
        candidate["generation"] = json!(next);
        let (status, receipt) = runtime
            .call(
                "/kedrtm/policy/apply",
                Some(&json!({"from":GENERATION,"config":candidate})),
                true,
            )
            .await?;
        ensure(status == 200 && receipt["generation"] == next, || {
            format!("UDP resolver did not publish: {status} {receipt}")
        })?;
        probe::wait(&runtime, next, 5, |groups| {
            groups.get("udp_only").is_some_and(|group| {
                group["selected"] == "first"
                    && methods(group).is_ok_and(|rows| {
                        rows.get("first").is_some_and(|row| row["failed"] == 0)
                            && rows.get("second").is_some_and(|row| row["failed"] == 0)
                    })
            })
        })
        .await?;
        next
    } else {
        GENERATION
    };
    sleep(Duration::from_secs(2)).await;

    let first_check_count = primary_udp.dns_requests.load(Relaxed);
    primary_dns.store(recheck, Relaxed);
    let mut started = Instant::now();
    client.send_only(destination, b"hold/UDP-only outage")?;
    let (reply, peer) = timeout(Duration::from_secs(2), primary_udp.packets.recv())
        .await?
        .ok_or_else(|| io::Error::other("Primary UDP listener closed during the outage"))?;
    ensure(peer == healthy_peer, || {
        "A DNS edit reopened the established UDP relay".into()
    })?;
    if recheck {
        timeout(Duration::from_secs(2), async {
            while primary_udp.dns_requests.load(Relaxed) == first_check_count {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        let healthy_checks = primary_udp.dns_requests.load(Relaxed);
        sleep(Duration::from_millis(2200)).await;
        ensure(
            primary_udp.dns_requests.load(Relaxed) == healthy_checks,
            || "An idle unanswered UDP flow kept probing the proxy".into(),
        )?;
        primary_dns.store(false, Relaxed);
        started = Instant::now();
    }
    let primary_before = primary_udp.dns_requests.load(Relaxed);
    let reserve_before = reserve_udp.dns_requests.load(Relaxed);
    if late_reply {
        timeout(Duration::from_secs(2), async {
            while primary_udp.dns_requests.load(Relaxed) == primary_before {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| io::Error::other("The primary never received the independent UDP check"))?;
        primary_udp.socket.send_to(&reply, peer).await?;
        client.expect_reply(destination, b"hold/UDP-only outage", b'A')?;
    }
    let wait = timeout(
        Duration::from_millis(1600),
        probe::wait(&runtime, generation, 4, |groups| {
            groups
                .get("udp_only")
                .is_some_and(|group| group["udp_reserves"]["first"] == "second")
        }),
    );
    let continued_upload = async {
        loop {
            if let Err(error) = client.send_only(destination, b"drop/continuing traffic") {
                return error;
            }
            sleep(Duration::from_millis(75)).await;
        }
    };
    let groups = match tokio::select! {
        result = wait => result,
        error = continued_upload, if recheck => return Err(error),
    } {
        Ok(groups) => groups?,
        Err(_) if late_reply => {
            return Err(io::Error::other(
                "A late application reply cancelled independent UDP failover confirmation",
            ));
        }
        Err(_) => {
            let status = probe::status(&runtime, generation).await?;
            let primary = primary_udp.dns_requests.load(Relaxed) - primary_before;
            let reserve = reserve_udp.dns_requests.load(Relaxed) - reserve_before;
            return Err(io::Error::other(format!(
                "A DNS-confirmed UDP-only outage did not select a reserve (DNS requests primary={primary}, reserve={reserve}): {status:?}"
            )));
        }
    };
    let elapsed = started.elapsed();
    let group = &groups["udp_only"];
    let rows = methods(group)?;
    ensure(
        group["selected"] == "first" && rows["first"]["failed"] == 0,
        || format!("UDP-only confirmation changed the healthy TCP route: {group}"),
    )?;
    let fresh = Flow::start(runtime.socks)?;
    fresh.send_via(destination, b"new UDP session", b'B')?;
    for flow in [&client, &other] {
        timeout(Duration::from_secs(2), async {
            for sequence in 0u32..32 {
                let payload = sequence.to_be_bytes();
                flow.send_only(destination, &payload)?;
                if flow.reply_marker(destination, &payload)? == b'B' {
                    return Ok(());
                }
                sleep(Duration::from_millis(10)).await;
            }
            Err(io::Error::other(
                "Established UDP did not reach the reserve",
            ))
        })
        .await??;
    }
    if !late_reply {
        primary_udp.socket.send_to(&reply, peer).await?;
        client.expect_reply(destination, b"hold/UDP-only outage", b'A')?;
    }
    ensure(
        primary_udp.packets.try_recv().is_err() && reserve_udp.packets.try_recv().is_err(),
        || "An accepted UDP datagram was replayed during a UDP-only switch".into(),
    )?;
    exchange(&mut tcp, b'A', b"open TCP after UDP-only outage")?;
    exchange(
        &mut socks(runtime.socks, destination.0, destination.1)?,
        b'A',
        b"new TCP after UDP-only outage",
    )?;
    if late_reply {
        println!(
            "The late application reply arrived on the old path. Independent confirmation switched live and new UDP in {elapsed:?}; TCP stayed on the primary."
        );
        return Ok(());
    }
    println!(
        "DNS confirmed a UDP-only outage and selected the reserve in {elapsed:?}. Two open and one new UDP session used it, the old reply arrived once, and TCP stayed healthy."
    );
    if reload_dns {
        println!(
            "The established UDP relay kept its source port through a live DNS edit and used the newly assigned checks."
        );
        return Ok(());
    }

    let generation = if reload_balance {
        let next = "88888888888888888888888888888888";
        let mut candidate = read_json(&config)?;
        let mut policy = read_json(Path::new(candidate["policy"].as_str().unwrap()))?;
        policy["assignments"][0]["balance_mode"] = json!("priority");
        let updated = fixture.root().join("udp-balance-policy.json");
        write_json(&updated, &policy)?;
        candidate["policy"] = json!(updated);
        candidate["generation"] = json!(next);
        let (status, receipt) = runtime
            .call(
                "/kedrtm/policy/apply",
                Some(&json!({"from":generation,"config":candidate})),
                true,
            )
            .await?;
        ensure(status == 200 && receipt["generation"] == next, || {
            format!("UDP balance mode did not publish: {status} {receipt}")
        })?;
        let groups = probe::status(&runtime, next).await?;
        ensure(
            groups["udp_only"]["udp_reserves"]["first"] == "second",
            || "The confirmed UDP reserve was discarded on a balance edit".into(),
        )?;
        client.send_via(
            destination,
            b"existing UDP after switching balance mode",
            b'B',
        )?;
        other.send_via(
            destination,
            b"second UDP after switching balance mode",
            b'B',
        )?;
        Flow::start(runtime.socks)?.send_via(
            destination,
            b"new UDP after switching balance mode",
            b'B',
        )?;
        next
    } else {
        generation
    };
    if recheck {
        println!(
            "The idle UDP flow sent no repeat check. New traffic confirmed the later outage on the same association."
        );
        return Ok(());
    }

    // At least one recovery probe has now had a chance to fail.
    sleep(Duration::from_secs(7)).await;
    Flow::start(runtime.socks)?.send_via(destination, b"primary still down", b'B')?;
    primary_dns.store(true, Relaxed);
    probe::wait(&runtime, generation, 8, |groups| {
        groups
            .get("udp_only")
            .is_some_and(|group| group["udp_reserves"].is_null())
    })
    .await?;
    Flow::start(runtime.socks)?.send_via(destination, b"DNS-confirmed primary recovery", b'A')?;
    if reload_balance {
        println!(
            "Editing the balance mode kept the confirmed reserve for two open UDP sessions and new traffic. Recovery checks restored the primary only after it answered UDP again."
        );
        return Ok(());
    }

    primary_dns.store(false, Relaxed);
    let cold = Flow::start(runtime.socks)?;
    cold.send_only(destination, b"hold/first datagram")?;
    let _ = timeout(Duration::from_secs(2), primary_udp.packets.recv())
        .await?
        .ok_or_else(|| io::Error::other("Primary UDP listener closed during the first datagram"))?;
    timeout(
        Duration::from_millis(1600),
        probe::wait(&runtime, GENERATION, 4, |groups| {
            groups
                .get("udp_only")
                .is_some_and(|group| group["udp_reserves"]["first"] == "second")
        }),
    )
    .await??;
    Flow::start(runtime.socks)?.send_via(destination, b"reserve after first datagram", b'B')?;
    println!(
        "The reserve stayed selected through a failed UDP recovery check. A successful check restored the primary, and an unanswered first datagram detected a fresh outage."
    );
    Ok(())
}

async fn udp_cooldown_failure(
    runtime: &Runtime,
    destination: (&str, u16),
    primary: &mut HeldReplies,
    primary_dns: &AtomicBool,
) -> io::Result<()> {
    let cold = Flow::start(runtime.socks)?;
    let before = primary.dns_requests.load(Relaxed);
    primary_dns.store(false, Relaxed);
    let started = Instant::now();
    cold.send_only(destination, b"hold/first packet during cooldown")?;
    let (reply, peer) = timeout(Duration::from_secs(2), primary.packets.recv())
        .await?
        .ok_or_else(|| io::Error::other("Missing the first UDP packet during cooldown"))?;
    sleep(Duration::from_millis(650)).await;
    ensure(primary.dns_requests.load(Relaxed) == before, || {
        "A new UDP session bypassed the proxy's check interval".into()
    })?;
    timeout(
        Duration::from_secs(2),
        probe::wait(runtime, GENERATION, 4, |groups| {
            groups["udp_only"]["udp_reserves"]["first"] == "second"
        }),
    )
    .await
    .map_err(|_| {
        io::Error::other("The first unanswered UDP packet was forgotten during the check interval")
    })??;
    let elapsed = started.elapsed();
    ensure(primary.dns_requests.load(Relaxed) == before + 1, || {
        "One deferred UDP failure triggered multiple primary checks".into()
    })?;
    primary.socket.send_to(&reply, peer).await?;
    cold.expect_reply(destination, b"hold/first packet during cooldown", b'A')?;
    cold.send_via(destination, b"same session after the deferred check", b'B')?;
    ensure(primary.packets.try_recv().is_err(), || {
        "The first UDP packet was replayed after its deferred check".into()
    })?;
    println!(
        "The first UDP packet triggered one deferred check and selected the reserve in {elapsed:?} without another upload. Its old reply arrived once."
    );
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum UdpChainCase {
    Spaced,
    Rapid,
    Concurrent,
}

pub(super) async fn udp_reserve_chain(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    case: UdpChainCase,
) -> io::Result<()> {
    let names = ["first", "second", "third", "fourth"];
    let host = "udp.balance.test".to_owned();
    let cert = Arc::new(tls::server(fixture.root(), &["*.balance.test"])?);
    let delays = Arc::new(RwLock::new(BTreeMap::from(
        names.map(|method| (method, BTreeMap::from([(host.clone(), 5)]))),
    )));
    let healthy = names.map(|_| Arc::new(AtomicBool::new(true)));
    let mut listeners = Vec::new();
    let mut udp = Vec::new();
    for (index, (name, marker)) in names.into_iter().zip(*b"ABCD").enumerate() {
        let tcp = path(0, name, marker, cert.clone(), &delays, None)?;
        udp.push(udp_path_with_resolver(tcp.address, marker, Some(healthy[index].clone())).await?);
        listeners.push((name.to_owned(), tcp));
    }
    let endpoints = listeners
        .iter()
        .map(|(name, tcp)| (name.clone(), PathKind::Redirect(tcp.address)))
        .collect::<Vec<_>>();
    let (_transport, ports) = Transport::start_paths(fixture, wrapper, xray, &endpoints)?;
    let resolver = probe::resolver().await?;
    let destination = ("127.0.0.1", fixture.port()?);
    let balance = if case == UdpChainCase::Concurrent {
        "round_robin"
    } else {
        "priority"
    };
    let config = probe::settings(
        fixture.root(), GENERATION, &ports, resolver.address,
        vec![Catalog::new("udp_chain", json!([{"domain":host}, {"port":destination.1}]), "first")
            .failover(&names, true)
            .balance(balance)
            .dns(json!({"type":"udp","server":resolver.address.ip(),"server_port":resolver.address.port()}))],
        &[], &[],
    )?;
    let runtime = probe::start_unassigned(
        fixture,
        wrapper,
        &config,
        "udp-reserve-chain",
        &fixture.root().join("ca.pem"),
    )
    .await?;
    selected(&runtime, "udp_chain", json!("first")).await?;
    if case == UdpChainCase::Concurrent {
        return concurrent_udp_reserve_checks(&runtime, destination, &healthy, &mut udp).await;
    }
    let primary = Flow::start(runtime.socks)?;
    primary.send_via(destination, b"before first failure", b'A')?;
    let mut tcp = socks(runtime.socks, destination.0, destination.1)?;

    healthy[0].store(false, Relaxed);
    primary.send_only(destination, b"hold/primary reply")?;
    let (reply, peer) = timeout(Duration::from_secs(2), udp[0].packets.recv())
        .await?
        .ok_or_else(|| io::Error::other("Primary UDP listener closed"))?;
    timeout(
        Duration::from_millis(1600),
        probe::wait(&runtime, GENERATION, 4, |groups| {
            groups
                .get("udp_chain")
                .is_some_and(|group| group["udp_reserves"]["first"] == "second")
        }),
    )
    .await??;
    let reserve = Flow::start(runtime.socks)?;
    reserve.send_via(destination, b"on first reserve", b'B')?;
    udp[0].socket.send_to(&reply, peer).await?;
    primary.expect_reply(destination, b"hold/primary reply", b'A')?;

    if case == UdpChainCase::Spaced {
        sleep(Duration::from_millis(2100)).await;
    }
    healthy[1].store(false, Relaxed);
    healthy[2].store(false, Relaxed);
    let started = Instant::now();
    reserve.send_only(destination, b"hold/reserve reply")?;
    let (reply, peer) = timeout(Duration::from_secs(2), udp[1].packets.recv())
        .await?
        .ok_or_else(|| io::Error::other("First UDP reserve closed"))?;
    timeout(
        Duration::from_millis(1600),
        probe::wait(&runtime, GENERATION, 4, |groups| {
            groups.get("udp_chain").is_some_and(|group| {
                group["udp_reserves"]["first"] == "fourth"
                    && group["udp_reserves"]["second"] == "fourth"
                    && group["selected"] == "first"
            })
        }),
    )
    .await
    .map_err(|_| {
        io::Error::other(if case == UdpChainCase::Rapid {
            "The failed primary's check delayed failover from the newly failed UDP reserve"
        } else {
            "The fourth UDP proxy starved behind silent candidates"
        })
    })??;
    let elapsed = started.elapsed();
    Flow::start(runtime.socks)?.send_via(destination, b"new UDP on fourth proxy", b'D')?;
    let mut reached = false;
    for sequence in 0u32..32 {
        let payload = sequence.to_be_bytes();
        reserve.send_only(destination, &payload)?;
        if reserve.reply_marker(destination, &payload)? == b'D' {
            reached = true;
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    ensure(reached, || {
        "The established UDP session did not reach the fourth proxy".into()
    })?;
    udp[1].socket.send_to(&reply, peer).await?;
    reserve.expect_reply(destination, b"hold/reserve reply", b'B')?;
    ensure(
        udp.iter_mut().all(|path| path.packets.try_recv().is_err()),
        || "A datagram was replayed during a chained UDP failover".into(),
    )?;
    exchange(&mut tcp, b'A', b"TCP during two UDP failovers")?;

    healthy[0].store(true, Relaxed);
    probe::wait(&runtime, GENERATION, 8, |groups| {
        groups.get("udp_chain").is_some_and(|group| {
            group["udp_reserves"]["first"].is_null() && group["udp_reserves"]["second"] == "fourth"
        })
    })
    .await?;
    Flow::start(runtime.socks)?.send_via(destination, b"verified primary UDP recovery", b'A')?;
    println!(
        "The fourth UDP proxy took over in {elapsed:?} after the reserve failed. Late replies arrived once, TCP stayed on the primary, and UDP returned after a successful recovery check."
    );
    Ok(())
}

async fn concurrent_udp_reserve_checks(
    runtime: &Runtime,
    destination: (&str, u16),
    healthy: &[Arc<AtomicBool>; 4],
    udp: &mut [HeldReplies],
) -> io::Result<()> {
    let first = Flow::start(runtime.socks)?;
    let second = Flow::start(runtime.socks)?;
    first.send_via(destination, b"before first outage", b'A')?;
    second.send_via(destination, b"before second outage", b'B')?;
    healthy[0].store(false, Relaxed);
    healthy[1].store(false, Relaxed);
    let started = Instant::now();
    for flow in [&first, &second] {
        flow.send_only(destination, b"hold/concurrent outage")?;
    }
    let mut replies = Vec::new();
    for path in &mut udp[..2] {
        replies.push(
            timeout(Duration::from_secs(2), path.packets.recv())
                .await?
                .ok_or_else(|| io::Error::other("Missing the old proxy's pending UDP reply"))?,
        );
    }
    timeout(
        Duration::from_millis(1600),
        probe::wait(runtime, GENERATION, 3, |groups| {
            groups.get("udp_chain").is_some_and(|group| {
                group["udp_reserves"]["first"] == "third"
                    && group["udp_reserves"]["second"] == "third"
            })
        }),
    )
    .await
    .map_err(|_| {
        io::Error::other("One failed UDP proxy blocked checking the other active proxy")
    })??;
    for (index, (flow, (reply, peer))) in [&first, &second].into_iter().zip(replies).enumerate() {
        udp[index].socket.send_to(&reply, peer).await?;
        flow.expect_reply(destination, b"hold/concurrent outage", b'A' + index as u8)?;
        timeout(Duration::from_millis(500), async {
            loop {
                flow.send_only(destination, b"after concurrent outage")?;
                if flow.reply_marker(destination, b"after concurrent outage")? == b'C' {
                    return Ok::<(), io::Error>(());
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await??;
    }
    ensure(
        udp.iter_mut().all(|path| path.packets.try_recv().is_err()),
        || "A held datagram was replayed during a concurrent UDP failover".into(),
    )?;
    println!(
        "Two active UDP proxies failed together and both sessions reached the third proxy in {:?}; both old replies arrived once.",
        started.elapsed()
    );
    Ok(())
}

pub(super) async fn balance_member(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
) -> io::Result<()> {
    let names = [
        "live.balance.test",
        "slow.balance.test",
        "fault.balance.test",
    ]
    .map(str::to_owned);
    let root = fixture.root();
    let members = &METHODS[..2];
    let cert = Arc::new(tls::server(root, &["*.balance.test"])?);
    let delays = Arc::new(RwLock::new(BTreeMap::new()));
    let mut servers = Vec::new();
    let mut paths = Vec::new();
    let mut udp_paths = Vec::new();
    for (index, &method) in members.iter().enumerate() {
        delays
            .write()
            .unwrap()
            .insert(method, names.iter().map(|name| (name.clone(), 5)).collect());
        let marker = b'A' + index as u8;
        let server = path(0, method, marker, cert.clone(), &delays, None)?;
        udp_paths.push(udp_path(server.address, marker).await?);
        paths.push((method.to_owned(), PathKind::Redirect(server.address)));
        servers.push(server);
    }
    let (_transport, listeners) = Transport::start_paths(fixture, wrapper, xray, &paths)?;
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("rotate", domains(&names), "first")
                .failover(members, true)
                .balance("round_robin"),
        ],
        &[],
        &[],
    )?;
    let runtime = probe::start_unassigned(
        fixture,
        wrapper,
        &config,
        "balance-member",
        &root.join("ca.pem"),
    )
    .await?;
    selected(&runtime, "rotate", json!("first")).await?;
    let dest = (names[0].as_str(), fixture.port()?);
    let first = Flow::start(runtime.socks)?;
    first.send_via(dest, b"before on first", b'A')?;
    let second = Flow::start(runtime.socks)?;
    second.send_via(dest, b"before on second", b'B')?;
    second.send_only(dest, b"hold/in-flight")?;
    let second_path = &mut udp_paths[1];
    let (pending, peer) = timeout(Duration::from_secs(3), second_path.packets.recv())
        .await?
        .ok_or_else(|| io::Error::other("Rotating UDP path closed before failover"))?;
    {
        let mut paths = delays.write().unwrap();
        let faulty = paths.get_mut("second").unwrap();
        faulty.remove(&names[2]);
        faulty.values_mut().for_each(|delay| *delay = 2500);
    }
    let state = probe::wait(&runtime, GENERATION, 10, |groups| {
        methods(&groups["rotate"]).is_ok_and(|rows| {
            rows.get("second")
                .is_some_and(|row| row["unavailable"] == true)
        })
    })
    .await?;
    let group = &state["rotate"];
    let rows = methods(group)?;
    ensure(
        group["selected"] == "first"
            && rows["first"]["failed"] == 0
            && rows["second"]["failed"] == 1
            && rows["second"]["stale"] == true,
        || format!("A rotating proxy was excluded only after its remaining checks: {group}"),
    )?;
    for sequence in 0..32_u32 {
        second.send_via(dest, &sequence.to_be_bytes(), b'A')?;
    }
    second_path.socket.send_to(&pending, peer).await?;
    second.expect_reply(dest, b"hold/in-flight", b'B')?;
    first.send_via(dest, b"still on first", b'A')?;
    println!(
        "One failed probe moved the live UDP flow before the rotating proxy's remaining checks finished. The old reply and all 32 reserve replies arrived."
    );
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReserveCase {
    SlowThird,
    SlowIncumbent,
    Recovered,
    PartlyWorking,
}

pub(super) async fn fast_reserve(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    case: ReserveCase,
) -> io::Result<()> {
    let stalled_incumbent = case == ReserveCase::SlowIncumbent;
    let recovered_reserve = case == ReserveCase::Recovered;
    let partly_working = case == ReserveCase::PartlyWorking;
    let root = fixture.root();
    let names = [
        "fast.balance.test",
        "slow.balance.test",
        "fault.balance.test",
    ]
    .map(str::to_owned);
    let names = if stalled_incumbent || partly_working {
        &names[..]
    } else {
        &names[..1]
    };
    let members = if stalled_incumbent {
        &METHODS[..2]
    } else {
        &METHODS[..]
    };
    let name = &names[0];
    let cert = Arc::new(tls::server(root, &["*.balance.test"])?);
    let delays = Arc::new(RwLock::new(BTreeMap::new()));
    let mut servers = Vec::new();
    let mut replies = Vec::new();
    let mut paths = Vec::new();
    let (complete, mut reports) = mpsc::unbounded_channel();
    for (index, &method) in members.iter().enumerate() {
        let marker = b'A' + index as u8;
        delays
            .write()
            .unwrap()
            .insert(method, names.iter().map(|name| (name.clone(), 5)).collect());
        let server = path(
            0,
            method,
            marker,
            cert.clone(),
            &delays,
            (method == "second").then(|| complete.clone()),
        )?;
        replies.push(udp_path(server.address, marker).await?);
        paths.push((method.to_owned(), PathKind::Redirect(server.address)));
        servers.push(server);
    }
    let (_transport, listeners) = Transport::start_paths(fixture, wrapper, xray, &paths)?;
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("fast", domains(names), "first")
                .failover(members, true)
                .balance("stability"),
        ],
        &[],
        &[],
    )?;
    let runtime = probe::start_unassigned(
        fixture,
        wrapper,
        &config,
        "fast-reserve",
        &root.join("ca.pem"),
    )
    .await?;
    selected(&runtime, "fast", json!("first")).await?;
    if recovered_reserve {
        {
            let mut paths = delays.write().unwrap();
            paths.get_mut("second").unwrap().clear();
            paths.get_mut("third").unwrap().clear();
        }
        probe::wait(&runtime, GENERATION, 25, |groups| {
            groups
                .get("fast")
                .and_then(|group| methods(group).ok())
                .is_some_and(|rows| {
                    ["second", "third"].iter().all(|method| {
                        rows.get(method)
                            .is_some_and(|row| row["unavailable"] == true)
                    })
                })
        })
        .await?;
    }
    let dest = (name.as_str(), fixture.port()?);
    let udp = Flow::start(runtime.socks)?;
    udp.send_via(dest, b"before", b'A')?;
    let mut open = socks(runtime.socks, name, 443)?;
    exchange(&mut open, b'A', b"before")?;
    while reports.try_recv().is_ok() {}
    {
        let mut paths = delays.write().unwrap();
        let first = paths.get_mut("first").unwrap();
        if partly_working {
            first.clear();
            paths
                .get_mut("second")
                .unwrap()
                .remove(names.last().unwrap());
            paths
                .get_mut("third")
                .unwrap()
                .values_mut()
                .for_each(|delay| *delay = 2500);
        } else if stalled_incumbent {
            first.remove(names.last().unwrap());
            first.values_mut().for_each(|delay| *delay = 2500);
        } else {
            first.remove(name);
            paths.get_mut("third").unwrap().insert(name.clone(), 2500);
        }
        if recovered_reserve {
            paths.get_mut("second").unwrap().insert(name.clone(), 5);
        }
    }
    let confirmed = timeout(Duration::from_secs(8), async {
        let mut confirmed = None;
        for _ in 0..names.len() - usize::from(partly_working) {
            confirmed = reports.recv().await;
        }
        confirmed
    })
    .await?
    .ok_or_else(|| io::Error::other("Reserve never confirmed reachability"))?;
    let checked = timeout(
        Duration::from_millis(1000),
        selected(&runtime, "fast", json!("second")),
    )
    .await
    .map_err(|_| {
        io::Error::other("Waited for pending checks after a usable reserve was confirmed")
    })??;
    let rows = methods(&checked)?;
    ensure(
        rows["first"]["failed"] == if partly_working { names.len() } else { 1 }
            && rows["second"]["failed"] == usize::from(partly_working)
            && rows["second"]["attempts"] == names.len()
            && rows["second"]["unavailable"] != true
            && if stalled_incumbent {
                rows["first"]["attempts"] == 1 && rows["first"]["stale"] == true
            } else {
                rows["third"]["stale"] == true
            },
        || {
            format!(
                "Expected a confirmed failure and a usable reserve while checks were pending: {checked}"
            )
        },
    )?;
    exchange(&mut socks(runtime.socks, name, 443)?, b'B', b"new TCP")?;
    for sequence in 0..50_u32 {
        let bytes = sequence.to_be_bytes();
        udp.send_only(dest, &bytes)?;
        let marker = udp.reply_marker(dest, &bytes)?;
        if marker == b'B' {
            let elapsed = confirmed.elapsed();
            ensure(elapsed < Duration::from_millis(1200), || {
                format!("Live UDP stalled after the reserve was confirmed: {elapsed:?}")
            })?;
            exchange(&mut open, b'A', b"still open")?;
            let pending = if stalled_incumbent {
                "two other checks on the incumbent"
            } else {
                "the third proxy's check"
            };
            println!(
                "TCP and live UDP reached the confirmed reserve in {elapsed:?} while {pending} remained pending."
            );
            return Ok(());
        }
        ensure(marker == b'A', || format!("Unexpected UDP path {marker}"))?;
        sleep(Duration::from_millis(10)).await;
    }
    Err(io::Error::other(
        "Live UDP did not reach the confirmed reserve",
    ))
}

pub(super) async fn tcp_reserve_wait(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
) -> io::Result<()> {
    let name = "reserve-wait.balance.test".to_owned();
    let port = fixture.port()?;
    let root = fixture.root();
    let cert = Arc::new(tls::server(root, &["*.balance.test"])?);
    let ready = BTreeMap::from([(name.clone(), 5)]);
    let delays = Arc::new(RwLock::new(BTreeMap::from([
        ("first", ready.clone()),
        ("third", BTreeMap::new()),
    ])));
    let (observed, mut checks) = mpsc::unbounded_channel();
    let first = path(0, "first", b'A', cert.clone(), &delays, None)?;
    let third = path(0, "third", b'C', cert, &delays, Some(observed))?;
    let (waiting, mut waiting_client) = mpsc::unbounded_channel();
    let (closed, mut closed_client) = mpsc::unbounded_channel();
    let second = http::spawn((HOST, 0).into(), move |mut peer| {
        let waiting = waiting.clone();
        let closed = closed.clone();
        async move {
            peer.read_exact(&mut [0; 3]).await?;
            peer.write_all(&[5, 0]).await?;
            let mut request = [0; 4];
            peer.read_exact(&mut request).await?;
            let length = match request[3] {
                1 => 4,
                3 => usize::from(peer.read_u8().await?),
                _ => return Err(io::Error::other("Unexpected SOCKS address type")),
            };
            peer.read_exact(&mut vec![0; length]).await?;
            if peer.read_u16().await? != port {
                return peer.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            }
            let _ = waiting.send(());
            if peer.read(&mut [0; 16]).await? == 0 {
                let _ = closed.send(());
            }
            Ok(())
        }
    })?;
    let first_fixture = Fixture::new()?;
    let third_fixture = Fixture::new()?;
    let (mut current, mut methods_ports) = Transport::start_paths(
        &first_fixture,
        wrapper,
        xray,
        &[("first".into(), PathKind::Redirect(first.address))],
    )?;
    let (_reserve, third_port) = Transport::start_paths(
        &third_fixture,
        wrapper,
        xray,
        &[("third".into(), PathKind::Redirect(third.address))],
    )?;
    methods_ports.insert("second".into(), second.address.port());
    methods_ports.extend(third_port);
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        root,
        GENERATION,
        &methods_ports,
        resolver.address,
        vec![
            Catalog::new("waiting", domains(std::slice::from_ref(&name)), "first")
                .failover(&METHODS, true)
                .balance("priority"),
        ],
        &[],
        &[],
    )?;
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &config,
        "tcp-reserve-wait",
        Some(&root.join("ca.pem")),
    )?;
    probe::wait(&runtime, GENERATION, 25, |groups| {
        groups.get("waiting").is_some_and(|group| {
            group["selected"] == "first"
                && methods(group).is_ok_and(|rows| {
                    ["second", "third"]
                        .iter()
                        .all(|id| rows.get(id).is_some_and(|row| row["unavailable"] == true))
                })
        })
    })
    .await?;
    current.crash()?;
    let mut client = TcpStream::connect((HOST, runtime.socks)).await?;
    client.write_all(&[5, 1, 0]).await?;
    let mut hello = [0; 2];
    timeout(Duration::from_secs(2), client.read_exact(&mut hello)).await??;
    ensure(hello == [5, 0], || {
        format!("Wrong SOCKS method response: {hello:?}")
    })?;
    client
        .write_all(&[[5, 1, 0].as_slice(), &destination(&name, port)?].concat())
        .await?;
    timeout(Duration::from_secs(2), waiting_client.recv())
        .await?
        .ok_or_else(|| io::Error::other("The second proxy did not hold the TCP handshake"))?;
    delays.write().unwrap().insert("third", ready);
    let confirmed = timeout(Duration::from_secs(3), checks.recv())
        .await?
        .ok_or_else(|| io::Error::other("The third proxy did not confirm reachability"))?;
    timeout(Duration::from_secs(1), async {
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await?;
        ensure(reply[..2] == [5, 0], || {
            format!("Wrong SOCKS connect response: {reply:?}")
        })?;
        client.write_all(b"X").await?;
        client.read_exact(&mut hello).await?;
        ensure(hello == [b'C', b'X'], || {
            format!("Wrong TCP reply from the reserve: {hello:?}")
        })
    })
    .await
    .map_err(|_| io::Error::other("Stalled second proxy delayed the confirmed third proxy"))??;
    let elapsed = confirmed.elapsed();
    timeout(Duration::from_millis(500), closed_client.recv())
        .await?
        .ok_or_else(|| io::Error::other("The stalled second connection remained open"))?;
    println!(
        "Pending TCP reached the newly confirmed third proxy in {elapsed:?}; the stalled handshake closed."
    );
    Ok(())
}

pub(super) async fn tcp_reserve_reselected(
    fixture: &Fixture,
    wrapper: &Path,
    stalled: bool,
) -> io::Result<()> {
    let name = "reselect.balance.test".to_owned();
    let port = fixture.port()?;
    let root = fixture.root();
    let cert = Arc::new(tls::server(root, &["*.balance.test"])?);
    let delays = Arc::new(RwLock::new(BTreeMap::from(
        METHODS.map(|method| (method, BTreeMap::from([(name.clone(), 5)]))),
    )));
    let first = Pause::new();
    let second = Pause::new();
    let mut listeners = BTreeMap::new();
    let mut servers = Vec::new();
    let mut proxies = Vec::new();
    for (index, method) in METHODS.into_iter().enumerate() {
        let server = path(0, method, b'A' + index as u8, cert.clone(), &delays, None)?;
        let remote = server.address;
        let gate = [Some(first.clone()), Some(second.clone()), None][index].clone();
        let proxy = http::spawn((HOST, 0).into(), move |mut peer| {
            let gate = gate.clone();
            async move {
                peer.read_exact(&mut [0; 3]).await?;
                peer.write_all(&[5, 0]).await?;
                let mut header = [0; 4];
                peer.read_exact(&mut header).await?;
                let length = match header[3] {
                    1 => 4,
                    3 => usize::from(peer.read_u8().await?),
                    4 => 16,
                    _ => return Err(io::Error::other("Unexpected SOCKS address type")),
                };
                peer.read_exact(&mut vec![0; length]).await?;
                if peer.read_u16().await? == port
                    && let Some(gate) = gate
                {
                    gate.hold(4).await?;
                    if index == 0 {
                        return peer.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    }
                }
                let mut upstream = TcpStream::connect(remote).await?;
                peer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                tokio::io::copy_bidirectional(&mut peer, &mut upstream).await?;
                Ok(())
            }
        })?;
        listeners.insert(method.to_owned(), proxy.address.port());
        servers.push(server);
        proxies.push(proxy);
    }
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("reselect", domains(std::slice::from_ref(&name)), "first")
                .failover(&METHODS, true)
                .balance("priority"),
        ],
        &[],
        &[],
    )?;
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &config,
        "tcp-reselect",
        Some(&root.join("ca.pem")),
    )?;
    let status = selected(&runtime, "reselect", json!("first")).await?;
    ensure(methods(&status)?["second"]["failed"] == 0, || {
        "The initial reserve was not confirmed".into()
    })?;
    let mut established = socks(runtime.socks, &name, 443)?;
    exchange(&mut established, b'A', b"before")?;
    let mut client = TcpStream::connect((HOST, runtime.socks)).await?;
    client.write_all(&[5, 1, 0]).await?;
    let mut hello = [0; 2];
    timeout(Duration::from_secs(2), client.read_exact(&mut hello)).await??;
    ensure(hello == [5, 0], || "Wrong SOCKS method response".into())?;
    client
        .write_all(&[[5, 1, 0].as_slice(), &destination(&name, port)?, b"X"].concat())
        .await?;
    first.wait(2).await?;
    second.wait(2).await?;
    {
        let mut delays = delays.write().unwrap();
        delays.get_mut("first").unwrap().clear();
        delays.get_mut("second").unwrap().clear();
    }
    first.release();
    timeout(
        Duration::from_millis(600),
        selected(&runtime, "reselect", json!("third")),
    )
    .await??;
    let confirmed = Instant::now();
    if !stalled {
        second.release();
    }
    let response = timeout(Duration::from_millis(500), async {
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await?;
        ensure(reply[..2] == [5, 0], || {
            "Wrong SOCKS connect response".into()
        })?;
        client.read_exact(&mut hello).await?;
        ensure(hello == [b'C', b'X'], || {
            format!("A superseded TCP reserve won after the third was confirmed: {hello:?}")
        })
    })
    .await;
    second.release();
    response.map_err(|_| {
        io::Error::other("The superseded TCP reserve delayed the confirmed third proxy")
    })??;
    exchange(&mut established, b'A', b"after")?;
    println!(
        "The new TCP flow reached the confirmed third proxy in {:?}; the original flow stayed open.",
        confirmed.elapsed()
    );
    Ok(())
}

pub(super) async fn tcp_refusal(fixture: &Fixture, wrapper: &Path, xray: &Path) -> io::Result<()> {
    let root = fixture.root();
    let name = "refusal.balance.test".to_owned();
    let cert = Arc::new(tls::server(root, &["*.balance.test"])?);
    let responding = BTreeMap::from([(name.clone(), 5)]);
    let delays = Arc::new(RwLock::new(BTreeMap::from([
        ("first", responding.clone()),
        ("second", BTreeMap::new()),
        ("third", responding),
    ])));
    let servers = METHODS
        .iter()
        .zip([b'A', b'B', b'C'])
        .map(|(&method, marker)| path(0, method, marker, cert.clone(), &delays, None))
        .collect::<io::Result<Vec<_>>>()?;
    let paths = METHODS
        .iter()
        .zip(&servers)
        .map(|(&method, server)| (method.to_owned(), PathKind::Redirect(server.address)))
        .collect::<Vec<_>>();
    let (_transport, ports) = Transport::start_paths(fixture, wrapper, xray, &paths)?;
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        root,
        GENERATION,
        &ports,
        resolver.address,
        vec![
            Catalog::new("refusal", domains(std::slice::from_ref(&name)), "first")
                .failover(&METHODS, true)
                .balance("priority"),
        ],
        &[],
        &[],
    )?;
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &config,
        "tcp-refusal",
        Some(&root.join("ca.pem")),
    )?;
    probe::wait(&runtime, GENERATION, 25, |groups| {
        groups.get("refusal").is_some_and(|group| {
            group["selected"] == "first"
                && methods(group).is_ok_and(|rows| {
                    rows.get("second")
                        .is_some_and(|row| row["unavailable"] == true)
                        && rows.get("third").is_some_and(|row| {
                            row["attempts"] == 1 && row["failed"] == 0 && row["stale"] != true
                        })
                })
        })
    })
    .await?;
    let mut existing = socks(runtime.socks, &name, 443)?;
    exchange(&mut existing, b'A', b"established TCP")?;
    let rules = root.join("refusal.nft");
    let table = format!("kedrtm_refusal_{}", std::process::id());
    std::fs::write(
        &rules,
        format!(
            "add table inet {table}
add chain inet {table} output {{ type filter hook output priority 0; policy accept; }}
add rule inet {table} output oifname \"lo\" ip daddr {HOST} tcp dport {} tcp flags & syn == syn reject with tcp reset
add rule inet {table} output oifname \"lo\" ip daddr {HOST} tcp dport {} tcp flags & syn == syn drop\n",
            ports["first"], ports["second"],
        ),
    )?;
    let result = std::process::Command::new("nft")
        .arg("-f")
        .arg(&rules)
        .output()?;
    ensure(result.status.success(), || {
        String::from_utf8_lossy(&result.stderr).into_owned()
    })?;
    let started = Instant::now();
    let delivered = socks(runtime.socks, &name, 443)
        .and_then(|mut stream| exchange(&mut stream, b'C', b"new TCP"));
    let elapsed = started.elapsed();
    let retained = exchange(&mut existing, b'A', b"TCP remains open after refusal");
    let cleaned = std::process::Command::new("nft")
        .args(["delete", "table", "inet", &table])
        .output()?;
    ensure(cleaned.status.success(), || {
        String::from_utf8_lossy(&cleaned.stderr).into_owned()
    })?;
    delivered?;
    retained?;
    ensure(elapsed < Duration::from_millis(300), || {
        format!("TCP waited {elapsed:?} for the unavailable second proxy")
    })?;
    println!(
        "New TCP reached the confirmed third proxy in {elapsed:?} after local connection refusal."
    );
    Ok(())
}

pub(super) async fn tcp_reserve_reload(fixture: &Fixture, wrapper: &Path) -> io::Result<()> {
    let root = fixture.root();
    let name = "reserve-reload.balance.test".to_owned();
    let port = fixture.port()?;
    let cert = Arc::new(tls::server(root, &["*.balance.test"])?);
    let ready = BTreeMap::from([(name.clone(), 5)]);
    let delays = Arc::new(RwLock::new(BTreeMap::from([
        ("first", ready.clone()),
        ("second", ready),
    ])));
    let (release, released) = tokio::sync::watch::channel(false);
    let (waiting, mut waiting_client) = mpsc::unbounded_channel::<()>();
    let path_names = ["first", "second"];
    let mut gateways = Vec::new();
    let mut origins = Vec::new();
    let mut ports = BTreeMap::new();
    for (index, method) in path_names.into_iter().enumerate() {
        let origin = path(0, method, b'A' + index as u8, cert.clone(), &delays, None)?;
        let address = origin.address;
        let gate = (index == 1).then(|| (waiting.clone(), released.clone()));
        let gateway = http::spawn((HOST, 0).into(), move |mut peer| {
            let gate = gate.clone();
            async move {
                peer.read_exact(&mut [0; 3]).await?;
                peer.write_all(&[5, 0]).await?;
                let mut request = [0; 4];
                peer.read_exact(&mut request).await?;
                let length = match request[3] {
                    1 => 4,
                    3 => usize::from(peer.read_u8().await?),
                    _ => return Err(io::Error::other("Unexpected SOCKS address type")),
                };
                peer.read_exact(&mut vec![0; length]).await?;
                let ok = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
                if peer.read_u16().await? == port {
                    if let Some((waiting, mut released)) = gate {
                        let _ = waiting.send(());
                        if released.wait_for(|ready| *ready).await.is_ok() {
                            peer.write_all(&ok).await?;
                            return echo_stream(peer, b'B').await;
                        }
                    } else {
                        let _ = peer.read(&mut [0; 1]).await?;
                    }
                    return Ok(());
                }
                let mut upstream = TcpStream::connect(address).await?;
                peer.write_all(&ok).await?;
                tokio::io::copy_bidirectional(&mut peer, &mut upstream).await?;
                Ok(())
            }
        })?;
        ports.insert(method.to_owned(), gateway.address.port());
        gateways.push(gateway);
        origins.push(origin);
    }
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        root,
        GENERATION,
        &ports,
        resolver.address,
        vec![
            Catalog::new("waiting", domains(std::slice::from_ref(&name)), "first")
                .failover(&path_names, true)
                .balance("priority"),
            Catalog::new("other", domains(&["other.fixture.test".into()]), "direct"),
        ],
        &[],
        &[],
    )?;
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &config,
        "tcp-reserve-reload",
        Some(&root.join("ca.pem")),
    )?;
    probe::wait(&runtime, GENERATION, 25, |groups| {
        groups.get("waiting").is_some_and(|group| {
            group["selected"] == "first"
                && methods(group).is_ok_and(|rows| {
                    rows.get("second").is_some_and(|row| {
                        row["attempts"] == 1 && row["failed"] == 0 && row["stale"] != true
                    })
                })
        })
    })
    .await?;
    let mut client = TcpStream::connect((HOST, runtime.socks)).await?;
    client.write_all(&[5, 1, 0]).await?;
    let mut hello = [0; 2];
    timeout(Duration::from_secs(2), client.read_exact(&mut hello)).await??;
    ensure(hello == [5, 0], || {
        format!("Wrong SOCKS method response: {hello:?}")
    })?;
    client
        .write_all(&[[5, 1, 0].as_slice(), &destination(&name, port)?].concat())
        .await?;
    timeout(Duration::from_secs(2), waiting_client.recv())
        .await?
        .ok_or_else(|| io::Error::other("The confirmed reserve did not start its handshake"))?;

    let raw = encode(&json!({"version":3,"rules":[{"domain":"edited.fixture.test"}]}));
    replace(&root.join("other.json"), &raw)?;
    let (status, receipt) = runtime.reload(GENERATION, "other", &raw).await?;
    ensure(status == 200, || {
        format!("Unrelated catalog did not publish: {receipt}")
    })?;
    let started = Instant::now();
    release.send_replace(true);
    timeout(Duration::from_secs(1), async {
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await?;
        ensure(reply[..2] == [5, 0], || {
            format!("Wrong SOCKS connect response: {reply:?}")
        })?;
        client.write_all(b"X").await?;
        client.read_exact(&mut hello).await?;
        ensure(hello == [b'B', b'X'], || {
            format!("Wrong TCP reply from the reserve: {hello:?}")
        })
    })
    .await
    .map_err(|_| {
        io::Error::other("Unrelated catalog reload discarded the connected TCP reserve")
    })??;
    println!(
        "Pending TCP reached the same confirmed reserve {:?} after the unrelated catalog reload.",
        started.elapsed()
    );
    Ok(())
}

pub(super) async fn verify(fixture: &Fixture, wrapper: &Path, xray: &Path) -> io::Result<()> {
    let root = fixture.root();
    let initial = ["a", "b", "c"].map(|prefix| format!("{prefix}.rank.test"));
    let new = ["newa", "newb", "newc"].map(|prefix| format!("{prefix}.rank.test"));
    let closed = ["a", "b", "c"].map(|prefix| format!("{prefix}.closed.test"));
    let cert = Arc::new(tls::server(root, &["*.rank.test", "*.closed.test"])?);
    let delays = Arc::new(RwLock::new(BTreeMap::from([
        ("first", BTreeMap::new()),
        ("second", BTreeMap::from([(initial[0].clone(), 130)])),
        (
            "third",
            BTreeMap::from([(initial[0].clone(), 20), (new[0].clone(), 20)]),
        ),
        (
            "direct",
            BTreeMap::from([
                (initial[0].clone(), 100),
                (new[0].clone(), 100),
                (new[1].clone(), 100),
            ]),
        ),
    ])));
    let _direct = path(443, "direct", b'D', Arc::clone(&cert), &delays, None)?;
    let udp_port = fixture.port()?;
    udp_path(SocketAddr::from((HOST, udp_port)), b'D').await?;
    let mut servers = Vec::new();
    let mut paths = Vec::new();
    for (name, marker) in METHODS.into_iter().zip([b'A', b'B', b'C']) {
        let endpoint = path(0, name, marker, Arc::clone(&cert), &delays, None)?;
        udp_path(endpoint.address, marker).await?;
        paths.push((name.to_owned(), PathKind::Redirect(endpoint.address)));
        servers.push(endpoint);
    }
    let (_xray, mut listeners) = Transport::start_paths(fixture, wrapper, xray, &paths)?;
    let dead_port = fixture.port()?;
    let voice_port = fixture.port()?;
    listeners.insert("dead".to_owned(), dead_port);
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("rank", domains(&initial), "first").failover(&METHODS, false),
            Catalog::new("closed", domains(&closed), "first").failover(&METHODS, true),
            Catalog::new("voice", json!([{"port":voice_port}]), "dead")
                .network("udp")
                .failover(&["dead", "second"], true),
        ],
        &[],
        &[],
    )?;
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &config,
        "selection",
        Some(&root.join("ca.pem")),
    )?;
    let snapshot = selected(&runtime, "rank", json!("third")).await?;
    let rows = methods(&snapshot)?;
    ensure(
        rows.len() == 4
            && rows.contains_key("first")
            && ["second", "third", "direct"].iter().all(|name| {
                rows.get(name).is_some_and(|row| {
                    row["attempts"] == 3 && row["failed"] == 2 && row["latency_ms"].is_number()
                })
            }),
        || format!("The paths did not report equal losses: {rows:?}"),
    )?;
    let delay = |name: &str| rows[name]["latency_ms"].as_u64().unwrap();
    ensure(
        delay("third") < delay("second").min(delay("direct")),
        || format!("Unexpected TLS order: {rows:?}"),
    )?;
    let blocked = selected(&runtime, "closed", Value::Null).await?;
    let seen: Vec<_> = blocked["measurements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["method"].as_str())
        .collect();
    ensure(seen == METHODS.map(Some), || {
        format!("KillSwitch tried an unexpected path: {blocked}")
    })?;
    ensure(
        socks(runtime.socks, &closed[0], 443)
            .is_err_and(|err| err.kind() == io::ErrorKind::ConnectionRefused),
        || "KillSwitch accepted real TCP".into(),
    )?;
    println!("The third proxy won by TLS latency and KillSwitch rejected a real TCP connection.");
    let udp = Flow::start(runtime.socks)?;
    udp.send_via((&initial[0], udp_port), b"old catalog", b'C')?;

    let raw = encode(&json!({"version":3,"rules":domains(&new)}));
    replace(&root.join("rank.json"), &raw)?;
    let (status, receipt) = runtime.reload(GENERATION, "rank", &raw).await?;
    ensure(
        status == 200 && probe::status(&runtime, GENERATION).await?["rank"]["selected"] == "third",
        || format!("Reload did not preserve the reserve: {status} {receipt}"),
    )?;
    let mut open = socks(runtime.socks, &new[0], 443)?;
    exchange(&mut open, b'C', b"retained")?;
    udp.send_via((&initial[0], udp_port), b"removed from catalog", b'D')?;
    udp.send_via((&new[0], udp_port), b"retained probe route", b'C')?;
    let voice = Flow::start(runtime.socks)?;
    let destination = ("192.0.2.98", voice_port);
    voice.send_via(destination, b"fallback from refused transport", b'B')?;
    let stalled = TcpListener::bind((HOST, dead_port)).await?;
    let unrelated_edit = encode(&json!({"version":3,"rules":[
        {"domain_suffix":"closed.test"},{"domain":"other.fixture.test"}
    ]}));
    replace(&root.join("closed.json"), &unrelated_edit)?;
    let (status, receipt) = runtime
        .reload(GENERATION, "closed", &unrelated_edit)
        .await?;
    ensure(status == 200, || {
        format!("Unrelated UDP edit did not publish: {receipt}")
    })?;
    voice.send_via(
        destination,
        b"unrelated policy left fallback in place",
        b'B',
    )?;
    let direct = selected(&runtime, "rank", json!("direct")).await?;
    ensure(
        methods(&direct)?
            .get("direct")
            .is_some_and(|row| row["failed"] == 1),
        || format!("DIRECT did not confirm two targets: {direct}"),
    )?;
    exchange(&mut socks(runtime.socks, &new[0], 443)?, b'D', b"better")?;
    exchange(&mut open, b'C', b"open TCP stays on its route")?;
    udp.send_via((&new[0], udp_port), b"probe moved UDP to direct", b'D')?;
    voice.send_via(destination, b"unrelated probe left fallback in place", b'B')?;
    println!("Catalog reload preserved the reserve. DIRECT won after it confirmed two targets.");
    delays.write().unwrap().insert(
        "first",
        BTreeMap::from([(new[0].clone(), 40), (new[1].clone(), 40)]),
    );
    selected(&runtime, "rank", json!("first")).await?;
    exchange(&mut socks(runtime.socks, &new[0], 443)?, b'A', b"recovered")?;
    udp.send_via((&new[0], udp_port), b"probe restored primary", b'A')?;
    voice.send_via(destination, b"fallback survives another probe change", b'B')?;
    ensure(
        tokio::time::timeout(Duration::from_millis(80), stalled.accept())
            .await
            .is_err(),
        || "An unrelated probe transition retried a stalled UDP proxy".into(),
    )?;
    println!("Probe changes moved their UDP session and left the unrelated UDP fallback in place.");
    Ok(())
}
