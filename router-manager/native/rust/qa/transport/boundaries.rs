use super::{
    catalog_wire::{encode, sha},
    client::{self, DEST, GENERATION, Lab, SLOW, STICKY},
    client_fixture::{Endpoint, Flow, Mode, Pause, client_tls, refused, send, udp_echo},
    dns, dns_cases, ensure,
    fixtures::{Fixture, HOST, read_json, write_json},
    probe::{self, Catalog},
    runtime::{Runtime, TOKEN, config, destination, echo_stream, exchange, replace, socks},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs, io,
    net::{SocketAddr, SocketAddrV4},
    path::Path,
    process::Command,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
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
    let udp = udp_echo().await?;
    let tcp = TcpListener::bind(udp).await?;
    tokio::spawn(async move {
        while let Ok((peer, _)) = tcp.accept().await {
            tokio::spawn(echo_stream(peer, b'T'));
        }
    });
    let unavailable = fixture.port()?;
    let first = root.join("local.json");
    let second = root.join("later.json");
    let initial = rules("initial.fixture.test");
    let retained = rules("keep.test");
    fs::write(&first, &initial)?;
    fs::write(&second, &retained)?;
    let mut baseline: Value = serde_json::from_str(include_str!("../fixtures/baseline-r103.json"))?;
    let policy = &mut baseline["policy"];
    policy["network"]["wan"] = json!("lo");
    policy["network"]["dns"]["upstream"] =
        json!({"type":"udp","server":upstream.address.ip(),"server_port":upstream.address.port()});
    policy["methods"] = json!([{"id":"unavailable","kind":"socks","managed":true,
        "credential_ref":format!("c_{}","1".repeat(32))}]);
    policy["catalogs"] = json!([
        {"id":"local","path":first,"format":"source","fakeip":false},
        {"id":"later","path":second,"format":"source","fakeip":false},
    ]);
    policy["assignments"] = json!([{"catalog":"local","method":"unavailable"}]);
    let path = config(
        &root,
        CATALOG_GENERATION,
        policy,
        &json!({"unavailable":unavailable}),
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
    let endpoint = ("127.0.0.1", udp.port());
    let mut stream = socks(runtime.socks, endpoint.0, endpoint.1)?;
    exchange(&mut stream, b'T', b"before catalog change")?;
    let established = Flow::start(runtime.socks)?;
    established.send(endpoint, b"before catalog change")?;
    let next_first = encode(&json!({"version":3,"rules":[
        {"domain_suffix":"first.test"},{"port":udp.port()}
    ]}));
    let next_second = rules("second.test");
    replace(&first, &next_first)?;
    let a = {
        let runtime = Arc::clone(&runtime);
        let bytes = next_first.clone();
        tokio::spawn(async move { runtime.reload(CATALOG_GENERATION, "local", &bytes).await })
    };
    lan.pause.wait(3).await?;
    established.send(endpoint, b"active flow during check")?;
    Flow::start(runtime.socks)?.send(endpoint, b"new flow during check")?;
    let mut during = socks(runtime.socks, endpoint.0, endpoint.1).map_err(|error| {
        io::Error::other(format!("New TCP connection during DNS check: {error}"))
    })?;
    exchange(&mut during, b'T', b"new TCP during check")?;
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
    exchange(
        &mut stream,
        b'T',
        b"established TCP keeps its catalog route",
    )?;
    ensure(
        socks(runtime.socks, endpoint.0, endpoint.1)
            .is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused),
        || "A new TCP connection used the old route after catalog validation finished".into(),
    )?;
    established
        .socket
        .set_read_timeout(Some(Duration::from_millis(350)))?;
    let outcome = established.send(endpoint, b"committed alternative route");
    ensure(
        outcome.is_err_and(|error| {
            matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            )
        }),
        || "UDP used the old route after catalog validation finished".into(),
    )?;
    println!(
        "Concurrent publication checked all DNS paths and moved UDP and new TCP only after validation."
    );
    Ok(())
}

async fn retry_udp_handoff(
    listener: &TcpListener,
    flow: Flow,
    endpoint: Endpoint,
) -> io::Result<()> {
    let (first, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;
    drop(first);
    ensure(
        tokio::time::timeout(Duration::from_millis(400), listener.accept())
            .await
            .is_err(),
        || "An idle flow kept dialing the reserve".into(),
    )?;
    let relay = async {
        let (control, udp) = accept_udp_association(listener, Duration::ZERO).await?;
        let mut packet = [0; 128];
        let (size, peer) = udp.recv_from(&mut packet).await?;
        ensure(size == 11, || {
            format!("Unexpected handoff packet of {size} bytes")
        })?;
        packet.copy_within(10..size, 11);
        packet[10] = b'R';
        udp.send_to(&packet[..size + 1], peer).await?;
        Ok::<_, io::Error>(control)
    };
    let client = tokio::task::spawn_blocking(move || {
        for sequence in 0u8..60 {
            flow.send_only(endpoint, &[sequence])?;
            let marker = flow.reply_marker(endpoint, &[sequence])?;
            if marker == b'R' {
                return Ok::<_, io::Error>(sequence + 1);
            }
            ensure(marker == b'U', || format!("Unexpected UDP path {marker}"))?;
            std::thread::sleep(Duration::from_millis(30));
        }
        Err(io::Error::other(
            "A live flow stayed on the fallback after the reserve recovered",
        ))
    });
    let (_, replies) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(relay, async { client.await? })
    })
    .await??;
    println!(
        "An idle flow did not retry. After traffic resumed all {replies} UDP requests received their matching reply while the reserve recovered."
    );
    Ok(())
}

async fn accept_udp_association(
    listener: &TcpListener,
    delay: Duration,
) -> io::Result<(TcpStream, UdpSocket)> {
    let mut control = begin_udp_association(listener).await?;
    if !delay.is_zero() {
        let mut unexpected = [0];
        tokio::select! {
            _ = tokio::time::sleep(delay) => (),
            _ = control.read(&mut unexpected) => return Err(io::ErrorKind::ConnectionAborted.into()),
        }
    }
    complete_udp_association(control).await
}

async fn begin_udp_association(listener: &TcpListener) -> io::Result<TcpStream> {
    let (mut control, _) = listener.accept().await?;
    let mut greeting = [0; 3];
    control.read_exact(&mut greeting).await?;
    ensure(greeting == [5, 1, 0], || "Expected a SOCKS greeting".into())?;
    control.write_all(&[5, 0]).await?;
    let mut associate = [0; 10];
    control.read_exact(&mut associate).await?;
    ensure(associate[..4] == [5, 3, 0, 1], || {
        "Expected UDP ASSOCIATE".into()
    })?;
    Ok(control)
}

async fn complete_udp_association(mut control: TcpStream) -> io::Result<(TcpStream, UdpSocket)> {
    let udp = UdpSocket::bind((HOST, 0)).await?;
    let bound = destination("127.0.0.1", udp.local_addr()?.port())?;
    control
        .write_all(&[&[5, 0, 0][..], &bound].concat())
        .await?;
    Ok((control, udp))
}

async fn reject_associations(listener: TcpListener) {
    while let Ok((stream, _)) = listener.accept().await {
        drop(stream);
    }
}

pub(super) async fn udp_outage(
    fixture: &Fixture,
    wrapper: &Path,
    slow_primary: bool,
) -> io::Result<()> {
    let first = TcpListener::bind((HOST, 0)).await?;
    let second = TcpListener::bind((HOST, 0)).await?;
    let listeners = BTreeMap::from([
        ("first".to_owned(), first.local_addr()?.port()),
        ("second".to_owned(), second.local_addr()?.port()),
    ]);
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        fixture.root(),
        CATALOG_GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new(
                "recovery",
                json!([{"network":"udp","ip_cidr":"127.0.0.1/32"}]),
                "first",
            )
            .failover(&["first", "second"], true)
            .network("udp"),
        ],
        &[],
        &[],
    )?;
    let mode = if slow_primary {
        "udp-slow-recovery"
    } else {
        "udp-outage"
    };
    let runtime = Runtime::start(fixture, wrapper, &config, mode, None)?;
    let destination = ("127.0.0.1", fixture.port()?);
    let client = Flow::start(runtime.socks)?;
    client.send_only(destination, b"before")?;
    let (mut original, relay) = tokio::time::timeout(
        Duration::from_secs(3),
        accept_udp_association(&first, Duration::ZERO),
    )
    .await??;
    echo_udp_datagram(&relay, b"before", b'A').await?;
    client.expect_reply(destination, b"before", b'A')?;
    if !slow_primary {
        let mut replies = Vec::new();
        for sequence in 0..64_u8 {
            client.send_only(destination, &[sequence])?;
            replies.push(
                tokio::time::timeout(
                    Duration::from_secs(3),
                    prepare_udp_echo(&relay, &[sequence], b'A'),
                )
                .await??,
            );
        }
        let pid = runtime.pid() as libc::pid_t;
        let signal = |signal| {
            if unsafe { libc::kill(pid, signal) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };
        signal(libc::SIGSTOP)?;
        let queued = tokio::time::timeout(Duration::from_secs(3), async {
            let status = format!("/proc/{pid}/status");
            while !fs::read_to_string(&status)?.contains("State:\tT") {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            for (packet, len, peer) in replies {
                relay.send_to(&packet[..len], peer).await?;
            }
            original.shutdown().await
        })
        .await;
        let resumed = signal(libc::SIGCONT);
        queued??;
        resumed?;
        for sequence in 0..64_u8 {
            client.expect_reply(destination, &[sequence], b'A')?;
        }
        println!("All 64 buffered UDP replies arrived after the SOCKS control connection closed.");
    }
    drop(original);

    // The reserve refuses the first attempt while the policy keeps the chain selected.
    let (refused, _) = tokio::time::timeout(Duration::from_secs(3), second.accept()).await??;
    drop(refused);
    let began = tokio::time::Instant::now();
    for sequence in 0..32_u8 {
        client.send_only(destination, &[sequence])?;
    }
    if slow_primary {
        let second = tokio::spawn(reject_associations(second));
        let result = tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                match accept_udp_association(&first, Duration::from_millis(1150)).await {
                    Ok((_control, relay)) => {
                        check_udp_queue(&relay, &client, destination, b'A').await?;
                        println!("The established client received all 32 queued replies after the slow primary reopened.");
                        return Ok(());
                    }
                    Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => (),
                    Err(error) => return Err(error),
                }
            }
        }).await;
        second.abort();
        return result.map_err(|_| {
            io::Error::other("The slow primary was never allowed to finish its UDP handshake")
        })?;
    }
    let first = tokio::spawn(reject_associations(first));
    let result = async {
        let restored = began + Duration::from_secs(10);
        while let Ok(connection) = tokio::time::timeout_at(restored, second.accept()).await {
            drop(connection?.0);
        }
        let (_control, relay) = tokio::time::timeout(
            Duration::from_secs(3),
            accept_udp_association(&second, Duration::ZERO),
        )
        .await
        .map_err(|_| io::Error::other("Queued UDP datagrams were lost before the reserve reopened"))??;
        check_udp_queue(&relay, &client, destination, b'B').await?;
        println!("The established client received all 32 queued replies in {:?} after the reserve reopened.", restored.elapsed());
        Ok(())
    }.await;
    first.abort();
    result
}

async fn check_udp_queue(
    relay: &UdpSocket,
    client: &Flow,
    destination: Endpoint,
    marker: u8,
) -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(3), async {
        for sequence in 0..32_u8 {
            echo_udp_datagram(relay, &[sequence], marker).await?;
            client.expect_reply(destination, &[sequence], marker)?;
        }
        Ok(())
    })
    .await?
}

async fn echo_udp_datagram(socket: &UdpSocket, expected: &[u8], marker: u8) -> io::Result<()> {
    let (frame, len, peer) = prepare_udp_echo(socket, expected, marker).await?;
    socket.send_to(&frame[..len], peer).await?;
    Ok(())
}

async fn prepare_udp_echo(
    socket: &UdpSocket,
    expected: &[u8],
    marker: u8,
) -> io::Result<([u8; 128], usize, SocketAddr)> {
    let mut frame = [0; 128];
    let (len, peer) = socket.recv_from(&mut frame).await?;
    ensure(frame[..len].get(10..) == Some(expected), || {
        format!("Unexpected queued UDP datagram: {:?}", &frame[..len])
    })?;
    frame.copy_within(10..len, 11);
    frame[10] = marker;
    Ok((frame, len + 1, peer))
}

pub(super) async fn superseded_tcp(fixture: &Fixture, wrapper: &Path) -> io::Result<()> {
    let root = fixture.root().join("tcp-handoff");
    fs::create_dir(&root)?;
    let origin = TcpListener::bind((HOST, 0)).await?;
    let origin_port = origin.local_addr()?.port();
    let stable = TcpListener::bind((HOST, 0)).await?;
    let stable_port = stable.local_addr()?.port();
    let stalled = TcpListener::bind((HOST, 0)).await?;
    let gateway = stalled.local_addr()?.port();
    let selected = root.join("selected.json");
    let other = root.join("other.json");
    let selected_rules = encode(&json!({"version":3,"rules":[{"port":origin_port}]}));
    let other_rules = encode(&json!({"version":3,"rules":[{"port":fixture.port()?}]}));
    fs::write(&selected, &selected_rules)?;
    fs::write(&other, &other_rules)?;
    let mut policy = json!({
        "version":1,"network":{"wan":"lo","lan_devices":["test_lan"],"lan_ipv4":["192.0.2.0/24"]},
        "methods":[{"id":"stalled","kind":"socks","managed":true,"credential_ref":format!("c_{}","1".repeat(32))}],
        "catalogs":[{"id":"selected","path":selected,"format":"source"},{"id":"other","path":other,"format":"source"}],
        "assignments":[{"catalog":"selected","network":"tcp","method":"stalled"},{"catalog":"other","network":"tcp","method":"direct"}]
    });
    let write = |directory: &Path, generation: &str, policy: &Value| {
        config(
            directory,
            generation,
            policy,
            &json!({"stalled":gateway}),
            &json!({"selected":selected,"other":other}),
            &json!({"selected":sha(&selected_rules),"other":sha(&other_rules)}),
        )
    };
    let generations = ["1".repeat(32), "2".repeat(32), "3".repeat(32)];
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &write(&root, &generations[0], &policy)?,
        "tcp-handoff",
        None,
    )?;
    let origin_task =
        tokio::spawn(async move { echo_stream(origin.accept().await?.0, b'A').await });
    let stable_task =
        tokio::spawn(async move { echo_stream(stable.accept().await?.0, b'S').await });
    let result = async {
        let mut existing = socks(runtime.socks, "127.0.0.1", stable_port)?;
        exchange(&mut existing, b'S', b"established TCP")?;
        let mut client = TcpStream::connect((HOST, runtime.socks)).await?;
        client.write_all(&[5, 1, 0]).await?;
        let mut hello = [0; 2];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut hello)).await??;
        ensure(hello == [5, 0], || format!("Wrong SOCKS method response: {hello:?}"))?;
        let request = [[5, 1, 0].as_slice(), &destination("127.0.0.1", origin_port)?].concat();
        client.write_all(&request).await?;
        let (mut abandoned, _) = tokio::time::timeout(Duration::from_secs(2), stalled.accept()).await??;
        tokio::time::timeout(Duration::from_secs(2), abandoned.read_exact(&mut [0; 3])).await??;

        let publish = |index: usize, policy: &Value| -> io::Result<Value> {
            let directory = root.join(&generations[index]);
            fs::create_dir(&directory)?;
            let config = read_json(&write(&directory, &generations[index], policy)?)?;
            Ok(json!({"from":generations[index - 1],"config":config}))
        };
        policy["assignments"][1]["method"] = json!("stalled");
        let (status, reply) = runtime.call("/kedrtm/policy/apply", Some(&publish(1, &policy)?), true).await?;
        ensure(status == 200 && reply["generation"] == generations[1], || reply.to_string())?;
        ensure(tokio::time::timeout(Duration::from_millis(150), stalled.accept()).await.is_err(), ||
            "An unrelated rule restarted the pending SOCKS handshake".into())?;

        policy["assignments"][0]["method"] = json!("direct");
        let (status, reply) = runtime.call("/kedrtm/policy/apply", Some(&publish(2, &policy)?), true).await?;
        ensure(status == 200 && reply["generation"] == generations[2], || reply.to_string())?;
        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(1), async {
            let mut answer = [0; 10];
            client.read_exact(&mut answer).await?;
            ensure(answer[..2] == [5, 0], || format!("TCP setup failed after policy change: {answer:?}"))?;
            client.write_all(b"X").await?;
            client.read_exact(&mut hello).await?;
            ensure(hello == [b'A', b'X'], || format!("Unexpected direct response: {hello:?}"))
        })
        .await
        .map_err(|_| io::Error::other("TCP kept waiting on the superseded SOCKS handshake"))??;
        let elapsed = started.elapsed();
        ensure(tokio::time::timeout(Duration::from_secs(1), abandoned.read(&mut hello)).await?? == 0,
            || "Superseded SOCKS connection remained open".into())?;
        exchange(&mut existing, b'S', b"same established TCP")?;
        println!("Pending TCP reached the newly permitted route in {elapsed:?}; the established stream survived.");
        Ok(())
    }.await;
    origin_task.abort();
    stable_task.abort();
    result
}

async fn superseded_udp(fixture: &Fixture, wrapper: &Path) -> io::Result<()> {
    let root = fixture.root().join("udp-handoff");
    fs::create_dir(&root)?;
    let echo = udp_echo().await?;
    let stalled = TcpListener::bind((HOST, 0)).await?;
    let port = stalled.local_addr()?.port();
    let slot = root.join("udp.json");
    let contents = encode(&json!({"version":3,"rules":[{"port":echo.port()}]}));
    fs::write(&slot, &contents)?;
    let mut policy = json!({
        "version":1,"network":{"wan":"lo","lan_devices":["test_lan"],"lan_ipv4":["192.0.2.0/24"]},
        "methods":[{"id":"stalled","kind":"socks","managed":true,"credential_ref":format!("c_{}","1".repeat(32))}],
        "catalogs":[{"id":"udp","path":slot,"format":"source"}],
        "assignments":[{"catalog":"udp","network":"udp","method":"direct"}]
    });
    let write = |root: &Path, generation: &str, policy: &Value| {
        config(
            root,
            generation,
            policy,
            &json!({"stalled":port}),
            &json!({"udp":slot}),
            &json!({"udp":sha(&contents)}),
        )
    };
    let generations = ["1".repeat(32), "2".repeat(32), "3".repeat(32)];
    let initial = write(&root, &generations[0], &policy)?;
    let endpoint = ("127.0.0.1", echo.port());
    {
        let runtime = Runtime::start(fixture, wrapper, &initial, "udp-retry", None)?;
        let live = Flow::start(runtime.socks)?;
        live.send(endpoint, b"established")?;
        let next = root.join("retry");
        fs::create_dir(&next)?;
        let mut preferred = policy.clone();
        preferred["assignments"][0] = json!({"catalog":"udp","network":"udp","method":"stalled",
            "failover":["stalled"],"balance_mode":"priority","kill_switch":false});
        let config = read_json(&write(&next, &generations[1], &preferred)?)?;
        let body = json!({"from":generations[0],"config":config});
        let (status, reply) = runtime
            .call("/kedrtm/policy/apply", Some(&body), true)
            .await?;
        ensure(
            status == 200 && reply["generation"] == generations[1],
            || reply.to_string(),
        )?;
        retry_udp_handoff(&stalled, live, endpoint).await?;
    }
    let runtime = Runtime::start(fixture, wrapper, &initial, "udp-handoff", None)?;
    let existing = Flow::start(runtime.socks)?;
    existing.send(endpoint, b"established")?;
    let fresh = Flow::start(runtime.socks)?;
    let prefix = [&[0, 0, 0][..], &destination(endpoint.0, endpoint.1)?].concat();
    let publish = |index: usize, config: Value| {
        let runtime = &runtime;
        let generations = &generations;
        async move {
            let body = json!({"from":generations[index-1],"config":config});
            let (status, reply) = runtime
                .call("/kedrtm/policy/apply", Some(&body), true)
                .await?;
            ensure(
                status == 200 && reply["generation"] == generations[index],
                || format!("UDP handoff policy did not apply: {status} {reply}"),
            )
        }
    };
    policy["assignments"][0]["method"] = json!("stalled");
    let next = root.join("pending");
    fs::create_dir(&next)?;
    publish(1, read_json(&write(&next, &generations[1], &policy)?)?).await?;
    let (_stalled_existing, _) =
        tokio::time::timeout(Duration::from_secs(2), stalled.accept()).await??;
    for (flow, payload) in [(&existing, b'A'), (&fresh, b'B')] {
        for sequence in 0..20 {
            flow.socket
                .send(&[prefix.as_slice(), &[payload, sequence]].concat())?;
        }
    }
    let (_stalled_fresh, _) =
        tokio::time::timeout(Duration::from_secs(2), stalled.accept()).await??;
    policy["assignments"][0]["method"] = json!("direct");
    let next = root.join("restored");
    fs::create_dir(&next)?;
    publish(2, read_json(&write(&next, &generations[2], &policy)?)?).await?;
    tokio::task::spawn_blocking(move || -> io::Result<()> {
        for (flow, marker) in [(existing, b'A'), (fresh, b'B')] {
            flow.socket.set_read_timeout(Some(Duration::from_secs(2)))?;
            let mut seen = [false; 20];
            for _ in 0..seen.len() {
                let mut reply = [0; 64];
                let length = flow.socket.recv(&mut reply).map_err(|error| {
                    io::Error::other(format!(
                        "Queued UDP flow {} waited on the obsolete SOCKS handshake: {error}",
                        char::from(marker)
                    ))
                })?;
                let received = &reply[..length];
                ensure(
                    received.starts_with(&prefix)
                        && received.len() == prefix.len() + 3
                        && received[prefix.len()..prefix.len() + 2] == [b'U', marker],
                    || format!("Wrong UDP reply after supersession: {received:?}"),
                )?;
                let sequence = usize::from(received[length - 1]);
                ensure(sequence < seen.len() && !seen[sequence], || {
                    format!("Unexpected UDP sequence: {sequence}")
                })?;
                seen[sequence] = true;
            }
        }
        Ok(())
    })
    .await??;
    println!(
        "Forty queued datagrams survived a superseded SOCKS handshake on existing and new UDP sessions."
    );
    Ok(())
}

pub(super) async fn udp_handoff_lost_active(
    fixture: &Fixture,
    wrapper: &Path,
    resume: bool,
) -> io::Result<()> {
    let first = TcpListener::bind((HOST, 0)).await?;
    let second = TcpListener::bind((HOST, 0)).await?;
    let third = TcpListener::bind((HOST, 0)).await?;
    let listeners = BTreeMap::from([
        ("first".into(), first.local_addr()?.port()),
        ("second".into(), second.local_addr()?.port()),
        ("third".into(), third.local_addr()?.port()),
    ]);
    let resolver = probe::resolver().await?;
    let destination = ("127.0.0.1", fixture.port()?);
    let write = |root: &Path, generation: &str, catalog: &'static str, chain: &[&str]| {
        probe::settings(
            root,
            generation,
            &listeners,
            resolver.address,
            vec![
                Catalog::new(catalog, json!([{"port":destination.1}]), chain[0])
                    .failover(chain, true)
                    .balance("priority")
                    .network("udp"),
            ],
            &[],
            &[],
        )
    };
    let initial = CATALOG_GENERATION;
    let updated = "cccccccccccccccccccccccccccccccc";
    let root = fixture.root();
    let config = write(root, initial, "before", &["first", "second", "third"])?;
    let runtime = Runtime::start(fixture, wrapper, &config, "udp-handoff-lost-active", None)?;
    let client = Flow::start(runtime.socks)?;
    client.send_only(destination, b"before")?;
    let (mut original, relay) = tokio::time::timeout(
        Duration::from_secs(2),
        accept_udp_association(&first, Duration::ZERO),
    )
    .await
    .map_err(|_| io::Error::other("The first UDP proxy did not accept the session"))??;
    echo_udp_datagram(&relay, b"before", b'A').await?;
    client.expect_reply(destination, b"before", b'A')?;

    let next = root.join("handoff-updated");
    fs::create_dir(&next)?;
    let config = read_json(&write(
        &next,
        updated,
        "after",
        &["second", "first", "third"],
    )?)?;
    let (status, reply) = runtime
        .call(
            "/kedrtm/policy/apply",
            Some(&json!({"from":initial,"config":config})),
            true,
        )
        .await?;
    ensure(status == 200 && reply["generation"] == updated, || {
        reply.to_string()
    })?;
    let mut opening = tokio::time::timeout(Duration::from_secs(2), begin_udp_association(&second))
        .await
        .map_err(|_| io::Error::other("The second UDP proxy did not start the handoff"))??;
    client.send_only(destination, b"drain")?;
    tokio::time::timeout(
        Duration::from_secs(1),
        echo_udp_datagram(&relay, b"drain", b'A'),
    )
    .await
    .map_err(|_| io::Error::other("The first UDP proxy stopped draining before it closed"))??;
    client.expect_reply(destination, b"drain", b'A')?;
    let rejected = tokio::spawn(reject_associations(first));
    let started = Instant::now();
    original.shutdown().await?;
    let closed = tokio::time::timeout(Duration::from_secs(1), original.read(&mut [0]))
        .await
        .map_err(|_| io::Error::other("The original control remained open after EOF"))??;
    ensure(closed == 0, || {
        "The original UDP control did not close".into()
    })?;
    for sequence in 0..32_u8 {
        client.send_only(destination, &[sequence])?;
    }
    let marker = if resume { b'B' } else { b'C' };
    let (_control, reserve) = if resume {
        tokio::time::sleep(Duration::from_millis(250)).await;
        complete_udp_association(opening).await?
    } else {
        let result = tokio::time::timeout(
            Duration::from_millis(1600),
            accept_udp_association(&third, Duration::ZERO),
        )
        .await
        .map_err(|_| {
            io::Error::other(
                "Losing the live UDP relay left the third proxy waiting on a stalled handoff",
            )
        })??;
        let closed =
            tokio::time::timeout(Duration::from_millis(300), opening.read(&mut [0])).await??;
        ensure(closed == 0, || {
            "The stalled UDP association remained open".into()
        })?;
        result
    };
    check_udp_queue(&reserve, &client, destination, marker).await?;
    let elapsed = started.elapsed();
    rejected.abort();
    ensure(
        tokio::time::timeout(Duration::from_millis(100), reserve.recv_from(&mut [0; 128]))
            .await
            .is_err(),
        || "The surviving reserve received a replayed UDP datagram".into(),
    )?;
    let method = if resume { "second" } else { "third" };
    println!(
        "The {method} proxy delivered all 32 queued UDP replies in {elapsed:?} after the active relay closed."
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
        .map(|index| {
            Flow::start(runtime.socks)
                .map_err(|error| io::Error::other(format!("Idle UDP association {index}: {error}")))
        })
        .collect::<io::Result<_>>()?;
    let active = Flow::start(runtime.socks)
        .map_err(|error| io::Error::other(format!("Sixteenth UDP association: {error}")))?;
    ensure(
        Flow::start(runtime.socks).is_err_and(|err| err.kind() == io::ErrorKind::ConnectionRefused),
        || "Runtime accepted a 17th UDP association".into(),
    )?;
    if Path::new("/etc/openwrt_release").is_file() {
        use std::io::{Read as _, Write as _};
        let mut vpn = Vec::new();
        for _ in 0..32 {
            let mut socket =
                std::os::unix::net::UnixStream::connect("/var/run/kedrtm-vpn-egress.sock")?;
            socket.set_read_timeout(Some(Duration::from_secs(2)))?;
            socket.write_all(&[2])?;
            let mut reply = [1];
            socket.read_exact(&mut reply)?;
            ensure(reply == [0], || {
                "VPN UDP refused while SOCKS associations were occupied".into()
            })?;
            vpn.push(socket);
        }
    }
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
    Flow::start(runtime.socks)
        .map_err(|error| io::Error::other(format!("Replacement UDP association: {error}")))?
        .send(extra, b"X")?;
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
    lab.slow_reserve.mode(DEST, Mode::Refuse);
    lab.failures(DEST, 1)?;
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
    let reserve = lab.reserve.traffic(DEST);
    ensure(
        reserve == (1, Vec::new())
            && group["selected"] == "first"
            && group["measurements"] == json!([]),
        || {
            format!(
                "Retired probe affected the new catalog or dialled again: {group}; reserve={reserve:?}"
            )
        },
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TcpColdCase {
    Single,
    Chain,
    SlowFirst,
    PrimaryRefused,
}

pub(super) async fn tcp_cold_reserve(
    fixture: &Fixture,
    wrapper: &Path,
    case: TcpColdCase,
) -> io::Result<()> {
    let chained = matches!(case, TcpColdCase::Chain | TcpColdCase::SlowFirst);
    let slow_first = case == TcpColdCase::SlowFirst;
    let primary_refused = case == TcpColdCase::PrimaryRefused;
    let early_data = chained || primary_refused;
    let direct = TcpListener::bind((HOST, 0)).await?;
    let destination_port = direct.local_addr()?.port();
    let primary = TcpListener::bind((HOST, 0)).await?;
    let reserve = TcpListener::bind((HOST, 0)).await?;
    let mut listeners = BTreeMap::from([
        ("primary".to_owned(), primary.local_addr()?.port()),
        ("reserve".to_owned(), reserve.local_addr()?.port()),
    ]);
    let mut chain = vec!["primary"];
    let mut silent = Vec::new();
    if chained {
        for name in ["silent_first", "silent_second"] {
            let listener = TcpListener::bind((HOST, 0)).await?;
            listeners.insert(name.to_owned(), listener.local_addr()?.port());
            chain.push(name);
            silent.push(listener);
        }
    }
    chain.push("reserve");
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        fixture.root(),
        CATALOG_GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new(
                "cold_reserve",
                json!([{"port":destination_port}]),
                "primary",
            )
            .network("tcp")
            .failover(&chain, true)
            .balance("priority"),
        ],
        &[],
        &[],
    )?;
    let runtime = Runtime::start(fixture, wrapper, &config, "tcp-cold-reserve", None)?;
    ensure(
        probe::status(&runtime, CATALOG_GENERATION).await?["cold_reserve"]["waiting_for_targets"]
            == true,
        || "The reserve already had an active probe target".into(),
    )?;
    let request = async move |listener: &TcpListener| -> io::Result<TcpStream> {
        let (mut peer, _) = listener.accept().await?;
        peer.read_exact(&mut [0; 3]).await?;
        peer.write_all(&[5, 0]).await?;
        let mut request = [0; 10];
        peer.read_exact(&mut request).await?;
        ensure(request[8..] == destination_port.to_be_bytes(), || {
            "The cold reserve fixture received an unexpected probe".into()
        })?;
        Ok(peer)
    };
    let stall = async move |mut peer: TcpStream| {
        ensure(peer.read(&mut [0; 1]).await? == 0, || {
            "The stalled proxy received client data".into()
        })
    };
    let accept = async move |mut peer: TcpStream, marker: u8| {
        peer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let mut payload = [0];
        peer.read_exact(&mut payload).await?;
        peer.write_all(&[marker, payload[0]]).await?;
        ensure(peer.read(&mut payload).await? == 0, || {
            "Client data was replayed on the reserve".into()
        })
    };
    let mut pending = tokio::task::JoinSet::new();
    let reserve_waiting = Arc::new(tokio::sync::Notify::new());
    let refusal = Arc::clone(&reserve_waiting);
    pending.spawn(async move {
        if early_data {
            let mut peer = request(&primary).await?;
            peer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            tokio::spawn(echo_stream(peer, b'P'));
        }
        let mut peer = request(&primary).await?;
        if primary_refused {
            refusal.notified().await;
            peer.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await
        } else {
            stall(peer).await
        }
    });
    for (index, listener) in silent.into_iter().enumerate() {
        pending.spawn(async move {
            let peer = request(&listener).await?;
            if slow_first && index == 0 {
                tokio::time::sleep(Duration::from_millis(900)).await;
                accept(peer, b'S').await
            } else {
                stall(peer).await
            }
        });
    }
    let redial = Arc::new(AtomicBool::new(false));
    let duplicate = Arc::clone(&redial);
    let echo = tokio::spawn(async move {
        let mut peer = request(&reserve).await?;
        if primary_refused {
            reserve_waiting.notify_one();
            tokio::select! {
                duplicate_dial = reserve.accept() => {
                    duplicate_dial?;
                    duplicate.store(true, Relaxed);
                    return Err(io::Error::other("The first reserve received a duplicate dial"));
                }
                _ = tokio::time::sleep(Duration::from_millis(450)) => (),
            }
        }
        if early_data {
            return accept(peer, b'R').await;
        }
        peer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        echo_stream(peer, b'R').await
    });
    let mut established = if early_data {
        let mut stream = socks(runtime.socks, "127.0.0.1", destination_port)?;
        exchange(&mut stream, b'P', b"before the TCP outage")?;
        Some(stream)
    } else {
        None
    };
    let mut client = TcpStream::connect((HOST, runtime.socks)).await?;
    client.write_all(&[5, 1, 0]).await?;
    let mut hello = [0; 2];
    tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut hello)).await??;
    ensure(hello == [5, 0], || {
        format!("Wrong SOCKS method response: {hello:?}")
    })?;
    let started = Instant::now();
    client
        .write_all(
            &[
                [5, 1, 0].as_slice(),
                &destination("127.0.0.1", destination_port)?,
                if early_data { b"X" } else { b"" },
            ]
            .concat(),
        )
        .await?;
    let limit = if primary_refused {
        Duration::from_millis(1400)
    } else if chained {
        Duration::from_millis(2400)
    } else {
        Duration::from_secs(1)
    };
    let outcome = tokio::time::timeout(limit, async {
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await?;
        ensure(reply[..2] == [5, 0], || {
            format!("Wrong SOCKS connect response: {reply:?}")
        })?;
        if !early_data {
            client.write_all(b"X").await?;
        }
        client.read_exact(&mut hello).await?;
        let marker = if slow_first { b'S' } else { b'R' };
        ensure(hello == [marker, b'X'], || {
            format!("Wrong TCP reply from the reserve: {hello:?}")
        })
    })
    .await;
    ensure(!redial.load(Relaxed), || {
        "A pending TCP reserve was discarded when the primary refused".into()
    })?;
    outcome.map_err(|_| {
        io::Error::other(if chained {
            "A healthy TCP reserve waited behind stalled SOCKS handshakes"
        } else {
            "The unmeasured proxy waited for the primary SOCKS timeout"
        })
    })??;
    let elapsed = started.elapsed();
    drop(client);
    tokio::time::timeout(Duration::from_secs(1), async {
        while let Some(done) = pending.join_next().await {
            done??;
        }
        Ok::<(), io::Error>(())
    })
    .await??;
    ensure(
        tokio::time::timeout(Duration::from_millis(100), direct.accept())
            .await
            .is_err(),
        || "KillSwitch opened a direct connection during the cold handoff".into(),
    )?;
    if slow_first {
        echo.abort();
        ensure(echo.await.is_err_and(|error| error.is_cancelled()), || {
            "The slow first reserve should have won before the last dial".into()
        })?;
    } else {
        echo.await??;
    }
    if let Some(stream) = &mut established {
        exchange(stream, b'P', b"open TCP after the outage")?;
        if primary_refused {
            println!(
                "The pending TCP reserve completed in {elapsed:?} after the primary refused. Its SOCKS dial and early client data arrived once, KillSwitch held, and the original TCP connection stayed open."
            );
            return Ok(());
        }
        if slow_first {
            println!(
                "The first reserve completed late in {elapsed:?} and still won while the next reserve was pending. The early byte arrived once and the original TCP connection stayed open."
            );
            return Ok(());
        }
        println!(
            "The fourth proxy handled TCP in {elapsed:?} while three SOCKS handshakes were stalled. The early byte arrived once, KillSwitch held, and the open TCP connection stayed on its proxy."
        );
        return Ok(());
    }
    println!(
        "An explicit proxy without probe results handled the cold TCP handoff in {elapsed:?}."
    );
    Ok(())
}

pub(super) async fn tcp_direct_reserve(fixture: &Fixture, wrapper: &Path) -> io::Result<()> {
    let root = fixture.root().join("tcp-setup");
    fs::create_dir(&root)?;
    let origin = TcpListener::bind((HOST, 0)).await?;
    let port = origin.local_addr()?.port();
    let stalled_origin = TcpListener::bind((HOST, 0)).await?;
    let stalled_port = stalled_origin.local_addr()?.port();
    let blocked_origin = TcpListener::bind((HOST, 0)).await?;
    let blocked_port = blocked_origin.local_addr()?.port();
    let slow_origin = TcpListener::bind((HOST, 0)).await?;
    let slow_port = slow_origin.local_addr()?.port();
    let unavailable_origin = TcpListener::bind((HOST, 0)).await?;
    let unavailable_port = unavailable_origin.local_addr()?.port();
    let gateway = TcpListener::bind((HOST, 0)).await?;
    let gateway_port = gateway.local_addr()?.port();
    let origin_tasks = [origin, stalled_origin].map(|listener| {
        tokio::spawn(async move {
            let (peer, _) = listener.accept().await?;
            echo_stream(peer, b'D').await
        })
    });
    let (closed, mut stalled_closed) = tokio::sync::mpsc::unbounded_channel();
    let gateway_task = tokio::spawn(async move {
        while let Ok((mut peer, _)) = gateway.accept().await {
            let closed = closed.clone();
            tokio::spawn(async move {
                let mut hello = [0; 3];
                peer.read_exact(&mut hello).await?;
                peer.write_all(&[5, 0]).await?;
                let mut request = [0; 10];
                peer.read_exact(&mut request).await?;
                let port = u16::from_be_bytes(request[8..].try_into().unwrap());
                if port == stalled_port {
                    if peer.read(&mut hello).await? == 0 {
                        let _ = closed.send(());
                    }
                    return Ok(());
                }
                if port == slow_port || port == unavailable_port {
                    tokio::time::sleep(if port == slow_port {
                        Duration::from_millis(650)
                    } else {
                        Duration::from_millis(1300)
                    })
                    .await;
                    peer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    return echo_stream(peer, b'P').await;
                }
                if port == blocked_port {
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                }
                peer.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await
            });
        }
    });
    let result = async {
        let resolver = probe::resolver().await?;
        let config = probe::settings(
            &root,
            CATALOG_GENERATION,
            &BTreeMap::from([("primary".to_owned(), gateway_port)]),
            resolver.address,
            vec![
                Catalog::new("reject", json!([{"port":port}]), "primary")
                    .network("tcp")
                    .failover(&["primary"], false),
                Catalog::new("stall", json!([{"port":stalled_port}]), "primary")
                    .network("tcp")
                    .failover(&["primary"], false),
                Catalog::new("blocked", json!([{"port":blocked_port}]), "primary")
                    .network("tcp")
                    .failover(&["primary"], true),
                Catalog::new("slow", json!([{"port":slow_port}]), "primary")
                    .network("tcp")
                    .failover(&["primary"], false),
                Catalog::new(
                    "unavailable_direct",
                    json!([{"port":unavailable_port}]),
                    "primary",
                )
                .network("tcp")
                .failover(&["primary"], false),
            ],
            &[],
            &[],
        )?;
        let runtime = Runtime::start(fixture, wrapper, &config, "tcp-setup", None)?;
        for (port, payload) in [(port, &b"rejected"[..]), (stalled_port, &b"stalled"[..])] {
            let started = Instant::now();
            let mut connection = socks(runtime.socks, "127.0.0.1", port).map_err(|error| {
                io::Error::other(format!("TCP {}: {error}", String::from_utf8_lossy(payload)))
            })?;
            exchange(&mut connection, b'D', payload)?;
            let elapsed = started.elapsed();
            if port == stalled_port {
                ensure(elapsed < Duration::from_millis(1750), || {
                    format!("Stalled SOCKS handshake delayed permitted DIRECT for {elapsed:?}")
                })?;
            }
            println!(
                "TCP {} failed over in {elapsed:?}",
                String::from_utf8_lossy(payload)
            );
        }
        ensure(
            tokio::time::timeout(Duration::from_secs(1), stalled_closed.recv())
                .await?
                .is_some(),
            || "The stalled proxy was not closed before client traffic".into(),
        )?;
        let mut slow = socks(runtime.socks, "127.0.0.1", slow_port)?;
        exchange(&mut slow, b'P', b"slow proxy won")?;
        ensure(
            tokio::time::timeout(Duration::from_millis(100), slow_origin.accept())
                .await
                .is_err(),
            || "DIRECT opened before the slow proxy finished".into(),
        )?;
        drop(unavailable_origin);
        let mut slow = socks(runtime.socks, "127.0.0.1", unavailable_port)?;
        exchange(&mut slow, b'P', b"proxy survived refused DIRECT")?;
        ensure(
            socks(runtime.socks, "127.0.0.1", blocked_port).is_err(),
            || "KillSwitch allowed TCP failover to DIRECT".into(),
        )?;
        ensure(
            tokio::time::timeout(Duration::from_millis(100), blocked_origin.accept())
                .await
                .is_err(),
            || "KillSwitch dialed the DIRECT origin".into(),
        )?;
        println!("Slow proxy and refused DIRECT controls passed; KillSwitch kept DIRECT closed.");
        Ok(())
    }
    .await;
    gateway_task.abort();
    for task in origin_tasks {
        task.abort();
    }
    result
}

async fn missing_interface(fixture: &Fixture, wrapper: &Path) -> io::Result<()> {
    let root = fixture.root().join("missing-interface");
    fs::create_dir(&root)?;
    let tcp = TcpListener::bind((HOST, 0)).await?;
    let port = tcp.local_addr()?.port();
    let udp = udp_echo().await?;
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        &root,
        CATALOG_GENERATION,
        &BTreeMap::new(),
        resolver.address,
        vec![
            Catalog::new("tunnel", json!([{"port":[port,udp.port()]}]), "gone")
                .failover(&["gone", "reserve"], true),
        ],
        &[
            json!({"id":"gone","kind":"amnezia","interface":"qa-missing"}),
            json!({"id":"reserve","kind":"warp","interface":"lo"}),
        ],
        &[],
    )?;
    let runtime = Runtime::start(fixture, wrapper, &config, "missing-interface", None)?;
    let origin = tokio::spawn(async move { echo_stream(tcp.accept().await?.0, b'R').await });
    let started = Instant::now();
    exchange(&mut socks(runtime.socks, "127.0.0.1", port)?, b'R', b"tcp")?;
    origin.await.map_err(io::Error::other)??;
    let flow = Flow::start(runtime.socks)?;
    for i in 0u32..32 {
        flow.send(("127.0.0.1", udp.port()), &i.to_be_bytes())?;
    }
    println!(
        "An absent tunnel interface failed over with KillSwitch enabled: TCP and 32 ordered UDP replies in {:?}.",
        started.elapsed()
    );
    Ok(())
}

pub(super) async fn verify(fixture: &Fixture, wrapper: &Path, xray: &Path) -> io::Result<()> {
    missing_interface(fixture, wrapper).await?;
    tcp_direct_reserve(fixture, wrapper).await?;
    dns_with_idle_tcp(fixture, wrapper).await?;
    tcp_descriptor_pressure(fixture, wrapper).await?;
    resolver_change(fixture, wrapper).await?;
    concurrent(fixture, wrapper).await?;
    superseded_udp(fixture, wrapper).await?;
    let mut lab = client::start(fixture, wrapper, xray, true).await?;
    retired(fixture, &mut lab).await
}

async fn resolver_change(fixture: &Fixture, wrapper: &Path) -> io::Result<()> {
    let root = fixture.root().join("resolver-change");
    let upstream = probe::resolver().await?;
    let assigned = probe::resolver().await?;
    let (path, slot) = dns_cases::setup(
        &root,
        &json!({"upstream":dns_cases::server("udp", upstream.address)}),
        None,
        None,
    )?;
    let origin = TcpListener::bind((HOST, 0)).await?;
    let port = origin.local_addr()?.port();
    let udp_origin = UdpSocket::bind((HOST, port)).await?;
    let (observed, mut peers) = tokio::sync::mpsc::channel(2);
    let udp_echo = tokio::spawn(async move {
        let mut bytes = [0; 128];
        bytes[0] = b'U';
        for _ in 0..2 {
            let (len, peer) = udp_origin.recv_from(&mut bytes[1..]).await?;
            observed.send(peer).await.map_err(io::Error::other)?;
            udp_origin.send_to(&bytes[..len + 1], peer).await?;
        }
        Ok::<(), io::Error>(())
    });
    let catalog = encode(&json!({"version":3,"rules":[{"port":port}]}));
    fs::write(slot, &catalog)?;
    let mut settings = read_json(&path)?;
    settings["control_token"] = json!(TOKEN);
    settings["hashes"]["local"] = json!(sha(&catalog));
    write_json(&path, &settings)?;
    let runtime = Runtime::start(fixture, wrapper, &path, "resolver-change", None)?;
    let echo = tokio::spawn(async move {
        let (peer, _) = origin.accept().await?;
        echo_stream(peer, b'T').await
    });
    let result = async {
        let mut established = socks(runtime.socks, "127.0.0.1", port)?;
        exchange(&mut established, b'T', b"before resolver change")?;
        let udp = Flow::start(runtime.socks)?;
        udp.send(("127.0.0.1", port), b"before resolver change")?;
        let mut policy = read_json(&root.join("policy.json"))?;
        policy["assignments"][0]["dns"] = dns_cases::server("udp", assigned.address);
        let updated = root.join("policy-with-new-resolver.json");
        write_json(&updated, &policy)?;
        settings["policy"] = json!(updated);
        settings["generation"] = json!(GENERATION);
        let (status, receipt) = runtime
            .call(
                "/kedrtm/policy/apply",
                Some(&json!({"from":CATALOG_GENERATION,"config":settings})),
                true,
            )
            .await?;
        ensure(status == 200 && receipt["generation"] == GENERATION, || {
            format!("Resolver change did not publish: {status} {receipt}")
        })?;
        udp.send(("127.0.0.1", port), b"after resolver change")?;
        ensure(
            peers.try_recv().map_err(io::Error::other)?
                == peers.try_recv().map_err(io::Error::other)?,
            || "Changing the resolver changed the source port of an IP-addressed UDP stream".into(),
        )?;
        exchange(&mut established, b'T', b"after resolver change").map_err(|error| {
            io::Error::other(format!(
                "Resolver change interrupted an established TCP flow: {error}"
            ))
        })
    }
    .await;
    udp_echo.abort();
    echo.abort();
    result?;
    println!(
        "Changing DNS kept the established TCP stream open and the IP-addressed UDP source port stable."
    );
    Ok(())
}

async fn tcp_descriptor_pressure(fixture: &Fixture, wrapper: &Path) -> io::Result<()> {
    let resolver = probe::resolver().await?;
    let (config, _) = dns_cases::setup(
        &fixture.root().join("tcp-descriptor-pressure"),
        &json!({"upstream":dns_cases::server("udp", resolver.address)}),
        None,
        None,
    )?;
    let mut command = Command::new("sh");
    command
        .args(["-c", "ulimit -n 96; exec \"$@\"", "sh"])
        .arg(wrapper)
        .arg("core-run")
        .arg(&config);
    let runtime = Runtime::launch(fixture, "tcp-descriptor-pressure", &mut command)?;
    let origin = TcpListener::bind((HOST, 0)).await?;
    let port = origin.local_addr()?.port();
    let destination = tokio::spawn(async move {
        let (peer, _) = origin.accept().await?;
        echo_stream(peer, b'T').await
    });
    let result = async {
        let mut established = socks(runtime.socks, "127.0.0.1", port)?;
        exchange(&mut established, b'T', b"before pressure")?;
        let mut pending = Vec::new();
        for _ in 0..96 {
            match TcpStream::connect((HOST, runtime.socks)).await {
                Ok(stream) => pending.push(stream),
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => break,
                Err(error) => return Err(error),
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        exchange(&mut established, b'T', b"during pressure").map_err(|error| {
            io::Error::other(format!(
                "Descriptor pressure interrupted an established TCP flow: {error}"
            ))
        })?;
        let (code, _) =
            tokio::time::timeout(Duration::from_secs(2), runtime.call(HEALTH, None, false))
                .await??;
        ensure(code == 200, || {
            format!("Core health under descriptor pressure: {code}")
        })?;
        let mut queued = pending
            .pop()
            .ok_or_else(|| io::Error::other("No queued SOCKS client"))?;
        queued.write_all(&[5, 1, 0]).await?;
        drop(pending);
        let mut reply = [0; 2];
        tokio::time::timeout(Duration::from_secs(2), queued.read_exact(&mut reply)).await??;
        ensure(reply == [5, 0], || {
            format!("SOCKS greeting after capacity returned: {reply:?}")
        })
    }
    .await;
    destination.abort();
    result?;
    println!("Descriptor pressure left the established TCP flow and core health available.");
    Ok(())
}

async fn dns_with_idle_tcp(fixture: &Fixture, wrapper: &Path) -> io::Result<()> {
    let resolver = probe::resolver().await?;
    let (config, _) = dns_cases::setup(
        &fixture.root().join("dns-with-idle-tcp"),
        &json!({"upstream":dns_cases::server("udp", resolver.address)}),
        None,
        None,
    )?;
    let runtime = Runtime::start(fixture, wrapper, &config, "dns-with-idle-tcp", None)?;
    let address = dns_cases::address(&runtime)?;
    let mut connections = Vec::new();
    for _ in 0..256 {
        connections.push(TcpStream::connect(address).await?);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    dns::check(address, false, "udp-with-idle-tcp.real.test", HOST).map_err(|error| {
        io::Error::other(format!(
            "DNS UDP did not answer with idle TCP connections: {error}"
        ))
    })?;
    drop(connections);
    println!("DNS answered UDP while TCP clients held their connections idle.");
    Ok(())
}
