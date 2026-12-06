use super::{
    client_fixture::{
        ClientTls, Endpoint, Flow, Gate, Mode, Pause, client_config, client_tls,
        client_tls_with_extra_record, expect_no_reply, refused, send, udp_echo,
    },
    ensure,
    fixtures::{Fixture, HOST, Service, read_json},
    http,
    probe::{self, Catalog},
    resolver_fixture::Resolver,
    runtime::{PathKind, Runtime, Transport, socks},
    tls,
};
use rustls::ClientConfig;
use serde_json::{Value, json};
use std::{
    io::{self, Read, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{io::AsyncWriteExt, sync::Semaphore};
use tokio_rustls::TlsAcceptor;

pub(super) const GENERATION: &str = "33333333333333333333333333333333";
pub(super) const DEST: Endpoint = ("local.test", 9443);
pub(super) const SLOW: Endpoint = ("slow.test", 9444);
const REFUSED: Endpoint = ("refused.test", 9445);
pub(super) const STICKY: Endpoint = ("sticky.test", 9446);
const SHARED: Endpoint = ("shared.test", 9447);

pub(super) struct Lab {
    pub(super) runtime: Runtime,
    pub(super) first: Gate,
    pub(super) reserve: Gate,
    pub(super) slow_reserve: Gate,
    pub(super) tls: Arc<ClientConfig>,
    _transport: Service,
    _resolver: Resolver,
    holds: Arc<AtomicUsize>,
    held: Arc<tokio::sync::Semaphore>,
    _gateway: http::Server,
}

impl Lab {
    pub(super) async fn group(&self, route: &str) -> io::Result<Value> {
        let rows = probe::state(&self.runtime, GENERATION).await?;
        rows.get(format!("kedrtm-chain-{route}"))
            .cloned()
            .ok_or_else(|| io::Error::other(format!("Missing probe group {route}: {rows}")))
    }

    async fn sample(
        &self,
        route: &str,
        method: &str,
        condition: impl Fn(&Value) -> bool,
    ) -> io::Result<Value> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let report = self.group(route).await?;
            if let Some(row) = report["measurements"].as_array().and_then(|rows| {
                rows.iter()
                    .find(|row| row["method"] == method && condition(row))
            }) {
                return Ok(row.clone());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("No {method} sample for {route}: {report}"),
                ));
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    pub(super) fn client(&self, endpoint: Endpoint, bytes: &[u8], marker: u8) -> io::Result<()> {
        send(
            &mut client_tls(self.runtime.socks, &self.tls, endpoint)?,
            bytes,
            marker,
        )
    }

    pub(super) fn failures(&self, endpoint: Endpoint, count: usize) -> io::Result<()> {
        for _ in 0..count {
            refused(self.runtime.socks, &self.tls, endpoint)?;
        }
        Ok(())
    }
}

fn rule((host, port): Endpoint) -> Value {
    json!({"domain":host,"port":port})
}

fn stage(row: &Value, name: &str) -> bool {
    row["failed"] == 1 && row["failures"][0]["stage"] == name
}

async fn passive(lab: &Lab) -> io::Result<()> {
    ensure(
        lab.group("tcp-client").await?["waiting_for_targets"] == true
            && lab.group("tcp-client").await?["traffic"].is_null()
            && lab.first.traffic(DEST).0 == 0
            && lab.reserve.traffic(DEST).0 == 0,
        || "Passive path reported a sample before client traffic".into(),
    )?;
    lab.client(DEST, b"success", b'A')?;
    lab.sample("tcp-client", "first", |row| {
        row["failed"] == 0 && row["latency_ms"].as_u64().is_some_and(|ms| ms >= 1)
    })
    .await?;
    let traffic = lab.group("tcp-client").await?["traffic"].clone();
    ensure(
        traffic[0]["method"] == "first" && traffic[0]["attempts"] == 1 && traffic[0]["failed"] == 0,
        || format!("Client attempts or failures were folded into a synthetic sample: {traffic}"),
    )?;
    lab.first.mode(DEST, Mode::Refuse);
    let started = Instant::now();
    lab.failures(DEST, 1)?;
    lab.sample("tcp-client", "reserve", |row| {
        row["attempts"] == 1 && row["failed"] == 0
    })
    .await?;
    let first = lab.first.traffic(DEST);
    let reserve = lab.reserve.traffic(DEST);
    ensure(
        first == (4, vec![b"success".to_vec()]) && reserve == (2, Vec::new()),
        || format!("Unexpected TLS attempts or duplicate client body: {first:?} {reserve:?}"),
    )?;
    println!(
        "A single failed client triggered two independent TLS checks and a switch in {:?}.",
        started.elapsed()
    );

    lab.first.mode(SLOW, Mode::SlowOnce);
    send(
        &mut client_tls_with_extra_record(lab.runtime.socks, &lab.tls, SLOW)?,
        b"late",
        b'A',
    )?;
    lab.sample("tcp-slow", "reserve", |row| {
        row["attempts"] == 1 && row["failed"] == 0
    })
    .await?;
    ensure(
        lab.group("tcp-slow").await?["selected"] == "first"
            && lab.first.traffic(SLOW) == (2, vec![b"late".to_vec()])
            && lab.reserve.traffic(SLOW) == (1, Vec::new()),
        || "A single late response changed routes or delivered its payload more than once".into(),
    )?;
    let traffic = lab.group("tcp-slow").await?["traffic"].clone();
    ensure(
        traffic[0]["attempts"] == 1 && traffic[0]["failed"] == 0,
        || format!("A late reply was reported as a client failure: {traffic}"),
    )?;
    ensure(
        socks(lab.runtime.socks, REFUSED.0, REFUSED.1)
            .is_err_and(|err| err.kind() == io::ErrorKind::ConnectionRefused),
        || "Closed port accepted a TCP connection".into(),
    )?;
    lab.sample("tcp-refused", "bound", |row| stage(row, "tcp_connect"))
        .await?;
    println!(
        "A late first response was measured without closing the stream. Refused TCP connect was recorded separately."
    );

    lab.first.mode(SLOW, Mode::RefuseOnce);
    lab.failures(SLOW, 1)?;
    lab.sample("tcp-slow", "reserve", |row| {
        lab.reserve.traffic(SLOW).0 == 2 && row["attempts"] == 1 && row["failed"] == 0
    })
    .await?;
    ensure(lab.group("tcp-slow").await?["selected"] == "first", || {
        "A single failed flow switched the group even though both probe paths passed".into()
    })?;
    lab.holds.store(1, Ordering::SeqCst);
    let edge = lab.runtime.socks;
    let tls = lab.tls.clone();
    let started = Instant::now();
    let pending = tokio::task::spawn_blocking(move || {
        send(
            &mut client_tls(edge, &tls, SLOW)?,
            b"verified reserve",
            b'B',
        )
    });
    tokio::time::timeout(Duration::from_secs(2), pending)
        .await
        .map_err(|_| {
            io::Error::other("A clean passive reserve waited for the primary SOCKS timeout")
        })???;
    ensure(
        lab.holds.load(Ordering::SeqCst) == 0
            && lab.reserve.traffic(SLOW) == (3, vec![b"verified reserve".to_vec()]),
        || "The clean passive reserve did not receive exactly one client body".into(),
    )?;
    println!(
        "A reserve verified by passive probes completed the held new TCP handshake in {:?}.",
        started.elapsed()
    );
    Ok(())
}

async fn failover(lab: &Lab) -> io::Result<()> {
    let edge = lab.runtime.socks;
    {
        let mut sticky = client_tls(edge, &lab.tls, STICKY)?;
        let udp = Flow::start(edge)?;
        ensure(
            lab.group("udp-client").await?["selected"] == "voice",
            || "Expected independent UDP path".into(),
        )?;
        udp.send(DEST, b"old udp")?;
        send(&mut sticky, b"old tcp", b'A')?;
        // Hold only these new SOCKS handshakes. The control client below can
        // still reach the primary, fail, and trigger passive verification.
        const CLIENTS: usize = 8;
        lab.holds.store(CLIENTS, Ordering::SeqCst);
        let mut waiting = tokio::task::JoinSet::new();
        for i in 0..CLIENTS {
            let tls = lab.tls.clone();
            waiting.spawn_blocking(move || {
                send(&mut client_tls(edge, &tls, STICKY)?, &[i as u8], b'B')
            });
        }
        tokio::time::timeout(
            Duration::from_secs(2),
            lab.held.acquire_many(CLIENTS as u32),
        )
        .await?
        .unwrap()
        .forget();
        let held_reserve = Pause::new();
        let held_third = Pause::new();
        lab.reserve.mode(DEST, Mode::Hold(held_reserve.clone()));
        lab.slow_reserve.mode(DEST, Mode::Hold(held_third.clone()));
        lab.first.mode(DEST, Mode::Refuse);
        let failed = Instant::now();
        lab.failures(DEST, 1)?;
        held_third.wait(2).await?;
        held_reserve.release();
        let switched = tokio::time::timeout(
            Duration::from_secs(1),
            lab.sample("tcp-client", "reserve", |row| {
                row["attempts"] == 1 && row["failed"] == 0
            }),
        )
        .await;
        held_third.release();
        switched
            .map_err(|_| io::Error::other("Passive failover waited for a silent third proxy"))??;
        let published = Instant::now();
        println!(
            "Passive failover verified the working reserve twice and switched in {:?} while the third proxy was held.",
            published.duration_since(failed)
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(done) = waiting.join_next().await {
                done.map_err(io::Error::other)??;
            }
            Ok::<_, io::Error>(())
        })
        .await??;
        let delivered = lab.reserve.traffic(STICKY);
        let mut bodies = delivered.1;
        bodies.sort();
        ensure(
            delivered.0 == CLIENTS
                && bodies == (0..CLIENTS).map(|i| vec![i as u8]).collect::<Vec<_>>(),
            || format!("Pending client bodies: {bodies:?}"),
        )?;
        println!(
            "{CLIENTS} pending TCP handshakes delivered once over the confirmed reserve within {:?} of observing the switch.",
            published.elapsed()
        );
        ensure(
            lab.group("tcp-client").await?["selected"] == "reserve"
                && lab.reserve.traffic(DEST) == (2, Vec::new()),
            || "Reserve did not receive two control handshakes with no client data".into(),
        )?;
        let traffic = lab.group("tcp-client").await?["traffic"].clone();
        ensure(
            traffic.as_array().is_some_and(|rows| {
                rows.iter()
                    .find(|row| row["method"] == "reserve")
                    .is_some_and(|row| row["attempts"] == CLIENTS && row["failed"] == 0)
            }),
            || format!("Reserve health checks were reported as client traffic: {traffic}"),
        )?;
        lab.client(DEST, b"delivered once", b'B')?;
        send(&mut sticky, b"kept", b'A')?;
        ensure(
            lab.reserve.traffic(DEST) == (3, vec![b"delivered once".to_vec()])
                && lab.first.traffic(DEST) == (3, Vec::new())
                && lab.first.traffic(STICKY) == (1, vec![b"old tcp".to_vec(), b"kept".to_vec()]),
            || "TCP switched existing clients or duplicated a client payload".into(),
        )?;
        udp.send(DEST, b"old route")?;
        Flow::start(edge)?.send(DEST, b"new flow")?;
        ensure(
            lab.group("udp-client").await?["selected"] == "voice",
            || "TCP failover changed the UDP path".into(),
        )?;
        let traffic = lab.group("udp-client").await?["traffic"].clone();
        ensure(
            traffic[0]["method"] == "voice"
                && traffic[0]["attempts"] == 2
                && traffic[0]["failed"] == 0,
            || format!("UDP replies were not attributed to the actual relay: {traffic}"),
        )?;
    }
    for path in [&lab.first, &lab.reserve] {
        path.mode(SHARED, Mode::Refuse);
    }
    lab.failures(SHARED, 1)?;
    let failure = lab
        .sample("tcp-shared", "first", |row| {
            row["failures"][0]["shared"] == true
        })
        .await?;
    ensure(
        failure["failures"][0]["address"] == format!("{}:{}", SHARED.0, SHARED.1)
            && lab.group("tcp-shared").await?["selected"] == "first"
            && lab.first.traffic(SHARED) == (2, Vec::new())
            && lab.reserve.traffic(SHARED) == (1, Vec::new()),
        || format!("Unexpected behavior on a target failure shared by both routes: {failure}"),
    )?;
    println!(
        "New TCP selected the reserve and delivered client data once. Open TCP, independent UDP and shared failure passed."
    );
    Ok(())
}

pub(super) async fn start(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    with_udp: bool,
) -> io::Result<Lab> {
    let root = fixture.root();
    let config = tls::server(root, &[DEST.0, SLOW.0, STICKY.0, SHARED.0])?;
    let tls = TlsAcceptor::from(Arc::new(config));
    let first = Gate::start(b'A', tls.clone())?;
    let slow_reserve = Gate::start(b'C', tls.clone())?;
    let reserve = Gate::start(b'B', tls)?;
    let resolver = probe::resolver().await?;
    let mut paths = vec![
        ("first".into(), PathKind::Socks(first.address())),
        ("reserve".into(), PathKind::Socks(reserve.address())),
    ];
    let chain = ["first", "reserve"];
    let client_chain: &[_] = if with_udp {
        paths.push((
            "slow_reserve".into(),
            PathKind::Socks(slow_reserve.address()),
        ));
        &["first", "reserve", "slow_reserve"]
    } else {
        &chain
    };
    let mut catalogs = vec![
        Catalog::new("client", json!([rule(DEST), rule(STICKY)]), "first")
            .network("tcp")
            .failover(client_chain, true),
        Catalog::new("slow", json!([rule(SLOW)]), "first")
            .network("tcp")
            .failover(&chain, true),
        Catalog::new("refused", json!([rule(REFUSED)]), "bound")
            .network("tcp")
            .failover(&["bound"], true),
        Catalog::new("shared", json!([rule(SHARED)]), "first")
            .network("tcp")
            .failover(&chain, true),
    ];
    let mut assignments = Vec::new();
    if with_udp {
        paths.push(("voice".into(), PathKind::Redirect(udp_echo().await?)));
        catalogs.push(
            Catalog::new("voice_cap", json!([{"ip_cidr":"192.0.2.0/24"}]), "voice").network("udp"),
        );
        assignments.push(json!({"catalog":"client","network":"udp","method":"voice",
            "failover":["voice"],"kill_switch":true}));
    }
    let (transport, mut listeners) = Transport::start_paths(fixture, wrapper, xray, &paths)?;
    let holds = Arc::new(AtomicUsize::new(0));
    let held = Arc::new(tokio::sync::Semaphore::new(0));
    let gateway = {
        let upstream = listeners["first"];
        let holds = holds.clone();
        let held = held.clone();
        http::spawn((HOST, 0).into(), move |mut peer| {
            let hold = holds
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            let held = held.clone();
            async move {
                if hold {
                    use tokio::io::AsyncReadExt;
                    held.add_permits(1);
                    let mut hello = [0; 3];
                    peer.read_exact(&mut hello).await?;
                    peer.read(&mut hello).await?;
                } else {
                    let mut relay = tokio::net::TcpStream::connect((HOST, upstream)).await?;
                    tokio::io::copy_bidirectional(&mut peer, &mut relay).await?;
                }
                Ok(())
            }
        })?
    };
    listeners.insert("first".into(), gateway.address.port());
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        catalogs,
        &[json!({"id":"bound","kind":"zapret","queue_num":216})],
        &assignments,
    )?;
    let ca = root.join("ca.pem");
    let runtime = if with_udp {
        probe::start_unassigned(fixture, wrapper, &config, "client", &ca).await?
    } else {
        Runtime::start(fixture, wrapper, &config, "client", Some(&ca))?
    };
    Ok(Lab {
        runtime,
        first,
        reserve,
        slow_reserve,
        tls: client_config(&ca)?,
        _transport: transport,
        _resolver: resolver,
        holds,
        held,
        _gateway: gateway,
    })
}

pub(super) async fn verify(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    with_udp: bool,
) -> io::Result<()> {
    let lab = start(fixture, wrapper, xray, with_udp).await?;
    if with_udp {
        failover(&lab).await
    } else {
        passive(&lab).await
    }
}

async fn promote_pending_reserve(lab: &Lab) -> io::Result<()> {
    lab.first.mode(DEST, Mode::Refuse);
    lab.failures(DEST, 1)?;
    tokio::time::timeout(
        Duration::from_secs(1),
        lab.sample("tcp-client", "reserve", |row| row["failed"] == 0),
    )
    .await??;
    ensure(
        lab.group("tcp-client").await?["selected"] == "reserve",
        || "The probe did not promote the pending reserve".into(),
    )
}

pub(super) async fn pending_reserve_promotion(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    stalled: bool,
) -> io::Result<()> {
    let lab = start(fixture, wrapper, xray, false).await?;
    lab.client(DEST, b"probe target", b'A')?;
    let edge = lab.runtime.socks;
    let mut established = client_tls(edge, &lab.tls, STICKY)?;
    send(&mut established, b"before promotion", b'A')?;
    lab.holds.store(1, Ordering::SeqCst);
    let held = Pause::new();
    lab.reserve
        .mode(STICKY, Mode::HoldConnectOnce(held.clone()));
    let tls = lab.tls.clone();
    let started = Instant::now();
    let pending = tokio::task::spawn_blocking(move || {
        send(&mut client_tls(edge, &tls, STICKY)?, b"pending", b'B')
    });
    held.wait(2).await?;
    promote_pending_reserve(&lab).await?;
    let published = Instant::now();
    if !stalled {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let connections = lab.reserve.traffic(STICKY).0;
        held.release();
        ensure(connections == 1, || {
            "Promoting the pending TCP reserve opened a second connection".into()
        })?;
    }
    tokio::time::timeout(Duration::from_millis(1400), pending).await???;
    held.release();
    let expected_connections = if stalled { 2 } else { 1 };
    ensure(
        lab.reserve.traffic(STICKY) == (expected_connections, vec![b"pending".to_vec()]),
        || "The promoted reserve received unexpected connections or duplicate client data".into(),
    )?;
    send(&mut established, b"after promotion", b'A')?;
    let result = if stalled {
        "retried a stalled SOCKS CONNECT"
    } else {
        "kept its pending SOCKS CONNECT"
    };
    println!(
        "The confirmed TCP reserve {result} and delivered once in {:?} ({:?} after promotion). The original TCP connection stayed open.",
        started.elapsed(),
        published.elapsed(),
    );
    Ok(())
}

pub(super) async fn pending_reserve_batch(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
) -> io::Result<()> {
    const CLIENTS: usize = 48;
    const SPECULATIVE_LIMIT: usize = 16;
    let lab = start(fixture, wrapper, xray, false).await?;
    lab.client(DEST, b"probe target", b'A')?;
    let edge = lab.runtime.socks;
    let mut established = client_tls(edge, &lab.tls, STICKY)?;
    send(&mut established, b"before promotion", b'A')?;

    let held = Pause::new();
    lab.reserve.mode(STICKY, Mode::HoldConnect(held.clone()));
    lab.holds.store(CLIENTS, Ordering::SeqCst);
    let mut pending = tokio::task::JoinSet::new();
    for client in 0..CLIENTS {
        let tls = lab.tls.clone();
        pending.spawn_blocking(move || {
            send(&mut client_tls(edge, &tls, STICKY)?, &[client as u8], b'B')
        });
    }
    tokio::time::timeout(
        Duration::from_secs(2),
        lab.held.acquire_many(CLIENTS as u32),
    )
    .await?
    .map_err(io::Error::other)?
    .forget();
    tokio::time::timeout(Duration::from_secs(2), async {
        while lab.reserve.traffic(STICKY).0 < SPECULATIVE_LIMIT {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    ensure(lab.reserve.traffic(STICKY).0 == SPECULATIVE_LIMIT, || {
        "TCP speculation exceeded its limit before promotion".into()
    })?;

    promote_pending_reserve(&lab).await?;
    let published = Instant::now();
    held.release();
    tokio::time::timeout(Duration::from_millis(1500), async {
        while let Some(done) = pending.join_next().await {
            done??;
        }
        Ok::<(), io::Error>(())
    })
    .await??;
    let (connections, mut payloads) = lab.reserve.traffic(STICKY);
    payloads.sort();
    ensure(
        connections == CLIENTS
            && payloads == (0..CLIENTS).map(|id| vec![id as u8]).collect::<Vec<_>>(),
        || {
            format!(
                "Promotion opened {connections} connections for {CLIENTS} clients and delivered {} payloads",
                payloads.len()
            )
        },
    )?;
    send(&mut established, b"after promotion", b'A')?;
    println!(
        "All {CLIENTS} TCP clients delivered exactly once in {:?} after promotion, including the {SPECULATIVE_LIMIT} already dialing the reserve. The original TCP connection stayed open.",
        published.elapsed()
    );
    Ok(())
}

pub(super) async fn parallel(fixture: &Fixture, wrapper: &Path, xray: &Path) -> io::Result<()> {
    let lab = start(fixture, wrapper, xray, false).await?;
    let held = Pause::new();
    lab.first.mode(SLOW, Mode::RefuseOnce);
    lab.reserve.mode(SLOW, Mode::Hold(held.clone()));
    lab.failures(SLOW, 1)?;
    held.wait(2).await?;

    lab.first.mode(DEST, Mode::Refuse);
    let failed = Instant::now();
    lab.failures(DEST, 1)?;
    let switched = tokio::time::timeout(
        Duration::from_secs(1),
        lab.sample("tcp-client", "reserve", |row| {
            row["attempts"] == 1 && row["failed"] == 0
        }),
    )
    .await;
    held.release();
    switched
        .map_err(|_| io::Error::other("An unrelated slow check held up passive failover"))??;
    ensure(
        lab.group("tcp-client").await?["selected"] == "reserve"
            && lab.reserve.traffic(DEST) == (2, Vec::new()),
        || "The independent reserve did not pass both confirmation checks".into(),
    )?;
    println!(
        "Independent passive failover switched in {:?} while another rule's probe was held.",
        failed.elapsed()
    );
    lab.client(DEST, b"independent", b'B')?;
    lab.sample("tcp-slow", "reserve", |row| {
        row["attempts"] == 1 && row["failed"] == 0
    })
    .await?;
    ensure(
        lab.group("tcp-slow").await?["selected"] == "first"
            && lab.reserve.traffic(SLOW) == (1, Vec::new())
            && lab.reserve.traffic(DEST) == (3, vec![b"independent".to_vec()]),
        || "The slow rule started a duplicate check or changed a working route".into(),
    )
}

pub(super) async fn probe_capacity(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
) -> io::Result<()> {
    let root = fixture.root();
    let accept = TlsAcceptor::from(Arc::new(tls::server(
        root,
        &[DEST.0, SLOW.0, "background-a.test", "background-b.test"],
    )?));
    let first = Gate::start(b'A', accept.clone())?;
    let reserve = Gate::start(b'B', accept.clone())?;
    for endpoint in [DEST, SLOW] {
        first.mode(endpoint, Mode::Refuse);
    }
    let (background, arrivals, release) = held_https(accept)?;
    let (_transport, listeners) = Transport::start_paths(
        fixture,
        wrapper,
        xray,
        &[
            ("first".into(), PathKind::Socks(first.address())),
            ("reserve".into(), PathKind::Socks(reserve.address())),
            (
                "background_a".into(),
                PathKind::Redirect(background.address),
            ),
            (
                "background_b".into(),
                PathKind::Redirect(background.address),
            ),
        ],
    )?;
    let resolver = probe::resolver().await?;
    let chain = &["first", "reserve"];
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("client", json!([rule(DEST)]), "first")
                .network("tcp")
                .failover(chain, true),
            Catalog::new("slow", json!([rule(SLOW)]), "first")
                .network("tcp")
                .failover(chain, true),
            Catalog::new(
                "background",
                json!([{"domain":"background-a.test"},{"domain":"background-b.test"}]),
                "background_a",
            )
            .failover(&["background_a", "background_b"], true)
            .balance("latency"),
        ],
        &[],
        &[],
    )?;
    let ca = root.join("ca.pem");
    let runtime = Runtime::start(fixture, wrapper, &config, "probe-capacity", Some(&ca))?;
    let tls = client_config(&ca)?;
    tokio::time::timeout(Duration::from_secs(3), arrivals.acquire_many(4))
        .await?
        .map_err(io::Error::other)?
        .forget();
    let started = Instant::now();
    refused(runtime.socks, &tls, DEST)?;
    refused(runtime.socks, &tls, SLOW)?;
    let switched = tokio::time::timeout(
        Duration::from_millis(1100),
        probe::wait(&runtime, GENERATION, 5, |groups| {
            ["client", "slow"]
                .iter()
                .all(|id| groups[*id]["selected"] == "reserve")
        }),
    )
    .await;
    let elapsed = started.elapsed();
    release.release();
    let switched = switched
        .map_err(|_| io::Error::other("Background probes held up both passive failovers"))??;
    ensure(switched["background"]["measurements"] == json!([]), || {
        format!(
            "Background probes published a result before release: {}",
            switched["background"]
        )
    })?;
    for endpoint in [DEST, SLOW] {
        ensure(reserve.traffic(endpoint) == (2, Vec::new()), || {
            format!("Reserve did not confirm both checks for {endpoint:?}")
        })?;
        send(
            &mut client_tls(runtime.socks, &tls, endpoint)?,
            b"ready",
            b'B',
        )?;
    }
    let resumed = probe::wait(&runtime, GENERATION, 5, |groups| {
        groups["background"]["measurements"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
    })
    .await?;
    let rows = resumed["background"]["measurements"].as_array().unwrap();
    ensure(
        rows.len() == 2
            && rows
                .iter()
                .all(|row| row["attempts"] == 2 && row["failed"] == 0)
            && arrivals.available_permits() >= 2,
        || format!("Interrupted background probes were not retried cleanly: {rows:?}"),
    )?;
    println!(
        "Two passive rules switched in {elapsed:?} with all four probe slots initially busy. The background probes finished without recording failures."
    );
    Ok(())
}

pub(super) async fn passive_recovery_capacity(fixture: &Fixture, wrapper: &Path) -> io::Result<()> {
    let root = fixture.root();
    let accept = TlsAcceptor::from(Arc::new(tls::server(root, &[DEST.0])?));
    let first = Gate::start(b'A', accept.clone())?;
    let reserve = Gate::start(b'B', accept)?;
    let listeners = [
        ("first".into(), first.address().port()),
        ("reserve".into(), reserve.address().port()),
    ]
    .into_iter()
    .collect();
    let resolver = probe::resolver().await?;
    let background = ["a", "b", "c", "d", "e", "f", "g", "h"]
        .map(|name| (name, (DEST.0, 9500 + u16::from(name.as_bytes()[0] - b'a'))));
    let urgent = ("urgent", (DEST.0, 9508));
    let catalogs = background
        .iter()
        .copied()
        .chain([urgent])
        .map(|(name, endpoint)| {
            first.mode(endpoint, Mode::Refuse);
            Catalog::new(name, json!([rule(endpoint)]), "first")
                .network("tcp")
                .failover(&["first", "reserve"], true)
        })
        .collect();
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        catalogs,
        &[],
        &[],
    )?;
    let ca = root.join("ca.pem");
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &config,
        "passive-recovery-capacity",
        Some(&ca),
    )?;
    let tls = client_config(&ca)?;
    for (_, endpoint) in background {
        refused(runtime.socks, &tls, endpoint)?;
    }
    probe::wait(&runtime, GENERATION, 8, |groups| {
        background
            .iter()
            .all(|(name, _)| groups[*name]["selected"] == "reserve")
    })
    .await?;

    // Let recovery become due for every rule before sending successful traffic.
    // This starts all eight rounds on the same periodic check.
    tokio::time::sleep(Duration::from_secs(46)).await;
    let before = background.map(|(_, endpoint)| first.traffic(endpoint).0);
    let held = Pause::new();
    for (_, endpoint) in background {
        first.mode(endpoint, Mode::Pass);
        send(
            &mut client_tls(runtime.socks, &tls, endpoint)?,
            b"on reserve",
            b'B',
        )?;
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while !background
            .iter()
            .zip(before)
            .all(|((_, endpoint), count)| first.traffic(*endpoint).0 > count)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    for ((_, endpoint), count) in background.iter().zip(before) {
        ensure(first.traffic(*endpoint).0 == count + 1, || {
            format!("The confirmation round started too early for {endpoint:?}")
        })?;
        first.mode(*endpoint, Mode::Hold(held.clone()));
    }
    let started = Instant::now();
    refused(runtime.socks, &tls, urgent.1)?;
    let switched = tokio::time::timeout(
        Duration::from_millis(800),
        probe::wait(&runtime, GENERATION, 2, |groups| {
            groups[urgent.0]["selected"] == "reserve"
        }),
    )
    .await;
    let elapsed = started.elapsed();
    held.release();
    let switched =
        switched.map_err(|_| io::Error::other("Recovery workers held up passive failover"))??;
    ensure(
        background
            .iter()
            .all(|(name, _)| switched[*name]["selected"] == "reserve"),
        || "A recovery round finished before the urgent switch".into(),
    )?;
    ensure(reserve.traffic(urgent.1) == (2, Vec::new()), || {
        "The urgent rule did not independently verify its reserve twice".into()
    })?;
    probe::wait(&runtime, GENERATION, 8, |groups| {
        background
            .iter()
            .all(|(name, _)| groups[*name]["selected"] == "first")
    })
    .await?;
    println!(
        "A passive rule switched in {elapsed:?} while eight recovery checks occupied the workers."
    );
    Ok(())
}

pub(super) async fn passive_established_reset(
    fixture: &Fixture,
    wrapper: &Path,
    primary_healthy: bool,
) -> io::Result<()> {
    let root = fixture.root();
    let accept = TlsAcceptor::from(Arc::new(tls::server(root, &[DEST.0, STICKY.0])?));
    let first = Gate::start(b'A', accept.clone())?;
    let reserve = Gate::start(b'B', accept)?;
    let listeners = [
        ("first".into(), first.address().port()),
        ("reserve".into(), reserve.address().port()),
    ]
    .into_iter()
    .collect();
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("client", json!([rule(DEST), rule(STICKY)]), "first")
                .network("tcp")
                .failover(&["first", "reserve"], true),
        ],
        &[],
        &[],
    )?;
    let ca = root.join("ca.pem");
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &config,
        "passive-established-reset",
        Some(&ca),
    )?;
    let tls = client_config(&ca)?;
    let mut sticky = client_tls(runtime.socks, &tls, STICKY)?;
    send(&mut sticky, b"before reset on another connection", b'A')?;
    let reset = Pause::new();
    first.mode(DEST, Mode::ResetAfterReply(reset.clone()));
    let mut connection = client_tls(runtime.socks, &tls, DEST)?;
    send(&mut connection, b"before reset", b'A')?;
    reset.wait(2).await?;
    first.mode(
        DEST,
        if primary_healthy {
            Mode::Pass
        } else {
            Mode::Refuse
        },
    );
    let started = Instant::now();
    reset.release();
    expect_reset(&mut connection)?;

    let expected = if primary_healthy { "first" } else { "reserve" };
    let checks = if primary_healthy { 1 } else { 2 };
    tokio::time::timeout(
        Duration::from_millis(800),
        probe::wait(&runtime, GENERATION, 3, |groups| {
            let group = &groups["client"];
            group["selected"] == expected
                && group["measurements"].as_array().is_some_and(|rows| {
                    rows.iter().any(|row| {
                        row["method"] == "reserve" && row["attempts"] == 1 && row["failed"] == 0
                    })
                })
        }),
    )
    .await
    .map_err(|_| io::Error::other("Established reset did not trigger a passive check"))??;
    let elapsed = started.elapsed();
    ensure(reserve.traffic(DEST) == (checks, Vec::new()), || {
        "The reserve did not perform the expected independent checks".into()
    })?;
    send(&mut sticky, b"on the same TCP connection", b'A')?;
    let marker = if primary_healthy { b'A' } else { b'B' };
    send(
        &mut client_tls(runtime.socks, &tls, DEST)?,
        b"new client",
        marker,
    )?;
    println!(
        "Passive verification after an established TCP reset chose {expected} in {elapsed:?} and kept the other TCP connection open."
    );
    Ok(())
}

fn expect_reset(connection: &mut ClientTls) -> io::Result<()> {
    let end = connection.read(&mut [0]);
    ensure(
        matches!(end, Ok(0))
            || end.as_ref().is_err_and(|error| {
                matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                )
            }),
        || format!("Expected the reset to end the established TLS connection: {end:?}"),
    )
}

pub(super) async fn passive_timeout_closed(fixture: &Fixture, wrapper: &Path) -> io::Result<()> {
    let root = fixture.root();
    let accept = TlsAcceptor::from(Arc::new(tls::server(root, &[DEST.0])?));
    let first = Gate::start(b'A', accept.clone())?;
    let reserve = Gate::start(b'B', accept)?;
    let listeners = [
        ("first".into(), first.address().port()),
        ("reserve".into(), reserve.address().port()),
    ]
    .into_iter()
    .collect();
    let resolver = probe::resolver().await?;
    let destination = (DEST.0, 443);
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("client", json!([rule(destination)]), "first")
                .network("tcp")
                .failover(&["first", "reserve"], true),
        ],
        &[],
        &[],
    )?;
    let ca = root.join("ca.pem");
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &config,
        "passive-timeout-closed",
        Some(&ca),
    )?;
    let tls = client_config(&ca)?;
    let held = Pause::new();
    first.mode(destination, Mode::CloseAfterHold(held.clone()));
    let edge = runtime.socks;
    let connection = tokio::task::spawn_blocking(move || {
        let mut connection = socks(edge, destination.0, destination.1)?;
        // A partial TLS record exercises the ordinary first-response deadline
        // while keeping the route's known TLS name for a later probe.
        connection.write_all(b"\x16\x03\x03\x00\x10")?;
        ensure(connection.read(&mut [0])? == 0, || {
            "The timed-out peer sent a reply".into()
        })
    });
    held.wait(2).await?;
    let timed_out = probe::wait(&runtime, GENERATION, 6, |groups| {
        groups["client"]["measurements"]
            .as_array()
            .is_some_and(|rows| {
                rows.iter()
                    .any(|row| row["method"] == "first" && stage(row, "first_response_timeout"))
            })
    })
    .await?;
    ensure(
        timed_out["client"]["selected"] == "first" && reserve.traffic(destination).0 == 0,
        || "A single soft timeout started failover before the connection closed".into(),
    )?;
    first.mode(destination, Mode::Refuse);
    let started = Instant::now();
    held.release();
    connection.await??;
    tokio::time::timeout(
        Duration::from_millis(800),
        probe::wait(&runtime, GENERATION, 3, |groups| {
            groups["client"]["selected"] == "reserve"
        }),
    )
    .await
    .map_err(|_| {
        io::Error::other("Closing the timed-out connection did not trigger a passive check")
    })??;
    let elapsed = started.elapsed();
    ensure(reserve.traffic(destination) == (2, Vec::new()), || {
        "The reserve did not verify both rounds before admitting new traffic".into()
    })?;
    send(
        &mut client_tls(runtime.socks, &tls, destination)?,
        b"after closure",
        b'B',
    )?;
    println!("A passive rule switched in {elapsed:?} after a timed-out TLS connection closed.");
    Ok(())
}

pub(super) enum PassiveTlsCase {
    Stall,
    LateReply,
    RecoveredProbe,
    NoReserve,
}

pub(super) async fn tls_retry(fixture: &Fixture, wrapper: &Path) -> io::Result<()> {
    let root = fixture.root();
    let accept = TlsAcceptor::from(Arc::new(tls::server(root, &[DEST.0, SLOW.0, REFUSED.0])?));
    let primary = Gate::start(b'A', accept.clone())?;
    let reserve = Gate::start(b'B', accept.clone())?;
    let third = Gate::start(b'C', accept)?;
    let listeners = [
        ("first".into(), primary.address().port()),
        ("reserve".into(), reserve.address().port()),
        ("third".into(), third.address().port()),
    ]
    .into_iter()
    .collect();
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("client", json!([rule(DEST), rule(SLOW), rule(REFUSED)]), "first")
                .network("tcp")
                .failover(&["first", "reserve", "third"], false)
                .balance("stability"),
        ],
        &[],
        &[],
    )?;
    let ca = root.join("ca.pem");
    let runtime = Runtime::start(fixture, wrapper, &config, "tls-retry", Some(&ca))?;
    let tls = client_config(&ca)?;
    let edge = runtime.socks;

    let stalled = Pause::new();
    primary.mode(DEST, Mode::Hold(stalled.clone()));
    let payload = b"sent once after TLS";
    let settings = tls.clone();
    let retried = tokio::task::spawn_blocking(move || {
        let mut client = client_tls(edge, &settings, DEST)?;
        send(&mut client, payload, b'B')
    });
    stalled.wait(2).await?;
    tokio::time::timeout(Duration::from_secs(3), retried).await???;
    stalled.release();
    ensure(
        primary.hellos(DEST) == 1
            && reserve.hellos(DEST) == 1
            && third.hellos(DEST) == 0
            && primary.traffic(DEST).1.is_empty()
            && reserve.traffic(DEST).1 == vec![payload.to_vec()],
        || "The ClientHello retry duplicated application data or used a second reserve".into(),
    )?;

    primary.mode(REFUSED, Mode::Refuse);
    reserve.mode(REFUSED, Mode::Refuse);
    expect_no_reply(client_tls(edge, &tls, REFUSED)?, REFUSED)?;
    ensure(
        primary.hellos(REFUSED) == 1 && reserve.hellos(REFUSED) == 1 && third.hellos(REFUSED) == 0,
        || "An empty reply did not stop after exactly one reserve".into(),
    )?;

    let end = Pause::new();
    primary.mode(SLOW, Mode::FirstByte(end.clone()));
    let mut client = client_tls(edge, &tls, SLOW)?;
    let mut flight = Vec::new();
    while client.conn.wants_write() {
        client.conn.write_tls(&mut flight)?;
    }
    client.sock.write_all(&flight[..3])?;
    tokio::time::sleep(Duration::from_millis(25)).await;
    client.sock.write_all(&flight[3..])?;
    let mut initial = [0];
    client.sock.read_exact(&mut initial)?;
    ensure(initial == [22], || "The first server byte was hidden".into())?;
    end.release();
    ensure(client.sock.read(&mut initial)? == 0, || {
        "The original TLS connection did not expose its EOF".into()
    })?;
    ensure(reserve.hellos(SLOW) == 0 && third.hellos(SLOW) == 0, || {
        "A ClientHello was replayed after the first server byte".into()
    })?;
    println!("A stalled ClientHello reached one reserve, application data was sent once, and TCP stayed on its chosen path after the first server byte.");
    Ok(())
}

pub(super) async fn passive_tls_stall(
    fixture: &Fixture,
    wrapper: &Path,
    case: PassiveTlsCase,
) -> io::Result<()> {
    let root = fixture.root();
    let accept = TlsAcceptor::from(Arc::new(tls::server(root, &[DEST.0])?));
    let first = Gate::start(b'A', accept.clone())?;
    let reserve = Gate::start(b'B', accept)?;
    let listeners = [
        ("first".into(), first.address().port()),
        ("reserve".into(), reserve.address().port()),
    ]
    .into_iter()
    .collect();
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("client", json!([rule(DEST)]), "first")
                .network("tcp")
                .failover(&["first", "reserve"], true),
        ],
        &[],
        &[],
    )?;
    let ca = root.join("ca.pem");
    let runtime = Runtime::start(fixture, wrapper, &config, "passive-tls-stall", Some(&ca))?;
    let tls = client_config(&ca)?;
    let client = Pause::new();
    let probes = Pause::new();
    first.mode(DEST, Mode::Hold(client.clone()));
    let edge = runtime.socks;
    let started = Instant::now();
    let mut pending = {
        let tls = tls.clone();
        tokio::task::spawn_blocking(move || {
            send(&mut client_tls_with_extra_record(edge, &tls, DEST)?, b"original", b'A')
        })
    };
    client.wait(2).await?;
    if matches!(case, PassiveTlsCase::NoReserve) {
        first.mode(DEST, Mode::Hold(probes.clone()));
        reserve.mode(DEST, Mode::Hold(probes.clone()));
        let checked = probe::wait(&runtime, GENERATION, 5, |groups| {
            groups["client"]["measurements"]
                .as_array()
                .is_some_and(|rows| {
                    rows.iter()
                        .any(|row| row["method"] == "first" && row["failures"][0]["shared"] == true)
                })
        })
        .await?;
        ensure(first.traffic(DEST).0 == 2, || {
            "An additional primary probe ran before any reserve responded".into()
        })?;
        ensure(
            checked["client"]["selected"] == "first" && reserve.traffic(DEST).0 == 1,
            || "An unverified reserve was selected or checked more than once".into(),
        )?;
        client.release();
        probes.release();
        pending.await??;
        println!(
            "An unreachable reserve consumed one check and did not trigger a speculative primary retry."
        );
        return Ok(());
    }
    if matches!(case, PassiveTlsCase::RecoveredProbe) {
        first.mode(DEST, Mode::HoldOnce(probes.clone()));
        probes.wait(3).await?;
        let checked = probe::wait(&runtime, GENERATION, 5, |groups| {
            groups["client"]["measurements"]
                .as_array()
                .is_some_and(|rows| {
                    rows.iter().any(|row| {
                        row["method"] == "reserve" && row["attempts"] == 1 && row["failed"] == 0
                    })
                })
        })
        .await?;
        ensure(
            !pending.is_finished()
                && checked["client"]["selected"] == "first"
                && first.traffic(DEST).0 == 3
                && reserve.traffic(DEST) == (2, Vec::new()),
            || "A successful incumbent confirmation did not preserve the route".into(),
        )?;
        client.release();
        probes.release();
        pending.await??;
        send(
            &mut client_tls(edge, &tls, DEST)?,
            b"after confirmation",
            b'A',
        )?;
        println!(
            "An independent successful incumbent confirmation prevented a switch while the original client waited."
        );
        return Ok(());
    }
    first.mode(DEST, Mode::Hold(probes.clone()));
    if matches!(case, PassiveTlsCase::LateReply) {
        probes.wait(3).await?;
        client.release();
        (&mut pending).await??;
        // The incumbent's checks still cannot respond. The actual reply on
        // its original connection must invalidate the earlier suspicion.
        tokio::time::sleep(Duration::from_millis(3400)).await;
        ensure(
            probe::status(&runtime, GENERATION).await?["client"]["selected"] == "first",
            || "The original TLS reply did not withdraw the failover evidence".into(),
        )?;
        first.mode(DEST, Mode::Pass);
        probes.release();
        send(&mut client_tls(edge, &tls, DEST)?, b"next on primary", b'A')?;
        println!("An original TLS reply preserved the primary while its checks were held.");
    } else {
        let switched = tokio::time::timeout_at(
            tokio::time::Instant::from_std(started + Duration::from_millis(3900)),
            probe::wait(&runtime, GENERATION, 6, |groups| {
                groups["client"]["selected"] == "reserve"
            }),
        )
        .await
        .map_err(|_| io::Error::other("A silent TLS handshake did not switch before 3900 ms"))??;
        let elapsed = started.elapsed();
        ensure(
            !pending.is_finished()
                && switched["client"]["selected"] == "reserve"
                && reserve.traffic(DEST) == (2, Vec::new()),
            || "Failover closed the original stream or skipped reserve confirmation".into(),
        )?;
        send(&mut client_tls(edge, &tls, DEST)?, b"next on reserve", b'B')?;
        client.release();
        probes.release();
        pending.await??;
        println!(
            "A passive rule switched after {elapsed:?} without closing the stalled TLS connection."
        );
    }
    Ok(())
}

pub(super) async fn passive_concurrent_tls(fixture: &Fixture, wrapper: &Path) -> io::Result<()> {
    let root = fixture.root();
    let accept = TlsAcceptor::from(Arc::new(tls::server(root, &[DEST.0])?));
    let first = Gate::start(b'A', accept.clone())?;
    let reserve = Gate::start(b'B', accept)?;
    let listeners = [
        ("first".into(), first.address().port()),
        ("reserve".into(), reserve.address().port()),
    ]
    .into_iter()
    .collect();
    let resolver = probe::resolver().await?;
    let routes = [
        ("client_a", (DEST.0, 9600)),
        ("client_b", (DEST.0, 9601)),
        ("client_c", (DEST.0, 9602)),
        ("client_d", (DEST.0, 9603)),
    ];
    let cats = routes
        .iter()
        .map(|(name, endpoint)| {
            Catalog::new(name, json!([rule(*endpoint)]), "first")
                .network("tcp")
                .failover(&["first", "reserve"], true)
        })
        .collect();
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        cats,
        &[],
        &[],
    )?;
    let ca = root.join("ca.pem");
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &config,
        "passive-concurrent-tls",
        Some(&ca),
    )?;
    let tls = client_config(&ca)?;
    let held = Pause::new();
    let edge = runtime.socks;
    let mut clients = tokio::task::JoinSet::new();
    let started = Instant::now();
    for (_, endpoint) in routes {
        first.mode(endpoint, Mode::Hold(held.clone()));
        let tls = tls.clone();
        clients.spawn_blocking(move || {
            send(&mut client_tls_with_extra_record(edge, &tls, endpoint)?, b"original", b'A')
        });
    }
    tokio::time::timeout(
        Duration::from_secs(6),
        probe::wait(&runtime, GENERATION, 7, |groups| {
            routes
                .iter()
                .all(|(name, _)| groups[*name]["selected"] == "reserve")
        }),
    )
    .await
    .map_err(|_| io::Error::other("Concurrent TLS failovers waited for probe capacity"))??;
    let elapsed = started.elapsed();
    for (_, endpoint) in routes {
        ensure(reserve.traffic(endpoint) == (2, Vec::new()), || {
            format!("The reserve did not verify both rounds for {endpoint:?}")
        })?;
        send(
            &mut client_tls(edge, &tls, endpoint)?,
            b"next on reserve",
            b'B',
        )?;
    }
    held.release();
    while let Some(result) = clients.join_next().await {
        result??;
    }
    for (_, endpoint) in routes {
        ensure(first.traffic(endpoint).1 == [b"original".to_vec()], || {
            format!("The original application payload was not delivered once for {endpoint:?}")
        })?;
    }
    println!(
        "Four silent TLS routes switched in {elapsed:?}; their original streams delivered once."
    );
    Ok(())
}

pub(super) async fn passive_released_capacity(fixture: &Fixture, wrapper: &Path) -> io::Result<()> {
    let root = fixture.root();
    let accept = TlsAcceptor::from(Arc::new(tls::server(root, &[DEST.0])?));
    let first = Gate::start(b'A', accept.clone())?;
    let reserve = Gate::start(b'B', accept)?;
    let listeners = [
        ("first".into(), first.address().port()),
        ("reserve".into(), reserve.address().port()),
    ]
    .into_iter()
    .collect();
    let resolver = probe::resolver().await?;
    let recovered = [("client_a", (DEST.0, 9600)), ("client_b", (DEST.0, 9601))];
    let urgent = ("urgent", (DEST.0, 9602));
    let catalogs = recovered
        .iter()
        .copied()
        .chain([urgent])
        .map(|(name, endpoint)| {
            Catalog::new(name, json!([rule(endpoint)]), "first")
                .network("tcp")
                .failover(&["first", "reserve"], true)
        })
        .collect();
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        catalogs,
        &[],
        &[],
    )?;
    let ca = root.join("ca.pem");
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &config,
        "passive-released-capacity",
        Some(&ca),
    )?;
    let tls = client_config(&ca)?;
    let originals = Pause::new();
    let probes = Pause::new();
    let edge = runtime.socks;
    let mut clients = tokio::task::JoinSet::new();
    for (_, endpoint) in recovered {
        first.mode(endpoint, Mode::Hold(originals.clone()));
        reserve.mode(endpoint, Mode::Hold(probes.clone()));
        let tls = tls.clone();
        clients.spawn_blocking(move || {
            send(&mut client_tls_with_extra_record(edge, &tls, endpoint)?, b"original", b'A')
        });
    }
    tokio::time::timeout(Duration::from_millis(750), async {
        while !recovered
            .iter()
            .all(|(_, endpoint)| first.traffic(*endpoint).0 == 1)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    for (_, endpoint) in recovered {
        first.mode(endpoint, Mode::Hold(probes.clone()));
    }
    tokio::time::timeout(Duration::from_secs(3), async {
        while !recovered.iter().all(|(_, endpoint)| {
            first.traffic(*endpoint).0 == 2 && reserve.traffic(*endpoint).0 == 1
        }) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    first.mode(urgent.1, Mode::Refuse);
    originals.release();
    while let Some(result) = clients.join_next().await {
        result??;
    }
    let started = Instant::now();
    refused(edge, &tls, urgent.1)?;
    let switched = tokio::time::timeout(
        Duration::from_millis(800),
        probe::wait(&runtime, GENERATION, 3, |groups| {
            groups[urgent.0]["selected"] == "reserve"
        }),
    )
    .await
    .map_err(|_| io::Error::other("Withdrawn TLS checks still occupied probe capacity"))??;
    let elapsed = started.elapsed();
    ensure(
        recovered.iter().all(|(name, endpoint)| {
            let group = &switched[*name];
            group["selected"] == "first"
                && first.traffic(*endpoint) == (2, vec![b"original".to_vec()])
                && reserve.traffic(*endpoint) == (1, Vec::new())
        }) && reserve.traffic(urgent.1) == (2, Vec::new()),
        || {
            "An obsolete check changed a route or an independent reserve missed its confirmation"
                .into()
        },
    )?;
    probes.release();
    println!(
        "An independent passive rule switched in {elapsed:?} after two healthy replies freed four probe slots."
    );
    Ok(())
}

fn held_https(accept: TlsAcceptor) -> io::Result<(http::Server, Arc<Semaphore>, Pause)> {
    let arrivals = Arc::new(Semaphore::new(0));
    let release = Pause::new();
    let server = http::spawn((HOST, 0).into(), {
        let arrivals = arrivals.clone();
        let release = release.clone();
        move |peer| {
            let accept = accept.clone();
            let arrivals = arrivals.clone();
            let release = release.clone();
            async move {
                let mut peer = accept.accept(peer).await?;
                let request = http::request(&mut peer).await?;
                ensure(request.method == "HEAD", || {
                    "Expected a background probe".into()
                })?;
                arrivals.add_permits(1);
                release.hold(7).await?;
                peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
            }
        }
    })?;
    Ok((server, arrivals, release))
}

#[derive(Debug)]
pub(super) enum ActiveProbeCase {
    FullQueue,
    Running,
    FirstResponseClosed,
    ResetAfterResponse,
}

pub(super) async fn active_probe_capacity(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    case: ActiveProbeCase,
) -> io::Result<()> {
    let root = fixture.root();
    let destination = (DEST.0, 443);
    let all_workers = matches!(case, ActiveProbeCase::FullQueue);
    let closes_after_connect = matches!(case, ActiveProbeCase::FirstResponseClosed);
    let resets_after_response = matches!(case, ActiveProbeCase::ResetAfterResponse);
    let accept = TlsAcceptor::from(Arc::new(tls::server(
        root,
        &[DEST.0, "background-a.test", "background-b.test"],
    )?));
    let (background, arrivals, release) = held_https(accept.clone())?;
    let incumbent = (closes_after_connect || resets_after_response)
        .then(|| Gate::start(b'A', accept.clone()))
        .transpose()?;
    let reserve = http::spawn((HOST, 0).into(), move |peer| {
        let accept = accept.clone();
        async move {
            let Ok(mut peer) = accept.accept(peer).await else {
                return Ok(());
            };
            let request = http::request(&mut peer).await?;
            ensure(request.method == "HEAD", || {
                "Expected a reserve probe".into()
            })?;
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
        }
    })?;
    let (_transport, mut listeners) = Transport::start_paths(
        fixture,
        wrapper,
        xray,
        &[
            ("reserve".into(), PathKind::Redirect(reserve.address)),
            (
                "background_a".into(),
                PathKind::Redirect(background.address),
            ),
            (
                "background_b".into(),
                PathKind::Redirect(background.address),
            ),
        ],
    )?;
    let reset = Pause::new();
    let first = if let Some(incumbent) = &incumbent {
        let mode = if resets_after_response {
            Mode::ResetAfterReply(reset.clone())
        } else {
            Mode::Refuse
        };
        incumbent.mode(destination, mode);
        incumbent.address().port()
    } else {
        fixture.port()?
    };
    listeners.insert("first".into(), first);
    let resolver = probe::resolver().await?;
    let build = |dir: &str, generation: &str, client: bool| {
        let directory = root.join(dir);
        std::fs::create_dir(&directory)?;
        let mut catalogs = Vec::new();
        let names = [
            "background_0",
            "background_1",
            "background_2",
            "background_3",
            "background_4",
            "background_5",
            "background_6",
            "background_7",
        ];
        for id in names
            .into_iter()
            .take(if all_workers { names.len() } else { 1 })
        {
            catalogs.push(
                Catalog::new(
                    id,
                    json!([{"domain":"background-a.test"},{"domain":"background-b.test"}]),
                    "background_a",
                )
                .failover(&["background_a", "background_b"], true)
                .balance("latency"),
            );
        }
        if client {
            catalogs.push(
                Catalog::new("client", json!([rule(destination)]), "first")
                    .network("tcp")
                    .failover(&["first", "reserve"], true)
                    .balance("latency"),
            );
        }
        probe::settings(
            &directory,
            generation,
            &listeners,
            resolver.address,
            catalogs,
            &[],
            &[],
        )
    };
    let next = "44444444444444444444444444444444";
    let before = build("before", GENERATION, false)?;
    let after = read_json(&build("after", next, true)?)?;
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &before,
        "active-probe-capacity",
        Some(&root.join("ca.pem")),
    )?;
    tokio::time::timeout(Duration::from_secs(3), arrivals.acquire_many(4))
        .await?
        .map_err(io::Error::other)?
        .forget();
    let (status, reply) = runtime
        .call(
            "/kedrtm/policy/apply",
            Some(&json!({"from":GENERATION,"config":after})),
            true,
        )
        .await?;
    ensure(status == 200 && reply["generation"] == next, || {
        format!("Policy did not publish: {reply}")
    })?;
    if !all_workers {
        // Let the new rule start its regular round while the sockets are held.
        tokio::time::sleep(Duration::from_millis(75)).await;
    }
    let started = match case {
        ActiveProbeCase::ResetAfterResponse => {
            let config = client_config(&root.join("ca.pem"))?;
            let mut connection = client_tls(runtime.socks, &config, destination)?;
            send(&mut connection, b"reply before reset", b'A')?;
            reset.wait(2).await?;
            ensure(
                probe::status(&runtime, next).await?["client"]["selected"] == "first",
                || "Rule left the primary before the established connection reset".into(),
            )?;
            incumbent.as_ref().unwrap().mode(destination, Mode::Refuse);
            let started = Instant::now();
            reset.release();
            expect_reset(&mut connection)?;
            started
        }
        ActiveProbeCase::FirstResponseClosed => {
            let started = Instant::now();
            refused(
                runtime.socks,
                &client_config(&root.join("ca.pem"))?,
                destination,
            )?;
            started
        }
        ActiveProbeCase::FullQueue | ActiveProbeCase::Running => {
            let started = Instant::now();
            drop(socks(runtime.socks, destination.0, destination.1)?);
            started
        }
    };
    let switched = tokio::time::timeout(
        Duration::from_millis(800),
        probe::wait(&runtime, next, 5, |groups| {
            groups.get("client").is_some_and(|group| {
                group["selected"] == "reserve"
                    && (!closes_after_connect
                        || group["traffic"].as_array().is_some_and(|rows| {
                            rows.iter()
                                .any(|row| row["method"] == "first" && row["failed"] == 1)
                        }))
                    && group["measurements"].as_array().is_some_and(|rows| {
                        rows.iter().any(|row| {
                            row["method"] == "reserve" && row["attempts"] == 1 && row["failed"] == 0
                        })
                    })
            })
        }),
    )
    .await;
    let elapsed = started.elapsed();
    release.release();
    switched.map_err(|_| io::Error::other("Active failover waited behind scheduled probes"))??;
    probe::wait(&runtime, next, 5, |groups| {
        groups.get("background_0").is_some_and(|group| {
            group["measurements"].as_array().is_some_and(|rows| {
                rows.len() == 2
                    && rows
                        .iter()
                        .all(|row| row["attempts"] == 2 && row["failed"] == 0)
            })
        })
    })
    .await?;
    println!(
        "An active rule switched in {elapsed:?} while background probes were held ({case:?})."
    );
    Ok(())
}

pub(super) async fn partial_loss(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    hold_incumbent: bool,
) -> io::Result<()> {
    let lab = start(fixture, wrapper, xray, true).await?;
    let warmup = Pause::new();
    lab.first.mode(DEST, Mode::RefuseOnce);
    lab.reserve.mode(DEST, Mode::Hold(warmup.clone()));
    lab.failures(DEST, 1)?;
    warmup.wait(2).await?;
    // Let both other proxies accept the first probe before changing their behavior.
    tokio::time::timeout(Duration::from_secs(1), async {
        while lab.first.traffic(DEST).0 < 2 || lab.slow_reserve.traffic(DEST).0 == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;

    let third = Pause::new();
    for endpoint in [DEST, STICKY] {
        lab.slow_reserve.mode(endpoint, Mode::Hold(third.clone()));
    }
    lab.first.mode(DEST, Mode::Refuse);
    lab.first.mode(STICKY, Mode::RefuseOnce);
    let incumbent = Pause::new();
    let clean = Pause::new();
    if hold_incumbent {
        // The latest failed target is checked first. Refuse DEST and hold the next target.
        lab.failures(STICKY, 1)?;
        lab.first.mode(STICKY, Mode::Hold(incumbent.clone()));
        lab.reserve.mode(STICKY, Mode::Hold(clean.clone()));
        lab.failures(DEST, 1)?;
    } else {
        lab.failures(DEST, 1)?;
        lab.failures(STICKY, 1)?;
    }
    warmup.release();

    third.wait(5).await?;
    if hold_incumbent {
        incumbent.wait(2).await?;
        clean.wait(2).await?;
        clean.release();
    }
    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_millis(2500),
        lab.sample("tcp-client", "reserve", |row| {
            row["attempts"] == 2 && row["failed"] == 0
        }),
    )
    .await;
    third.release();
    incumbent.release();
    match result {
        Ok(measurement) => {
            measurement?;
        }
        Err(_) => {
            let report = lab.group("tcp-client").await?;
            return Err(io::Error::other(format!(
                "Partial passive loss waited for a silent probe: {report}"
            )));
        }
    }
    ensure(
        lab.group("tcp-client").await?["selected"] == "reserve"
            && lab.reserve.traffic(STICKY) == (2, Vec::new()),
        || "The partial loss did not switch after two successful reserve checks".into(),
    )?;
    let attempts = if hold_incumbent { 1 } else { 2 };
    let primary = lab
        .sample("tcp-client", "first", |row| row["failed"] == 1)
        .await?;
    ensure(primary["attempts"] == attempts, || {
        format!("Unexpected checks on the incumbent: {primary}")
    })?;
    println!(
        "A passive path with one failed target and {attempts} completed checks switched to a twice-confirmed reserve in {:?}.",
        started.elapsed()
    );
    Ok(())
}
