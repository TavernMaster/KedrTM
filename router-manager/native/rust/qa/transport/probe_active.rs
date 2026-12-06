use super::{
    ensure,
    fixtures::{Fixture, HOST, read_json},
    http,
    probe::{self, Catalog},
    runtime::{PathKind, Runtime, Transport},
    tls,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddrV4,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const GENERATION: &str = "ffffffffffffffffffffffffffffffff";

#[derive(Default)]
struct Connections {
    live: AtomicUsize,
    peak: AtomicUsize,
}

fn https(
    tls: TlsAcceptor,
    connections: Arc<Connections>,
    response: &'static [u8],
) -> io::Result<(http::Server, Arc<AtomicUsize>)> {
    let calls = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&calls);
    let server = http::spawn((HOST, 0).into(), move |peer| {
        let tls = tls.clone();
        let connections = Arc::clone(&connections);
        let hits = Arc::clone(&hits);
        async move {
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                let mut peer = tls.accept(peer).await?;
                let request = http::request(&mut peer).await?;
                ensure(
                    request.method == "HEAD" && request.target == "/" && request.bytes.is_empty(),
                    || "Malformed active probe request".into(),
                )?;
                let live = connections.live.fetch_add(1, Ordering::SeqCst) + 1;
                connections.peak.fetch_max(live, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(350)).await;
                connections.live.fetch_sub(1, Ordering::SeqCst);
                peer.write_all(response).await?;
                peer.shutdown().await
            })
            .await;
            hits.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    })?;
    Ok((server, calls))
}

pub(super) async fn verify(fixture: &Fixture, wrapper: &Path, xray: &Path) -> io::Result<()> {
    let root = fixture.root();
    let tls = TlsAcceptor::from(Arc::new(tls::server(root, &["local.test"])?));
    let connections = Arc::new(Connections::default());
    let (good, hits) = https(
        tls.clone(),
        Arc::clone(&connections),
        b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )?;
    let (broken, invalid) = https(tls, Arc::clone(&connections), b"invalid HTTP\r\n\r\n")?;
    let resolver = probe::resolver().await?;
    let socket = TcpListener::bind((HOST, 0)).await?;
    let raw = socket.local_addr()?.port();
    let names = ["good0", "good1", "good2", "good3", "good4", "good5"];
    let paths: Vec<_> = names
        .map(|name| (name.to_owned(), PathKind::Redirect(good.address)))
        .into_iter()
        .chain([
            ("early".into(), PathKind::Closed),
            ("garbage".into(), PathKind::Redirect(broken.address)),
        ])
        .collect();
    let (_xray, listeners) = Transport::start_paths(fixture, wrapper, xray, &paths)?;
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("parallel", json!([{"domain":"local.test"}]), "good0")
                .failover(&names, true),
            Catalog::new("cert", json!([{"domain":"wrong.test"}]), "good0"),
            Catalog::new("protocol", json!([{"domain":"local.test"}]), "garbage"),
            Catalog::new("ack", json!([{"domain":"early.test","port":8443}]), "early"),
            Catalog::new("raw", json!([{"domain":"raw.test","port":raw}]), "bound"),
            Catalog::new(
                "idle",
                json!([{"domain_regex":r"^unknown[0-9]+\.test$"}]),
                "good0",
            ),
        ],
        &[json!({"id":"bound","kind":"zapret","queue_num":216})],
        &[],
    )?;
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &config,
        "active",
        Some(&root.join("ca.pem")),
    )?;
    probe::auth(&runtime).await?;
    let groups = probe::wait(&runtime, GENERATION, 12, |groups| {
        groups.len() == 6
            && groups
                .iter()
                .filter(|(name, _)| name.as_str() != "idle")
                .all(|(_, group)| {
                    group["measurements"]
                        .as_array()
                        .is_some_and(|rows| !rows.is_empty())
                })
    })
    .await?;
    let measurements = |catalog: &str| {
        groups[catalog]["measurements"]
            .as_array()
            .ok_or_else(|| io::Error::other(format!("Missing {catalog} measurements")))
    };
    let methods: Vec<_> = measurements("parallel")?
        .iter()
        .map(|row| row["method"].as_str())
        .collect();
    ensure(methods == names.map(Some), || {
        format!("Unexpected parallel method order: {methods:?}")
    })?;
    ensure(measurements("raw")?.len() == 1, || {
        "Expected one raw TCP sample".into()
    })?;
    for row in measurements("parallel")?.iter().chain(measurements("raw")?) {
        ensure(
            row["attempts"] == 1
                && row["failed"] == 0
                && row["latency_ms"].as_u64().is_some_and(|ms| ms >= 1),
            || format!("Missing successful measurement: {row}"),
        )?;
    }
    for name in ["cert", "protocol"] {
        let rows = measurements(name)?;
        ensure(
            matches!(rows.as_slice(),[row] if row["attempts"] == 1 && row["failed"] == 1
            && row.get("latency_ms").is_none() && row["failures"].as_array().is_some_and(|errors| !errors.is_empty())),
            || format!("Expected {name} failure: {rows:?}"),
        )?;
    }
    let ack = measurements("ack")?;
    ensure(
        ack == &[json!({"method":"early","attempts":0,"failed":0,"unconfirmed":1})]
            && groups["idle"]["waiting_for_targets"] == true
            && measurements("idle")?.is_empty(),
        || format!("Early acknowledgement or empty target set recorded as a sample: {groups:?}"),
    )?;
    let peak = connections.peak.load(Ordering::SeqCst);
    ensure(
        peak == 4 && hits.load(Ordering::Relaxed) >= 6 && invalid.load(Ordering::Relaxed) == 1,
        || format!("Unexpected active probe concurrency or server hits: {peak}"),
    )?;
    let heard = tokio::time::timeout(Duration::from_secs(1), async {
        let (mut peer, _) = socket.accept().await?;
        peer.read(&mut [0; 1]).await
    })
    .await??;
    ensure(heard == 0, || "Raw probe sent application bytes".into())?;
    println!(
        "Six xray-rust routes used four concurrent slots. TCP, trusted HTTPS, invalid name, malformed HTTP, early ACK and waiting passed."
    );
    drop(runtime);
    superseded(
        fixture,
        wrapper,
        resolver.address,
        listeners["good0"],
        listeners["garbage"],
    )
    .await
}

async fn superseded(
    fixture: &Fixture,
    wrapper: &Path,
    resolver: SocketAddrV4,
    good: u16,
    broken: u16,
) -> io::Result<()> {
    let arrivals = Arc::new(tokio::sync::Semaphore::new(0));
    let stalled = ["slow0", "slow1", "slow2", "slow3", "slow4", "slow5"];
    let mut servers = Vec::new();
    let mut listeners = BTreeMap::new();
    for name in stalled {
        let notify = arrivals.clone();
        let server = http::spawn((HOST, 0).into(), move |mut peer| {
            let notify = notify.clone();
            async move {
                let mut greeting = [0; 3];
                peer.read_exact(&mut greeting).await?;
                notify.add_permits(1);
                peer.read(&mut greeting).await.map(drop)
            }
        })?;
        listeners.insert(name.to_owned(), server.address.port());
        servers.push(server);
    }
    listeners.extend([("good".to_owned(), good), ("broken".to_owned(), broken)]);
    let root = fixture.root();
    let config = |directory: &str, generation: &str, targets, methods: &[&str]| {
        let path = root.join(directory);
        std::fs::create_dir(&path)?;
        probe::settings(
            &path,
            generation,
            &listeners,
            resolver,
            vec![Catalog::new("replace", targets, methods[0]).failover(methods, true)],
            &[],
            &[],
        )
    };
    let before = config(
        "before",
        GENERATION,
        json!([{"domain":"a.test"},{"domain":"b.test"},{"domain":"c.test"}]),
        &stalled,
    )?;
    let next = "abababababababababababababababab";
    let after = config(
        "after",
        next,
        json!([{"domain":"local.test"}]),
        &["broken", "good"],
    )?;
    let runtime = Runtime::start(
        fixture,
        wrapper,
        &before,
        "superseded",
        Some(&root.join("ca.pem")),
    )?;
    tokio::time::timeout(Duration::from_secs(8), arrivals.acquire_many(4))
        .await?
        .map_err(io::Error::other)?
        .forget();
    let started = std::time::Instant::now();
    let (status, reply) = runtime
        .call(
            "/kedrtm/policy/apply",
            Some(&json!({"from":GENERATION,"config":read_json(&after)?})),
            true,
        )
        .await?;
    ensure(status == 200, || {
        format!("Policy replacement failed: {reply}")
    })?;
    probe::wait(&runtime, next, 20, |groups| {
        groups["replace"]["selected"] == "good"
    })
    .await?;
    let elapsed = started.elapsed();
    let extra = arrivals.available_permits();
    ensure(extra == 0, || {
        format!(
            "{extra} obsolete probe connections continued after changing the rule; the new reserve took {elapsed:?}"
        )
    })?;
    println!(
        "Replacing a rule with four stalled connections released all probe slots; the new reserve was selected in {elapsed:?}."
    );
    Ok(())
}
