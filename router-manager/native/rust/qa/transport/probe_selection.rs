use super::{
    catalog_wire::encode,
    ensure,
    fixtures::{Fixture, HOST},
    http,
    probe::{self, Catalog},
    runtime::{PathKind, Runtime, Transport, echo_stream, exchange, replace, socks},
    tls,
};
use rustls::ServerConfig;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io,
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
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
) -> io::Result<http::Server> {
    let delays = Arc::clone(delays);
    http::spawn((HOST, port).into(), move |peer| {
        let config = Arc::clone(&config);
        let delays = Arc::clone(&delays);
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
                response.send(&mut peer).await
            })
            .await;
            Ok(())
        }
    })
}

fn domains(names: &[String]) -> Value {
    Value::Array(names.iter().map(|name| json!({"domain":name})).collect())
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
    let _direct = path(443, "direct", b'D', Arc::clone(&cert), &delays)?;
    let mut servers = Vec::new();
    let mut paths = Vec::new();
    for (name, marker) in METHODS.into_iter().zip([b'A', b'B', b'C']) {
        let endpoint = path(0, name, marker, Arc::clone(&cert), &delays)?;
        paths.push((name.to_owned(), PathKind::Redirect(endpoint.address)));
        servers.push(endpoint);
    }
    let (_xray, listeners) = Transport::start_paths(fixture, wrapper, xray, &paths)?;
    let resolver = probe::resolver().await?;
    let config = probe::settings(
        root,
        GENERATION,
        &listeners,
        resolver.address,
        vec![
            Catalog::new("rank", domains(&initial), "first").failover(&METHODS, false),
            Catalog::new("closed", domains(&closed), "first").failover(&METHODS, true),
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

    let raw = encode(&json!({"version":3,"rules":domains(&new)}));
    replace(&root.join("rank.json"), &raw)?;
    let (status, receipt) = runtime.reload(GENERATION, "rank", &raw).await?;
    ensure(
        status == 200 && probe::status(&runtime, GENERATION).await?["rank"]["selected"] == "third",
        || format!("Reload did not preserve the reserve: {status} {receipt}"),
    )?;
    let mut open = socks(runtime.socks, &new[0], 443)?;
    exchange(&mut open, b'C', b"retained")?;
    let direct = selected(&runtime, "rank", json!("direct")).await?;
    ensure(
        methods(&direct)?
            .get("direct")
            .is_some_and(|row| row["failed"] == 1),
        || format!("DIRECT did not confirm two targets: {direct}"),
    )?;
    exchange(&mut socks(runtime.socks, &new[0], 443)?, b'D', b"better")?;
    exchange(&mut open, b'C', b"open TCP stays on its route")?;
    println!("Catalog reload preserved the reserve. DIRECT won after it confirmed two targets.");
    delays.write().unwrap().insert(
        "first",
        BTreeMap::from([(new[0].clone(), 40), (new[1].clone(), 40)]),
    );
    selected(&runtime, "rank", json!("first")).await?;
    exchange(&mut socks(runtime.socks, &new[0], 443)?, b'A', b"recovered")?;
    println!("Confirmed rounds restored the primary proxy and its TCP path.");
    Ok(())
}
