use super::{
    client_fixture::{
        Endpoint, Flow, Gate, Mode, client_config, client_tls, refused, send, udp_echo,
    },
    ensure,
    fixtures::{Fixture, Service},
    probe::{self, Catalog},
    resolver_fixture::Resolver,
    runtime::{PathKind, Runtime, Transport, socks},
    tls,
};
use rustls::ClientConfig;
use serde_json::{Value, json};
use std::{
    io,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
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
    pub(super) tls: Arc<ClientConfig>,
    _transport: Service,
    _resolver: Resolver,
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
            && lab.first.traffic(DEST).0 == 0
            && lab.reserve.traffic(DEST).0 == 0,
        || "Passive path reported a sample before client traffic".into(),
    )?;
    lab.first.mode(DEST, Mode::Refuse);
    lab.failures(DEST, 2)?;
    let failure = lab
        .sample("tcp-client", "first", |row| {
            stage(row, "first_response_closed")
        })
        .await?;
    ensure(
        failure["failures"][0]["address"] == format!("{}:{}", DEST.0, DEST.1)
            && lab.reserve.traffic(DEST) == (0, Vec::new()),
        || format!("Unexpected failure destination: {failure}"),
    )?;
    lab.first.mode(DEST, Mode::Pass);
    lab.client(DEST, b"success", b'A')?;
    lab.sample("tcp-client", "first", |row| {
        row["failed"] == 0 && row["latency_ms"].as_u64().is_some_and(|ms| ms >= 1)
    })
    .await?;
    lab.first.mode(DEST, Mode::Refuse);
    lab.failures(DEST, 2)?;
    ensure(lab.reserve.traffic(DEST) == (0, Vec::new()), || {
        "Reserve probed before three consecutive failures".into()
    })?;
    lab.failures(DEST, 1)?;
    lab.sample("tcp-client", "reserve", |row| {
        row["attempts"] == 1 && row["failed"] == 0
    })
    .await?;
    let first = lab.first.traffic(DEST);
    let reserve = lab.reserve.traffic(DEST);
    ensure(
        first == (8, vec![b"success".to_vec()]) && reserve == (2, Vec::new()),
        || format!("Unexpected TLS attempts or duplicate client body: {first:?} {reserve:?}"),
    )?;
    println!(
        "Success reset the failure count. Three consecutive failures triggered two distinct TLS checks without client data."
    );

    lab.first.mode(SLOW, Mode::Slow);
    lab.client(SLOW, b"late", b'A')?;
    lab.sample("tcp-slow", "first", |row| {
        stage(row, "first_response_timeout")
    })
    .await?;
    ensure(
        lab.first.traffic(SLOW) == (1, vec![b"late".to_vec()]),
        || "Timed-out stream did not deliver its payload once".into(),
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
        lab.first.mode(DEST, Mode::Refuse);
        lab.failures(DEST, 3)?;
        lab.sample("tcp-client", "reserve", |row| {
            row["attempts"] == 1 && row["failed"] == 0
        })
        .await?;
        ensure(
            lab.group("tcp-client").await?["selected"] == "reserve"
                && lab.reserve.traffic(DEST) == (2, Vec::new()),
            || "Reserve did not receive two control handshakes with no client data".into(),
        )?;
        lab.client(DEST, b"delivered once", b'B')?;
        send(&mut sticky, b"kept", b'A')?;
        ensure(
            lab.reserve.traffic(DEST) == (3, vec![b"delivered once".to_vec()])
                && lab.first.traffic(DEST) == (5, Vec::new())
                && lab.first.traffic(STICKY) == (1, vec![b"old tcp".to_vec(), b"kept".to_vec()]),
            || "TCP switched existing clients or duplicated a client payload".into(),
        )?;
        udp.send(DEST, b"old route")?;
        Flow::start(edge)?.send(DEST, b"new flow")?;
        ensure(
            lab.group("udp-client").await?["selected"] == "voice",
            || "TCP failover changed the UDP path".into(),
        )?;
    }
    for path in [&lab.first, &lab.reserve] {
        path.mode(SHARED, Mode::Refuse);
    }
    lab.failures(SHARED, 3)?;
    let failure = lab
        .sample("tcp-shared", "first", |row| {
            row["failures"][0]["shared"] == true
        })
        .await?;
    ensure(
        failure["failures"][0]["address"] == format!("{}:{}", SHARED.0, SHARED.1)
            && lab.group("tcp-shared").await?["selected"] == "first"
            && lab.first.traffic(SHARED) == (4, Vec::new())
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
    let reserve = Gate::start(b'B', tls)?;
    let resolver = probe::resolver().await?;
    let mut paths = vec![
        ("first".into(), PathKind::Socks(first.address())),
        ("reserve".into(), PathKind::Socks(reserve.address())),
    ];
    let chain = ["first", "reserve"];
    let mut catalogs = vec![
        Catalog::new("client", json!([rule(DEST), rule(STICKY)]), "first")
            .network("tcp")
            .failover(&chain, true),
        Catalog::new("slow", json!([rule(SLOW)]), "first")
            .network("tcp")
            .failover(&chain, true),
        Catalog::new("refused", json!([rule(REFUSED)]), "bound")
            .network("tcp")
            .failover(&["bound", "reserve"], true),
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
    let (transport, listeners) = Transport::start_paths(fixture, wrapper, xray, &paths)?;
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
    let runtime = Runtime::start(fixture, wrapper, &config, "client", Some(&ca))?;
    Ok(Lab {
        runtime,
        first,
        reserve,
        tls: client_config(&ca)?,
        _transport: transport,
        _resolver: resolver,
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
