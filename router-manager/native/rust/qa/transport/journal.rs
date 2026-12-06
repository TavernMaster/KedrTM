use super::{
    catalog_wire::encode,
    client_fixture::{
        Endpoint, Flow, Gate, Mode, client_config, client_tls, refused, send, udp_echo,
    },
    controller_fixture::{Controller, string},
    ensure,
    fixtures::{Fixture, HOST, read_json, write_json},
    probe, rpc,
    runtime::replace,
    tls,
};
use rustls::ClientConfig;
use serde_json::{Value, json};
use std::{
    fs, io,
    os::unix::fs::DirBuilderExt,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio_rustls::TlsAcceptor;

const TARGET: Endpoint = ("journal.fixture.test", 9443);

struct Journal {
    controller: Arc<Controller>,
    edge: u16,
    first: Gate,
    tls: Arc<ClientConfig>,
    udp: Endpoint,
}

impl Journal {
    fn query(&self, params: Value) -> io::Result<Value> {
        rpc::call(
            &self.controller,
            "journal-rpc",
            &["call", "query"],
            &json!({"tab":"connections","params":params.to_string()}),
            12,
        )
    }

    fn probes(&self, params: Value) -> io::Result<Value> {
        rpc::call(&self.controller, "probe-rpc", &[], &params, 12)
    }
}

fn signal(pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    if unsafe { libc::kill(pid, signal) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

async fn unavailable(journal: &Journal, pid: libc::pid_t) -> io::Result<()> {
    signal(pid, libc::SIGSTOP)?;
    let result = async {
        ensure(journal.probes(json!({}))?.get("error").is_some(), || {
            "Probe RPC concealed an active core API error".into()
        })?;
        rpc::wait(
            14,
            || journal.query(json!({"scope":"all"})),
            |report| report["health"]["api"] == false && report["health"]["conntrack"] == true,
        )?;
        let path = journal.controller.root.join("core/runtime-state.json");
        let raw = fs::read(&path)?;
        let mut changed: Value = serde_json::from_slice(&raw)?;
        changed["active"] = json!(false);
        let ctrl = Arc::clone(&journal.controller);
        let pending = tokio::task::spawn_blocking(move || {
            rpc::call(&ctrl, "probe-rpc", &[], &json!({"catalog":"local"}), 4)
        });
        tokio::time::sleep(Duration::from_millis(250)).await;
        ensure(!pending.is_finished(), || {
            "Probe RPC did not overlap the generation change".into()
        })?;
        replace(&path, &encode(&changed))?;
        let response = pending.await;
        replace(&path, &raw)?;
        ensure(response?? == json!({"catalogs":{},"traffic":{}}), || {
            "Probe RPC returned a stale generation".into()
        })
    }
    .await;
    result.and(signal(pid, libc::SIGCONT))
}

async fn traffic(journal: &Journal) -> io::Result<()> {
    let query = |params: Value| journal.query(params);
    rpc::wait(
        14,
        || query(json!({"scope":"all"})),
        |report| report["total"] == 2,
    )?;
    let previous = &query(json!({"scope":"all","q":"old.fixture"}))?["rows"][0];
    ensure(
        previous["origin"] == "previous_core"
            && previous["time_source"] == "previous_core"
            && previous["active"] == false,
        || format!("Unexpected imported row: {previous}"),
    )?;
    let selection = json!({"rule_tag":"catalog-local","method_tag":"method-first","scope":"all",
        "protocol":"tcp","collection":"Fixture collection","q":"journal.fixture"});
    {
        let mut stream = client_tls(journal.edge, &journal.tls, TARGET)?;
        send(&mut stream, b"phase-one", b'A')?;
        let live = rpc::wait(
            14,
            || query(selection.clone()),
            |report| report["total"] == 1,
        )?;
        let row = &live["rows"][0];
        ensure(
            row["origin"] == "kedrtm"
                && row["time_source"] == "kedrtm"
                && row["active"] == true
                && row["collection"] == "Fixture collection"
                && ["upload", "download"]
                    .iter()
                    .all(|key| row[key].as_u64().is_some_and(|bytes| bytes > 0)),
            || format!("Invalid live TCP row: {row}"),
        )?;
        let state = rpc::wait(
            14,
            || journal.probes(json!({})),
            |report| {
                report["traffic"]["local"]["first"]["attempts"]
                    .as_u64()
                    .unwrap_or_default()
                    > 0
            },
        )?;
        let first = &state["catalogs"]["local"]["first"];
        ensure(
            first["active"] == true && first.get("failures").is_none(),
            || format!("Unexpected active probe state: {first}"),
        )?;
        let flow = Flow::start(journal.edge)?;
        flow.send(journal.udp, b"udp-payload")?;
        let live = rpc::wait(
            14,
            || query(json!({"scope":"all","protocol":"udp"})),
            |report| report["total"] == 1,
        )?;
        let row = &live["rows"][0];
        ensure(
            row["active"] == true
                && row["origin"] == "kedrtm"
                && row["upload"] == 11
                && row["download"] == 12,
            || format!("UDP counters differ: {row}"),
        )?;
    }
    rpc::wait(
        14,
        || query(selection.clone()),
        |report| report["rows"][0]["active"] == false,
    )?;
    journal.first.mode(TARGET, Mode::Refuse);
    refused(journal.edge, &journal.tls, TARGET)?;
    let failures = rpc::wait(
        14,
        || journal.probes(json!({"catalog":"local"})),
        |state| {
            state["catalogs"]["local"]["first"]["failures"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
        },
    )?;
    ensure(
        failures["catalogs"]["local"]["first"]["failures"][0]["address"]
            == format!("{}:{}", TARGET.0, TARGET.1),
        || format!("Wrong passive probe failure: {failures}"),
    )?;
    ensure(
        query(json!({"scope":"all","limit":"bad"}))?
            .get("error")
            .is_some()
            && query(json!({"scope":"all","method_tag":"method-absent"}))?["total"] == 0
            && query(json!({"scope":"all","limit":"1","offset":"1"}))?["total"]
                .as_u64()
                .is_some_and(|total| total > 1),
        || "Bad journal filter or incomplete pagination".into(),
    )?;
    let dump = query(json!({"scope":"all","export":"csv"}))?;
    let csv = string(&dump, "csv")?;
    ensure(
        csv.starts_with('\u{feff}')
            && csv.contains("'=Router Lab")
            && csv.contains("journal.fixture.test"),
        || format!("Wrong CSV content: {csv}"),
    )
}

pub(super) async fn verify(fixture: &Fixture, wrapper: &Path, xray: &Path) -> io::Result<()> {
    let root = fixture.root();
    let resolver = probe::resolver().await?;
    let udp = ("127.0.0.1", udp_echo().await?.port());
    let accept = TlsAcceptor::from(Arc::new(tls::server(root, &[TARGET.0])?));
    let first = Gate::start(b'A', accept.clone())?;
    let reserve = Gate::start(b'B', accept)?;
    let ca = root.join("ca.pem");
    let controller = Arc::new(Controller::new(wrapper.canonicalize()?, root.to_owned()));
    let (mut settings, mut policy, _) = controller.configure(xray, resolver.address)?;
    policy["network"]["lan_ipv4"] = json!(["127.0.0.0/8", "192.168.37.0/24"]);
    write_json(
        root.join("rules.json"),
        &json!({"version":3,"rules":[{"domain":TARGET.0,"port":TARGET.1}]}),
    )?;
    policy["catalogs"][0]["label"] = json!("Fixture collection");
    policy["assignments"] = json!([{"catalog":"local","network":"tcp","method":"first","failover":["first","reserve"],"kill_switch":true}]);
    let vault = Path::new(string(&settings, "vault")?);
    fs::DirBuilder::new().mode(0o700).create(vault)?;
    for (index, (id, label, gate)) in [("first", "First", &first), ("reserve", "Reserve", &reserve)]
        .into_iter()
        .enumerate()
    {
        let reference = format!("c_{:032x}", index + 1);
        write_json(
            vault.join(format!("{reference}.json")),
            &json!({
                "kind":"socks","proxy":{"server":HOST,"server_port":gate.address().port()}
            }),
        )?;
        policy["methods"].as_array_mut().unwrap().push(json!({
            "id":id,"kind":"socks","managed":true,"label":label,"credential_ref":reference
        }));
    }
    write_json(controller.policy(), &policy)?;
    let conntrack = root.join("nf_conntrack");
    fs::write(
        &conntrack,
        concat!(
            "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.37.44 dst=93.184.216.34 sport=35000 dport=443 ",
            "packets=2 bytes=250 src=93.184.216.34 dst=192.168.37.44 sport=443 dport=35000 packets=2 bytes=350 mark=0 [ASSURED] use=1\n",
            "ipv4 2 udp 17 20 src=172.16.0.10 dst=93.184.216.34 sport=25000 dport=53 packets=1 bytes=53 ",
            "src=93.184.216.34 dst=172.16.0.10 sport=53 dport=25000 packets=0 bytes=0\n"
        ),
    )?;
    let labels = root.join("devices.json");
    write_json(
        &labels,
        &json!([{"ip":"192.168.37.44","name":"=Router Lab"},{"ip":"127.0.0.1","name":"Proxy Lab"}]),
    )?;
    let legacy = root.join("legacy.json");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs_f64();
    write_json(
        &legacy,
        &json!({"Created":now,"DNS":[],"Rows":[{
            "key":"historical","last_seen":now,"first_seen":now-2.0,"host":"old.fixture.test",
            "source_ip":"192.168.37.44","device":"Old snapshot","origin":"sing-box","time_source":"sing-box"
        }]}),
    )?;
    let socket = root.join("journal.sock");
    let history = root.join("history.json");
    settings["journal"] = json!({"socket":socket,"history":history,"conntrack":conntrack,
        "labels":labels,"legacy_restore":legacy,"capture":false,"device_hints":false});
    write_json(&controller.config, &settings)?;
    let edge = serde_json::from_value(policy["network"]["probe_port"].clone())?;
    let journal = Journal {
        controller: Arc::clone(&controller),
        edge,
        first,
        tls: client_config(&ca)?,
        udp,
    };
    ensure(
        controller.run("journal-rpc", &["list"])?
            == json!({"query":{"tab":"String","params":"String"}})
            && journal.query(json!({}))?.get("error").is_some()
            && journal.probes(json!({}))? == json!({"catalogs":{},"traffic":{}}),
        || "Unexpected journal state before launch".into(),
    )?;
    let generation = controller.prepared()?;
    let outcome = async {
        ensure(
            controller.runtime(&["apply", &generation])?["running"] == true,
            || "Controller did not start".into(),
        )?;
        let owner = root
            .join("core/services")
            .join(&generation)
            .join("owner.json");
        let pid: libc::pid_t = serde_json::from_value(read_json(&owner)?["core"]["pid"].clone())?;
        let initial = journal.probes(json!({"catalog":"local"}))?;
        let first = &initial["catalogs"]["local"]["first"];
        let reserve = &initial["catalogs"]["local"]["reserve"];
        ensure(
            first["waiting_for_targets"] == true
                && first["active"] == true
                && reserve["waiting_for_targets"] == true
                && reserve["active"] == false
                && journal.probes(json!({"catalog":"absent"}))?
                    == json!({"catalogs":{},"traffic":{}})
                && journal
                    .probes(json!({"catalog":"../escape"}))?
                    .get("error")
                    .is_some(),
            || format!("Unexpected initial probe state: {initial}"),
        )?;
        let mut daemon = fixture.start(
            "journal",
            controller
                .command("journal-run", &[])
                .env("SSL_CERT_FILE", &ca),
        )?;
        traffic(&journal).await?;
        unavailable(&journal, pid).await?;
        daemon.stop(8)?;
        ensure(history.is_file(), || "Journal did not save history".into())?;
        let mut restarted = fixture.start(
            "journal-restarted",
            controller
                .command("journal-run", &[])
                .env("SSL_CERT_FILE", &ca),
        )?;
        let restored = rpc::wait(
            14,
            || journal.query(json!({"scope":"all","q":"journal.fixture"})),
            |report| report["total"].as_u64().is_some_and(|total| total >= 1),
        )?;
        ensure(
            restored["rows"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|row| row["origin"] == "kedrtm")),
            || format!("Journal restart lost recorded rows: {restored}"),
        )?;
        restarted.stop(8)?;
        ensure(!socket.exists(), || "Journal left its Unix socket".into())
    }
    .await;
    let stopped = controller.runtime(&["stop"]).map(drop);
    outcome.and(stopped)?;
    println!(
        "Live TCP and UDP journal, filters, CSV, historical import, restart and active probe API errors passed."
    );
    Ok(())
}
