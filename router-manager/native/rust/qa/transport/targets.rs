use super::{
    catalog_wire::sha,
    ensure,
    fixtures::Fixture,
    runtime::{Runtime, config, exchange, replace, slot, socks},
};
use serde_json::{Value, json};
use std::{fs, io, path::Path};

const GENERATION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ENDPOINT: &str = "/kedrtm/probes/targets";
const WATCH: &str = "kedrtm-chain-tcp-waiting";

fn source(rules: Value) -> Value {
    json!({"version":3,"rules":rules})
}

fn target(host: &str, port: u16, tls: bool) -> Value {
    json!({"host":host,"port":port,"tls":tls})
}

fn node(n: usize) -> String {
    format!("node{n}.waiting.test")
}

fn fixtures() -> [(&'static str, Value, Value); 5] {
    [
        (
            "ports",
            source(json!([
                {"domain_suffix":"default.port.test"},
                {"domain_suffix":"tcp-only.port.test","network":"udp","port":123},
                {"domain_suffix":"fixed.port.test","port":9443},
                {"domain_suffix":"range.port.test","port_range":"400:600"}
            ])),
            json!([
                target("fixed.port.test", 9443, false),
                target("range.port.test", 443, true),
                target("default.port.test", 443, true),
            ]),
        ),
        (
            "nested",
            source(json!([
                {"type":"logical","mode":"and","rules":[
                    {"type":"logical","mode":"and","rules":[
                        {"domain_suffix":".nested.test"},{"port_range":"5500:5520"}
                    ]},
                    {"type":"logical","mode":"or","rules":[
                        {"port_range":"5510:5530","network":"tcp"},{"port":53,"network":"udp"}
                    ]}
                ]},
                {"type":"logical","mode":"and","rules":[
                    {"domain":"no.intersection.test"},{"port_range":"100:101"},{"port":443}
                ]},
                {"type":"logical","mode":"and","rules":[{"domain":"udp.nested.test"},{"network":"udp","port":5454}]}
            ])),
            json!([target("www.nested.test", 5510, false)]),
        ),
        (
            "literal",
            source(json!([{"ip_cidr":["192.0.2.2/32","192.0.2.3/32","192.0.2.4/32"],"port":5222}])),
            json!([
                target("192.0.2.2", 5222, false),
                target("192.0.2.3", 5222, false),
                target("192.0.2.4", 5222, false)
            ]),
        ),
        (
            "meta",
            source(
                json!([{"domain_suffix":["facebook.com","instagram.com","whatsapp.com","fbcdn.net"]}]),
            ),
            json!([
                target("www.facebook.com", 443, true),
                target("www.instagram.com", 443, true),
                target("www.whatsapp.com", 443, true)
            ]),
        ),
        (
            "waiting",
            source(json!([{"domain_regex":r"^node[0-9]+\.waiting\.test$"}])),
            json!([]),
        ),
    ]
}

async fn groups(runtime: &Runtime) -> io::Result<Value> {
    let (status, reply) = runtime.call(ENDPOINT, None, true).await?;
    ensure(
        status == 200 && reply["generation"] == GENERATION && reply["groups"].is_object(),
        || format!("Invalid probe groups reply: {status} {reply}"),
    )?;
    Ok(reply["groups"].clone())
}

async fn case(fixture: &Fixture, wrapper: &Path, ports: [u16; 2], binary: bool) -> io::Result<()> {
    let extension = if binary { "srs" } else { "json" };
    let root = fixture.root().join(extension);
    fs::create_dir(&root)?;
    let mut baseline: Value = serde_json::from_str(include_str!("../fixtures/baseline-r103.json"))?;
    let policy = &mut baseline["policy"];
    policy["network"]["wan"] = json!("lo");
    policy["methods"] = json!([{"id":"first","kind":"socks","credential_ref":format!("c_{}","1".repeat(32)),"managed":true}]);
    let mut slots = json!({});
    let mut hashes = json!({});
    let mut catalogs = Vec::new();
    let mut assignments = Vec::new();
    let cases = fixtures();
    for (catalog, definition, _) in &cases {
        let path = root.join(format!("{catalog}.{extension}"));
        let raw = slot(wrapper, definition, binary)?;
        fs::write(&path, &raw)?;
        slots[*catalog] = json!(path);
        hashes[*catalog] = json!(sha(&raw));
        catalogs
            .push(json!({"id":catalog,"path":path,"format":if binary {"binary"} else {"source"}}));
        let mut entry = json!({"catalog":catalog,"method":"first","network":"tcp"});
        if matches!(*catalog, "waiting" | "nested") {
            entry["failover"] = json!(["first"]);
            entry["kill_switch"] = json!(true);
        }
        assignments.push(entry);
    }
    policy["catalogs"] = json!(catalogs);
    policy["assignments"] = json!(assignments);
    let path = config(
        &root,
        GENERATION,
        policy,
        &json!({"first":ports[0]}),
        &slots,
        &hashes,
    )?;
    let runtime = Runtime::start(fixture, wrapper, &path, extension, None)?;
    ensure(runtime.call(ENDPOINT, None, false).await?.0 == 403, || {
        "Probe target endpoint accepted an unowned request".into()
    })?;
    let first = groups(&runtime).await?;
    for (catalog, _, expected) in cases {
        let group = first
            .as_object()
            .unwrap()
            .values()
            .find(|group| group["catalog"] == catalog);
        ensure(
            group.is_some_and(|group| {
                group["configured"] == expected
                    && group["waiting_for_targets"] == (catalog == "waiting")
            }),
            || format!("Unexpected configured targets for {catalog}: {group:?}"),
        )?;
    }
    ensure(first.get(WATCH).is_some(), || {
        "Waiting TCP group is missing".into()
    })?;
    for n in [1, 2, 1, 3, 4, 5, 6, 4, 7] {
        exchange(&mut socks(runtime.socks, &node(n), 443)?, b'A', b"kept")?;
    }
    let observed = |numbers: [usize; 3]| json!(numbers.map(|n| target(&node(n), 443, true)));
    let actual = groups(&runtime).await?[WATCH].clone();
    ensure(
        actual["waiting_for_targets"] == false
            && actual["observed"] == observed([1, 2, 3])
            && actual["recent"] == observed([6, 4, 7]),
        || format!("Unexpected observed or recent TCP targets: {actual}"),
    )?;
    for (catalog, rules) in [
        ("ports", json!([{"domain":"replacement.port.test"}])),
        (
            "waiting",
            json!([{"domain_regex":r"^alt[0-9]+\.waiting\.test$"}]),
        ),
    ] {
        let raw = slot(wrapper, &source(rules), binary)?;
        replace(&root.join(format!("{catalog}.{extension}")), &raw)?;
        let (status, result) = runtime.reload(GENERATION, catalog, &raw).await?;
        ensure(status == 200, || {
            format!("Catalog {catalog} reload failed: {result}")
        })?;
        let latest = groups(&runtime).await?[WATCH].clone();
        if catalog == "ports" {
            ensure(latest == actual, || {
                format!("Unrelated catalog cleared observations: {latest}")
            })?;
        } else {
            ensure(
                latest["waiting_for_targets"] == true
                    && latest["observed"] == json!([])
                    && latest["recent"] == json!([]),
                || format!("Replacement kept obsolete observations: {latest}"),
            )?;
        }
    }
    exchange(
        &mut socks(runtime.socks, "alt1.waiting.test", 6443)?,
        b'A',
        b"fresh",
    )?;
    ensure(
        groups(&runtime).await?[WATCH]["observed"]
            == json!([target("alt1.waiting.test", 6443, false)]),
        || "Replacement TCP target was not learned".into(),
    )?;
    println!(
        "{extension} configured targets, TCP observations, limits and snapshot replacement passed"
    );
    Ok(())
}

pub(super) async fn verify(fixture: &Fixture, wrapper: &Path, ports: [u16; 2]) -> io::Result<()> {
    for binary in [false, true] {
        case(fixture, wrapper, ports, binary).await?;
    }
    Ok(())
}
