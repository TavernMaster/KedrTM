use super::{
    catalog_wire::{encode, sha},
    dns,
    dns_fixture::{self, Counts, Server},
    ensure,
    fixtures::{Fixture, HOST, read_json, write_json},
    runtime::{Runtime, config, exchange, socks},
};
use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{A, CNAME},
    },
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs, io,
    net::Ipv4Addr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

const GENERATION: &str = "cccccccccccccccccccccccccccccccc";

fn name(domain: &str) -> Name {
    Name::from_ascii(format!("{domain}.")).expect("fixture domain")
}

fn a(owner: &str, address: u8, seconds: u32) -> Record {
    Record::from_rdata(
        name(owner),
        seconds,
        RData::A(A(Ipv4Addr::new(192, 0, 2, address))),
    )
}

fn cname(owner: &str, canonical: &str, seconds: u32) -> Record {
    Record::from_rdata(name(owner), seconds, RData::CNAME(CNAME(name(canonical))))
}

fn records() -> BTreeMap<&'static str, Vec<Record>> {
    let mut foreign = a("edge.test", 13, 30);
    foreign.set_dns_class(DNSClass::CH);
    BTreeMap::from([
        (
            "mapped.real.test",
            vec![
                a("edge.test", 11, 30),
                a("noise.test", 12, 30),
                cname("MIDDLE.TEST", "EDGE.test", 30),
                cname("mapped.real.test", "middle.test", 30),
                foreign,
            ],
        ),
        (
            "cache.real.test",
            vec![
                a("edge.test", 33, 30),
                cname("cache.real.test", "edge.test", 2),
            ],
        ),
        (
            "conflict.real.test",
            vec![
                cname("conflict.real.test", "edge.test", 30),
                cname("CONFLICT.REAL.TEST", "other.test", 30),
                a("edge.test", 21, 30),
            ],
        ),
        (
            "loop.real.test",
            vec![
                cname("loop.real.test", "edge.test", 30),
                cname("edge.test", "loop.real.test", 30),
                a("edge.test", 22, 30),
            ],
        ),
        ("unrelated.real.test", vec![a("elsewhere.test", 23, 30)]),
        (
            "nonaddress.real.test",
            vec![a("nonaddress.real.test", 24, 30)],
        ),
        ("trusted.real.test", vec![a("trusted.real.test", 31, 30)]),
        ("other.cdn.test", vec![a("other.cdn.test", 31, 30)]),
        (
            "mappedzero.real.test",
            vec![a("mappedzero.real.test", 32, 30)],
        ),
        (
            "zero.cdn.test",
            vec![
                cname("zero.cdn.test", "edge.test", 0),
                a("edge.test", 32, 30),
            ],
        ),
        (
            "duplicates.real.test",
            vec![
                cname("duplicates.real.test", "EDGE.test", 11),
                cname("DUPLICATES.real.test", "edge.TEST", 1),
                a("edge.test", 34, 30),
                a("edge.test", 34, 5),
            ],
        ),
    ])
}

pub(super) async fn verify(fixture: &Fixture, wrapper: &Path, ports: [u16; 2]) -> io::Result<()> {
    let root = fixture.root();
    let records = records();
    let counts = Counts::default();
    let seen = counts.clone();
    let upstream = Server::start(
        Arc::new(move |packet, protocol| {
            let name = seen.record(packet, protocol)?;
            let Some(records) = records.get(name.as_str()) else {
                return dns::resolve(packet, HOST, protocol != "udp");
            };
            let mut answer = Message::from_vec(packet).map_err(io::Error::other)?;
            answer
                .set_message_type(MessageType::Response)
                .set_recursion_available(true)
                .set_response_code(ResponseCode::NoError);
            for record in records {
                answer.add_answer(record.clone());
            }
            answer.to_vec().map_err(io::Error::other)
        }),
        None,
    )
    .await?;
    let boot = Counts::default();
    let bootstrap = Server::start(boot.responder(), None).await?;
    let selected = root.join("selected.json");
    let fallback = root.join("fallback.json");
    let names = [
        "mapped.real.test",
        "cache.real.test",
        "conflict.real.test",
        "loop.real.test",
        "unrelated.real.test",
        "trusted.real.test",
        "mappedzero.real.test",
        "resolver.real.test",
        "nonaddress.real.test",
        "duplicates.real.test",
    ];
    let data = encode(&json!({"version":3,"rules":[{"domain":names}]}));
    let base = encode(&json!({"version":3,"rules":[{"ip_cidr":"0.0.0.0/0"}]}));
    fs::write(&selected, &data)?;
    fs::write(&fallback, &base)?;
    let policy = json!({
        "version":1,"network":{"wan":"lo","lan_devices":["local0"],"lan_ipv4":["192.0.2.0/24"],
            "dns":{"upstream":{"type":"udp","server":"resolver.real.test","server_port":upstream.address.port()},
                   "bootstrap":{"type":"udp","server":bootstrap.address.ip(),"server_port":bootstrap.address.port()}}},
        "methods":[
            {"id":"first","kind":"socks","managed":true,"credential_ref":format!("c_{}","1".repeat(32))},
            {"id":"second","kind":"socks","managed":true,"credential_ref":format!("c_{}","2".repeat(32))}
        ],
        "catalogs":[
            {"id":"selected","path":selected,"format":"source","fakeip":false,"ownership_scope":"service"},
            {"id":"fallback","path":fallback,"format":"source","fakeip":false,"ownership_scope":"aggregate"}
        ],
        "assignments":[{"catalog":"selected","method":"first","network":"tcp"},{"catalog":"fallback","method":"second","network":"tcp"}]
    });
    let path = config(
        root,
        GENERATION,
        &policy,
        &json!({"first":ports[0],"second":ports[1]}),
        &json!({"selected":selected,"fallback":fallback}),
        &json!({"selected":sha(&data),"fallback":sha(&base)}),
    )?;
    let mut settings = read_json(&path)?;
    settings["dns"] = json!("127.0.0.1:0");
    write_json(&path, &settings)?;
    let runtime = Runtime::start(fixture, wrapper, &path, "reverse", None)?;
    let target = runtime
        .dns
        .ok_or_else(|| io::Error::other("No runtime DNS listener"))?;
    let lookup = |name, answer, tcp| dns_fixture::lookup(target, name, RecordType::A, tcp, answer);
    let route = |ip, marker| {
        exchange(
            &mut socks(runtime.socks, ip, 443)?,
            marker,
            b"reverse mapping probe",
        )
    };

    route("192.0.2.11", b'B')?;
    lookup("MaPpEd.Real.Test", 5, true)?;
    route("192.0.2.11", b'A')?;
    for ip in ["192.0.2.12", "192.0.2.13", "127.0.0.1"] {
        route(ip, b'B')?;
    }
    for (name, ip, answers, kind) in [
        ("conflict.real.test", "192.0.2.21", 3, RecordType::A),
        ("loop.real.test", "192.0.2.22", 3, RecordType::A),
        ("unrelated.real.test", "192.0.2.23", 1, RecordType::A),
        ("nonaddress.real.test", "192.0.2.24", 1, RecordType::CNAME),
    ] {
        dns_fixture::lookup(target, name, kind, false, answers)?;
        route(ip, b'B')?;
    }
    lookup("trusted.real.test", 1, false)?;
    route("192.0.2.31", b'A')?;
    lookup("other.cdn.test", 1, true)?;
    route("192.0.2.31", b'B')?;
    lookup("mappedzero.real.test", 1, false)?;
    route("192.0.2.32", b'A')?;
    lookup("zero.cdn.test", 2, false)?;
    route("192.0.2.32", b'B')?;

    let start = Instant::now();
    lookup("cache.real.test", 2, false)?;
    let mut open = socks(runtime.socks, "192.0.2.33", 443)?;
    exchange(&mut open, b'A', b"before cache hit")?;
    tokio::time::sleep_until((start + Duration::from_millis(1400)).into()).await;
    lookup("cache.real.test", 2, true)?;
    ensure(
        counts.get("cache.real.test", "udp") == 1 && counts.get("cache.real.test", "tcp") == 0,
        || "TCP cache hit unexpectedly used the upstream".into(),
    )?;
    route("192.0.2.33", b'A')?;
    tokio::time::sleep_until((start + Duration::from_millis(2150)).into()).await;
    route("192.0.2.33", b'B')?;
    exchange(&mut open, b'A', b"open stream after CNAME expiry")?;

    lookup("duplicates.real.test", 4, false)?;
    route("192.0.2.34", b'A')?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    route("192.0.2.34", b'B')?;
    ensure(boot.get("resolver.real.test", "udp") >= 1, || {
        "DNS bootstrap was not exercised".into()
    })?;
    println!(
        "CNAME chain, conflicting and duplicate records, cache age, TTL, shared address and bootstrap exclusion passed on real TCP."
    );
    Ok(())
}
