use super::{
    catalog_wire::{encode, sha},
    ensure,
    fixtures::Fixture,
    runtime::{Runtime, config, exchange, replace, slot, socks},
};
use serde_json::{Value, json};
use std::{fs, io, io::Read, path::Path, time::Duration};

const GENERATION: &str = "dddddddddddddddddddddddddddddddd";
const HEALTH: &str = "/kedrtm/health";
const TARGET: &str = "192.0.2.42";

fn rules(address: &str) -> Value {
    json!({"version":3,"rules":[{"ip_cidr":[address]}]})
}

async fn case(fixture: &Fixture, wrapper: &Path, ports: [u16; 2], binary: bool) -> io::Result<()> {
    let raw = if binary { "srs" } else { "json" };
    let root = fixture.root().join(raw);
    fs::create_dir(&root)?;
    let selected = root.join(format!("selected.{raw}"));
    let fallback = root.join("fallback.json");
    let initial = slot(wrapper, &rules("192.0.2.42/32"), binary)?;
    let replacement = slot(wrapper, &rules("192.0.2.43/32"), binary)?;
    let base = encode(&rules("0.0.0.0/0"));
    fs::write(&selected, &initial)?;
    fs::write(&fallback, &base)?;
    let expected = json!({"selected":sha(&initial),"fallback":sha(&base)});
    let policy = json!({
        "version":1,"network":{"wan":"lo","lan_devices":["test_lan"],"lan_ipv4":["192.0.2.0/24"]},
        "methods":[
            {"id":"first","kind":"socks","credential_ref":format!("c_{}","1".repeat(32)),"managed":true},
            {"id":"second","kind":"socks","credential_ref":format!("c_{}","2".repeat(32)),"managed":true}
        ],
        "catalogs":[
            {"id":"selected","path":selected,"format":if binary {"binary"} else {"source"},"ownership_scope":"service"},
            {"id":"fallback","path":fallback,"format":"source","ownership_scope":"aggregate"}
        ],
        "assignments":[{"catalog":"selected","method":"first","network":"tcp"},
            {"catalog":"fallback","method":"second","network":"tcp"}],
    });
    let path = config(
        &root,
        GENERATION,
        &policy,
        &json!({"first":ports[0],"second":ports[1]}),
        &json!({"selected":selected,"fallback":fallback}),
        &expected,
    )?;
    let runtime = Runtime::start(fixture, wrapper, &path, raw, None)?;
    ensure(runtime.call(HEALTH, None, false).await?.0 == 403, || {
        "Health endpoint allowed an unowned request".into()
    })?;
    ensure(
        runtime.call(HEALTH, None, true).await?.1["catalogs"] == expected,
        || "Unexpected initial catalog hashes".into(),
    )?;
    let mut established = socks(runtime.socks, TARGET, 443)?;
    exchange(&mut established, b'A', b"before")?;
    let corrupt = if binary {
        &b"SRS\x03broken-compression"[..]
    } else {
        &b"{\"version\":3,\"rules\":[{\"type\":\"logical\",\"rules\":[]}]}\n"[..]
    };
    replace(&selected, corrupt)?;
    let (status, reply) = runtime.reload(GENERATION, "selected", corrupt).await?;
    ensure(
        status == 409 && runtime.call(HEALTH, None, true).await?.1["catalogs"] == expected,
        || format!("Malformed catalog changed the snapshot: {reply}"),
    )?;
    exchange(
        &mut socks(runtime.socks, TARGET, 443)?,
        b'A',
        b"invalid snapshot retained the original route",
    )?;

    replace(&selected, &replacement)?;
    for (generation, catalog, data) in [
        (
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "selected",
            replacement.as_slice(),
        ),
        (GENERATION, "unknown", replacement.as_slice()),
        (GENERATION, "selected", initial.as_slice()),
    ] {
        let (status, reply) = runtime.reload(generation, catalog, data).await?;
        ensure(status == 409, || {
            format!("Unexpected reply for {generation}/{catalog}: {status} {reply}")
        })?;
    }
    replace(&fallback, &encode(&rules("203.0.113.1/32")))?;
    ensure(
        runtime
            .reload(GENERATION, "selected", &replacement)
            .await?
            .0
            == 409,
        || "Reload granted an unrelated slot change".into(),
    )?;
    replace(&fallback, &base)?;
    let (status, receipt) = runtime.reload(GENERATION, "selected", &replacement).await?;
    let revision = sha(&replacement);
    ensure(
        status == 200
            && receipt
                == json!({"generation":GENERATION,"hashes":{"selected":revision},"dns_checks":0}),
        || format!("Wrong reload receipt: {status} {receipt}"),
    )?;
    ensure(
        runtime.call(HEALTH, None, true).await?.1["catalogs"]
            == json!({"selected":revision,"fallback":sha(&base)}),
        || "Updated health hash disagrees with the reload receipt".into(),
    )?;
    let mut updated = socks(runtime.socks, TARGET, 443)?;
    exchange(
        &mut updated,
        b'B',
        b"new connection follows the replacement",
    )?;
    exchange(&mut established, b'A', b"first connection stays open")?;
    replace(&selected, &initial)?;
    ensure(
        runtime.reload(GENERATION, "selected", &initial).await?.0 == 200,
        || "Catalog restore failed".into(),
    )?;
    exchange(&mut updated, b'B', b"second connection stays open")?;
    exchange(
        &mut socks(runtime.socks, TARGET, 443)?,
        b'A',
        b"restored selection",
    )?;
    let mut unaffected = socks(runtime.socks, "192.0.2.43", 443)?;
    exchange(
        &mut unaffected,
        b'B',
        b"unrelated connection before applying",
    )?;
    let mut policy = policy;
    policy["assignments"][0]["failover"] = json!(["first", "second"]);
    policy["assignments"][0]["disabled_methods"] = json!(["first"]);
    policy["assignments"][0]["kill_switch"] = json!(true);
    let next = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let folder = root.join("candidate");
    fs::create_dir(&folder)?;
    let candidate = config(
        &folder,
        next,
        &policy,
        &json!({"first":ports[0],"second":ports[1]}),
        &json!({"selected":selected,"fallback":fallback}),
        &expected,
    )?;
    let request =
        json!({"from":GENERATION,"config":serde_json::from_slice::<Value>(&fs::read(candidate)?)?});
    ensure(
        runtime
            .call("/kedrtm/policy/apply", Some(&request), false)
            .await?
            .0
            == 403,
        || "Policy apply accepted an unauthenticated request".into(),
    )?;
    for _ in 0..2 {
        let (status, applied) = runtime
            .call("/kedrtm/policy/apply", Some(&request), true)
            .await?;
        ensure(status == 200 && applied["generation"] == next, || {
            format!("Policy apply did not commit or was not idempotent: {status} {applied}")
        })?;
    }
    exchange(
        &mut unaffected,
        b'B',
        b"same unrelated connection after applying",
    )?;
    established.set_read_timeout(Some(Duration::from_secs(2)))?;
    ensure(established.read(&mut [0; 1])? == 0, || {
        "Obsolete route stayed connected".into()
    })?;
    exchange(
        &mut socks(runtime.socks, TARGET, 443)?,
        b'B',
        b"new connection uses the new rule",
    )?;
    ensure(
        runtime.call(HEALTH, None, true).await?.1["generation"] == next,
        || "Health did not publish the new generation".into(),
    )?;
    println!("{raw} hot reload, validation, checksums and retained TCP connections passed");
    Ok(())
}

pub(super) async fn verify(fixture: &Fixture, wrapper: &Path, ports: [u16; 2]) -> io::Result<()> {
    for binary in [false, true] {
        case(fixture, wrapper, ports, binary).await?;
    }
    Ok(())
}
