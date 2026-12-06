use super::{
    catalog_wire::{encode, sha},
    dns, ensure,
    fixtures::{Fixture, HOST, read_json, write_json},
    runtime::{Runtime, config},
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ENDPOINT: &str = "/kedrtm/probes";

pub(super) struct Catalog {
    name: &'static str,
    rules: Value,
    assignment: Value,
}

impl Catalog {
    pub(super) fn new(name: &'static str, rules: Value, method: &str) -> Self {
        Self {
            name,
            rules,
            assignment: json!({"catalog":name,"method":method}),
        }
    }

    pub(super) fn failover(mut self, methods: &[&str], kill: bool) -> Self {
        self.assignment["failover"] = json!(methods);
        self.assignment["kill_switch"] = json!(kill);
        self
    }

    pub(super) fn network(mut self, network: &str) -> Self {
        self.assignment["network"] = json!(network);
        self
    }

    pub(super) fn balance(mut self, mode: &str) -> Self {
        self.assignment["balance_mode"] = json!(mode);
        self
    }

    pub(super) fn dns(mut self, resolver: Value) -> Self {
        self.assignment["dns"] = resolver;
        self
    }
}

pub(super) async fn resolver() -> io::Result<super::resolver_fixture::Resolver> {
    let resolver = super::resolver_fixture::Resolver::start(HOST).await?;
    for tcp in [false, true] {
        dns::check(resolver.address, tcp, "health.test", HOST)?;
    }
    Ok(resolver)
}

pub(super) fn settings(
    root: &Path,
    generation: &str,
    listeners: &BTreeMap<String, u16>,
    resolver: SocketAddrV4,
    catalogs: Vec<Catalog>,
    extra_methods: &[Value],
    extra_assignments: &[Value],
) -> io::Result<PathBuf> {
    let mut baseline: Value = serde_json::from_str(include_str!("../fixtures/baseline-r103.json"))?;
    let policy = &mut baseline["policy"];
    policy["network"]["wan"] = json!("lo");
    policy["network"]["dns"]["upstream"] =
        json!({"type":"udp","server":resolver.ip(),"server_port":resolver.port()});
    let mut methods: Vec<_> = listeners
        .keys()
        .enumerate()
        .map(|(i, method)| {
            json!({
                "id":method,"kind":"socks","managed":true,"credential_ref":format!("c_{:032x}",i+1)
            })
        })
        .collect();
    methods.extend_from_slice(extra_methods);
    policy["methods"] = json!(methods);
    let mut slots = json!({});
    let mut hashes = json!({});
    let mut sources = Vec::new();
    let mut assignments = Vec::new();
    for Catalog {
        name,
        rules,
        assignment,
    } in catalogs
    {
        let path = root.join(format!("{name}.json"));
        let data = encode(&json!({"version":3,"rules":rules}));
        fs::write(&path, &data)?;
        slots[name] = json!(path);
        hashes[name] = json!(sha(&data));
        sources.push(json!({"id":name,"path":path,"format":"source"}));
        assignments.push(assignment);
    }
    assignments.extend_from_slice(extra_assignments);
    policy["catalogs"] = json!(sources);
    policy["assignments"] = json!(assignments);
    config(root, generation, policy, &json!(listeners), &slots, &hashes)
}

pub(super) async fn auth(runtime: &Runtime) -> io::Result<()> {
    ensure(runtime.call(ENDPOINT, None, false).await?.0 == 403, || {
        "Probe endpoint accepted an unowned request".into()
    })
}

pub(super) async fn start_unassigned(
    fixture: &Fixture,
    wrapper: &Path,
    configured: &Path,
    label: &str,
    ca: &Path,
) -> io::Result<Runtime> {
    let candidate = read_json(configured)?;
    let mut startup = candidate.clone();
    let mut policy = read_json(Path::new(candidate["policy"].as_str().unwrap()))?;
    policy["assignments"] = json!([]);
    let path = fixture.root().join("unassigned-policy.json");
    write_json(&path, &policy)?;
    let from = "01010101010101010101010101010101";
    startup["generation"] = json!(from);
    startup["policy"] = json!(path);
    let path = fixture.root().join("unassigned-config.json");
    write_json(&path, &startup)?;
    let runtime = Runtime::start(fixture, wrapper, &path, label, Some(ca))?;
    ensure(state(&runtime, from).await? == json!({}), || {
        "Initial probes were not empty".into()
    })?;
    let (status, reply) = runtime
        .call(
            "/kedrtm/policy/apply",
            Some(&json!({"from":from,"config":candidate})),
            true,
        )
        .await?;
    ensure(
        status == 200 && reply["generation"] == candidate["generation"],
        || format!("Assigning first probe groups failed: {status} {reply}"),
    )?;
    Ok(runtime)
}

pub(super) async fn status(
    runtime: &Runtime,
    generation: &str,
) -> io::Result<BTreeMap<String, Value>> {
    let response = state(runtime, generation).await?;
    response
        .as_object()
        .unwrap()
        .values()
        .map(|group| {
            let cat = group["catalog"]
                .as_str()
                .ok_or_else(|| io::Error::other(format!("Probe group has no catalog: {group}")))?;
            Ok((cat.to_owned(), group.clone()))
        })
        .collect()
}

pub(super) async fn state(runtime: &Runtime, generation: &str) -> io::Result<Value> {
    let (status, response) = runtime.call(ENDPOINT, None, true).await?;
    ensure(
        status == 200 && response["generation"] == generation && response["groups"].is_object(),
        || format!("Unexpected probe state: {status} {response}"),
    )?;
    Ok(response["groups"].clone())
}

pub(super) async fn wait(
    runtime: &Runtime,
    generation: &str,
    seconds: u64,
    ready: impl Fn(&BTreeMap<String, Value>) -> bool,
) -> io::Result<BTreeMap<String, Value>> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        let state = status(runtime, generation).await?;
        if ready(&state) {
            return Ok(state);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("Probe state timed out: {state:?}"),
            ));
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}
