use super::{
    Controller, LOCAL, check_dns, dns, ensure, resolver_fixture, resolver_settings, string, tls,
    write_json,
};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
#[cfg(debug_assertions)]
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const SERVER: &str = "proxy.fixture.test";
const DESTINATION_PORT: u16 = 9443;
const PAYLOAD: &[u8] = b"through pristine xray";
const NEXT_ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 42);

fn reject_incomplete_generation(controller: &Controller, policy: &Value) -> io::Result<()> {
    let generations = controller.root.join("core/generations");
    let existing = fs::read_dir(&generations)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<std::collections::HashSet<_>>>()?;
    let draft = controller.root.join("invalid-candidate.json");
    let invalid = controller.root.join("invalid-source.json");
    fs::write(&invalid, b"{")?;
    let source = Path::new(string(&policy["catalogs"][0], "path")?);
    let mut document = policy.clone();
    for index in 0..20 {
        let id = format!("staged{index}");
        let path = if index == 19 { &invalid } else { source };
        document["catalogs"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":id,"path":path,"format":"source"}));
        document["assignments"]
            .as_array_mut()
            .unwrap()
            .push(json!({"catalog":id,"method":"direct"}));
    }
    write_json(&draft, &document)?;
    ensure(
        controller
            .run("core-prepare", &[draft.to_str().unwrap()])
            .is_err(),
        || "An invalid source produced a prepared generation".into(),
    )?;
    let mut incomplete = 0;
    for entry in fs::read_dir(&generations)? {
        let entry = entry?;
        if existing.contains(&entry.file_name()) {
            continue;
        }
        let directory = entry.path();
        incomplete += 1;
        ensure(
            fs::read_dir(directory.join("rules"))?.count() >= 17
                && !directory.join("manifest.json").exists()
                && !directory.join("live").exists(),
            || format!("A failed batch published state at {directory:?}"),
        )?;
    }
    ensure(incomplete == 1, || "No staged batch was exercised".into())
}

fn inspect(controller: &Controller, policy: &Value, dns: SocketAddrV4) -> io::Result<()> {
    let prepared = controller.run("core-prepare", &[])?;
    let generation = string(&prepared, "generation")?;
    let digest = hex::encode(Sha256::digest(fs::read(controller.policy())?));
    ensure(
        prepared["revision"] == digest
            && prepared["api"] == format!("127.0.0.1:{}", policy["network"]["api_port"])
            && controller.run("core-inspect", &[generation])? == prepared,
        || format!("Prepared generation differs: {prepared}"),
    )?;
    let directory = Path::new(string(&prepared, "directory")?);
    for catalog in policy["catalogs"].as_array().unwrap() {
        let id = string(catalog, "id")?;
        let Some(slot) = prepared["slots"][id].as_str().map(Path::new) else {
            continue;
        };
        let original = fs::read(string(catalog, "path")?)?;
        let baseline = directory.join("rules").join(slot.file_name().unwrap());
        ensure(
            fs::read(slot)? == original && fs::read(&baseline)? == original,
            || format!("Snapshot bytes differ for {id}"),
        )?;
        let mut changed = original.clone();
        changed.push(b'\n');
        fs::write(slot, changed)?;
        let rejected = controller.run("core-inspect", &[generation]).is_err();
        let baseline_intact = fs::read(&baseline)? == original;
        fs::write(slot, original)?;
        ensure(rejected && baseline_intact, || {
            format!("A changed working slot escaped validation or affected the baseline for {id}")
        })?;
    }
    let stopped = controller.runtime(&["status"])?;
    ensure(
        stopped["phase"] == "stopped" && stopped["running"] == false,
        || format!("Unexpected initial runtime: {stopped}"),
    )?;
    let result = (|| {
        let applied = controller.runtime(&["apply", generation])?;
        ensure(
            applied["running"] == true
                && applied["desired_policy_matches"] == true
                && applied["generation"] == generation,
            || format!("Generation did not apply: {applied}"),
        )?;
        reject_incomplete_generation(controller, policy)?;
        check_dns(dns, "status.fixture.test", LOCAL)?;
        ensure(
            controller.runtime(&["status"])? == applied
                && controller.runtime(&["apply", generation])? == applied,
            || "Repeated application did not keep the same generation and runtime".into(),
        )
    })();
    let shutdown = controller.runtime(&["stop"]).and_then(|state| {
        ensure(state["phase"] == "stopped", || {
            format!("Runtime was not stopped: {state}")
        })
    });
    result.and(shutdown)?;
    println!(
        "Prepared a verified generation, started its owned service and checked TCP and UDP DNS."
    );
    Ok(())
}

fn certificate(root: &Path) -> io::Result<(TlsAcceptor, Arc<ClientConfig>)> {
    let server = tls::server(root, &[SERVER])?;
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(root.join("ca.pem")).map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    let client = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok((TlsAcceptor::from(Arc::new(server)), Arc::new(client)))
}

async fn respond(mut stream: TcpStream, acceptor: TlsAcceptor) -> io::Result<()> {
    let version = stream.read_u8().await?;
    let mut methods = vec![0; usize::from(stream.read_u8().await?)];
    stream.read_exact(&mut methods).await?;
    ensure(version == 5 && methods.contains(&0), || {
        "Invalid SOCKS greeting from xray".into()
    })?;
    stream.write_all(b"\x05\x00").await?;
    let mut command = [0; 4];
    stream.read_exact(&mut command).await?;
    ensure(command[..3] == [5, 1, 0], || {
        "Invalid SOCKS connect from xray".into()
    })?;
    let host = match command[3] {
        1 => {
            let mut address = [0; 4];
            stream.read_exact(&mut address).await?;
            std::net::Ipv4Addr::from(address).to_string()
        }
        3 => {
            let mut name = vec![0; usize::from(stream.read_u8().await?)];
            stream.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(io::Error::other)?
        }
        _ => return Err(io::Error::other("Unexpected SOCKS address type from xray")),
    };
    let port = stream.read_u16().await?;
    ensure(
        port == DESTINATION_PORT && (host == SERVER || host == LOCAL.to_string()),
        || format!("Unexpected target in the owned xray bundle: {host}:{port}"),
    )?;
    stream
        .write_all(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x01")
        .await?;
    let mut tls = acceptor.accept(stream).await?;
    let mut read = [0; PAYLOAD.len()];
    tls.read_exact(&mut read).await?;
    ensure(read == PAYLOAD, || {
        "TLS fixture did not receive the original application bytes".into()
    })?;
    tls.write_all(b"P").await?;
    tls.write_all(PAYLOAD).await
}

fn exchange(port: u16, tls: Arc<ClientConfig>) -> io::Result<()> {
    let mut stream = dns::connect(SocketAddr::from((LOCAL, port)), Duration::from_secs(6))?;
    stream.write_all(b"\x05\x01\x00")?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting)?;
    ensure(greeting == [5, 0], || "Core did not negotiate SOCKS".into())?;
    let mut connect = vec![5, 1, 0, 3, SERVER.len() as u8];
    connect.extend_from_slice(SERVER.as_bytes());
    connect.extend_from_slice(&DESTINATION_PORT.to_be_bytes());
    stream.write_all(&connect)?;
    let mut reply = [0; 10];
    stream.read_exact(&mut reply)?;
    ensure(reply[..4] == [5, 0, 0, 1], || {
        format!("Core refused the TLS target: {reply:?}")
    })?;
    let name = ServerName::try_from(SERVER).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(
        ClientConnection::new(tls, name).map_err(io::Error::other)?,
        stream,
    );
    tls.write_all(PAYLOAD)?;
    let mut response = [0; 1 + PAYLOAD.len()];
    tls.read_exact(&mut response)?;
    ensure(response[0] == b'P' && &response[1..] == PAYLOAD, || {
        "Owned xray did not carry the TLS payload".into()
    })
}

fn switch_dns(
    controller: &Controller,
    policy: &mut Value,
    dns: SocketAddrV4,
    bootstrap: SocketAddrV4,
    next_resolver: SocketAddrV4,
    owner: &Path,
) -> io::Result<String> {
    let before = fs::read(owner)?;
    let name = "reload-dns.fixture.test";
    let mut stream = dns::connect(dns.into(), Duration::from_secs(8))?;
    dns::check_stream(&mut stream, name, LOCAL)?;
    policy["network"]["dns"]["upstream"] = resolver_settings(next_resolver);
    policy["network"]["dns"]["upstream"]["server"] = json!("upstream.fixture.test");
    policy["network"]["dns"]["bootstrap"] = resolver_settings(bootstrap);
    write_json(controller.policy(), policy)?;
    let generation = controller.prepared()?;
    let active = controller.runtime(&["apply", &generation])?;
    ensure(
        active["generation"] == generation && fs::read(owner)? == before,
        || format!("Changing the resolver restarted the service: {active}"),
    )?;
    dns::check_stream(&mut stream, name, NEXT_ANSWER)?;
    check_dns(dns, name, NEXT_ANSWER)?;

    let unused = std::net::TcpListener::bind((LOCAL, 0))?;
    let port = unused.local_addr()?.port();
    drop(unused);
    let unavailable = SocketAddrV4::new(LOCAL, port);
    for (role, refused) in [
        ("upstream", unavailable),
        ("bootstrap", unavailable),
        ("upstream", dns),
    ] {
        let mut incorrect = policy.clone();
        incorrect["network"]["dns"][role] =
            json!({"type":"tcp","server":refused.ip(),"server_port":refused.port()});
        write_json(controller.policy(), &incorrect)?;
        let failed = controller.prepared()?;
        ensure(controller.runtime(&["apply", &failed]).is_err(), || {
            format!("An unreachable {role} DNS resolver was accepted")
        })?;
        let active = controller.runtime(&["status"])?;
        ensure(
            active["generation"] == generation && fs::read(owner)? == before,
            || format!("A rejected {role} resolver changed the active service: {active}"),
        )?;
        dns::check_stream(&mut stream, name, NEXT_ANSWER)?;
        check_dns(dns, name, NEXT_ANSWER)?;
    }
    write_json(controller.policy(), policy)?;
    println!("An open DNS TCP stream survived the resolver switch and a rejected candidate.");
    Ok(generation)
}

pub(super) fn run(
    controller: &Controller,
    settings: Value,
    mut policy: Value,
    dns: SocketAddrV4,
    bootstrap: SocketAddrV4,
) -> io::Result<()> {
    // Both fixture resolvers stay reachable even with no WAN interface.
    policy["network"]["wan"] = json!("dns-qa-wan");
    write_json(controller.policy(), &policy)?;
    inspect(controller, &policy, dns)?;
    let next_resolver = tokio::runtime::Handle::current()
        .block_on(resolver_fixture::Resolver::start(NEXT_ANSWER))?;
    let (acceptor, client) = certificate(&controller.root)?;
    let listener = std::net::TcpListener::bind((LOCAL, 0))?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(listener)?;
    let gate = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ =
                    tokio::time::timeout(Duration::from_secs(9), respond(stream, acceptor)).await;
            });
        }
    });
    let result = (|| {
        let vault = Path::new(string(&settings, "vault")?);
        fs::DirBuilder::new().mode(0o700).create(vault)?;
        let reference = format!("c_{}", "1".repeat(32));
        write_json(
            vault.join(format!("{reference}.json")),
            &json!({"kind":"socks","proxy":{"server":LOCAL,"server_port":port}}),
        )?;
        policy["methods"] =
            json!([{"id":"proxy","kind":"socks","managed":true,"credential_ref":reference}]);
        policy["assignments"][0]["method"] = json!("proxy");
        write_json(controller.policy(), &policy)?;
        let generation = controller.prepared()?;
        let active = controller.runtime(&["apply", &generation])?;
        ensure(active["running"] == true, || {
            format!("Owned xray did not start: {active}")
        })?;
        let edge = policy["network"]["probe_port"]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .ok_or_else(|| io::Error::other("Invalid SOCKS fixture port"))?;
        exchange(edge, client.clone())?;
        let owner = controller
            .root
            .join("core/services")
            .join(&generation)
            .join("owner.json");
        let before = fs::read(&owner)?;
        policy["assignments"][0]["network"] = json!("tcp");
        write_json(controller.policy(), &policy)?;
        let next = controller.prepared()?;
        #[cfg(debug_assertions)]
        {
            let mut child = controller
                .command("core-runtime", &["apply", &next])
                .env("KEDRTM_TEST_JOB_STOP_AT", "rules_applied")
                .spawn()?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let state_file = format!("/proc/{}/status", child.id());
            let reached = loop {
                if fs::read_to_string(&state_file)
                    .is_ok_and(|status| status.lines().any(|line| line.starts_with("State:\tT")))
                {
                    break true;
                }
                if child.try_wait()?.is_some() || Instant::now() >= deadline {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(15));
            };
            let _ = child.kill();
            child.wait()?;
            ensure(reached, || {
                "Core did not reach the in-place rule switch checkpoint".into()
            })?;
            let recovered = controller.runtime(&["recover"])?;
            ensure(
                recovered["running"] == true
                    && recovered["generation"] == generation
                    && fs::read(&owner)? == before,
                || {
                    format!(
                        "Interrupted rule switch did not restore the plan in the running core: {recovered}"
                    )
                },
            )?;
        }
        let active = controller.runtime(&["apply", &next])?;
        ensure(
            active["running"] == true
                && active["generation"] == next
                && fs::read(&owner)? == before,
            || {
                format!(
                    "Applying the routing policy restarted the core or the xray bundle: {active}"
                )
            },
        )?;
        exchange(edge, client.clone())?;
        let next = switch_dns(
            controller,
            &mut policy,
            dns,
            bootstrap,
            next_resolver.address,
            &owner,
        )?;
        controller.runtime(&["suspend"])?;
        let active = controller.runtime(&["boot"])?;
        ensure(
            active["running"] == true && active["generation"] == next,
            || format!("Service restart did not keep the last applied rules: {active}"),
        )?;
        exchange(edge, client)
    })();
    gate.abort();
    result.and(controller.runtime(&["stop"]).map(|_| ()))?;
    println!(
        "A prepared proxy bundle served a real TLS stream through its owned upstream xray-rust."
    );
    Ok(())
}
