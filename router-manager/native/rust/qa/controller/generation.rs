use super::{Controller, LOCAL, check_dns, dns, ensure, string, tls, write_json};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, SocketAddrV4};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const SERVER: &str = "proxy.fixture.test";
const DESTINATION_PORT: u16 = 9443;
const PAYLOAD: &[u8] = b"through pristine xray";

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

pub(super) fn run(
    controller: &Controller,
    settings: Value,
    mut policy: Value,
    dns: SocketAddrV4,
    _: SocketAddrV4,
) -> io::Result<()> {
    inspect(controller, &policy, dns)?;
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
        exchange(edge, client)
    })();
    gate.abort();
    result.and(controller.runtime(&["stop"]).map(|_| ()))?;
    println!(
        "A prepared proxy bundle served a real TLS stream through its owned upstream xray-rust."
    );
    Ok(())
}
