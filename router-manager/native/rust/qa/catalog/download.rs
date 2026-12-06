use super::{LOOPBACK, check, encode, http, process, publication, read, write};
use serde_json::{Value, json};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

fn upstream(request: http::Request) -> io::Result<http::Response> {
    if request.method == "POST" {
        let query = &request.bytes;
        check(
            request.target == "/dns-query"
                && request
                    .headers
                    .get("content-type")
                    .is_some_and(|value| value == "application/dns-message")
                && query.get(12..) == Some(b"\x05local\x04test\0\0\x01\0\x01"),
            || format!("Unexpected DoH request: {query:?}"),
        )?;
        let bytes = [
            &query[..2],
            b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00",
            &query[12..],
            b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00\x01",
        ]
        .concat();
        let mut response = http::Response::ok(bytes);
        response
            .headers
            .push(("Content-Type", "application/dns-message".into()));
        return Ok(response);
    }
    check(
        request.method == "GET"
            && request
                .headers
                .get("accept-encoding")
                .is_some_and(|value| value == "identity")
            && request
                .headers
                .get("user-agent")
                .is_some_and(|value| value == "KedrTM/1"),
        || format!("Missing catalog GET request headers for {}", request.target),
    )?;
    let redirect = |location: &str| http::Response {
        status: "302 Found",
        headers: vec![("Location", location.into())],
        bytes: Vec::new(),
    };
    let bounded = |length: usize, bytes: Vec<u8>| http::Response {
        status: "200 OK",
        headers: vec![("Content-Length", length.to_string())],
        bytes,
    };
    Ok(match request.target.as_str() {
        "/data" => http::Response::ok(b"catalog bytes".to_vec()),
        "/catalog" => http::Response::ok(encode(&publication::after_rules())),
        "/redirect" => redirect("/data"),
        "/downgrade" => redirect("http://local.test/data"),
        "/loop" => redirect("/loop"),
        "/oversize" => bounded((8 << 20) + 1, Vec::new()),
        "/truncated" => bounded(12, b"x".to_vec()),
        "/empty" => http::Response::ok(Vec::new()),
        unknown => {
            return Err(io::Error::other(format!(
                "Unexpected catalog path: {unknown}"
            )));
        }
    })
}

fn environment(wrapper: &Path, ca: &Path) -> Command {
    let mut command = Command::new(wrapper);
    command
        .env("SSL_CERT_FILE", ca)
        .env("NO_PROXY", "*")
        .env("HTTPS_PROXY", "http://127.0.0.1:1");
    command
}

fn worker(wrapper: &Path, root: PathBuf, port: u16, ca: &Path) -> io::Result<()> {
    fs::create_dir(&root)?;
    let profile = publication::Scenario::prepare(
        wrapper,
        &root,
        Some(format!("https://local.test:{port}/catalog")),
    )?;
    let (pid, ticks) = publication::identity()?;
    write(
        &root.join("core/state.json"),
        &json!({
            "generation":"a".repeat(32),"phase":"shadow","pid":pid,"start_ticks":ticks
        }),
    )?;
    let locks = root.join("locks");
    fs::create_dir(&locks)?;
    let settings = root.join("worker.json");
    write(
        &settings,
        &json!({
            "configuration":root,"lock_directory":locks,"assets":root.join("assets"),"references":[],
            "allow_shadow":true,"bootstrap":format!("https://127.0.0.1:{port}/dns-query")
        }),
    )?;
    let api = profile.control()?;
    let manifest = profile.directory.join("manifest.json");
    let mut contents = read(&manifest)?;
    contents["api"] = json!(api.address.to_string());
    write(&manifest, &contents)?;
    let mut command = environment(wrapper, ca);
    command.args(["catalog-worker", "tick"]).arg(settings);
    let result: Value = serde_json::from_slice(&process::run(&mut command, 24)?)?;
    check(
        result["phase"] == "updated"
            && result["results"] == json!([{"id":"service","phase":"applied","applied":true}])
            && fs::read(&profile.slot)? == profile.replacement
            && fs::read(&profile.policy)? != profile.original
            && read(&root.join("catalog-sync/schedule.json"))?["catalogs"]["service"]["phase"]
                == "accepted",
        || format!("Worker did not publish the downloaded replacement: {result}"),
    )?;
    let idle: Value = serde_json::from_slice(&process::run(&mut command, 24)?)?;
    check(idle["phase"] == "idle", || {
        format!("Worker retried before the scheduled interval: {idle}")
    })
}

pub(super) fn verify(wrapper: &Path, root: &Path) -> io::Result<()> {
    let tls = TlsAcceptor::from(Arc::new(super::tls::server(root, &["local.test"])?));
    let ca = root.join("ca.pem");
    let locks = root.join("worker/locks");
    let origin = http::serve(LOOPBACK, Some(tls), move |request| {
        if request.method == "GET" && request.target == "/catalog" {
            for kind in ["job", "policy", "core"] {
                let file = fs::File::options()
                    .read(true)
                    .write(true)
                    .open(locks.join(format!("kedrtm-{kind}.lock")))?;
                file.try_lock().map_err(|error| {
                    io::Error::other(format!(
                        "Catalog download is holding the {kind} lock: {error}"
                    ))
                })?;
            }
        }
        upstream(request)
    })?;
    let port = origin.address;
    let count = Arc::new(AtomicUsize::new(0));
    let requests = Arc::clone(&count);
    let proxy = http::spawn(LOOPBACK, move |mut peer| {
        let requests = Arc::clone(&requests);
        async move {
            let request = http::request(&mut peer).await?;
            check(
                request.method == "CONNECT" && request.target == "local.test:443",
                || format!("Unexpected CONNECT target {}", request.target),
            )?;
            let mut remote = TcpStream::connect(port).await?;
            requests.fetch_add(1, Ordering::Relaxed);
            peer.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            tokio::io::copy_bidirectional(&mut peer, &mut remote).await?;
            Ok(())
        }
    })?;
    let selected = format!("http://{}", proxy.address);
    for path in [
        "/redirect",
        "/downgrade",
        "/loop",
        "/oversize",
        "/truncated",
        "/empty",
    ] {
        let expected = if path == "/redirect" {
            &b"catalog bytes"[..]
        } else {
            &[]
        };
        let request = encode(&json!({"url":format!("https://local.test{path}"),"proxy":selected}));
        let result = process::output(
            environment(wrapper, &ca).arg("catalog-download"),
            12,
            &request,
        )?;
        check(
            result.status.success() == !expected.is_empty() && result.stdout == expected,
            || {
                format!(
                    "Wrong catalog download result for {path}: {} {}",
                    result.status,
                    String::from_utf8_lossy(&result.stderr)
                )
            },
        )?;
    }
    let handled = count.load(Ordering::Relaxed);
    check((1..=12).contains(&handled), || {
        format!("Unexpected number of CONNECT requests: {handled}")
    })?;
    drop(proxy);
    worker(wrapper, root.join("worker"), origin.address.port(), &ca)
}
