use super::{
    catalog_wire::{encode, sha},
    dns,
    dns_fixture::{self, Counts, Respond, Server},
    ensure,
    fixtures::{DATA, Fixture, HOST, read_json, write_json},
    http,
    runtime::{PathKind, Runtime, Transport, config, replace, socks},
    tls,
};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::RecordType,
};
use rustls::ServerConfig;
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Read, Write},
    net::SocketAddrV4,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio_rustls::TlsAcceptor;

const GENERATION: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

pub(super) fn server(kind: &str, address: SocketAddrV4) -> Value {
    json!({"type":kind,"server":address.ip(),"server_port":address.port()})
}

pub(super) struct Method {
    pub(super) profile: Value,
    pub(super) listener: Option<u16>,
    pub(super) dns_override: Option<Value>,
}

pub(super) fn setup(
    root: &Path,
    dns: &Value,
    lan: Option<SocketAddrV4>,
    method: Option<Method>,
) -> io::Result<(PathBuf, PathBuf)> {
    fs::create_dir(root)?;
    let mut baseline: Value = serde_json::from_str(include_str!("../fixtures/baseline-r103.json"))?;
    let policy = &mut baseline["policy"];
    policy["network"]["wan"] = json!("lo");
    let settings = dns
        .as_object()
        .ok_or_else(|| io::Error::other("DNS settings must be an object"))?;
    policy["network"]["dns"]
        .as_object_mut()
        .unwrap()
        .extend(settings.clone());
    policy["methods"] = json!([]);
    let slot = root.join("local.json");
    let bytes = encode(&json!({"version":3,"rules":[{"domain_suffix":"real.test"}]}));
    fs::write(&slot, &bytes)?;
    policy["catalogs"] = json!([{"id":"local","path":slot,"format":"source","fakeip":false}]);
    policy["assignments"] = json!([{"catalog":"local","method":"direct"}]);
    let mut listeners = json!({});
    if let Some(Method {
        profile,
        listener,
        dns_override,
    }) = method
    {
        let id = profile["id"]
            .as_str()
            .ok_or_else(|| io::Error::other("DNS fixture method lacks an ID"))?;
        if let Some(port) = listener {
            listeners[id] = json!(port);
        }
        policy["assignments"][0]["method"] = json!(id);
        policy["assignments"][0]["network"] = json!("tcp");
        if let Some(settings) = dns_override {
            policy["assignments"][0]["dns"] = settings;
        }
        policy["methods"] = json!([profile]);
    }
    let path = config(
        root,
        GENERATION,
        policy,
        &listeners,
        &json!({"local":slot}),
        &json!({"local":sha(&bytes)}),
    )?;
    let mut settings = read_json(&path)?;
    settings.as_object_mut().unwrap().remove("control_token");
    settings["dns"] = json!("127.0.0.1:0");
    settings["dns_check_name"] = json!("probe.real.test");
    if let Some(lan) = lan {
        settings["lan_dns"] = json!(lan.to_string());
    }
    write_json(&path, &settings)?;
    Ok((path, slot))
}

pub(super) fn legacy(
    sing: &Path,
    root: &Path,
    upstream: SocketAddrV4,
    rules: &Value,
    port: u16,
) -> io::Result<Command> {
    let path = root.join("legacy.json");
    write_json(
        &path,
        &json!({
            "log":{"level":"error"},"inbounds":[{"type":"direct","tag":"kedr-dns","listen":HOST,"listen_port":port}],
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"inbound":["kedr-dns"],"action":"hijack-dns"}],"final":"direct"},
            "dns":{"servers":[{"tag":"kedr-upstream","type":"udp","server":upstream.ip(),"server_port":upstream.port()}],
                   "final":"kedr-upstream","strategy":"ipv4_only","rules":rules}
        }),
    )?;
    let mut command = Command::new(sing);
    command.args(["run", "-c"]).arg(path);
    Ok(command)
}

pub(super) fn address(runtime: &Runtime) -> io::Result<SocketAddrV4> {
    runtime
        .dns
        .ok_or_else(|| io::Error::other("Runtime DNS endpoint is missing"))
}

fn answer(
    target: SocketAddrV4,
    request: &Message,
    tcp: bool,
    expected: (ResponseCode, usize),
) -> io::Result<Message> {
    let raw = dns::exchange(target, &request.to_vec().map_err(io::Error::other)?, tcp)?;
    let response = dns_fixture::result(request, &raw)?;
    ensure(
        (response.response_code(), response.answers().len()) == expected,
        || {
            format!(
                "Unexpected DNS result for {:?}: {response:?}",
                request.queries()
            )
        },
    )?;
    Ok(response)
}

async fn plain(
    fixture: &Fixture,
    wrapper: &Path,
    sing: &Path,
    upstream: &Server,
    seen: &Counts,
) -> io::Result<()> {
    let root = fixture.root().join("plain");
    let relay = Arc::new(OnceLock::new());
    let target = Arc::clone(&relay);
    let invalid = Arc::new(AtomicBool::new(false));
    let corrupt = Arc::clone(&invalid);
    let counts = Counts::default();
    let queries = counts.clone();
    let lan = Server::start(
        Arc::new(move |packet, protocol| {
            queries.record(packet, protocol)?;
            let address = *target
                .get()
                .ok_or_else(|| io::Error::other("LAN DNS fixture has no target"))?;
            if corrupt.load(Ordering::Relaxed) {
                let request = dns_fixture::question("broken.health.test", RecordType::A, 1337)?;
                return dns::exchange(
                    address,
                    &request.to_vec().map_err(io::Error::other)?,
                    protocol == "tcp",
                );
            }
            dns::exchange(address, packet, protocol == "tcp")
        }),
        None,
    )
    .await?;
    let (path, slot) = setup(
        &root,
        &json!({"upstream":server("udp",upstream.address)}),
        Some(lan.address),
        None,
    )?;
    let runtime = Runtime::start(fixture, wrapper, &path, "plain", None)?;
    let target = address(&runtime)?;
    relay.set(target).unwrap();
    let port = fixture.port()?;
    let rules = json!([{"action":"reject","query_type":"HTTPS"},{"action":"reject","domain_suffix":"use-application-dns.net"}]);
    let mut oracle = fixture.start(
        "legacy",
        &mut legacy(sing, &root, upstream.address, &rules, port)?,
    )?;
    oracle.ready([port])?;
    use RecordType::{A, AAAA, HTTPS, TXT};
    use ResponseCode::{NoError, Refused};
    for (index, (name, kind, want)) in [
        ("ok.real.test", A, (NoError, 1)),
        ("v6.real.test", AAAA, (NoError, 0)),
        ("svcb.real.test", HTTPS, (Refused, 0)),
        ("use-application-dns.net", A, (Refused, 0)),
        ("sub.use-application-dns.net", A, (Refused, 0)),
        ("not-use-application-dns.net", A, (NoError, 1)),
        ("text.real.test", TXT, (NoError, 1)),
        ("truncated.test", A, (NoError, 1)),
    ]
    .into_iter()
    .enumerate()
    {
        for tcp in [false, true] {
            let request =
                dns_fixture::question(name, kind, 10 + index as u16 * 2 + u16::from(tcp))?;
            let actual = answer(target, &request, tcp, want)?;
            let reference = answer(SocketAddrV4::new(HOST, port), &request, tcp, want)?;
            ensure(
                actual
                    .answers()
                    .iter()
                    .map(|row| row.data())
                    .eq(reference.answers().iter().map(|row| row.data())),
                || format!("KedrTM and sing-box DNS records differ for {name}"),
            )?;
        }
    }
    ensure(
        seen.get("truncated.test", "udp") >= 1
            && seen.get("truncated.test", "tcp") >= 1
            && seen.get("v6.real.test", "udp") == 0
            && seen.get("v6.real.test", "tcp") == 0,
        || "Truncation did not retry over TCP or IPv6 used upstream".into(),
    )?;
    for id in 0..3 {
        let query = dns_fixture::question("cached.real.test", A, id)?;
        answer(target, &query, false, (NoError, 1))?;
    }
    ensure(seen.get("cached.real.test", "udp") == 1, || {
        "Cached queries repeated the upstream lookup".into()
    })?;
    dns_fixture::lookup(target, "expires.test", A, false, 1)?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    dns_fixture::lookup(target, "expires.test", A, false, 1)?;
    ensure(seen.get("expires.test", "udp") == 2, || {
        "Expired DNS record was reused".into()
    })?;
    let mut persistent = dns::connect(target.into(), Duration::from_secs(5))?;
    for id in [613, 614] {
        let query = dns_fixture::question("pipeline.real.test", A, id)?;
        let bytes = query.to_vec().map_err(io::Error::other)?;
        persistent.write_all(&(bytes.len() as u16).to_be_bytes())?;
        persistent.write_all(&bytes)?;
        let mut length = [0; 2];
        persistent.read_exact(&mut length)?;
        let mut packet = vec![0; usize::from(u16::from_be_bytes(length))];
        persistent.read_exact(&mut packet)?;
        let reply = dns_fixture::result(&query, &packet)?;
        ensure(
            reply.response_code() == NoError && reply.answers().len() == 1,
            || "Persistent TCP DNS did not respond".into(),
        )?;
    }
    let before = fs::read(&slot)?;
    let after = encode(&json!({"version":3,"rules":[{"domain_suffix":"changed.test"}]}));
    replace(&slot, &after)?;
    let (code, receipt) = runtime.reload(GENERATION, "local", &after).await?;
    ensure(
        code == 200
            && receipt["dns_checks"] == 4
            && counts.get("probe.real.test", "tcp") == 1
            && counts.get("probe.real.test", "udp") == 1,
        || format!("Unexpected LAN reload receipt: {code} {receipt}"),
    )?;
    replace(&slot, &before)?;
    invalid.store(true, Ordering::Relaxed);
    let (code, receipt) = runtime.reload(GENERATION, "local", &before).await?;
    ensure(
        code == 409
            && receipt["error"]
                .as_str()
                .is_some_and(|msg| msg.contains("DNS verification"))
            && runtime.call("/kedrtm/health", None, false).await?.1["catalogs"]["local"]
                == sha(&after),
        || {
            format!(
                "Wrong LAN verification did not restore the previous snapshot: {code} {receipt}"
            )
        },
    )?;
    println!(
        "TCP and UDP DNS matched sing-box. Checked truncation fallback, cache, expiry, persistent TCP and reload rollback."
    );
    Ok(())
}

fn doh_answer(respond: &Respond, path: &str, bytes: &[u8], protocol: &str) -> io::Result<Vec<u8>> {
    ensure(path == "/fixture/dns" && bytes.starts_with(&[0, 0]), || {
        format!("Unexpected DoH path or query ID for {protocol}: {path}")
    })?;
    respond(bytes, protocol)
}

fn https(config: &ServerConfig, respond: Respond, h2: bool) -> io::Result<http::Server> {
    let mut config = config.clone();
    config.alpn_protocols = vec![if h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    let tls = TlsAcceptor::from(Arc::new(config));
    let listener = (HOST, 0).into();
    if !h2 {
        return http::serve(listener, Some(tls), move |request| {
            ensure(
                request.method == "POST"
                    && request
                        .headers
                        .get("host")
                        .is_some_and(|host| host.starts_with("local.test:"))
                    && request
                        .headers
                        .get("content-type")
                        .is_some_and(|value| value == "application/dns-message"),
                || "Unexpected HTTPS/1.1 DNS request".into(),
            )?;
            let bytes = doh_answer(&respond, &request.target, &request.bytes, "https")?;
            let mut response = http::Response::ok(bytes);
            response
                .headers
                .push(("Content-Type", "application/dns-message".into()));
            Ok(response)
        });
    }
    http::spawn(listener, move |peer| {
        let tls = tls.clone();
        let respond = Arc::clone(&respond);
        async move {
            let stream = tls.accept(peer).await?;
            let mut connection = h2::server::handshake(stream)
                .await
                .map_err(io::Error::other)?;
            while let Some(stream) = connection.accept().await {
                let (request, mut reply) = stream.map_err(io::Error::other)?;
                let respond = Arc::clone(&respond);
                tokio::spawn(async move {
                    let handled: io::Result<()> = async {
                        let (headers, mut body) = request.into_parts();
                        ensure(headers.method == ::http::Method::POST, || {
                            "DNS HTTP/2 expects POST".into()
                        })?;
                        let mut packet = Vec::new();
                        while let Some(data) = body.data().await {
                            packet.extend_from_slice(&data.map_err(io::Error::other)?);
                        }
                        let bytes = doh_answer(&respond, headers.uri.path(), &packet, "https2")?;
                        let response = ::http::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(())
                            .map_err(io::Error::other)?;
                        reply
                            .send_response(response, false)
                            .map_err(io::Error::other)?
                            .send_data(bytes.into(), true)
                            .map_err(io::Error::other)?;
                        Ok(())
                    }
                    .await;
                    if let Err(err) = handled {
                        eprintln!("HTTP/2 DNS fixture: {err}");
                    }
                });
            }
            Ok(())
        }
    })
}

fn proxy_paths(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    default: SocketAddrV4,
    alternate: SocketAddrV4,
    assignment: SocketAddrV4,
) -> io::Result<()> {
    let root = fixture.root();
    let (_xray, listeners) = Transport::start_paths(
        fixture,
        wrapper,
        xray,
        &[("proxy".into(), PathKind::Direct)],
    )?;
    let echo = fixture.echo()?;
    let transfer = |edge: u16, name: &str, succeeds: bool| -> io::Result<()> {
        let conn = socks(edge, name, echo);
        if !succeeds {
            return ensure(
                conn.is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused),
                || "Invalid interface accepted SOCKS connect".into(),
            );
        }
        let mut stream = conn?;
        stream.write_all(DATA)?;
        let mut received = [0; DATA.len()];
        stream.read_exact(&mut received)?;
        ensure(received == DATA, || {
            "DNS-selected route failed to deliver bytes".into()
        })
    };
    let dns_settings = json!({"upstream":server("udp",default)});
    for (name, dns_override) in [
        ("per-method.real.test", None),
        ("override.real.test", Some(server("tcp", assignment))),
    ] {
        let method = Method {
            profile: json!({"id":"proxy","kind":"socks","managed":true,"credential_ref":format!("c_{}","f".repeat(32)),
                "dns":server("udp",alternate)}),
            listener: Some(listeners["proxy"]),
            dns_override,
        };
        let (path, _) = setup(&root.join(name), &dns_settings, None, Some(method))?;
        let runtime = Runtime::start(fixture, wrapper, &path, name, None)?;
        dns_fixture::lookup(address(&runtime)?, name, RecordType::A, false, 1)?;
        transfer(runtime.socks, name, true)?;
    }
    for interface in ["lo", "does-not-exist"] {
        let method = Method {
            profile: json!({"id":"bound","kind":"amnezia","interface":interface,"dns":server("tcp",assignment)}),
            listener: None,
            dns_override: None,
        };
        let (path, _) = setup(&root.join(interface), &dns_settings, None, Some(method))?;
        let runtime = Runtime::start(fixture, wrapper, &path, interface, None)?;
        transfer(
            runtime.socks,
            &format!("{interface}.real.test"),
            interface == "lo",
        )?;
    }
    println!(
        "Catalog TCP routes used method DNS through SOCKS UDP, the TCP assignment override and interface binding."
    );
    Ok(())
}

pub(super) async fn verify(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    sing: &Path,
) -> io::Result<()> {
    let root = fixture.root();
    let ca = root.join("ca.pem");
    let config = tls::server(root, &["local.test"])?;
    let seen = Counts::default();
    let upstream = Server::start(seen.responder(), None).await?;
    let bootstrap_queries = Counts::default();
    let bootstrap = Server::start(bootstrap_queries.responder(), None).await?;
    let method_queries = Counts::default();
    let alternate = Server::start(method_queries.responder(), None).await?;
    let assignment_queries = Counts::default();
    let assignment = Server::start(assignment_queries.responder(), None).await?;
    plain(fixture, wrapper, sing, &upstream, &seen).await?;

    let tls_listener = Server::start(
        seen.responder(),
        Some(TlsAcceptor::from(Arc::new(config.clone()))),
    )
    .await?;
    let https1 = https(&config, seen.responder(), false)?;
    let https2 = https(&config, seen.responder(), true)?;
    let port = tls_listener.address.port();
    let over_tls = |name: &str| json!({"type":"tls","server":HOST,"server_port":port,"tls":{"server_name":name}});
    let over_https = |port: u16| {
        json!({"type":"https","server":"dns.fixture.test","server_port":port,
        "tls":{"server_name":"local.test"},"path":"/fixture/dns"})
    };
    use ResponseCode::{NoError, ServFail};
    for (label, query, resolver, outcome) in [
        (
            "tcp",
            "tcp.real.test",
            server("tcp", upstream.address),
            (NoError, 1),
        ),
        (
            "tls",
            "secure.real.test",
            over_tls("local.test"),
            (NoError, 1),
        ),
        (
            "tls-wrong-name",
            "secure.real.test",
            over_tls("wrong.test"),
            (ServFail, 0),
        ),
        (
            "https1",
            "secure.real.test",
            over_https(https1.address.port()),
            (NoError, 1),
        ),
        (
            "https2",
            "secure.real.test",
            over_https(https2.address.port()),
            (NoError, 1),
        ),
    ] {
        let (path, _) = setup(
            &root.join(label),
            &json!({"upstream":resolver,"bootstrap":server("udp",bootstrap.address)}),
            None,
            None,
        )?;
        let runtime = Runtime::start(fixture, wrapper, &path, label, Some(&ca))?;
        let query = dns_fixture::question(query, RecordType::A, 1337)?;
        answer(address(&runtime)?, &query, false, outcome)?;
    }
    ensure(
        bootstrap_queries.get("dns.fixture.test", "udp") == 2
            && seen.get("secure.real.test", "https") == 1
            && seen.get("secure.real.test", "https2") == 1,
        || "DNS HTTPS transports did not bootstrap independently".into(),
    )?;
    proxy_paths(
        fixture,
        wrapper,
        xray,
        upstream.address,
        alternate.address,
        assignment.address,
    )?;
    ensure(
        method_queries.get("per-method.real.test", "udp") == 1
            && method_queries.get("override.real.test", "udp") == 0
            && assignment_queries.get("override.real.test", "tcp") == 1
            && assignment_queries.get("lo.real.test", "tcp") == 1
            && assignment_queries.get("does-not-exist.real.test", "tcp") == 0,
        || "Resolver counts did not confirm method, assignment and interface choices".into(),
    )?;
    println!("TCP, TLS, HTTPS/1.1, HTTPS/2 and IPv4 bootstrap passed.");
    Ok(())
}
