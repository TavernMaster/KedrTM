use super::{catalog, command, stdout};
use bbolt_rs::{Bolt, BucketRwApi, DbRwAPI, TxRwRefApi};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Journal(Child);

impl Drop for Journal {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn write(path: &Path, value: &Value) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, value.to_string()).unwrap();
}

fn wait_for<T>(mut check: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        if let Some(result) = check() {
            return result;
        }
        assert!(Instant::now() < deadline, "journal fixture timed out");
        thread::sleep(Duration::from_millis(40));
    }
}

fn serve(listener: TcpListener, state: PathBuf) {
    listener.set_nonblocking(true).unwrap();
    for reply in ["chat.example", "stale.example"] {
        let mut stream = wait_for(|| match listener.accept() {
            Ok((stream, _)) => Some(stream),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => None,
            Err(error) => panic!("{error}"),
        });
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(&stream);
        let mut headers = String::new();
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            headers.push_str(&line);
        }
        assert!(headers.starts_with("GET /connections HTTP/1.0\r\n"));
        assert!(headers.contains("\r\nAuthorization: Bearer fixture\r\n"));
        if reply == "stale.example" {
            // Atomic publication emulates the original controller changing generations.
            let change = state.with_extension("next");
            write(
                &change,
                &json!({"phase":"active","routes_owned":true,"generation":"invalid"}),
            );
            fs::rename(change, &state).unwrap();
        }
        let body = json!({
            "connections": [
                {
                    "id": "proxied",
                    "start": "2001-02-03T16:30:00.125-05:00",
                    "metadata": {
                        "network":"tcp", "sourceIP":"192.168.47.44", "sourcePort":"42022",
                        "destinationIP":"8.8.4.4", "destinationPort":443, "host":reply
                    },
                    "chains": ["method-warp--dns-test", "method-warp"],
                    "rule": "network=tcp rule_set=[catalog-chat catalog-voice absent other]",
                    "upload": 321, "download": 654
                },
                {
                    "id":"router",
                    "metadata":{"sourceIP":"192.0.2.1","sourcePort":null,"destinationPort":"53"}
                },
                {
                    "id":"single-tag",
                    "metadata":{"sourceIP":"192.168.47.44","sourcePort":"42024","destinationPort":1234},
                    "rule":"rule_set=catalog-chat"
                }
            ]
        })
        .to_string();
        write!(
            stream,
            "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    }
}

fn cached_rule_set(path: &Path) -> Bolt {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut db = Bolt::open(path).unwrap();
    let source = json!({"version":1,"rules":[{"ip_cidr":"8.8.4.0/24","port":443}]});
    let srs = catalog::compile(&source);
    assert!(srs.len() < 128);
    let mut record = vec![1, srs.len() as u8];
    record.extend_from_slice(&srs);
    record.extend_from_slice(&[0; 9]);
    db.update(|mut tx| {
        let mut owner = tx.create_bucket(b"\x00fixture")?;
        let mut rules = owner.create_bucket(b"rule_set")?;
        // Enough entries to put the named bucket on branch and leaf pages.
        for index in 0..320 {
            rules.put(format!("a-{index:05}"), &record)?;
            rules.put(format!("z-{index:05}"), &record)?;
        }
        rules.put("catalog-voice", &record)?;
        Ok(())
    })
    .unwrap();
    db
}

#[test]
fn legacy_clash_telemetry_joins_conntrack_and_rejects_a_stale_generation() {
    let work = tempfile::tempdir().unwrap();
    let base = work.path();
    let legacy = base.join("old");
    let state = legacy.join("etc/kedrtm/core/state.json");
    let generation = "0123456789abcdef0123456789abcdef";
    let current = TcpListener::bind("127.0.0.1:0").unwrap();
    let fallback = TcpListener::bind("127.0.0.1:0").unwrap();
    fallback.set_nonblocking(true).unwrap();
    let cache_path = legacy.join("tmp/fixture.db");
    let _cache_writer = cached_rule_set(&cache_path);
    let cache_bytes = fs::read(&cache_path).unwrap();
    write(
        &state,
        &json!({"phase":"active","routes_owned":true,"generation":generation}),
    );
    write(
        &legacy.join("etc/kedrtm/policy.json"),
        &json!({
            "methods":[{"id":"warp","kind":"warp","label":"WARP test"}],
            "catalogs":[{"id":"chat","label":"Chat catalog"},{"id":"voice","label":"Voice"}],
        }),
    );
    write(
        &legacy.join("etc/chat.json"),
        &json!({
            "version":2,
            "rules":[{"type":"logical","mode":"and","rules":[
                {"domain_suffix":["example"]},
                {"network":"tcp","port_range":"441:444"},
                {"domain":"excluded.example","invert":true}
            ]}]
        }),
    );
    write(
        &legacy.join("etc/other.json"),
        &json!({
            "rules":[{"domain":"unrelated.example"}]
        }),
    );
    write(
        &legacy.join(format!(
            "etc/kedrtm/core/generations/{generation}/config.json"
        )),
        &json!({
            "experimental":{
                "clash_api":{"external_controller":current.local_addr().unwrap(),"secret":"fixture"},
                "cache_file":{"path":"/tmp/fixture.db","cache_id":"fixture"}
            },
            "outbounds":[{"tag":"method-warp","bind_interface":"warp0"}],
            "route":{"rule_set":[
                {"tag":"catalog-chat","type":"local","path":"/etc/chat.json","format":"source"},
                {"tag":"catalog-voice","type":"remote","url":"http://127.0.0.1:1/fixture.srs","format":"binary"},
                {"tag":"absent","type":"remote","url":"http://127.0.0.1:1/absent.srs","format":"binary"},
                {"tag":"other","type":"local","path":"/etc/other.json","format":"source"},
            ]},
        }),
    );
    write(
        &legacy.join("etc/sing-box/config.json"),
        &json!({
            "experimental":{"clash_api":{"external_controller":fallback.local_addr().unwrap()}}
        }),
    );
    let settings = base.join("controller.json");
    let mut configuration = json!({
        "journal": {
            "socket":base.join("journal.sock"), "history":base.join("history.json"),
            "conntrack":base.join("conntrack"), "labels":base.join("devices"),
            "legacy_restore":base.join("restore.json"), "clash_root":legacy,
            "capture":false, "device_hints":false,
        }
    });
    for path in [
        "policy",
        "core_root",
        "jobs_root",
        "policy_lock",
        "core_lock",
        "job_lock",
        "backup_root",
        "assets",
        "vault",
        "xray",
        "compatibility",
        "fakeip_cache",
    ] {
        configuration[path] = json!(base.join(path));
    }
    write(
        &base.join("policy"),
        &json!({
            "version":1,
            "network":{"wan":"wan0","lan_ipv4":["192.168.47.0/24"]},
            "methods":[], "catalogs":[], "assignments":[],
        }),
    );
    write(&settings, &configuration);
    fs::write(base.join("conntrack"), [
        "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.47.44 dst=8.8.4.4 sport=42022 dport=443 packets=3 bytes=101 src=8.8.4.4 dst=192.168.47.44 sport=443 dport=42022 packets=4 bytes=102",
        "ipv4 2 tcp 6 20 TIME_WAIT src=192.168.47.44 dst=1.1.1.1 sport=42022 dport=443 packets=2 bytes=100 src=1.1.1.1 dst=192.168.47.44 sport=443 dport=42022 packets=2 bytes=100\n",
    ].join("\n")).unwrap();
    let server = thread::spawn(move || serve(current, state));
    let _journal = Journal(
        command("journal-run")
            .arg(&settings)
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for(|| base.join("journal.sock").exists().then_some(()));
    let query = || -> Value {
        let bytes = stdout(
            command("journal-rpc")
                .arg(&settings)
                .args(["call", "query"]),
            br#"{"tab":"connections","params":"{\"scope\":\"all\"}"}"#,
        );
        serde_json::from_slice(&bytes).unwrap()
    };
    let result = query();
    assert_eq!(result["health"]["backend"], "kedrtm");
    assert_eq!(result["health"]["api"], true);
    assert_eq!(result["health"]["conntrack"], true);
    let rows = result["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 3, "{result}");
    let matched = rows
        .iter()
        .find(|row| row["destination_ip"] == "8.8.4.4")
        .unwrap();
    assert_eq!(matched["key"], "tcp|192.168.47.44|42022|8.8.4.4|443");
    assert_eq!(matched["host"], "chat.example");
    assert_eq!(matched["route"], "WARP test → WARP test");
    assert_eq!(matched["kind"], "vpn");
    assert_eq!(matched["interface"], "warp0");
    assert_eq!(matched["collection"], "Chat catalog, Voice");
    assert_eq!(matched["collection_status"], "matched");
    assert_eq!(
        matched["collection_tags"],
        json!(["catalog-chat", "catalog-voice"])
    );
    assert_eq!(matched["collection_candidates"], json!(["absent"]));
    assert_eq!(matched["reply_packets"], 4);
    assert_eq!(matched["download"], 654);
    assert_eq!(matched["payload_download"], 654);
    assert_eq!(matched["first_seen"], 981235800.125);
    let closed = rows
        .iter()
        .find(|row| row["destination_ip"] == "1.1.1.1")
        .unwrap();
    assert_eq!(closed["state"], "TIME_WAIT");
    assert_eq!(closed["active"], false);
    let single = rows
        .iter()
        .find(|row| row["key"] == "sb|single-tag")
        .unwrap();
    assert_eq!(single["collection_status"], "api");
    assert_eq!(single["collection"], "Chat catalog");

    let result = wait_for(|| {
        let result = query();
        (result["health"]["api"] == false).then_some(result)
    });
    server.join().unwrap();
    let rows = result["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    let preserved = rows
        .iter()
        .find(|row| row["host"] == "chat.example")
        .unwrap();
    assert_eq!(preserved["active"], true);
    assert_eq!(preserved["origin"], "conntrack");
    assert_eq!(preserved["payload_download"], 654);
    assert_eq!(preserved["collection"], "Chat catalog, Voice");
    assert_eq!(fs::read(cache_path).unwrap(), cache_bytes);
    assert!(!rows.iter().any(|row| row["host"] == "stale.example"));
    assert_eq!(
        fallback.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

fn panel_http(address: SocketAddr, method: &str, target: &str, host: &str) -> String {
    let mut stream = wait_for(|| TcpStream::connect(address).ok());
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "{method} {target} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    reply
}

fn dns_capture(time: f64) -> Vec<u8> {
    const CLIENT: [u8; 4] = [192, 168, 47, 44];
    const GATEWAY: [u8; 4] = [192, 168, 47, 1];
    const QUESTION: &[u8] = b"\x06lookup\x07example\x04test\0\0\x01\0\x01";
    let mut pcap = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 1, 0, 0, 0,
    ];
    for (delay, answer) in [(0_u32, false), (12_000, true)] {
        let mut dns = if answer {
            vec![0, 17, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]
        } else {
            vec![0, 17, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        };
        dns.extend_from_slice(QUESTION);
        if answer {
            dns.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\x08\x08\x04\x04");
        }
        let mut frame = vec![0; 12];
        frame.extend_from_slice(&[8, 0, 0x45, 0]);
        frame.extend_from_slice(&(28 + dns.len() as u16).to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
        let (source, dest, sport, dport) = if answer {
            (GATEWAY, CLIENT, 53_u16, 55_000_u16)
        } else {
            (CLIENT, GATEWAY, 55_000, 53)
        };
        frame.extend_from_slice(&source);
        frame.extend_from_slice(&dest);
        frame.extend_from_slice(&sport.to_be_bytes());
        frame.extend_from_slice(&dport.to_be_bytes());
        frame.extend_from_slice(&(8 + dns.len() as u16).to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&dns);
        let length = frame.len() as u32;
        for field in [time as u32, delay, length, length] {
            pcap.extend_from_slice(&field.to_le_bytes());
        }
        pcap.extend_from_slice(&frame);
    }
    pcap
}

#[test]
fn standalone_http_serves_the_old_rpc_and_restore_contract() {
    const CONNECTIONS: usize = 6000;
    const DNS_ROWS: usize = 4000;
    let work = tempfile::tempdir().unwrap();
    let base = work.path();
    let address = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let rows = (0..CONNECTIONS)
        .map(|id| {
            json!({
                "key":format!("row-{id}"), "network":"tcp", "source_ip":"192.168.47.44",
                "destination_ip":"1.1.1.1", "host":if id == 0 { "=fixture" } else { "one.example" },
                "sampled":created, "first_seen":created, "last_seen":created, "origin":"conntrack",
            })
        })
        .collect::<Vec<_>>();
    let dns = (0..DNS_ROWS)
        .map(|id| {
            json!({
                "key":format!("dns-{id}"), "time":created, "source_ip":"192.168.47.44",
                "host":"dns.example", "qtype":"A", "status":"OK",
            })
        })
        .collect::<Vec<_>>();
    let snapshot = base.join("var/run/router-panel-restore.json");
    write(
        &snapshot,
        &json!({"created":created, "rows":rows, "dns":dns}),
    );
    let bin = base.join("bin");
    fs::create_dir(&bin).unwrap();
    let pcap = base.join("fixture.pcap");
    fs::write(&pcap, dns_capture(created)).unwrap();
    let tcpdump = bin.join("tcpdump");
    fs::write(
        &tcpdump,
        "#!/bin/sh\ncat \"$PANEL_CAPTURE_PCAP\"\nexec sleep 30\n",
    )
    .unwrap();
    fs::set_permissions(tcpdump, fs::Permissions::from_mode(0o755)).unwrap();
    let original_path = std::env::var_os("PATH").unwrap();
    let path =
        std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(&original_path)))
            .unwrap();
    let mut journal = Journal(
        command("panel-run")
            .args(["--no-device-hints", "--root"])
            .arg(base)
            .arg("--base")
            .arg(base)
            .env("PANEL_BIND", "127.0.0.1")
            .env("PANEL_PORT", address.port().to_string())
            .env("PANEL_NETWORK", "192.168.47.0/24")
            .env("PANEL_CAPTURE_PCAP", &pcap)
            .env("PATH", path)
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let host = address.to_string();
    let get = |path| panel_http(address, "GET", path, &host);
    let payload = |path| -> Value {
        let response = get(path);
        assert!(response.starts_with("HTTP/1.0 200 "), "{response}");
        let (header, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(header.contains("cache-control: no-store"), "{header}");
        serde_json::from_str(body).unwrap()
    };
    let list = payload("/api/connections?scope=all&export=json&limit=6000");
    assert_eq!(list["rows"].as_array().unwrap().len(), CONNECTIONS);
    assert_eq!(list["total"], CONNECTIONS);
    assert!(list["health"]["sampled"].as_f64().unwrap() > 0.0);
    assert_eq!(
        payload("/api/connections?scope=all&limit=6000")["rows"]
            .as_array()
            .unwrap()
            .len(),
        250
    );
    assert_eq!(
        payload("/api/dns?export=json&limit=4000")["rows"]
            .as_array()
            .unwrap()
            .len(),
        DNS_ROWS
    );
    let captured = wait_for(|| {
        let result = payload("/api/dns?q=lookup.example.test");
        (result["rows"][0]["status"] == "OK").then_some(result)
    });
    assert_eq!(captured["rows"][0]["answers"], json!(["8.8.4.4"]));
    assert_eq!(captured["rows"][0]["latency"], 12.0);
    let csv = get("/api/connections?scope=all&export=csv&q=%3Dfixture");
    let (header, body) = csv.split_once("\r\n\r\n").unwrap();
    assert!(header.contains("content-type: text/csv"));
    assert!(
        body.starts_with('\u{feff}') && body.contains("'=fixture"),
        "{body}"
    );
    assert!(get("/api/connections?limit=bad").starts_with("HTTP/1.0 400 "));
    assert!(get("/").starts_with("HTTP/1.0 404 "));
    assert!(panel_http(address, "POST", "/api/dns", &host).starts_with("HTTP/1.0 405 "));
    assert!(panel_http(address, "GET", "/api/dns", "other.invalid").starts_with("HTTP/1.0 403 "));
    assert!(!snapshot.exists());
    let signal = unsafe { libc::kill(journal.0.id() as i32, libc::SIGTERM) };
    assert_eq!(signal, 0);
    assert!(journal.0.wait().unwrap().success());
    let saved: Value = serde_json::from_slice(
        &fs::read(snapshot.with_file_name("router-panel-history.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(saved["rows"].as_array().unwrap().len(), CONNECTIONS);
    assert_eq!(saved["dns"].as_array().unwrap().len(), DNS_ROWS);
}
