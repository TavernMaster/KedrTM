use super::{Controller, LOCAL, dns, ensure, http, process, string, write_json};
use hickory_proto::op::Message;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::process::Command;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

const TARGET: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const HOST: &str = "benchmark.fixture.example.net";
const DOH: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const METHOD: &str = "m_0123456789ab";
const NATIVE: &str = "/opt/zapret-discord/nfqws2";
const NATIVE_HASH: &str = "ca522241267acc290259bce7ef8c99a2f37c5665d63c9f37226f9d14b9805243";
const FOREIGN: &str = "foreign_benchmark_qa";

fn command(name: &str, arguments: &[&str]) -> io::Result<Vec<u8>> {
    process::run(Command::new(name).args(arguments), 15)
}

fn wait<T>(
    seconds: u64,
    purpose: &str,
    mut ready: impl FnMut() -> io::Result<Option<T>>,
) -> io::Result<T> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        if let Some(value) = ready()? {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("Timed out waiting for {purpose}"),
            ));
        }
        thread::sleep(Duration::from_millis(120));
    }
}

#[derive(Default)]
struct Requests {
    count: usize,
    resumed_https: usize,
    fail_at: Option<usize>,
    stall_after: Option<usize>,
    hold: Option<watch::Sender<()>>,
}

type Samples = Arc<Mutex<Requests>>;

fn reset(samples: &Samples, stall_after: Option<usize>) {
    *samples.lock().unwrap() = Requests {
        stall_after,
        hold: stall_after.map(|_| watch::channel(()).0),
        ..Requests::default()
    };
}

async fn head(
    mut peer: impl AsyncRead + AsyncWrite + Unpin,
    samples: Samples,
    expected_host: String,
    status: &'static str,
) -> io::Result<()> {
    let request = http::request(&mut peer).await?;
    ensure(
        request.method == "GET"
            && request.target == "/"
            && request.headers.get("host") == Some(&expected_host),
        || format!("Unexpected benchmark request for {}", request.target),
    )?;
    let (hold, fail) = {
        let mut requests = samples.lock().unwrap();
        requests.count += 1;
        let hold = match requests.stall_after {
            Some(after) if requests.count > after => {
                requests.hold.as_ref().map(watch::Sender::subscribe)
            }
            _ => None,
        };
        (hold, requests.fail_at == Some(requests.count))
    };
    let delayed = hold.is_some();
    if let Some(mut hold) = hold {
        let _ = tokio::time::timeout(Duration::from_secs(12), hold.changed()).await;
    }
    if !delayed && status == "302 Found" {
        peer.write_all(b"HTTP/1.1 103 Early Hints\r\n\r\n").await?;
    }
    let sent = http::Response {
        status: if fail {
            "503 Service Unavailable"
        } else {
            status
        },
        headers: Vec::new(),
        bytes: Vec::new(),
    }
    .send(&mut peer)
    .await;
    match sent {
        Err(err)
            if delayed
                && matches!(
                    err.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                ) =>
        {
            Ok(())
        }
        other => other,
    }
}

#[derive(Default)]
struct Aliases(Vec<String>);

impl Drop for Aliases {
    fn drop(&mut self) {
        for address in self.0.iter().rev() {
            if let Err(err) = command("ip", &["-4", "addr", "del", address, "dev", "lo"]) {
                eprintln!("Remove OpenWrt benchmark alias {address}: {err}");
            }
        }
    }
}

struct Listeners {
    samples: Samples,
    resolved: Arc<AtomicUsize>,
    _services: [http::Server; 3],
    _aliases: Aliases,
}

impl Listeners {
    fn start(certificates: &Path) -> io::Result<Self> {
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    CertificateDer::from_pem_file(certificates.join("fixture.pem"))
                        .map_err(io::Error::other)?,
                ],
                PrivateKeyDer::from_pem_file(certificates.join("fixture.key"))
                    .map_err(io::Error::other)?,
            )
            .map_err(io::Error::other)?;
        let tls = TlsAcceptor::from(Arc::new(config));
        let mut aliases = Aliases::default();
        for ip in [
            TARGET,
            DOH,
            Ipv4Addr::new(93, 184, 216, 35),
            Ipv4Addr::new(93, 184, 216, 36),
        ] {
            let address = format!("{ip}/32");
            command("ip", &["-4", "addr", "add", &address, "dev", "lo"])?;
            aliases.0.push(address);
        }
        let samples = Samples::default();
        let plain = Arc::clone(&samples);
        let secure = Arc::clone(&samples);
        let https_tls = tls.clone();
        let http = http::spawn((TARGET, 80).into(), move |peer| {
            head(
                peer,
                Arc::clone(&plain),
                TARGET.to_string(),
                "204 No Content",
            )
        })?;
        let https = http::spawn((TARGET, 8443).into(), move |peer| {
            let tls = https_tls.clone();
            let samples = Arc::clone(&secure);
            async move {
                let peer = tls.accept(peer).await?;
                if peer.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed) {
                    samples.lock().unwrap().resumed_https += 1;
                }
                head(peer, samples, format!("{HOST}:8443"), "302 Found").await
            }
        })?;
        let resolved = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&resolved);
        let doh = http::serve((DOH, 443).into(), Some(tls), move |request| {
            ensure(
                request.method == "POST"
                    && request.target == "/dns-query"
                    && request
                        .headers
                        .get("host")
                        .is_some_and(|name| name == "cloudflare-dns.com"),
                || "Unexpected benchmark DoH endpoint".into(),
            )?;
            let message = Message::from_vec(&request.bytes).map_err(io::Error::other)?;
            if message
                .query()
                .is_some_and(|query| query.name().to_ascii().trim_end_matches('.') == HOST)
            {
                count.fetch_add(1, Ordering::Relaxed);
            }
            let ip = if message
                .query()
                .is_some_and(|query| query.name().to_ascii() == "no-public.fixture.example.net.")
            {
                Ipv4Addr::LOCALHOST
            } else {
                TARGET
            };
            let mut response = http::Response::ok(dns::resolve(&request.bytes, ip, true)?);
            response
                .headers
                .push(("Content-Type", "application/dns-message".into()));
            Ok(response)
        })?;
        ensure(
            http.address.port() == 80 && https.address.port() == 8443 && doh.address.port() == 443,
            || "OpenWrt fixture port mismatch".into(),
        )?;
        Ok(Self {
            samples,
            resolved,
            _services: [http, https, doh],
            _aliases: aliases,
        })
    }
}

fn owned(job: &str) -> io::Result<bool> {
    let prefix = job
        .get(..24)
        .ok_or_else(|| io::Error::other("Benchmark returned an invalid job ID"))?;
    let result = process::output(
        Command::new("nft").args(["-j", "list", "table", "inet", &format!("kb_{prefix}")]),
        15,
        &[],
    )?;
    Ok(result.status.success())
}

fn worker(wrapper: &Path, job: &str) -> io::Result<Option<i32>> {
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let args = match fs::read(entry.path().join("cmdline")) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let args: Vec<_> = args.split(|&byte| byte == 0).take(4).collect();
        if let [binary, b"benchmark-worker", _, id] = args.as_slice()
            && *binary == wrapper.as_os_str().as_encoded_bytes()
            && *id == job.as_bytes()
        {
            return Ok(Some(pid));
        }
    }
    Ok(None)
}

struct Benchmark<'a> {
    controller: &'a Controller,
    ca: &'a Path,
    request: Value,
    latest: Option<String>,
}

impl Benchmark<'_> {
    fn call(&self, action: &str, arguments: &Value, error: bool) -> io::Result<Value> {
        let method = format!("benchmark_{action}");
        let mut cmd = self.controller.command("benchmark-rpc", &[&method]);
        let output = process::with_input(
            cmd.env("SSL_CERT_FILE", self.ca),
            12,
            &serde_json::to_vec(arguments)?,
        )?;
        let reply: Value = serde_json::from_slice(&output)?;
        ensure(reply.get("error").is_some() == error, || {
            format!("{method}: {reply}")
        })?;
        Ok(reply)
    }

    fn prepare(&self) -> io::Result<Value> {
        let reply = self.call(
            "preview",
            &json!({"request":self.request.to_string()}),
            false,
        )?;
        let plan = &reply["plan"];
        ensure(
            plan["strategies"] == json!(["direct", "hostfakesplit", "multisplit"])
                && plan["targets"].as_array().is_some_and(|targets| {
                    targets.len() == 2 && targets.iter().all(|target| target["membership"] == true)
                })
                && plan["estimated_max_seconds"] == 51,
            || format!("Unexpected benchmark plan: {plan}"),
        )?;
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(io::Error::other)?;
        let mut input = self.request.clone();
        input["revision"] = reply["revision"].clone();
        input["rule_revision"] = reply["rule_revision"].clone();
        input["token"] = json!(hex::encode(bytes));
        Ok(input)
    }

    fn submit(&mut self, data: &Value) -> io::Result<String> {
        let reply = self.call("submit", &json!({"request":data.to_string()}), false)?;
        let job = string(&reply, "job")?.to_owned();
        self.latest = Some(job.clone());
        Ok(job)
    }

    fn preview_and_submit(&mut self, mut data: Value) -> io::Result<String> {
        let preview = self.call("preview", &json!({"request":data.to_string()}), false)?;
        data["revision"] = preview["revision"].clone();
        data["rule_revision"] = preview["rule_revision"].clone();
        let mut token = [0; 16];
        getrandom::fill(&mut token).map_err(io::Error::other)?;
        data["token"] = json!(hex::encode(token));
        self.submit(&data)
    }

    fn status(&self, job: &str) -> io::Result<Value> {
        self.call("status", &json!({"job":job}), false)
    }

    fn finished(&self, job: &str, phase: &str) -> io::Result<Value> {
        let state = wait(240, phase, || {
            let state = self.status(job)?;
            Ok((state["worker_active"] == false).then_some(state))
        })?;
        ensure(state["phase"] == phase, || {
            let log = fs::read_to_string(
                self.controller
                    .root
                    .join("benchmarks")
                    .join(job)
                    .join("worker.log"),
            )
            .unwrap_or_default();
            format!("Benchmark {job}: {state}\n{log}")
        })?;
        Ok(state)
    }

    fn in_queue(&self, job: &str, strategy: &str) -> io::Result<()> {
        wait(14, "private strategy queue", || {
            Ok((owned(job)? && self.status(job)?["strategy"] == strategy).then_some(()))
        })
    }

    fn cancel(&self, job: &str) -> io::Result<()> {
        let reply = self.call("cancel", &json!({"job":job}), false)?;
        ensure(reply["job"] == job, || {
            format!("Unexpected cancellation receipt: {reply}")
        })
    }

    fn cleanup(&self) -> io::Result<()> {
        let Some(job) = self.latest.as_deref() else {
            return Ok(());
        };
        let state = self.status(job)?;
        if state["worker_active"] == true || state["cleanup_required"] == true {
            self.cancel(job)?;
            wait(22, "cancelled worker exit", || {
                Ok((self.status(job)?["worker_active"] == false).then_some(()))
            })?;
        }
        Ok(())
    }
}

fn rows(report: &Value) -> io::Result<&[Value]> {
    let rows = report["results"]
        .as_array()
        .ok_or_else(|| io::Error::other(format!("Missing benchmark results: {report}")))?;
    ensure(rows.len() == 3, || {
        format!("Expected all three strategies: {report}")
    })?;
    Ok(rows)
}

fn measure_rule(bench: &mut Benchmark<'_>, path: &Path, rules: &Value) -> io::Result<()> {
    let mut expanded = rules.clone();
    // The full-catalog run only has live TLS endpoints, so HTTP segmentation
    // cannot satisfy the generated-packet assertion.
    expanded["rules"][0] = json!({"domain":"wrong.fixture.example.net","port":8443});
    expanded["rules"].as_array_mut().unwrap().extend([
        json!({"ip_cidr":"93.184.216.35/32","port":80}),
        json!({"ip_cidr":"93.184.216.36/32","port":80}),
    ]);
    write_json(path, &expanded)?;
    let request = json!({"method":METHOD,"catalog":"local","count":4,"timeout":2,"repeats":1});
    let checked = (|| {
        let preview = bench.call("preview", &json!({"request":request.to_string()}), false)?;
        ensure(
            preview["plan"]["total_targets"] == 4 && preview["plan"]["target_count"] == 4,
            || format!("Unexpected four-address plan: {preview}"),
        )?;
        let mut data = request;
        data["revision"] = preview["revision"].clone();
        data["rule_revision"] = preview["rule_revision"].clone();
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(io::Error::other)?;
        data["token"] = json!(hex::encode(bytes));
        let job = bench.submit(&data)?;
        let result = bench.finished(&job, "complete")?;
        let result_rows = result["result"]["results"].as_array().unwrap();
        ensure(
            result["result"]["measurement_version"] == 4 && result_rows.len() == 71,
            || "Expected 70 presets and DIRECT with measured packet processing".into(),
        )?;
        for row in result_rows {
            ensure(
                row["total"] == 4
                    && row["successes"] == 1
                    && row["valid_measurement"] == true
                    && (row["generated_packets"].as_u64().unwrap_or_default() > 0)
                        == (row["strategy"] != "direct")
                    && (row["strategy"] == "direct"
                        || row["comparison"] == json!({"gained":0,"lost":0})),
                || format!("Wrong score for the four-address rule: {row}"),
            )?;
            if row["strategy"]
                .as_str()
                .unwrap_or_default()
                .starts_with("fake-")
            {
                ensure(
                    row["tls_actions"]
                        .as_array()
                        .is_some_and(|actions| actions.len() == 2),
                    || format!("Missing combined profile actions: {row}"),
                )?;
            }
        }
        ensure(!owned(&job)?, || "Test queue survived".into())?;
        println!(
            "All 70 presets and DIRECT reported 1/4. Each preset sent TLS packets and 50 combined two TLS actions."
        );
        Ok(())
    })();
    let restored = write_json(path, rules);
    checked.and(restored)
}

fn quick_runs(bench: &mut Benchmark<'_>, lab: &Listeners, path: &Path) -> io::Result<()> {
    for (host, fail_at, expected_rows) in [
        (HOST, None, 1),
        (HOST, Some(2), 2),
        ("no-public.fixture.example.net", None, 0),
    ] {
        write_json(
            path,
            &json!({"version":3,"rules":[{"domain":host,"port":8443}]}),
        )?;
        reset(&lab.samples, None);
        lab.samples.lock().unwrap().fail_at = fail_at;
        let start = Instant::now();
        let mut request = json!({"method":METHOD,"catalog":"local","count":1,
            "timeout":2,"repeats":2,"quick":true});
        if expected_rows == 2 {
            request["preferred_strategy"] = json!("tcpseg-name");
        }
        let job = bench.preview_and_submit(request)?;
        let state = bench.finished(&job, "complete")?;
        let result = &state["result"];
        let rows = result["results"].as_array().unwrap();
        ensure(
            rows.len() == expected_rows && state["completed"] == expected_rows && !owned(&job)?,
            || format!("Unexpected quick run: {state}"),
        )?;
        match expected_rows {
            0 => ensure(
                result["unresolved"] == 1
                    && result["winner"].is_null()
                    && result["resolution"][0]["host"] == host,
                || format!("Missing DNS failure: {result}"),
            )?,
            1 => ensure(
                result["winner"] == "direct" && rows[0]["samples"].as_array().unwrap().len() == 2,
                || format!("Direct confirmation missing: {result}"),
            )?,
            _ => ensure(
                rows[0]["strategy"] == "tcpseg-name"
                    && rows[0]["successes"] == 1
                    && rows[0]["max_success_ms"].as_u64().is_some()
                    && rows[0]["max_success_ms"].as_u64()
                        == rows[0]["samples"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter_map(|sample| sample["duration_ms"].as_u64())
                            .max()
                    && rows[0]["generated_packets"].as_u64().unwrap_or_default() > 0
                    && rows[1]["strategy"] == "direct"
                    && rows[1]["successes"] == 0
                    && rows[1]["max_success_ms"].is_null()
                    && rows[1]["samples"][1]["http_status"] == 503,
                || format!("Intermittent direct response counted as stable: {result}"),
            )?,
        }
        let samples = lab.samples.lock().unwrap();
        ensure(samples.resumed_https == 0, || {
            format!(
                "{} HTTPS benchmark handshakes resumed a previous session",
                samples.resumed_https
            )
        })?;
        println!(
            "Quick benchmark: {expected_rows} rows, {} HTTP requests, {} ms",
            samples.count,
            start.elapsed().as_millis()
        );
    }
    let unresolved = "no-public.fixture.example.net";
    write_json(
        path,
        &json!({"version":3,"rules":[{"domain":HOST,"port":8443},{"domain":unresolved,"port":8443}]}),
    )?;
    reset(&lab.samples, None);
    let start = Instant::now();
    let job = bench.preview_and_submit(json!({"method":METHOD,"catalog":"local","count":2,
        "timeout":2,"repeats":2,"quick":true}))?;
    let state = bench.finished(&job, "complete")?;
    let result = &state["result"];
    let rows = result["results"].as_array().unwrap();
    let samples = lab.samples.lock().unwrap();
    println!(
        "Quick benchmark with one unresolved target: {} rows, {} HTTPS requests, {} ms",
        rows.len(),
        samples.count,
        start.elapsed().as_millis()
    );
    ensure(
        state["completed"] == 1
            && rows.len() == 1
            && rows[0]["strategy"] == "direct"
            && rows[0]["successes"] == 1
            && rows[0]["total"] == 2
            && result["unresolved"] == 1
            && result["resolution"][0]["host"] == unresolved
            && samples.count == 2
            && samples.resumed_https == 0
            && !owned(&job)?,
        || "Quick check did not stop at the reachable target count or lost the DNS failure".into(),
    )
}

fn slow_first_address(bench: &mut Benchmark<'_>, path: &Path) -> io::Result<()> {
    let mut aliases = Aliases::default();
    let mut servers = Vec::new();
    let mut rules = Vec::new();
    let mut expected = Vec::new();
    let (release, ready) = watch::channel(false);
    for index in 0..5 {
        let ip = Ipv4Addr::new(93, 184, 216, 41 + index);
        let cidr = format!("{ip}/32");
        command("ip", &["-4", "addr", "add", &cidr, "dev", "lo"])?;
        rules.push(json!({"ip_cidr":cidr,"port":80}));
        aliases.0.push(cidr);
        expected.extend([ip.to_string(), ip.to_string()]);
        let release = release.clone();
        let ready = ready.clone();
        servers.push(http::spawn((ip, 80).into(), move |mut peer| {
            let release = release.clone();
            let mut ready = ready.clone();
            async move {
                http::request(&mut peer).await?;
                if index == 0 {
                    ready
                        .wait_for(|done| *done)
                        .await
                        .map_err(io::Error::other)?;
                } else if index == 4 {
                    release.send_replace(true);
                }
                http::Response::ok(Vec::new()).send(&mut peer).await
            }
        })?);
    }
    write_json(path, &json!({"version":3,"rules":rules}))?;
    let job = bench.preview_and_submit(json!({"method":METHOD,"catalog":"local","count":5,
        "timeout":2,"repeats":2,"quick":true}))?;
    let state = bench.finished(&job, "complete")?;
    let rows = &state["result"]["results"];
    let samples = rows[0]["samples"].as_array().unwrap();
    ensure(
        state["completed"] == 1
            && rows[0]["strategy"] == "direct"
            && rows[0]["successes"] == 5
            && samples
                .iter()
                .map(|sample| sample["host"].as_str().unwrap_or(""))
                .eq(expected.iter().map(String::as_str)),
        || format!("Slow first address blocked other probes or changed report order: {rows}"),
    )?;
    println!(
        "The fifth HTTP address released the first, with ten successful probes in rule order."
    );
    Ok(())
}

fn measure(bench: &mut Benchmark<'_>, lab: &Listeners, policy: &Value) -> io::Result<()> {
    let data = bench.prepare()?;
    let job = bench.submit(&data)?;
    ensure(
        bench.submit(&data)? == job
            && bench.call("lookup", &json!({"token":data["token"]}), false)?["job"] == job,
        || "Repeated benchmark token did not retain the job".into(),
    )?;
    let result = bench.finished(&job, "complete")?;
    let report = &result["result"];
    ensure(
        report["tie"] == true
            && report["winner"].is_null()
            && report["resolution"] == json!([])
            && report["routing_changed"] == false
            && report["auto_apply"] == false,
        || format!("Unexpected measurement outcome: {report}"),
    )?;
    for row in rows(report)? {
        let samples = &row["samples"];
        ensure(
            row["valid_measurement"] == true
                && row["successes"] == 2
                && (row["queue_packets"].as_u64().unwrap_or_default() > 0)
                    == (row["strategy"] != "direct")
                && (row["generated_packets"].as_u64().unwrap_or_default() > 0)
                    == (row["strategy"] != "direct")
                && samples.as_array().is_some_and(|samples| samples.len() == 2)
                && samples[0]["http_status"] == 204
                && samples[1]["http_status"] == 302
                && samples[1]["certificate_verified"] == true,
            || format!("Invalid HTTP or TLS sample: {row}"),
        )?;
    }
    ensure(
        lab.resolved.load(Ordering::Relaxed) > 0 && !owned(&job)?,
        || "DNS was unused or the owned queue survived".into(),
    )?;
    println!("DIRECT and both private NFQUEUE strategies measured HTTP 204 and verified TLS 302.");

    reset(&lab.samples, Some(0));
    let job = bench.submit(&bench.prepare()?)?;
    let result = bench.finished(&job, "complete")?;
    let report = &result["result"];
    for row in rows(report)? {
        ensure(
            row["samples"].as_array().is_some_and(|samples| {
                samples.len() == 2
                    && samples.iter().all(|sample| {
                        sample["reason"] == "http_timeout"
                            && sample["duration_ms"]
                                .as_u64()
                                .is_some_and(|ms| (1850..=3000).contains(&ms))
                    })
            }),
            || format!("Wrong sample deadline: {row}"),
        )?;
    }
    ensure(
        report["tie"] == false && report["winner"].is_null() && !owned(&job)?,
        || format!("Unexpected timeout outcome: {report}"),
    )?;
    println!("All six held HTTP responses observed the two-second timeout.");

    reset(&lab.samples, Some(4));
    let job = bench.submit(&bench.prepare()?)?;
    bench.in_queue(&job, "multisplit")?;
    let active = bench.status(&job)?;
    let partial = &active["result"];
    ensure(
        active["worker_active"] == true
            && partial["partial"] == true
            && partial["results"].as_array().is_some_and(|rows| {
                rows.len() == 2
                    && rows[1]["strategy"] == "hostfakesplit"
                    && rows[1]["valid_measurement"] == true
                    && rows[1]["successes"] == 2
            }),
        || format!("Completed strategy not available while the next strategy runs: {active}"),
    )?;
    bench.cancel(&job)?;
    let stopped = bench.finished(&job, "cancelled")?;
    ensure(
        stopped["cleanup_required"] == false && stopped["result"] == *partial && !owned(&job)?,
        || "Cancellation changed completed results or left an owned queue".into(),
    )?;
    println!(
        "An active run published a choice and kept it after cancelling and cleaning its queue."
    );

    reset(&lab.samples, Some(2));
    let job = bench.submit(&bench.prepare()?)?;
    bench.in_queue(&job, "hostfakesplit")?;
    let pid = wait(14, "benchmark worker PID", || {
        worker(&bench.controller.wrapper, &job)
    })?;
    if unsafe { libc::kill(pid, libc::SIGKILL) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let interrupted = bench.finished(&job, "interrupted")?;
    ensure(
        interrupted["cleanup_required"] == true && owned(&job)?,
        || "Killed worker did not leave its owned queue for boot recovery".into(),
    )?;
    bench.controller.runtime(&["boot"])?;
    ensure(
        bench.status(&job)?["cleanup_required"] == false && !owned(&job)?,
        || "Boot recovery left an owned private queue".into(),
    )?;
    reset(&lab.samples, None);
    let job = bench.submit(&bench.prepare()?)?;
    let result = bench.finished(&job, "complete")?;
    let stored: Value = serde_json::from_slice(&fs::read(bench.controller.policy())?)?;
    ensure(
        result["result"]["tie"] == true
            && !owned(&job)?
            && bench.call("current", &json!({}), false)?["job"] == job
            && stored == *policy,
        || "Post-recovery benchmark changed policy or did not complete".into(),
    )?;
    println!(
        "Cancellation and boot recovery removed owned queues. A fresh job completed with the same policy."
    );

    command("nft", &["add", "table", "inet", FOREIGN])?;
    let foreign_test = (|| {
        command("nft", &["add", "chain", "inet", FOREIGN, "example"])?;
        command(
            "nft",
            &[
                "add", "rule", "inet", FOREIGN, "example", "queue", "num", "60123",
            ],
        )?;
        let foreign = command("nft", &["-j", "list", "table", "inet", FOREIGN])?;
        let job = bench.submit(&bench.prepare()?)?;
        let result = bench.finished(&job, "error")?;
        ensure(
            result["reason"] == "foreign_queues" && !owned(&job)?,
            || format!("Foreign queue was not protected: {result}"),
        )?;
        ensure(
            command("nft", &["-j", "list", "table", "inet", FOREIGN])? == foreign,
            || "Benchmark changed the foreign NFQUEUE table".into(),
        )
    })();
    let cleanup = command("nft", &["delete", "table", "inet", FOREIGN]).map(drop);
    foreign_test.and(cleanup)?;
    println!("Benchmark declined a foreign NFQUEUE and preserved its rules.");
    Ok(())
}

pub(super) fn run(wrapper: &Path, root: &Path, certificates: &Path) -> io::Result<()> {
    let root = root.canonicalize()?;
    ensure(
        fs::read_to_string(root.join("isolation"))?.contains("isolated-kedrtm-benchmark-lab"),
        || "Benchmark workspace lacks the lab isolation marker".into(),
    )?;
    ensure(
        hex::encode(Sha256::digest(fs::read(NATIVE)?)) == NATIVE_HASH,
        || "Unexpected nfqws2 fixture hash".into(),
    )?;
    let ctrl = Controller::new(wrapper.canonicalize()?, root.clone());
    let (mut settings, mut policy, _) =
        ctrl.configure(&root.join("xray-rust"), SocketAddrV4::new(LOCAL, 27085))?;
    policy["methods"] = json!([{"id":METHOD,"kind":"zapret","managed":true,"queue_num":211}]);
    write_json(ctrl.policy(), &policy)?;
    let rules_path = root.join("rules.json");
    let mut rules = json!({"version":3,"rules":[
        {"domain":TARGET.to_string(),"port":80},{"domain":HOST,"port":8443},
        {"type":"logical","mode":"and","rules":[{"domain_suffix":".invalid.example.net"},{"network":"udp"}]}
    ]});
    write_json(&rules_path, &rules)?;
    settings["benchmark_root"] = json!(root.join("benchmarks"));
    settings["benchmark_lock"] = json!(root.join("bench.lock"));
    write_json(&ctrl.config, &settings)?;
    let request = json!({"manual":[format!("http://{TARGET}"),format!("https://{HOST}:8443")],
        "method":METHOD,"catalog":"local","timeout":2,"repeats":1,"budget":120});
    let ca = certificates.canonicalize()?.join("ca.pem");
    let mut bench = Benchmark {
        controller: &ctrl,
        ca: &ca,
        request,
        latest: None,
    };
    for bad in [
        "http://127.0.0.1",
        "http://fake.example.net/a/..",
        "https://acct@fake.example.net",
        "https://[::1]",
    ] {
        let mut invalid = bench.request.clone();
        invalid["manual"] = json!([bad]);
        bench.call("preview", &json!({"request":invalid.to_string()}), true)?;
    }
    let stale = bench.prepare()?;
    rules["version"] = json!(2);
    write_json(&rules_path, &rules)?;
    let refused = bench.call("submit", &json!({"request":stale.to_string()}), true);
    rules["version"] = json!(3);
    write_json(&rules_path, &rules)?;
    refused?;
    let lab = Listeners::start(certificates)?;
    let result = quick_runs(&mut bench, &lab, &rules_path)
        .and_then(|_| slow_first_address(&mut bench, &rules_path))
        .and_then(|_| write_json(&rules_path, &rules))
        .and_then(|_| measure_rule(&mut bench, &rules_path, &rules))
        .and_then(|_| measure(&mut bench, &lab, &policy));
    reset(&lab.samples, None);
    let cleanup = bench.cleanup();
    result.and(cleanup)
}
