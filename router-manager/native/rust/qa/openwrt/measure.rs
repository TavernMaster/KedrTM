use super::{RECOVERY, flows, process, read_json, require, rpc};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const MAX_SECONDS: u64 = 90;

struct Candidate {
    path: PathBuf,
    executable: PathBuf,
    parent: u32,
    started: u64,
    ticks: u64,
}

struct Sample {
    role: String,
    ticks: u64,
    rss_kib: u64,
    pss_kib: Option<u64>,
}

fn absent<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(libc::ESRCH) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn field<T: std::str::FromStr>(field: Option<&str>) -> io::Result<T> {
    field
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| io::Error::other("Invalid process statistic"))
}

fn candidates() -> io::Result<BTreeMap<u32, Candidate>> {
    let mut processes = BTreeMap::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let path = entry.path();
        let Some(executable) = absent(fs::read_link(path.join("exe")))? else {
            continue;
        };
        let Some(stat) = absent(fs::read_to_string(path.join("stat")))? else {
            continue;
        };
        let (_, fields) = stat
            .rsplit_once(')')
            .ok_or_else(|| io::Error::other("Invalid /proc stat"))?;
        let fields: Vec<_> = fields.split_whitespace().collect();
        let number = |index| fields.get(index).copied();
        processes.insert(
            pid,
            Candidate {
                path,
                executable,
                parent: field(number(1))?,
                started: field(number(19))?,
                ticks: field::<u64>(number(11))? + field::<u64>(number(12))?,
            },
        );
    }
    Ok(processes)
}

fn sysconf(name: libc::c_int) -> io::Result<u64> {
    let value = unsafe { libc::sysconf(name) };
    if value > 0 {
        Ok(value as u64)
    } else {
        Err(io::Error::other("System clock or page size unavailable"))
    }
}

fn processes() -> io::Result<BTreeMap<(u32, u64), Sample>> {
    let all = candidates()?;
    let mut owned: BTreeSet<_> = all
        .iter()
        .filter_map(|(&pid, info)| {
            let executable = &info.executable;
            (executable.starts_with("/usr/libexec/kedrtm")
                || executable == Path::new("/opt/router-panel/router-panel")
                || executable.file_name().is_some_and(|name| {
                    matches!(
                        name.to_str(),
                        Some("kedrtm-catalog-timer" | "kedrtm-controller-go")
                    )
                }))
            .then_some(pid)
        })
        .collect();
    for (&pid, info) in &all {
        let mut parent = info.parent;
        for _ in 0..all.len() {
            if owned.contains(&parent) {
                owned.insert(pid);
                break;
            }
            let Some(info) = all.get(&parent) else { break };
            parent = info.parent;
        }
    }
    let page_size = sysconf(libc::_SC_PAGE_SIZE)?;
    let mut metrics = BTreeMap::new();
    for pid in owned {
        let info = &all[&pid];
        let Some(statm) = absent(fs::read_to_string(info.path.join("statm")))? else {
            continue;
        };
        let rss = field::<u64>(statm.split_whitespace().nth(1))?;
        let memory = absent(fs::read_to_string(info.path.join("smaps_rollup")))?;
        let pss = memory
            .as_ref()
            .map(|text| {
                field::<u64>(
                    text.lines()
                        .find_map(|line| line.strip_prefix("Pss:"))
                        .and_then(|line| line.split_whitespace().next()),
                )
            })
            .transpose()?;
        let Some(command) = absent(fs::read(info.path.join("cmdline")))? else {
            continue;
        };
        let executable = info
            .executable
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::other("Process executable has an invalid name"))?;
        let role = if executable == "kedrtm-rust" {
            command
                .split(|&byte| byte == 0)
                .nth(1)
                .filter(|value| !value.is_empty())
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                .unwrap_or_else(|| executable.to_owned())
        } else {
            executable.to_owned()
        };
        metrics.insert(
            (pid, info.started),
            Sample {
                role,
                ticks: info.ticks,
                rss_kib: rss * page_size / 1024,
                pss_kib: pss,
            },
        );
    }
    require(!metrics.is_empty(), || "No KedrTM processes found".into())?;
    Ok(metrics)
}

fn round(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

fn idle() -> io::Result<Option<Value>> {
    let now = Instant::now();
    let first = processes()?;
    thread::sleep(Duration::from_secs(6));
    let last = processes()?;
    let elapsed = now.elapsed().as_secs_f64();
    if !first.keys().eq(last.keys()) {
        return Ok(None);
    }
    let ticks: u64 = last
        .iter()
        .map(|(pid, end)| end.ticks - first[pid].ticks)
        .sum();
    let percent = ticks as f64 / sysconf(libc::_SC_CLK_TCK)? as f64 / elapsed * 100.0;
    let mut roles: Vec<_> = last.values().map(|sample| &sample.role).collect();
    roles.sort_unstable();
    Ok(Some(json!({
        "seconds":round(elapsed), "cpu_percent_of_one_vcpu":round(percent),
        "rss_kib":last.values().map(|sample|sample.rss_kib).sum::<u64>(),
        "pss_kib":last.values().map(|sample|sample.pss_kib).sum::<Option<u64>>(),
        "processes":roles
    })))
}

fn active_status(enabled: bool) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(MAX_SECONDS);
    let expected = if enabled { "enabled" } else { "disabled" };
    while Instant::now() < deadline {
        let reply = rpc("power_status", json!({}), 20)?;
        if reply["phase"] == expected && reply["enabled"] == enabled {
            return Ok(());
        }
        if reply["phase"] == "error" {
            return Err(io::Error::other(reply.to_string()));
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, expected))
}

fn monotonic() -> io::Result<f64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(time.tv_sec as f64 + time.tv_nsec as f64 / 1e9)
}

fn wait_for_flow(tcp: bool) -> io::Result<f64> {
    let deadline = Instant::now() + Duration::from_secs(MAX_SECONDS);
    while Instant::now() < deadline {
        if flows::check(tcp, Duration::from_millis(600)).is_ok() {
            return monotonic();
        }
        thread::sleep(Duration::from_millis(100));
    }
    let network = if tcp { "tcp" } else { "udp" };
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("{network} did not recover"),
    ))
}

fn probe() -> io::Result<Value> {
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    require(input.trim_end() == "start", || {
        "Expected the measurement start signal".into()
    })?;
    thread::scope(|scope| {
        let tcp = scope.spawn(|| wait_for_flow(true));
        let udp = wait_for_flow(false)?;
        let tcp = tcp
            .join()
            .map_err(|_| io::Error::other("TCP measurement panicked"))??;
        Ok(json!({"tcp":tcp,"udp":udp}))
    })
}

fn activate() -> io::Result<Value> {
    rpc("power_set", json!({"enabled":false}), 20)?;
    active_status(false)?;
    let fixture = env::current_exe()?;
    let start = monotonic()?;
    let result = thread::scope(|scope| {
        let probe = scope.spawn(|| {
            process::with_input(
                Command::new("ip")
                    .args(["netns", "exec", "kf_client"])
                    .arg(&fixture)
                    .args(["measure", "probe"]),
                MAX_SECONDS + 3,
                b"start\n",
            )
        });
        rpc("power_set", json!({"enabled":true}), 20)?;
        probe
            .join()
            .map_err(|_| io::Error::other("LAN measurement panicked"))?
    })?;
    active_status(true)?;
    let proof: Value = serde_json::from_slice(&process::run(
        Command::new("ip")
            .args(["netns", "exec", "kf_client"])
            .arg(&fixture)
            .arg("client"),
        30,
    )?)?;
    require(
        proof == read_json(Path::new(RECOVERY).join("flows.before.json"))?,
        || format!("LAN answers changed during activation: {proof}"),
    )?;
    let times: BTreeMap<String, f64> = serde_json::from_slice(&result)?;
    let relative: BTreeMap<_, _> = times
        .into_iter()
        .map(|(network, time)| (network, round(time - start)))
        .collect();
    Ok(json!(relative))
}

fn idle_samples() -> io::Result<Vec<Value>> {
    active_status(true)?;
    let mut samples = Vec::new();
    for _ in 0..9 {
        if let Some(sample) = idle()? {
            samples.push(sample);
            if samples.len() == 3 {
                return Ok(samples);
            }
        }
    }
    Err(io::Error::other(
        "Could not measure three intervals with stable KedrTM process membership",
    ))
}

fn benchmark() -> io::Result<Value> {
    let release = read_json("/etc/kedrtm/package.json")?;
    let version = &release["version"];
    require(*version == "0.3.0-r103" || *version == "0.4.0-r1", || {
        format!("Unsupported release: {version}")
    })?;
    let samples = idle_samples()?;
    let recovery = (0..3).map(|_| activate()).collect::<io::Result<Vec<_>>>()?;
    Ok(
        json!({"version":version,"idle":samples,"recovery_seconds":recovery,
        "traffic_deadline_seconds":MAX_SECONDS,"dns_tcp_and_udp_after_each_cycle":true}),
    )
}

pub(super) fn run(action: &str) -> io::Result<Value> {
    match action {
        "idle" => Ok(json!(idle_samples()?)),
        "probe" => probe(),
        "probe-all" => flows::client(),
        "measure" => benchmark(),
        _ => Err(io::Error::other("Unknown OpenWrt measurement action")),
    }
}
