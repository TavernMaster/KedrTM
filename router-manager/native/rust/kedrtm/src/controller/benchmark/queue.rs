use super::super::openwrt::{command, command_until};
use super::{
    plan::STRATEGIES,
    probe::{BENCHMARK_MARK, Concrete},
};
use crate::{
    capture::{BYPASS_MARK, DIRECT_MARK},
    catalog::storage,
    process::{self, ProcessId},
    transport::profiles::invalid,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::{Duration, Instant};

const FIRST_QUEUE: u16 = 60000;
const END_QUEUE: u16 = FIRST_QUEUE + 32;
const PROCESS: &str = "/opt/zapret-discord/nfqws2";
const OWNER: &str = "KedrTM benchmark ";

#[derive(Deserialize, Serialize)]
struct Queue {
    table: String,
    queue: u16,
    owner: String,
}

#[derive(Deserialize, Serialize)]
struct Owner {
    #[serde(flatten)]
    process: ProcessId,
    boot_id: String,
    strategy: String,
}

fn ruleset(arguments: &[&str]) -> io::Result<Vec<Value>> {
    let content = command("nft", arguments)?;
    let mut parsed: Value = serde_json::from_slice(&content)?;
    parsed["nftables"]
        .take()
        .as_array()
        .cloned()
        .ok_or_else(|| invalid("Invalid nftables report"))
}

pub(super) fn audit() -> io::Result<()> {
    let available = fs::read_to_string("/proc/meminfo")?
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))
        .and_then(|line| line.split_ascii_whitespace().next())
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    if available < 64 * 1024 {
        return Err(invalid("insufficient_memory"));
    }
    if ruleset(&["-j", "list", "ruleset"])?.iter().any(|entry| {
        let rule = &entry["rule"];
        (rule["table"] != "kedrtm" || rule["family"] != "inet")
            && rule["expr"].as_array().is_some_and(|expressions| {
                expressions
                    .iter()
                    .any(|expression| expression.get("queue").is_some())
            })
    }) {
        return Err(invalid("foreign_queues"));
    }
    Ok(())
}

fn registered() -> io::Result<BTreeSet<u16>> {
    match fs::read_to_string("/proc/net/netfilter/nfnetlink_queue") {
        Ok(value) => value
            .lines()
            .map(|line| {
                line.split_ascii_whitespace()
                    .next()
                    .and_then(|value| value.parse::<u16>().ok())
                    .ok_or_else(|| invalid("Invalid NFQUEUE report"))
            })
            .collect(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(error) => Err(error),
    }
}

fn profile(strategy: &str, queue: u16) -> io::Result<String> {
    let tls = match strategy {
        "hostfakesplit" => "hostfakesplit:host=google.com:midhost=midsld:badsum",
        "multisplit" => "multisplit:pos=1,midsld",
        _ => return Err(invalid("Invalid private Zapret strategy")),
    };
    Ok(format!(
        concat!(
            "--qnum={}\n--ctrack-disable=0\n",
            "--lua-init=@/opt/zapret-discord/lua/zapret-lib.lua\n",
            "--lua-init=@/opt/zapret-discord/lua/zapret-antidpi.lua\n",
            "--filter-tcp=80,443,8443\n--payload=tls_client_hello\n--lua-desync={}\n",
            "--payload=http_req\n--lua-desync=multisplit:pos=method+2\n",
            "--fwmark={:#x}\n--debug=0\n",
        ),
        queue,
        tls,
        BYPASS_MARK | DIRECT_MARK
    ))
}

fn table(id: &str) -> String {
    format!("kb_{}", &id[..24])
}

impl Queue {
    fn verify(&self, id: &str) -> io::Result<()> {
        if self.table != table(id)
            || self.owner != format!("{OWNER}{}", self.table)
            || !(FIRST_QUEUE..END_QUEUE).contains(&self.queue)
        {
            return Err(invalid("Invalid benchmark queue ownership"));
        }
        Ok(())
    }

    fn script(&self, wan: &str, targets: &[Concrete]) -> String {
        let elements = targets
            .iter()
            .map(|item| format!("{} . {}", item.address, item.target.port))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            concat!(
                "create table inet {} {{\n comment \"{}\"\n",
                " set destinations {{ type ipv4_addr . inet_service; elements = {{ {} }}; }}\n",
                " chain probes {{ type filter hook postrouting priority 102; policy accept;\n",
                "  oifname \"{}\" meta mark & {:#x} == {:#x} ",
                "ip daddr . tcp dport @destinations ct original packets 0-20 counter queue num {} bypass\n",
                " }}\n}}\n",
            ),
            self.table, self.owner, elements, wan, BENCHMARK_MARK, BENCHMARK_MARK, self.queue
        )
    }

    fn cleanup(&self) -> io::Result<()> {
        let watch = ruleset(&["-j", "list", "tables"])?;
        if watch
            .iter()
            .any(|row| row["table"]["family"] == "inet" && row["table"]["name"] == self.table)
        {
            let entries = ruleset(&["-j", "list", "table", "inet", &self.table])?;
            if !entries.iter().any(|value| {
                let row = &value["table"];
                row["family"] == "inet" && row["name"] == self.table && row["comment"] == self.owner
            }) {
                return Err(invalid("Benchmark table ownership changed"));
            }
            command("nft", &["delete", "table", "inet", &self.table])?;
        }
        Ok(())
    }

    fn packets(&self) -> io::Result<u64> {
        let entries = ruleset(&["-j", "list", "table", "inet", &self.table])?;
        Ok(entries
            .iter()
            .filter_map(|row| row["rule"]["expr"].as_array())
            .flatten()
            .filter_map(|expr| expr["counter"]["packets"].as_u64())
            .sum())
    }
}

pub(super) struct Strategy {
    queue: Queue,
    child: Child,
}

impl Strategy {
    pub fn start(
        directory: &Path,
        id: &str,
        name: &str,
        wan: &str,
        targets: &[Concrete],
        stop_by: Instant,
    ) -> io::Result<Self> {
        audit()?;
        let used = registered()?;
        let queue = (FIRST_QUEUE..END_QUEUE)
            .find(|queue| !used.contains(queue))
            .ok_or_else(|| invalid("no_private_queue"))?;
        let table = table(id);
        let queue = Queue {
            queue,
            owner: format!("{OWNER}{table}"),
            table,
        };
        let config = profile(name, queue.queue)?;
        let config_path = directory.join(format!("{name}.conf"));
        let check = directory.join(format!("{name}-check.conf"));
        storage::write(&config_path, config.as_bytes())?;
        storage::write(&check, format!("{config}--dry-run\n").as_bytes())?;
        command_until(PROCESS, &[&argument(&check)?], stop_by)?;
        let script = directory.join("capture.nft");
        storage::write(&script, queue.script(wan, targets).as_bytes())?;
        let script = script
            .to_str()
            .ok_or_else(|| invalid("Invalid benchmark script path"))?;
        command_until("nft", &["-c", "-f", script], stop_by)?;
        storage::write_json(&directory.join("queue.json"), &queue)?;
        let mut child = process::spawn_guard(Path::new(PROCESS), &[argument(&config_path)?])?;
        let activation = (|| {
            storage::write_json(
                &directory.join("child.json"),
                &Owner {
                    process: ProcessId::read(child.id())?,
                    boot_id: boot_id()?,
                    strategy: name.to_owned(),
                },
            )?;
            process::admit(&mut child)?;
            let deadline = stop_by.min(Instant::now() + Duration::from_secs(4));
            loop {
                if child.try_wait()?.is_some() || process::stopping() || Instant::now() >= deadline
                {
                    return Err(invalid("Strategy queue registration failed"));
                }
                if registered()?.contains(&queue.queue) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(75));
            }
            command_until("nft", &["-f", script], stop_by)?;
            Ok::<_, io::Error>(())
        })();
        if let Err(error) = activation {
            child.kill().ok();
            child.wait()?;
            return Err(error);
        }
        Ok(Self { queue, child })
    }

    pub fn counts(&mut self) -> io::Result<(u64, bool)> {
        let packets = self.queue.packets()?;
        Ok((
            packets,
            packets > 0
                && self.child.try_wait()?.is_none()
                && registered()?.contains(&self.queue.queue),
        ))
    }
}

impl Drop for Strategy {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn argument(path: &Path) -> io::Result<String> {
    path.to_str()
        .map(|path| format!("@{path}"))
        .ok_or_else(|| invalid("Invalid benchmark config path"))
}

fn boot_id() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}

pub(super) fn clean(directory: &Path, id: &str) -> io::Result<()> {
    let queue_path = directory.join("queue.json");
    let child_path = directory.join("child.json");
    if let Some(child) = super::super::jobs::optional::<Owner>(&child_path)? {
        let child_process = child.process;
        if child.boot_id == boot_id()? && child_process.alive() {
            if !STRATEGIES[1..].contains(&child.strategy.as_str()) {
                return Err(invalid("Invalid benchmark process owner"));
            }
            let config = argument(&directory.join(format!("{}.conf", child.strategy)))?;
            let actual = fs::read(child_process.file("cmdline"))?;
            let expected = format!("{PROCESS}\0{config}\0");
            if child_process.alive() {
                if actual != expected.as_bytes() {
                    return Err(invalid("Benchmark process identity changed"));
                }
                child_process.signal(libc::SIGKILL)?;
                process::wait_for_exit(&[child_process], Duration::from_secs(4))?;
            }
        }
    }
    if let Some(queue) = super::super::jobs::optional::<Queue>(&queue_path)? {
        queue.verify(id)?;
        queue.cleanup()?;
    }
    remove(&[child_path, queue_path])?;
    storage::sync_dir(directory)
}

fn remove(paths: &[PathBuf]) -> io::Result<()> {
    for path in paths {
        match fs::remove_file(path) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
