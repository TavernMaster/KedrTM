use super::super::openwrt::{command, command_until};
use super::probe::{BENCHMARK_MARK, Concrete};
use crate::{
    catalog::storage,
    process::{self, ProcessId},
    transport::{profiles::invalid, zapret},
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
// Keep generated packets out of both the production and benchmark queues.
const GENERATED_BIT: u32 = 0x0040_0000;
const GENERATED_MARK: u32 = 0x4000_0000 | GENERATED_BIT;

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
            "create table inet {table} {{
 comment \"{owner}\"
 set destinations {{ type ipv4_addr . inet_service; elements = {{ {elements} }}; }}
 counter queued {{}}
 counter generated {{}}
 chain probes {{ type filter hook postrouting priority 102; policy accept;
  oifname \"{wan}\" ip daddr . tcp dport @destinations meta mark & {GENERATED_BIT:#x} != 0 counter name generated return
  oifname \"{wan}\" ip daddr . tcp dport @destinations meta mark & {BENCHMARK_MARK:#x} != 0 ct direction original ct original packets 0-20 ct mark set ct mark | {BENCHMARK_MARK:#x} counter name queued queue num {queue} bypass
 }}
 chain replies {{ type filter hook prerouting priority -102; policy accept;
  iifname \"{wan}\" meta l4proto tcp ct mark & {BENCHMARK_MARK:#x} != 0 ct direction reply ct reply packets 0-12 counter name queued queue num {queue} bypass
 }}
}}\n",
            table = self.table,
            owner = self.owner,
            queue = self.queue,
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

    fn packets(&self) -> io::Result<(u64, u64)> {
        let entries = ruleset(&["-j", "list", "table", "inet", &self.table])?;
        let packets = |name| {
            entries
                .iter()
                .find(|row| row["counter"]["name"] == name)
                .and_then(|row| row["counter"]["packets"].as_u64())
                .ok_or_else(|| invalid("Missing benchmark queue counter"))
        };
        Ok((packets("queued")?, packets("generated")?))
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
        let config = zapret::profile(name, queue.queue, Some(GENERATED_MARK))?;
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

    pub fn counts(&mut self) -> io::Result<(u64, u64, bool)> {
        let (queued, generated) = self.queue.packets()?;
        Ok((
            queued,
            generated,
            generated > 0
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
            if zapret::mark(&child.strategy).is_none() {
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
