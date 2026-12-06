use crate::policy;
use crate::process::{self, ProcessId};
use crate::transport::profiles::invalid;
use crate::transport::upstream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::{Duration, Instant};

mod links;
mod methods;

pub use methods::{method_state, run_method, status_method, stop_method};

const START_TIMEOUT: Duration = Duration::from_secs(12);
pub(crate) const TELEGRAM_START_TIMEOUT: Duration = Duration::from_secs(45);
const STOP_TIMEOUT: Duration = Duration::from_secs(8);
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const RECORD_LIMIT: u64 = 131_072;
const NFQUEUE_NICE: libc::c_int = -3;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Scope {
    pub boot_id: String,
    pub netns: PathBuf,
}

impl Scope {
    pub fn current() -> io::Result<Self> {
        Ok(Self {
            boot_id: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .to_owned(),
            netns: fs::read_link("/proc/self/ns/net")?,
        })
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Starting,
    Ready,
    Stopping,
    Stopped,
    Error,
}

#[derive(Clone, Deserialize, Serialize)]
struct ManagedChild {
    id: String,
    identity: ProcessId,
    ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    queue: Option<u16>,
}

#[derive(Deserialize, Serialize)]
struct Owner {
    version: u32,
    scope: Scope,
    runner: ProcessId,
    command_hash: String,
    phase: Phase,
    children: Vec<ManagedChild>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<links::Device>,
}

#[derive(Deserialize)]
struct Manifest {
    listeners: BTreeMap<String, u16>,
    adapters: BTreeMap<String, u16>,
    adapter_programs: BTreeMap<String, String>,
}

struct Launch {
    id: String,
    program: PathBuf,
    args: Vec<OsString>,
    ports: Vec<u16>,
    queue: Option<u16>,
    tun: Option<File>,
}

struct Supervisor {
    base: PathBuf,
    owner: Owner,
    _lock: File,
    children: Vec<Child>,
}

pub fn run_proxies(bundle: &Path, xray: &Path, compatibility: &Path) -> io::Result<()> {
    let base = bundle.canonicalize()?;
    let manifest = Manifest::read(&base)?;
    let launches = manifest.launches(&base, xray, compatibility)?;
    let mut group = Supervisor::claim(base, None)?;
    process::install_stop_handlers()?;
    let outcome = group.run(&launches);
    let cleaned = group.retire(outcome.is_err());
    outcome.and(cleaned)
}

pub fn status(bundle: &Path) -> io::Result<()> {
    println!("{}", status_value(bundle)?);
    Ok(())
}

pub(crate) fn status_value(bundle: &Path) -> io::Result<serde_json::Value> {
    let base = bundle.canonicalize()?;
    let owner = read_owner(&base)?;
    let scope = Scope::current()?;
    let status = match owner {
        Some(owner) if matches!(owner.phase, Phase::Error | Phase::Stopped) => {
            json!({"running": false, "phase": owner.phase, "processes": []})
        }
        Some(owner) if owner.scope == scope && owner.runner.alive() => {
            let mut phase = owner.phase;
            let ready = if matches!(phase, Phase::Ready) {
                let device = owner.device.as_ref();
                let device_ready = device.is_none_or(|device| device.ready().unwrap_or(false));
                let ready = device_ready
                    && owner
                        .children
                        .iter()
                        .all(|child| child.ready().unwrap_or(false));
                // Let the WARP runner recover while it still owns the TUN.
                if device_ready && !ready && device.is_some_and(|device| device.kind == "tun") {
                    phase = Phase::Starting;
                }
                ready
            } else {
                false
            };
            json!({
                "running": ready, "phase": phase, "pid": owner.runner.pid,
                "processes": owner.children,
            })
        }
        Some(_) => json!({"running": false, "phase": "interrupted", "processes": []}),
        None => json!({"running": false, "phase": "stopped", "processes": []}),
    };
    Ok(status)
}

pub fn stop(bundle: &Path) -> io::Result<()> {
    let base = bundle.canonicalize()?;
    let Some(owner) = read_owner(&base)? else {
        return Ok(());
    };
    let scope = Scope::current()?;
    if owner.scope.boot_id != scope.boot_id {
        return Ok(());
    }
    if owner.scope != scope {
        return Err(invalid(
            "Supervisor belongs to a different network namespace",
        ));
    }
    if owner.runner.alive() {
        if command_hash(owner.runner)? != owner.command_hash {
            return Err(invalid("Another program replaced the recorded supervisor"));
        }
        owner.runner.signal(libc::SIGTERM)?;
        return process::wait_for_exit(&[owner.runner], STOP_TIMEOUT + STOP_TIMEOUT);
    }
    let lock = try_lock(&base)?;
    if let Some(mut current) = read_owner(&base)? {
        if current.scope != scope || current.runner.alive() {
            return Err(invalid("Supervisor ownership changed while stopping"));
        }
        remove_stale_children(&current.children)?;
        if let Some(device) = &current.device {
            device.cleanup()?;
        }
        current.children.clear();
        current.phase = Phase::Stopped;
        write_owner(&base, &current)?;
    }
    drop(lock);
    Ok(())
}

impl Manifest {
    fn read(base: &Path) -> io::Result<Self> {
        let raw = policy::read_regular(&base.join("listeners.json"), RECORD_LIMIT)?;
        let manifest: Self =
            serde_json::from_slice(&raw).map_err(|_| invalid("Invalid proxy listener manifest"))?;
        if manifest.listeners.is_empty()
            || !manifest
                .adapters
                .keys()
                .eq(manifest.adapter_programs.keys())
            || !manifest
                .listeners
                .keys()
                .chain(manifest.adapters.keys())
                .all(|id| valid_id(id))
        {
            return Err(invalid("Inconsistent proxy listener manifest"));
        }
        let ports = manifest
            .listeners
            .values()
            .chain(manifest.adapters.values());
        let mut seen = BTreeSet::new();
        for &port in ports {
            if port == 0 || !seen.insert(port) {
                return Err(invalid("Conflicting private proxy listener"));
            }
        }
        Ok(manifest)
    }

    fn launches(&self, base: &Path, xray: &Path, compatibility: &Path) -> io::Result<Vec<Launch>> {
        let mut launches = Vec::new();
        let executable = std::env::current_exe()?;
        let config = base.join("xray.json");
        upstream::check_config(xray, &config)?;
        for (id, port) in &self.adapters {
            let config = base.join(format!("compat-{id}.json"));
            policy::read_regular(&config, RECORD_LIMIT)?;
            let config = config.into_os_string();
            let (program, args) = match self.adapter_programs[id].as_str() {
                "compat" => {
                    let directory = base.join(format!("state-{id}"));
                    create_private_directory(&directory)?;
                    (
                        compatibility.to_owned(),
                        vec![
                            "--directory".into(),
                            directory.into_os_string(),
                            "--config".into(),
                            config,
                        ],
                    )
                }
                "shadow3" => (
                    compatibility.to_owned(),
                    vec!["--kedrtm-shadow3".into(), "--config".into(), config],
                ),
                "ss192" => (executable.clone(), vec!["run-ss192".into(), config]),
                "carrier" => (executable.clone(), vec!["run-carrier".into(), config]),
                _ => return Err(invalid("Unknown compatibility runner")),
            };
            launches.push(Launch {
                id: id.to_owned(),
                program,
                args,
                ports: vec![*port],
                queue: None,
                tun: None,
            });
        }
        launches.push(Launch {
            id: "xray-rust".to_owned(),
            program: xray.to_owned(),
            args: vec!["run".into(), "-config".into(), config.into_os_string()],
            ports: self.listeners.values().copied().collect(),
            queue: None,
            tun: None,
        });
        Ok(launches)
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn create_private_directory(path: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(error)
            if error.kind() == io::ErrorKind::AlreadyExists
                && path.symlink_metadata()?.is_dir() =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

impl Supervisor {
    fn claim(base: PathBuf, device: Option<links::Device>) -> io::Result<Self> {
        let lock = try_lock(&base)?;
        let scope = Scope::current()?;
        if let Some(previous) = read_owner(&base)?
            && previous.scope.boot_id == scope.boot_id
        {
            if previous.scope != scope || previous.runner.alive() {
                return Err(invalid("Supervisor ownership is still active"));
            }
            remove_stale_children(&previous.children)?;
            if let Some(previous_device) = previous.device {
                if device.as_ref().is_none_or(|device| {
                    device.name != previous_device.name
                        || device.alias != previous_device.alias
                        || device.kind != previous_device.kind
                        || device.group != previous_device.group
                }) {
                    return Err(invalid("Recorded device belongs to another supervisor"));
                }
                previous_device.cleanup()?;
            }
        }
        if let Some(device) = &device
            && device.already_present()?
        {
            return Err(invalid(
                "Network device already exists without a matching owner",
            ));
        }
        let runner = ProcessId::current()?;
        let owner = Owner {
            version: 1,
            scope,
            runner,
            command_hash: command_hash(runner)?,
            phase: Phase::Starting,
            children: Vec::new(),
            device,
        };
        write_owner(&base, &owner)?;
        Ok(Self {
            base,
            owner,
            _lock: lock,
            children: Vec::new(),
        })
    }

    fn run(&mut self, launches: &[Launch]) -> io::Result<()> {
        for launch in launches {
            if process::stopping() {
                return Ok(());
            }
            self.start(launch)?;
        }
        self.monitor()
    }

    fn monitor(&mut self) -> io::Result<()> {
        self.owner.phase = Phase::Ready;
        write_owner(&self.base, &self.owner)?;
        while !process::stopping() {
            for (child, entry) in self.children.iter_mut().zip(&self.owner.children) {
                // A child without an owned listener or queue is monitored by
                // waitpid. Its proc identity can disappear before it is waitable.
                if child.try_wait()?.is_some()
                    || (entry.queue.is_some() || !entry.ports.is_empty()) && !entry.ready()?
                {
                    return Err(io::Error::other(format!(
                        "Managed process {} lost its resource",
                        entry.id
                    )));
                }
            }
            if let Some(device) = &self.owner.device
                && !device.ready()?
            {
                return Err(io::Error::other("Managed network device disappeared"));
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        Ok(())
    }

    fn spawn(&mut self, launch: &Launch) -> io::Result<Child> {
        let mut child = if launch.id == "telegram_ws" {
            process::spawn_telegram(&launch.program, &launch.args)?
        } else if let Some(tun) = &launch.tun {
            let fd = tun.as_raw_fd();
            process::spawn_guard_with(&launch.program, &launch.args, |command| {
                // Only the admitted WARP child inherits the open queue.
                unsafe {
                    command.pre_exec(move || {
                        if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            })?
        } else {
            process::spawn_guard(&launch.program, &launch.args)?
        };
        let result = (|| {
            let identity = ProcessId::read(child.id())?;
            self.owner.children.push(ManagedChild {
                id: launch.id.clone(),
                identity,
                ports: launch.ports.clone(),
                queue: launch.queue,
            });
            write_owner(&self.base, &self.owner)?;
            if launch.queue.is_some() {
                let pid = child.id();
                // The guarded child is waiting for admission. Schedule the queue
                // consumer ahead of ordinary workers while packets wait on it.
                // SAFETY: The child PID remains reserved until this parent reaps it.
                unsafe {
                    if libc::getpriority(libc::PRIO_PROCESS, pid) > NFQUEUE_NICE
                        && libc::setpriority(libc::PRIO_PROCESS, pid, NFQUEUE_NICE) != 0
                    {
                        eprintln!(
                            "Could not raise NFQUEUE worker priority: {}",
                            io::Error::last_os_error()
                        );
                    }
                }
            }
            process::admit(&mut child)
        })();
        if let Err(error) = result {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok(child)
    }

    fn start(&mut self, launch: &Launch) -> io::Result<()> {
        let mut child = self.spawn(launch)?;
        let setup = (|| {
            let entry = self.owner.children.last().unwrap();
            let timeout = if launch.id == "telegram_ws" {
                TELEGRAM_START_TIMEOUT
            } else {
                START_TIMEOUT
            };
            let deadline = Instant::now() + timeout;
            while !process::stopping() && Instant::now() < deadline {
                if child.try_wait()?.is_some() {
                    break;
                }
                if entry.ready()? {
                    return Ok(());
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            if process::stopping() {
                return Ok(());
            }
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("Managed process {} did not acquire its listener", launch.id),
            ))
        })();
        if setup.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        } else {
            self.children.push(child);
        }
        setup
    }

    fn retire(&mut self, failed: bool) -> io::Result<()> {
        self.owner.phase = Phase::Stopping;
        let transition = write_owner(&self.base, &self.owner);
        let mut cleaned = Ok(());
        let ids = self
            .owner
            .children
            .iter()
            .map(|child| child.identity)
            .collect::<Vec<_>>();
        for &id in ids.iter().rev() {
            cleaned = cleaned.and(id.signal(libc::SIGTERM));
        }
        if process::wait_for_exit(&ids, STOP_TIMEOUT).is_err() {
            cleaned = cleaned.and(remove_stale_children(&self.owner.children));
        }
        for child in &mut self.children {
            let _ = child.try_wait();
        }
        if let Some(device) = &self.owner.device {
            cleaned = cleaned.and(device.cleanup());
        }
        self.owner.phase = if failed || cleaned.is_err() {
            Phase::Error
        } else {
            Phase::Stopped
        };
        if cleaned.is_ok() {
            self.owner.children.clear();
        }
        let finished = write_owner(&self.base, &self.owner);
        transition.and(cleaned).and(finished)
    }
}

impl ManagedChild {
    fn ready(&self) -> io::Result<bool> {
        if !self.identity.alive() {
            return Ok(false);
        }
        if let Some(queue) = self.queue {
            return owns_queue(self.identity, queue);
        }
        if self.ports.is_empty() {
            return Ok(true);
        }
        owns_ports(self.identity, &self.ports)
    }
}

fn command_hash(id: ProcessId) -> io::Result<String> {
    let bytes = fs::read(id.file("cmdline"))?;
    if bytes.is_empty() {
        return Err(invalid("Missing managed process command"));
    }
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn try_lock(base: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .mode(0o600)
        .read(true)
        .write(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(base.join("supervisor.lock"))?;
    if !file.metadata()?.is_file() {
        return Err(invalid("Invalid supervisor lock file"));
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

fn read_owner(base: &Path) -> io::Result<Option<Owner>> {
    let raw = match policy::read_regular(&base.join("supervisor.json"), RECORD_LIMIT) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let state: Owner =
        serde_json::from_slice(&raw).map_err(|_| invalid("Invalid supervisor owner record"))?;
    if state.version != 1 || state.runner.pid <= 1 || state.runner.start_ticks == 0 {
        return Err(invalid("Invalid managed process scope"));
    }
    Ok(Some(state))
}

fn write_owner(base: &Path, owner: &Owner) -> io::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(base)?;
    serde_json::to_writer(file.as_file_mut(), owner)?;
    file.as_file_mut().write_all(b"\n")?;
    file.as_file().sync_all()?;
    file.persist(base.join("supervisor.json"))?;
    File::open(base)?.sync_all()
}

fn remove_stale_children(children: &[ManagedChild]) -> io::Result<()> {
    let mut status = Ok(());
    for child in children.iter().rev() {
        status = status.and(child.identity.signal(libc::SIGKILL));
    }
    let ids = children
        .iter()
        .map(|child| child.identity)
        .collect::<Vec<_>>();
    status.and(process::wait_for_exit(&ids, STOP_TIMEOUT))
}

pub(crate) fn owns_ports(id: ProcessId, ports: &[u16]) -> io::Result<bool> {
    let read = || -> io::Result<bool> {
        let table = fs::read_to_string(id.file("net/tcp"))?;
        let owned_inodes = socket_inodes(id)?;
        let owned_ports = table
            .lines()
            .skip(1)
            .filter_map(|line| {
                let fields = line.split_whitespace().take(10).collect::<Vec<_>>();
                if fields.len() < 10 || fields[3] != "0A" {
                    return None;
                }
                let port = fields[1].strip_prefix("0100007F:")?;
                let inode = fields[9].parse::<u64>().ok()?;
                owned_inodes
                    .contains(&inode)
                    .then(|| u16::from_str_radix(port, 16).ok())
                    .flatten()
            })
            .collect::<HashSet<_>>();
        Ok(ports.iter().all(|port| owned_ports.contains(port)))
    };
    match read() {
        Ok(result) => Ok(result && id.alive()),
        Err(error) if error.kind() == io::ErrorKind::NotFound && !id.alive() => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn owns_tcp_listeners(id: ProcessId, ports: &[u16]) -> io::Result<bool> {
    let read = || -> io::Result<bool> {
        let sockets = socket_inodes(id)?;
        let mut listening = HashSet::new();
        for name in ["net/tcp", "net/tcp6"] {
            let data = match fs::read_to_string(id.file(name)) {
                Ok(data) => data,
                Err(error) if error.kind() == io::ErrorKind::NotFound && name == "net/tcp6" => {
                    continue;
                }
                Err(error) => return Err(error),
            };
            for line in data.lines().skip(1) {
                let fields: Vec<_> = line.split_whitespace().take(10).collect();
                if fields.len() == 10
                    && fields[3] == "0A"
                    && fields[9]
                        .parse::<u64>()
                        .is_ok_and(|inode| sockets.contains(&inode))
                    && let Some((_, port)) = fields[1].rsplit_once(':')
                    && let Ok(port) = u16::from_str_radix(port, 16)
                {
                    listening.insert(port);
                }
            }
        }
        Ok(id.alive() && ports.iter().all(|port| listening.contains(port)))
    };
    match read() {
        Err(error) if error.kind() == io::ErrorKind::NotFound && !id.alive() => Ok(false),
        result => result,
    }
}

fn socket_inodes(id: ProcessId) -> io::Result<HashSet<u64>> {
    let mut inodes = HashSet::new();
    for entry in fs::read_dir(id.file("fd"))? {
        if let Ok(target) = fs::read_link(entry?.path())
            && let Some(inode) = target
                .to_str()
                .and_then(|target| target.strip_prefix("socket:["))
                .and_then(|target| target.strip_suffix(']'))
                .and_then(|inode| inode.parse().ok())
        {
            inodes.insert(inode);
        }
    }
    Ok(inodes)
}

fn owns_queue(id: ProcessId, queue: u16) -> io::Result<bool> {
    let queues = match fs::read_to_string(id.file("net/netfilter/nfnetlink_queue")) {
        Ok(table) => table,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let Some(owner) = queues.lines().find_map(|row| {
        let mut fields = row.split_whitespace();
        (fields.next()?.parse::<u16>().ok()? == queue)
            .then(|| fields.next())
            .flatten()
    }) else {
        return Ok(false);
    };
    let table = fs::read_to_string(id.file("net/netlink"))?;
    let inodes = socket_inodes(id)?;
    Ok(table.lines().skip(1).any(|line| {
        let fields = line.split_whitespace().take(10).collect::<Vec<_>>();
        fields.len() == 10
            && fields[1] == "12"
            && fields[2] == owner
            && fields[9].parse().is_ok_and(|inode| inodes.contains(&inode))
    }) && id.alive())
}
