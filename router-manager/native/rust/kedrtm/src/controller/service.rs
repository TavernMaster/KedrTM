use super::{Settings, core_settings, generation::Generation};
use crate::catalog::storage;
use crate::process::{self, ProcessId};
use crate::transport::profiles::invalid;
use crate::transport::supervisor::{self, Scope};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::{Duration, Instant};

const START_WAIT: Duration = Duration::from_secs(20);
const STOP_WAIT: Duration = Duration::from_secs(16);
const POLL: Duration = Duration::from_millis(80);

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Owner {
    pub generation: String,
    pub worker: ProcessId,
    pub core: Option<ProcessId>,
    pub proxies: Option<ProcessId>,
    pub scope: Scope,
    pub phase: String,
}

impl Owner {
    pub fn ready(&self) -> bool {
        self.phase == "ready"
            && self.worker.alive()
            && self.core.is_some_and(ProcessId::alive)
            && self.proxies.is_none_or(ProcessId::alive)
    }
}

pub(super) fn working_directory(settings: &Settings, id: &str) -> io::Result<PathBuf> {
    if !storage::version(id) {
        return Err(invalid("Invalid core generation"));
    }
    Ok(settings.core_root.join("services").join(id))
}

pub(super) fn owner(settings: &Settings, id: &str) -> io::Result<Option<Owner>> {
    let path = working_directory(settings, id)?.join("owner.json");
    match storage::read::<Owner>(&path) {
        Ok(owner) if owner.generation == id && owner.scope == Scope::current()? => Ok(Some(owner)),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn run(settings: &Settings, id: &str) -> io::Result<()> {
    let generation = Generation::read(settings, id)?;
    let active = super::activation::served_generation(settings, id)?;
    let root = working_directory(settings, id)?;
    storage::mkdirs(&root)?;
    let _lock = crate::policy::acquire_lock(&root.join("serve.lock"), None)?;
    process::install_stop_handlers()?;
    let mut group = Worker {
        path: root.join("owner.json"),
        owner: Owner {
            generation: id.to_owned(),
            worker: ProcessId::current()?,
            core: None,
            proxies: None,
            scope: Scope::current()?,
            phase: "starting".to_owned(),
        },
        core: None,
        proxies: None,
    };
    group.write()?;
    let outcome = group.listen(
        settings,
        &generation,
        active.as_ref().unwrap_or(&generation),
        &root,
    );
    let cleanup = group.close(outcome.is_ok(), &generation);
    outcome.and(cleanup)
}

struct Worker {
    path: PathBuf,
    owner: Owner,
    core: Option<Child>,
    proxies: Option<Child>,
}

impl Worker {
    fn write(&self) -> io::Result<()> {
        storage::write_json(&self.path, &self.owner)
    }

    fn listen(
        &mut self,
        settings: &Settings,
        generation: &Generation,
        active: &Generation,
        root: &Path,
    ) -> io::Result<()> {
        let current = std::env::current_exe()?;
        let runtime = root.join("runtime.json");
        let mut config = active.runtime_config()?;
        if active.id != generation.id {
            config["control_admin_token"] = generation.runtime_config()?["control_token"].clone();
        }
        if let Some(parent) = settings.fakeip_cache.parent() {
            storage::mkdirs(parent)?;
        }
        storage::write_json(&runtime, &config)?;
        let bundle = generation.directory.join("proxies");
        if generation.record["proxies"] == true {
            let arguments = [
                OsString::from("supervise-proxies"),
                bundle.as_os_str().to_owned(),
                settings.xray.as_os_str().to_owned(),
                settings.compatibility.as_os_str().to_owned(),
            ];
            let mut child = process::spawn_guard(&current, &arguments)?;
            self.owner.proxies = Some(ProcessId::read(child.id())?);
            process::admit(&mut child)?;
            self.proxies = Some(child);
            self.write()?;
            wait_for(|| {
                if exited(&mut self.proxies)? {
                    return Err(invalid("Proxy supervisor failed to launch"));
                }
                Ok(supervisor::status_value(&bundle)?["running"] == true)
            })?;
        }
        {
            let _settings = core_settings::lock(settings)?;
            let nofile = core_settings::load(settings)?;
            let child = process::spawn_guard(
                &current,
                &[OsString::from("core-run"), runtime.into_os_string()],
            )?;
            let pid = child.id();
            self.core = Some(child);
            self.owner.core = Some(ProcessId::read(pid)?);
            core_settings::apply(pid, nofile)?;
            self.write()?;
            process::admit(self.core.as_mut().unwrap())?;
        }
        wait_for(|| {
            if exited(&mut self.core)? {
                return Err(invalid("KedrTM core failed to launch"));
            }
            let Ok(health) = request(&config, "/kedrtm/health", Duration::from_millis(400)) else {
                return Ok(false);
            };
            Ok(health["generation"] == active.id && health["catalogs"] == config["hashes"])
        })?;
        let installed = settings.openwrt.is_some();
        let endpoint = if installed {
            "/kedrtm/readiness/local"
        } else {
            "/kedrtm/readiness"
        };
        let result = request(&config, endpoint, Duration::from_secs(9))?;
        let wanted = if settings.lan_dns.is_some() && !installed {
            4
        } else {
            2
        };
        if result["generation"] != active.id || result["dns_checks"] != wanted {
            return Err(invalid("Core DNS readiness was not confirmed"));
        }
        self.owner.phase = "ready".to_owned();
        self.write()?;
        while !process::stopping() {
            if exited(&mut self.core)? || exited(&mut self.proxies)? {
                return Err(invalid("An owned core component stopped"));
            }
            std::thread::sleep(POLL);
        }
        Ok(())
    }

    fn close(&mut self, orderly: bool, generation: &Generation) -> io::Result<()> {
        let core = stop_child(&mut self.core, self.owner.core);
        let proxies = if self.proxies.is_some() {
            supervisor::stop(&generation.directory.join("proxies"))
                .and_then(|_| stop_child(&mut self.proxies, self.owner.proxies))
        } else {
            Ok(())
        };
        self.owner.phase = if orderly && core.is_ok() && proxies.is_ok() {
            "stopped"
        } else {
            "error"
        }
        .to_owned();
        self.write()?;
        core.and(proxies)
    }
}

fn exited(child: &mut Option<Child>) -> io::Result<bool> {
    child.as_mut().map_or(Ok(false), |child| {
        child.try_wait().map(|status| status.is_some())
    })
}

fn stop_child(child: &mut Option<Child>, identity: Option<ProcessId>) -> io::Result<()> {
    if let Some(id) = identity {
        id.signal(libc::SIGTERM)?;
        if process::wait_for_exit(&[id], STOP_WAIT).is_err() {
            id.signal(libc::SIGKILL)?;
            process::wait_for_exit(&[id], Duration::from_secs(2))?;
        }
    }
    if let Some(mut child) = child.take() {
        child.wait()?;
    }
    Ok(())
}

fn wait_for(mut status: impl FnMut() -> io::Result<bool>) -> io::Result<()> {
    let deadline = Instant::now() + START_WAIT;
    loop {
        if process::stopping() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if status()? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Core components were not ready",
            ));
        }
        std::thread::sleep(POLL);
    }
}

pub(super) fn request(config: &Value, path: &str, timeout: Duration) -> io::Result<Value> {
    request_bounded(config, path, timeout, 2 << 20)
}

pub(super) fn request_bounded<T: serde::de::DeserializeOwned>(
    config: &Value,
    path: &str,
    timeout: Duration,
    limit: u64,
) -> io::Result<T> {
    request_with_body(config, path, None, timeout, limit)
}

pub(super) fn apply_policy(config: &Value, from: &str, next: &Generation) -> io::Result<Value> {
    let body =
        serde_json::to_vec(&serde_json::json!({"from":from,"config":next.runtime_config()?}))?;
    request_with_body(
        config,
        "/kedrtm/policy/apply",
        Some(&body),
        Duration::from_secs(12),
        64 << 10,
    )
}

fn request_with_body<T: serde::de::DeserializeOwned>(
    config: &Value,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
    limit: u64,
) -> io::Result<T> {
    let api: SocketAddrV4 = serde_json::from_value(config["control"].clone())?;
    let token = config["control_token"]
        .as_str()
        .filter(|token| storage::version(token))
        .ok_or_else(|| invalid("Invalid core authorization"))?;
    if !api.ip().is_loopback() || api.port() == 0 {
        return Err(invalid("Invalid core control endpoint"));
    }
    let mut stream = TcpStream::connect_timeout(&SocketAddr::V4(api), timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    write!(
        stream,
        "{} {path} HTTP/1.1\r\nHost: {api}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        if body.is_some() { "POST" } else { "GET" },
        body.map_or(0, <[u8]>::len)
    )?;
    if let Some(body) = body {
        stream.write_all(body)?;
    }
    let mut reply = Vec::new();
    stream.take(limit + 1).read_to_end(&mut reply)?;
    if reply.len() as u64 > limit {
        return Err(invalid("KedrTM core API response is too large"));
    }
    if reply.starts_with(b"HTTP/1.1 404 ") {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Unknown core API endpoint",
        ));
    }
    let body = reply
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .filter(|_| reply.starts_with(b"HTTP/1.1 200 "))
        .ok_or_else(|| invalid("KedrTM core API rejected the request"))?;
    serde_json::from_slice(&reply[body + 4..]).map_err(Into::into)
}
