mod bolt;
mod book;
mod clash;
mod collections;
mod delta;
mod history;
mod input;
mod model;
mod query;
mod standalone;

use crate::{policy, process, transport::profiles::invalid};
pub(crate) use book::{Recorded, Recorder, TcpCounter};
use delta::NativeJournal;
pub(crate) use delta::{
    Batch as NativeBatch, Cursor as JournalCursor, ENDPOINT as JOURNAL_ENDPOINT,
};
use history::{History, Telemetry};
use model::now;
pub(crate) use query::Inventory;
use query::Options;
use serde::Deserialize;
use serde_json::{Value, json};
pub(crate) use standalone::run as standalone;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown};
use std::os::unix::{
    fs::{FileTypeExt, MetadataExt, PermissionsExt},
    net::{UnixListener, UnixStream},
};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc::{self, SyncSender};
use std::time::{Duration, Instant};

const SAMPLE: Duration = Duration::from_secs(2);
const SAVE: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(4);
const REQUEST_BOUND: u64 = 128 << 10;
const RESPONSE_BOUND: u64 = 32 << 20;
const FILTER: &str = "udp port 53 or tcp port 53 or (tcp and (tcp[13]&7!=0)) or (tcp dst port 443 and tcp[((tcp[12]&0xf0)>>2)]=22 and tcp[((tcp[12]&0xf0)>>2)+5]=1)";

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Config {
    socket: PathBuf,
    history: PathBuf,
    conntrack: PathBuf,
    labels: PathBuf,
    legacy_restore: PathBuf,
    clash_root: Option<PathBuf>,
    capture_device: Option<String>,
    capture: bool,
    device_hints: bool,
    #[serde(skip)]
    standalone: Option<standalone::Endpoint>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            socket: "/var/run/kedrtm-journal.sock".into(),
            history: "/var/run/kedrtm-journal.json".into(),
            conntrack: "/proc/net/nf_conntrack".into(),
            labels: "/opt/router-panel/devices.json".into(),
            legacy_restore: "/var/run/router-panel-restore.json".into(),
            clash_root: None,
            capture_device: None,
            capture: true,
            device_hints: true,
            standalone: None,
        }
    }
}

impl Config {
    pub fn validate(&self) -> io::Result<()> {
        if [
            &self.socket,
            &self.history,
            &self.conntrack,
            &self.labels,
            &self.legacy_restore,
        ]
        .iter()
        .any(|path| !path.is_absolute())
            || self.socket == self.history
            || self
                .clash_root
                .as_ref()
                .is_some_and(|root| !root.is_absolute())
            || self
                .capture_device
                .as_ref()
                .is_some_and(|name| policy::network::check_interface(name).is_err())
        {
            return Err(invalid("Invalid journal source settings"));
        }
        Ok(())
    }
}

enum Capture {
    Ready(bool),
    Packet(f64, Box<input::Packet>),
}

struct OwnedSocket {
    listener: UnixListener,
    path: PathBuf,
    inode: u64,
}

impl OwnedSocket {
    fn bind(path: &Path) -> io::Result<Self> {
        match fs::symlink_metadata(path) {
            Ok(item)
                if item.file_type().is_socket() && item.uid() == unsafe { libc::geteuid() } =>
            {
                fs::remove_file(path)?;
            }
            Ok(_) => return Err(invalid("Journal socket belongs to another owner")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            inode: fs::symlink_metadata(path)?.ino(),
        })
    }
}

impl Drop for OwnedSocket {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|item| item.ino() == self.inode && item.file_type().is_socket())
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) fn run(
    config: &Config,
    document_path: &Path,
    mut core: impl FnMut(Option<&JournalCursor>) -> io::Result<Option<NativeBatch>>,
    mut device_hints: impl FnMut() -> io::Result<Value>,
    mut inventory: impl FnMut(&Value) -> Inventory,
) -> io::Result<()> {
    process::install_stop_handlers()?;
    let _lock = policy::acquire_lock(&config.socket.with_extension("lock"), None)?;
    let socket = OwnedSocket::bind(&config.socket)?;
    let mut http_listener = config
        .standalone
        .map(|endpoint| standalone::Server::bind(endpoint).map(|listener| (listener, endpoint)))
        .transpose()?;
    let mut _http = None;
    let mut history = History::restore(&config.history, false).unwrap_or_else(|error| {
        eprintln!("KedrTM journal history: {error}");
        History::default()
    });
    if config.standalone.is_some() {
        match fs::symlink_metadata(&config.legacy_restore) {
            Ok(_) => {
                let mut previous = History::restore(&config.legacy_restore, true)?;
                if previous.nonempty() {
                    previous.merge_previous(history);
                    history = previous;
                }
                history.persist(&config.history)?;
                fs::remove_file(&config.legacy_restore)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    } else if !history.nonempty() {
        history = History::restore(&config.legacy_restore, true).unwrap_or_default();
    }
    if config.standalone.is_none() {
        let package_history = document_path.with_file_name(".rust-journal-upgrade.json");
        match fs::symlink_metadata(&package_history) {
            Ok(_) => {
                let previous = History::restore(&package_history, false)?;
                history.merge_previous(previous);
                history.persist(&config.history)?;
                fs::remove_file(package_history)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    }
    history.health.started = now();
    let (send, receive) = mpsc::sync_channel(512);
    if config.capture {
        let device = config.capture_device.clone().unwrap_or_else(|| {
            policy::load_file(document_path)
                .ok()
                .and_then(|(_, document)| {
                    document["network"]["lan_devices"][0]
                        .as_str()
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "br-lan".to_owned())
        });
        std::thread::Builder::new()
            .name("kedrtm-journal-capture".to_owned())
            .spawn(move || {
                while !process::stopping() {
                    let _ = capture(&device, &send);
                    let _ = send.try_send(Capture::Ready(false));
                    for _ in 0..20 {
                        if process::stopping() {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(250));
                    }
                }
            })?;
    }
    let mut clash = config.clash_root.clone().map(clash::Backend::new);
    let mut native = NativeJournal::default();
    let mut route = Lan::read(
        document_path,
        clash.is_some(),
        config.standalone,
        &mut inventory,
    );
    let mut sample = Instant::now();
    let mut save = sample + SAVE;
    let mut names = sample;
    while !process::stopping() {
        if Instant::now() >= sample {
            route = Lan::read(
                document_path,
                clash.is_some(),
                config.standalone,
                &mut inventory,
            );
            if Instant::now() >= names {
                let labels = crate::catalog::storage::read(&config.labels).unwrap_or(Value::Null);
                let hints = if config.device_hints {
                    device_hints().ok()
                } else {
                    Some(Value::Null)
                };
                let checked = input::labels(&labels, hints.as_ref().unwrap_or(&Value::Null));
                if hints.is_some() {
                    history.names = checked;
                } else {
                    history.names.extend(checked);
                }
                names = Instant::now() + Duration::from_secs(15);
            }
            let mut kernel = input::conntrack(&config.conntrack, |address| {
                route.eligible(address, &history)
            });
            if let (Some(endpoint), Ok(rows)) = (config.standalone, &mut kernel) {
                rows.retain(|row| !endpoint.is_collector(&row.tuple));
            }
            let source = if let Some(backend) = &mut clash {
                let rows = backend.sample(|address| route.eligible(address, &history));
                Telemetry::Clash(&backend.routing, rows)
            } else {
                Telemetry::Native(core(native.cursor()).and_then(|batch| {
                    native.sample(batch, &mut kernel, |source| {
                        source.parse().is_ok_and(|ip| route.eligible(ip, &history))
                    })
                }))
            };
            drain(&receive, &mut history, &route);
            history.merge(now(), kernel, source);
            sample = Instant::now()
                + if clash.is_some() {
                    Duration::from_secs(5)
                } else {
                    SAMPLE
                };
        }
        drain(&receive, &mut history, &route);
        if Instant::now() >= save {
            if let Err(error) = history.persist(&config.history) {
                eprintln!("KedrTM journal snapshot: {error}");
            }
            save = Instant::now() + SAVE;
        }
        // The panel may serve requests as soon as the port starts listening.
        // Wait until history restoration and the first collection are done.
        if let Some((listener, endpoint)) = http_listener.take() {
            _http = Some(standalone::Server::start(
                listener,
                endpoint,
                config.socket.clone(),
            )?);
        }
        match socket.listener.accept() {
            Ok((mut stream, _)) => {
                if let Err(error) = serve(&mut stream, &history, route.inventory.as_ref()) {
                    eprintln!("KedrTM journal query: {error}");
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(error) => return Err(error),
        }
    }
    history.persist(&config.history)
}

struct Lan {
    inventory: Option<Inventory>,
    subnets: Vec<policy::network::Subnet>,
    legacy: bool,
    standalone: Option<ipnet::IpNet>,
}

impl Lan {
    fn read(
        path: &Path,
        legacy: bool,
        standalone: Option<standalone::Endpoint>,
        inventory: &mut impl FnMut(&Value) -> Inventory,
    ) -> Self {
        let loaded = policy::load_file(path).ok();
        let current = (!legacy).then(|| {
            loaded
                .as_ref()
                .map(|(_, document)| inventory(document))
                .unwrap_or_default()
        });
        let result = loaded.and_then(|(_, document)| {
            policy::network::validate(document["network"].as_object()?).ok()
        });
        Self {
            inventory: current,
            subnets: result.map_or_else(Vec::new, |(_, subnets)| subnets),
            legacy,
            standalone: standalone.map(|endpoint| endpoint.lan),
        }
    }

    fn eligible(&self, ip: IpAddr, history: &History) -> bool {
        let ip = ip.to_canonical();
        if let Some(lan) = self.standalone {
            return ip != clash::GATEWAY
                && (lan.contains(&ip) || history.names.contains_key(&ip.to_string()));
        }
        match ip {
            IpAddr::V4(ip) => {
                if self.legacy && ip == clash::GATEWAY {
                    return false;
                }
                self.subnets.iter().any(|network| network.contains(ip))
                    || (self.legacy && self.subnets.is_empty() && ip.octets()[..3] == [192, 168, 1])
                    || history.names.contains_key(&ip.to_string())
            }
            IpAddr::V6(ip) => history.names.contains_key(&ip.to_string()),
        }
    }
}

fn drain(events: &mpsc::Receiver<Capture>, history: &mut History, route: &Lan) {
    for event in events.try_iter().take(512) {
        match event {
            Capture::Ready(ready) => history.health.capture = ready,
            Capture::Packet(time, packet) => {
                let first = packet
                    .connection
                    .source_ip
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| route.eligible(ip, history));
                let second = packet
                    .connection
                    .destination_ip
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| route.eligible(ip, history));
                let source = packet.connection.source_ip.clone();
                let target = packet.connection.destination_ip.clone();
                history.packet(time, *packet, |ip| {
                    first && ip == source || second && ip == target
                });
            }
        }
    }
}

fn capture(device: &str, sender: &SyncSender<Capture>) -> io::Result<()> {
    let mut child = process::spawn_guard_with(
        Path::new("tcpdump"),
        &["-i", device, "-n", "-U", "-s", "4096", "-w", "-", FILTER],
        |command| {
            command.stdout(Stdio::piped()).stderr(Stdio::null());
        },
    )?;
    let result = (|| {
        let input = child
            .stdout
            .take()
            .ok_or_else(|| invalid("Missing capture pipe"))?;
        process::admit(&mut child)?;
        input::pcap(
            input,
            || {
                let _ = sender.try_send(Capture::Ready(true));
            },
            |time, packet| {
                let _ = sender.try_send(Capture::Packet(time, Box::new(packet)));
            },
        )
    })();
    let _ = child.kill();
    child.wait()?;
    result
}

fn timeouts(stream: &UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))
}

fn serve(
    stream: &mut UnixStream,
    state: &History,
    inventory: Option<&Inventory>,
) -> io::Result<()> {
    timeouts(stream)?;
    let reply = Options::read(&mut *stream)
        .map(|options| state.query(&options, inventory))
        .unwrap_or_else(|_| json!({"error":"Invalid journal query"}));
    let body = serde_json::to_vec(&reply)?;
    if body.len() as u64 > RESPONSE_BOUND {
        return Err(invalid("Journal query is too large"));
    }
    stream.write_all(&body)
}

pub(crate) fn rpc(
    config: &Config,
    arguments: &[&str],
    input: impl Read,
    mut output: impl Write,
) -> io::Result<()> {
    let reply = match arguments {
        ["list"] => json!({"query":{"tab":"String","params":"String"}}),
        ["call", "query"] => query(&config.socket, input).unwrap_or_else(
            |error| json!({"error":format!("Monitoring data unavailable: {error}")}),
        ),
        _ => json!({"error":"Unknown method"}),
    };
    serde_json::to_writer(&mut output, &reply)?;
    writeln!(output)
}

fn query(socket: &Path, input: impl Read) -> io::Result<Value> {
    let request = policy::read_bounded(input, REQUEST_BOUND)?;
    Options::read(request.as_slice())?;
    let mut stream = UnixStream::connect(socket)?;
    timeouts(&stream)?;
    stream.write_all(&request)?;
    stream.shutdown(Shutdown::Write)?;
    let mut raw = Vec::new();
    stream.take(RESPONSE_BOUND + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > RESPONSE_BOUND {
        return Err(invalid("Collector returned too much data"));
    }
    serde_json::from_slice(&raw).map_err(Into::into)
}
