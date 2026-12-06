use super::{
    Launch, POLL_INTERVAL, Phase, RECORD_LIMIT, START_TIMEOUT, Supervisor,
    create_private_directory, links::Device, stop, try_lock, write_owner,
};
use crate::policy;
use crate::process;
use crate::transport::profiles::invalid;
use crate::transport::upstream;
use serde::Deserialize;
use serde_json::{Value, json};
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const WARP_TX_QUEUE_LENGTH: u32 = 2048;
const WARP_RESTART_INTERVAL: Duration = Duration::from_secs(1);
const WARP_TUN_ARGUMENT: &str = "--kedrtm-tun-fd";

#[derive(Deserialize)]
struct MethodPlan {
    id: String,
    generation: String,
    kind: String,
    method: Value,
    runtime: PathBuf,
    directory: PathBuf,
    #[serde(default)]
    command: Vec<String>,
    #[serde(default)]
    addresses: Vec<String>,
    mtu: Option<u32>,
    egress: Option<telegram::Egress>,
}

pub fn run_method(id: &OsStr, generation: &OsStr, run_root: &Path) -> io::Result<()> {
    let (id, generation) = tokens(id, generation)?;
    let dir = run_root.canonicalize()?.join(id);
    let plan = MethodPlan::read(&dir, id, generation)?;
    let _instance_lock = try_lock(&dir)?;
    let base = dir.join(format!("rust-{generation}"));
    create_private_directory(&base)?;
    let mut runner = Supervisor::claim(base, plan.device()?)?;
    process::install_stop_handlers()?;
    let performed = match plan.kind.as_str() {
        "amnezia" => run_awg(&mut runner, &plan),
        "warp" => run_warp(&mut runner, &plan),
        "zapret" => run_zapret(&mut runner, &plan),
        "vless" => run_vless(&mut runner, &plan),
        "telegram_ws" => telegram::run(&mut runner, &plan),
        _ => Err(invalid("Unsupported managed method")),
    };
    let cleaned = runner.retire(performed.is_err());
    performed.and(cleaned)
}

pub fn status_method(id: &OsStr, generation: &OsStr, run_root: &Path) -> io::Result<()> {
    println!("{}", method_state(id, generation, run_root)?);
    Ok(())
}

pub fn method_state(id: &OsStr, generation: &OsStr, run_root: &Path) -> io::Result<Value> {
    let (id, generation) = tokens(id, generation)?;
    let path = run_root.join(id).join(format!("rust-{generation}"));
    match path.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Ok(json!({"running": false, "phase": "stopped", "processes": []}))
        }
        Err(error) => Err(error),
        Ok(metadata) if metadata.is_dir() => super::status_value(&path),
        Ok(_) => Err(invalid("Invalid method owner directory")),
    }
}

pub fn stop_method(id: &OsStr, generation: &OsStr, run_root: &Path) -> io::Result<()> {
    let (id, generation) = tokens(id, generation)?;
    let path = run_root.join(id).join(format!("rust-{generation}"));
    match path.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(metadata) if metadata.is_dir() => stop(&path),
        Ok(_) => Err(invalid("Invalid method owner directory")),
    }
}

fn tokens<'a>(id: &'a OsStr, generation: &'a OsStr) -> io::Result<(&'a str, &'a str)> {
    let id = id.to_str().ok_or_else(|| invalid("Invalid method ID"))?;
    let generation = generation
        .to_str()
        .ok_or_else(|| invalid("Invalid method generation"))?;
    if !id
        .strip_prefix("m_")
        .is_some_and(|value| lowercase_hex(value, 12))
        || !lowercase_hex(generation, 32)
    {
        return Err(invalid("Invalid method identity or generation"));
    }
    Ok((id, generation))
}

fn lowercase_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

impl MethodPlan {
    fn read(dir: &Path, id: &str, generation: &str) -> io::Result<Self> {
        require_private(dir, true)?;
        let path = dir.join(format!("plan-{generation}.json"));
        require_private(&path, false)?;
        let data = policy::read_regular(&path, RECORD_LIMIT)?;
        let plan: Self =
            serde_json::from_slice(&data).map_err(|_| invalid("Invalid method plan"))?;
        if plan.id != id
            || plan.generation != generation
            || plan.runtime != dir
            || plan.method["id"] != id
            || plan.method["kind"] != plan.kind
            || plan.method["managed"] != true
            || !matches!(
                plan.kind.as_str(),
                "amnezia" | "warp" | "zapret" | "vless" | "telegram_ws"
            )
        {
            return Err(invalid("Method plan identity mismatch"));
        }
        Ok(plan)
    }

    fn device(&self) -> io::Result<Option<Device>> {
        let kind = match self.kind.as_str() {
            "amnezia" => "amneziawg",
            "warp" => "tun",
            _ => return Ok(None),
        };
        let name = self.method["interface"]
            .as_str()
            .ok_or_else(|| invalid("Missing method interface"))?;
        Device::new(&self.id, &self.generation, kind, name).map(Some)
    }

    fn launch(&self, queue: Option<u16>) -> io::Result<Launch> {
        let (command, args) = self
            .command
            .split_first()
            .ok_or_else(|| invalid("Missing method program"))?;
        let program = PathBuf::from(command);
        if !program.is_absolute() {
            return Err(invalid("Method program path must be absolute"));
        }
        Ok(Launch {
            id: self.kind.clone(),
            program,
            args: args.iter().map(OsString::from).collect(),
            ports: Vec::new(),
            queue,
            tun: None,
        })
    }
}

fn require_private(path: &Path, directory: bool) -> io::Result<()> {
    let info = path.symlink_metadata()?;
    let matches_type = if directory {
        info.is_dir()
    } else {
        info.is_file()
    };
    let owner = unsafe { libc::geteuid() };
    if !matches_type || info.mode() & 0o077 != 0 || info.uid() != owner {
        return Err(invalid(
            "Method runtime must be private and owned by KedrTM",
        ));
    }
    Ok(())
}

fn run_awg(runner: &mut Supervisor, plan: &MethodPlan) -> io::Result<()> {
    let addresses = plan
        .addresses
        .iter()
        .map(|text| address(text))
        .collect::<io::Result<Vec<_>>>()?;
    let config = plan.runtime.join(format!("awg-{}.conf", plan.generation));
    require_private(&config, false)?;
    policy::read_regular(&config, RECORD_LIMIT)?;
    let device = runner
        .owner
        .device
        .as_mut()
        .ok_or_else(|| invalid("Missing AWG ownership"))?;
    device.create_awg()?;
    let name = device.name.clone();
    write_owner(&runner.base, &runner.owner)?;
    disable_ipv6(&name)?;
    run_native(
        runner,
        "/usr/bin/awg",
        &[
            "setconf".into(),
            name.clone().into(),
            config.into_os_string(),
        ],
    )?;
    configure_link(runner, &name, plan.mtu, None, &addresses)?;
    runner.monitor()
}

fn run_warp(runner: &mut Supervisor, plan: &MethodPlan) -> io::Result<()> {
    let path = plan.directory.join("warp.json");
    let address = warp_address(&path)?;
    let mtu = plan.method["mtu"]
        .as_u64()
        .unwrap_or(1280)
        .try_into()
        .map_err(|_| invalid("Invalid WARP interface MTU"))?;
    let mut launch = plan.launch(None)?;
    let keep_queue = supports_inherited_tun(&launch.program)?;
    let device = runner
        .owner
        .device
        .as_mut()
        .ok_or_else(|| invalid("Missing WARP ownership"))?;
    let queue = device.create_tun()?;
    if keep_queue {
        launch.args.extend([
            WARP_TUN_ARGUMENT.into(),
            queue.as_raw_fd().to_string().into(),
        ]);
        launch.tun = Some(queue);
    } else {
        drop(queue);
        launch.args.push("--persist".into());
    }
    let name = device.name.clone();
    write_owner(&runner.base, &runner.owner)?;
    disable_ipv6(&name)?;
    configure_link(
        runner,
        &name,
        Some(mtu),
        Some(WARP_TX_QUEUE_LENGTH),
        &[format!("{address}/32")],
    )?;

    while !process::stopping() {
        runner.start(&launch)?;
        wait_for_warp_client(runner, &launch)?;
        if process::stopping() {
            break;
        }

        let started = Instant::now();
        let Err(error) = runner.monitor() else {
            break;
        };
        if runner.children.last_mut().unwrap().try_wait()?.is_none()
            || !runner.owner.device.as_ref().unwrap().ready()?
        {
            return Err(error);
        }

        // Keep the ifindex and the sockets bound to it while usque restarts.
        eprintln!("Restarting the WARP client after it exited");
        runner.owner.phase = Phase::Starting;
        runner.owner.children.clear();
        runner.children.clear();
        write_owner(&runner.base, &runner.owner)?;
        std::thread::sleep(WARP_RESTART_INTERVAL.saturating_sub(started.elapsed()));
        if !process::stopping() && warp_address(&path)? != address {
            return Err(invalid("WARP interface address changed during recovery"));
        }
    }
    Ok(())
}

fn supports_inherited_tun(program: &Path) -> io::Result<bool> {
    let output = Command::new(program)
        .args(["nativetun", "--help"])
        .stdin(Stdio::null())
        .output()?;
    Ok(output.status.success()
        && String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.split_whitespace().next() == Some(WARP_TUN_ARGUMENT)))
}

fn warp_address(path: &Path) -> io::Result<Ipv4Addr> {
    require_private(path, false)?;
    let bytes = policy::read_regular(path, 65_536)?;
    let provider: Value =
        serde_json::from_slice(&bytes).map_err(|_| invalid("Invalid WARP registration"))?;
    for field in ["id", "access_token", "private_key", "endpoint_pub_key"] {
        if provider[field].as_str().unwrap_or_default().is_empty() {
            return Err(invalid("Incomplete WARP registration"));
        }
    }
    provider["endpoint_v4"]
        .as_str()
        .and_then(|text| text.parse::<Ipv4Addr>().ok())
        .ok_or_else(|| invalid("Invalid WARP provider endpoint"))?;
    provider["ipv4"]
        .as_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| invalid("Invalid WARP interface address"))
}

fn wait_for_warp_client(runner: &Supervisor, launch: &Launch) -> io::Result<()> {
    let identity = runner.owner.children.last().unwrap().identity;
    let device = runner.owner.device.as_ref().unwrap();
    let inherited_executable = launch
        .tun
        .as_ref()
        .map(|_| launch.program.canonicalize())
        .transpose()?;
    let deadline = Instant::now() + START_TIMEOUT;
    while !process::stopping() && Instant::now() < deadline {
        let client_started = inherited_executable.as_ref().is_none_or(|program| {
            fs::read_link(identity.file("exe")).is_ok_and(|executable| executable == *program)
        });
        if client_started && device.tun_attached_to(identity)? {
            return Ok(());
        }
        if !identity.alive() {
            return Err(io::Error::other(
                "WARP process exited before acquiring its TUN",
            ));
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    if process::stopping() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "WARP did not acquire its TUN",
        ))
    }
}

fn run_zapret(runner: &mut Supervisor, plan: &MethodPlan) -> io::Result<()> {
    let queue = plan.method["queue_num"]
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
        .ok_or_else(|| invalid("Invalid Zapret NFQUEUE number"))?;
    runner.run(&[plan.launch(Some(queue))?])
}

fn run_vless(runner: &mut Supervisor, plan: &MethodPlan) -> io::Result<()> {
    let port = plan.method["socks_port"]
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| invalid("Invalid VLESS listener port"))?;
    let mut launch = plan.launch(None)?;
    let path = plan.runtime.join(format!("xray-{}.json", plan.generation));
    require_private(&path, false)?;
    policy::read_regular(&path, RECORD_LIMIT)?;
    let args = [
        OsString::from("run"),
        OsString::from("-config"),
        path.clone().into_os_string(),
    ];
    if launch.args != args {
        return Err(invalid(
            "VLESS runner does not reference its generation configuration",
        ));
    }
    upstream::check_config(&launch.program, &path)?;
    launch.ports.push(port);
    runner.run(&[launch])
}

fn address(value: &str) -> io::Result<String> {
    let (ip, prefix) = value
        .split_once('/')
        .ok_or_else(|| invalid("Missing AWG address prefix"))?;
    let ip: Ipv4Addr = ip
        .parse()
        .map_err(|_| invalid("Invalid AWG IPv4 address"))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| invalid("Invalid AWG address prefix"))?;
    if prefix > 32 {
        return Err(invalid("Invalid AWG address prefix"));
    }
    Ok(format!("{ip}/{prefix}"))
}

fn disable_ipv6(device: &str) -> io::Result<()> {
    let path = Path::new("/proc/sys/net/ipv6/conf")
        .join(device)
        .join("disable_ipv6");
    match OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(mut file) => file.write_all(b"1\n"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn configure_link(
    runner: &mut Supervisor,
    device: &str,
    mtu: Option<u32>,
    tx_queue_length: Option<u32>,
    addresses: &[String],
) -> io::Result<()> {
    let mut link = vec!["link".into(), "set".into(), "dev".into(), device.into()];
    if let Some(mtu) = mtu {
        if !(576..=65_535).contains(&mtu) {
            return Err(invalid("Invalid managed link MTU"));
        }
        link.extend([OsString::from("mtu"), mtu.to_string().into()]);
    }
    if let Some(queue) = tx_queue_length {
        link.extend([OsString::from("txqueuelen"), queue.to_string().into()]);
    }
    if mtu.is_some() || tx_queue_length.is_some() {
        run_native(runner, "ip", &link)?;
    }
    for address in addresses {
        run_native(
            runner,
            "ip",
            &[
                "-4".into(),
                "address".into(),
                "add".into(),
                address.into(),
                "dev".into(),
                device.into(),
                "noprefixroute".into(),
            ],
        )?;
    }
    run_native(
        runner,
        "ip",
        &[
            "link".into(),
            "set".into(),
            "dev".into(),
            device.into(),
            "up".into(),
        ],
    )
}

fn run_native(runner: &mut Supervisor, executable: &str, args: &[OsString]) -> io::Result<()> {
    let launch = Launch {
        id: executable.to_owned(),
        program: executable.into(),
        args: args.to_vec(),
        ports: Vec::new(),
        queue: None,
        tun: None,
    };
    let mut child = runner.spawn(&launch)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    while !process::stopping() && Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            runner.owner.children.pop();
            write_owner(&runner.base, &runner.owner)?;
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other(format!(
                    "{executable} could not configure an owned network device"
                )))
            };
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(io::Error::new(
        io::ErrorKind::Interrupted,
        "Managed device setup interrupted",
    ))
}
mod telegram;
