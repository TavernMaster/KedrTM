//! Validates binaries taken from a KedrTM APK inside an isolated OpenWrt guest.

mod process;

use process::run;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const ECHO_PACKET: &[u8] = b"KedrTM APK local echo";

#[derive(Deserialize)]
struct Receipt {
    components: BTreeMap<String, Component>,
}

#[derive(Deserialize)]
struct Component {
    sha256: String,
    bytes: u64,
}

fn verify_components(root: &Path, directory: &Path) -> io::Result<BTreeMap<String, String>> {
    let file = File::open(root.join("usr/share/kedrtm/sources/rust-build.json"))?;
    let receipt: Receipt = serde_json::from_reader(file)?;
    let mut components = BTreeMap::new();
    for (name, expected) in receipt.components {
        let path = directory.join(&name);
        let mut file = File::open(&path)?;
        let mut digest = Sha256::new();
        let mut size = 0;
        let mut buffer = [0; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            size += read as u64;
            digest.update(&buffer[..read]);
        }
        let hash = hex::encode(digest.finalize());
        if size != expected.bytes || hash != expected.sha256 {
            return Err(io::Error::other(format!("APK receipt mismatch for {name}")));
        }
        components.insert(name, hash);
    }
    Ok(components)
}

struct Compat(Child);

impl Compat {
    fn connect(&mut self, address: SocketAddr) -> io::Result<TcpStream> {
        let deadline = Instant::now() + Duration::from_secs(16);
        loop {
            if self.0.try_wait()?.is_some() {
                return Err(io::Error::other(
                    "Compatibility process exited before listening",
                ));
            }
            match TcpStream::connect_timeout(&address, Duration::from_secs(1)) {
                Ok(stream) => return Ok(stream),
                Err(error) if Instant::now() >= deadline => return Err(error),
                Err(_) => thread::sleep(Duration::from_millis(150)),
            }
        }
    }

    fn terminate(&mut self) -> io::Result<()> {
        if self.0.try_wait()?.is_some() {
            return Ok(());
        }
        if unsafe { libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(12);
        while self.0.try_wait()?.is_none() {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Compatibility process ignored SIGTERM",
                ));
            }
            thread::sleep(Duration::from_millis(30));
        }
        Ok(())
    }
}

impl Drop for Compat {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn check_socks(mut client: TcpStream) -> io::Result<()> {
    client.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    client.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    client.write_all(&[5, 1, 0])?;
    let mut selected = [0; 2];
    client.read_exact(&mut selected)?;
    if selected != [5, 0] {
        return Err(io::Error::other(
            "Compatibility proxy rejected SOCKS5 negotiation",
        ));
    }

    let echo = TcpListener::bind((HOST, 0))?;
    echo.set_nonblocking(true)?;
    let port = echo.local_addr()?.port().to_be_bytes();
    client.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port[0], port[1]])?;
    let mut header = [0; 4];
    client.read_exact(&mut header)?;
    let address_length = match header {
        [5, 0, 0, 1] => 6,
        [5, 0, 0, 4] => 18,
        _ => {
            return Err(io::Error::other(format!(
                "Unexpected SOCKS5 reply {header:?}"
            )));
        }
    };
    client.read_exact(&mut [0; 18][..address_length])?;

    client.write_all(ECHO_PACKET)?;
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let mut server = loop {
        match echo.accept() {
            Ok((stream, _)) => break stream,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(error),
        }
    };
    server.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    server.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    let mut request = [0; ECHO_PACKET.len()];
    server.read_exact(&mut request)?;
    server.write_all(&request)?;
    let mut reply = [0; ECHO_PACKET.len()];
    client.read_exact(&mut reply)?;
    if reply != ECHO_PACKET {
        return Err(io::Error::other(
            "Incorrect data from the SOCKS5 echo service",
        ));
    }
    Ok(())
}

fn check_compat(program: &Path) -> io::Result<()> {
    let temporary = tempfile::tempdir()?;
    let reservation = TcpListener::bind((HOST, 0))?;
    let address = reservation.local_addr()?;
    let config = temporary.path().join("direct.json");
    serde_json::to_writer(
        File::create(&config)?,
        &json!({
            "mixed-port":address.port(),"bind-address":HOST,"allow-lan":false,"mode":"direct","log-level":"error",
        }),
    )?;
    let mut command = Command::new(program);
    command
        .arg("--directory")
        .arg(temporary.path())
        .arg("--config")
        .arg(&config)
        .arg("--strict-config");
    let mut validate = Command::new(program);
    validate.args(command.get_args()).arg("--test-config");
    run(&mut validate, 25)?;

    drop(reservation);
    let mut process = Compat(
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let test = process.connect(address).and_then(check_socks);
    let shutdown = process.terminate();
    test.and(shutdown)
}

fn check(root: &Path, upstream: &Path) -> io::Result<Value> {
    if env::consts::ARCH != "aarch64"
        || !Path::new("/etc/openwrt_release").is_file()
        || !Path::new("/lib/ld-musl-aarch64.so.1").exists()
        || fs::read_link("/proc/1/ns/net")? == fs::read_link("/proc/self/ns/net")?
    {
        return Err(io::Error::other(
            "Run the check in a separate network namespace on ARM64 OpenWrt",
        ));
    }
    let directory = root.join("usr/libexec/kedrtm");
    let components = verify_components(root, &directory)?;
    let mut rpc = Command::new(directory.join("kedrtm-rust"));
    rpc.args(["luci-rpc", "/nonexistent/fixture.json", "list"]);
    let methods: Value = serde_json::from_slice(&run(&mut rpc, 8)?)?;
    let methods = methods
        .as_object()
        .ok_or_else(|| io::Error::other("Invalid RPC method list"))?;
    if !(methods.contains_key("activation_submit") && methods.contains_key("routing_preview")) {
        return Err(io::Error::other("Required KedrTM RPC methods are missing"));
    }
    run(Command::new(upstream).arg(directory.join("xray-rust")), 45)?;
    check_compat(&directory.join("kedrtm-compat"))?;
    Ok(
        json!({"architecture":env::consts::ARCH,"guest_libc":"musl","components":components,
        "upstream_tcp_udp":true,"compat_socks":true,"rpc_methods":methods.len()}),
    )
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1).map(PathBuf::from);
    match (args.next(), args.next(), args.next()) {
        (Some(root), Some(upstream), None) => match check(&root, &upstream) {
            Ok(report) => {
                println!("{report}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("Usage: kedrtm-apk-smoke EXTRACTED_ROOT UPSTREAM_CONTRACT");
            ExitCode::FAILURE
        }
    }
}
