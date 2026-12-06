use super::{ensure, process};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::{
    fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    process::{CommandExt, ExitStatusExt},
};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncWriteExt, split};
use tokio::net::{TcpListener as AsyncTcp, UdpSocket as AsyncUdp};
use tokio_rustls::TlsAcceptor;

pub(super) const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
pub(super) const UUID: &str = "c957f96a-34af-429f-9a7f-d263d388456e";
pub(super) const DATA: &[u8] = b"kedrtm transport fixture";
pub(super) const SNI: &str = "cover.example.test";
pub(super) const VLESS_PORT: u16 = 30122;
const TIMEOUT: Duration = Duration::from_secs(6);

pub(super) struct Fixture {
    root: TempDir,
    ports: RefCell<HashSet<u16>>,
}

impl Fixture {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            root: tempfile::Builder::new()
                .prefix("kedrtm-transport-")
                .tempdir()?,
            ports: RefCell::new(HashSet::from([VLESS_PORT])),
        })
    }

    pub(super) fn root(&self) -> &Path {
        self.root.path()
    }

    pub(super) fn listener(&self) -> io::Result<TcpListener> {
        loop {
            let listener = TcpListener::bind((HOST, 0))?;
            if self
                .ports
                .borrow_mut()
                .insert(listener.local_addr()?.port())
            {
                return Ok(listener);
            }
        }
    }

    pub(super) fn port(&self) -> io::Result<u16> {
        Ok(self.listener()?.local_addr()?.port())
    }

    pub(super) fn echo(&self) -> io::Result<u16> {
        let tcp = self.listener()?;
        let number = tcp.local_addr()?.port();
        let udp = UdpSocket::bind((HOST, number))?;
        tcp.set_nonblocking(true)?;
        udp.set_nonblocking(true)?;
        let tcp = AsyncTcp::from_std(tcp)?;
        let udp = AsyncUdp::from_std(udp)?;
        tokio::spawn(async move {
            while let Ok((stream, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    let (mut input, mut output) = split(stream);
                    let _ = tokio::io::copy(&mut input, &mut output).await;
                });
            }
        });
        tokio::spawn(async move {
            let mut bytes = [0; 512];
            while let Ok((size, peer)) = udp.recv_from(&mut bytes).await {
                let _ = udp.send_to(&bytes[..size], peer).await;
            }
        });
        Ok(number)
    }

    pub(super) fn cover(&self, trusted: bool) -> io::Result<u16> {
        let root = self.root();
        let openssl =
            |args: &[&str]| process::run(Command::new("openssl").current_dir(root).args(args), 20);
        if trusted {
            openssl(&[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=KedrTM fixture CA",
                "-keyout",
                "cover-ca.key",
                "-out",
                "cover-ca.crt",
            ])?;
            openssl(&[
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=cover.example.test",
                "-keyout",
                "cover.key",
                "-out",
                "cover.csr",
            ])?;
            fs::write(
                root.join("cover.ext"),
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:cover.example.test\n",
            )?;
            openssl(&[
                "x509",
                "-req",
                "-days",
                "1",
                "-CA",
                "cover-ca.crt",
                "-CAkey",
                "cover-ca.key",
                "-set_serial",
                "1",
                "-in",
                "cover.csr",
                "-extfile",
                "cover.ext",
                "-out",
                "cover.crt",
            ])?;
        } else {
            openssl(&[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=cover.example.test",
                "-addext",
                "subjectAltName=DNS:cover.example.test",
                "-keyout",
                "cover.key",
                "-out",
                "cover.crt",
            ])?;
        }
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    CertificateDer::from_pem_file(root.join("cover.crt"))
                        .map_err(io::Error::other)?,
                ],
                PrivateKeyDer::from_pem_file(root.join("cover.key")).map_err(io::Error::other)?,
            )
            .map_err(io::Error::other)?;
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tls = TlsAcceptor::from(Arc::new(tls));
        let listener = self.listener()?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let listener = AsyncTcp::from_std(listener)?;
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let tls = tls.clone();
                tokio::spawn(async move {
                    if let Ok(mut stream) = tls.accept(stream).await {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        let _ = stream.shutdown().await;
                    }
                });
            }
        });
        Ok(port)
    }

    pub(super) fn policy(&self, profiles: &[Profile]) -> io::Result<(PathBuf, PathBuf)> {
        let vault = self.root().join("vault");
        fs::DirBuilder::new().mode(0o700).create(&vault)?;
        let mut methods = Vec::new();
        for (index, profile) in profiles.iter().enumerate() {
            let reference = format!("c_{:032x}", index + 1);
            write_json(
                vault.join(format!("{reference}.json")),
                &json!({
                    "kind": profile.kind, "proxy": profile.client
                }),
            )?;
            let mut method = json!({"id": profile.name, "kind": profile.kind, "managed": true,
                "credential_ref": reference});
            if let Some(port) = profile.socks_port {
                method["socks_port"] = json!(port);
                method["autostart"] = json!(true);
            }
            methods.push(method);
        }
        let path = self.root().join("policy.json");
        write_json(
            &path,
            &json!({
                "version": 1, "network": {"wan": "lo", "lan_ipv4": ["192.168.47.0/24"]},
                "methods": methods, "catalogs": [], "assignments": [],
            }),
        )?;
        Ok((path, vault))
    }

    pub(super) fn start(&self, log: &str, command: &mut Command) -> io::Result<Service> {
        let file = File::create(self.root().join(format!("{log}.log")))?;
        Ok(Service(
            command
                .stdin(Stdio::null())
                .stdout(file.try_clone()?)
                .stderr(file)
                .process_group(0)
                .spawn()?,
        ))
    }

    pub(super) fn print_logs(&self) {
        let Ok(rows) = self.root().read_dir() else {
            return;
        };
        let logs: BTreeSet<_> = rows
            .flatten()
            .map(|row| row.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "log"))
            .collect();
        for path in logs {
            if let Ok(bytes) = fs::read(&path) {
                let start = bytes.len().saturating_sub(32_768);
                eprintln!(
                    "{}\n{}",
                    path.display(),
                    String::from_utf8_lossy(&bytes[start..])
                );
            }
        }
    }
}

pub(super) struct Profile {
    pub(super) name: &'static str,
    pub(super) kind: &'static str,
    pub(super) client: Value,
    pub(super) socks_port: Option<u16>,
}

impl Profile {
    pub(super) fn new(
        name: &'static str,
        kind: &'static str,
        mut client: Value,
        server: u16,
    ) -> Self {
        client["server"] = json!(HOST);
        client["server_port"] = json!(server);
        Self {
            name,
            kind,
            client,
            socks_port: None,
        }
    }
}

pub(super) struct Service(pub(super) Child);

impl Service {
    pub(super) fn ready(&mut self, ports: impl IntoIterator<Item = u16>) -> io::Result<()> {
        for port in ports {
            poll(6, || {
                self.running()?;
                Ok(TcpStream::connect_timeout(
                    &SocketAddr::from((HOST, port)),
                    Duration::from_millis(300),
                )
                .ok()
                .map(drop))
            })
            .map_err(|err| io::Error::new(err.kind(), format!("Listener {port}: {err}")))?;
        }
        Ok(())
    }

    pub(super) fn running(&mut self) -> io::Result<()> {
        ensure(self.0.try_wait()?.is_none(), || {
            format!("Fixture process {} exited", self.0.id())
        })
    }

    pub(super) fn wait(&mut self, seconds: u64) -> io::Result<ExitStatus> {
        poll(seconds, || self.0.try_wait())
    }

    pub(super) fn crash(&mut self) -> io::Result<()> {
        self.0.kill()?;
        let status = self.wait(5)?;
        ensure(status.signal() == Some(libc::SIGKILL), || {
            format!("Expected SIGKILL, received {status}")
        })
    }

    pub(super) fn stop(&mut self, seconds: u64) -> io::Result<()> {
        if self.0.try_wait()?.is_none()
            && unsafe { libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let status = self.wait(seconds)?;
        ensure(status.success(), || {
            format!("Fixture did not shut down normally: {status}")
        })
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let group = -(self.0.id() as libc::pid_t);
            // Include subprocesses of the live fixture.
            unsafe { libc::kill(group, libc::SIGTERM) };
            if self.wait(4).is_err() {
                unsafe { libc::kill(group, libc::SIGKILL) };
                let _ = self.0.wait();
            }
        }
    }
}

pub(super) fn poll<T>(
    seconds: u64,
    mut check: impl FnMut() -> io::Result<Option<T>>,
) -> io::Result<T> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        if let Some(value) = check()? {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Fixture deadline expired",
            ));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

pub(super) fn write_json(path: impl AsRef<Path>, value: &Value) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    serde_json::to_writer(&mut file, value)?;
    Ok(())
}

pub(super) fn read_json(path: &Path) -> io::Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

pub(super) fn json_command(command: &mut Command) -> io::Result<Value> {
    Ok(serde_json::from_slice(&process::run(command, 20)?)?)
}

pub(super) fn listeners(manifest: &Value, key: &str) -> io::Result<BTreeMap<String, u16>> {
    Ok(serde_json::from_value(manifest[key].clone())?)
}

pub(super) fn mode(path: &Path) -> io::Result<u32> {
    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

pub(super) fn rejected(command: &mut Command, seconds: u64) -> io::Result<()> {
    let output = process::output(command, seconds, &[])?;
    ensure(!output.status.success(), || {
        format!("Unexpected success: {command:?}")
    })
}

pub(super) fn connect(port: u16) -> io::Result<TcpStream> {
    crate::dns::connect(SocketAddr::from((HOST, port)), TIMEOUT)
}

fn address(port: u16) -> [u8; 7] {
    let [a, b] = port.to_be_bytes();
    [1, 127, 0, 0, 1, a, b]
}

pub(super) fn socks(gateway: u16, command: u8, target: u16) -> io::Result<(TcpStream, u16)> {
    socks_to(gateway, command, &address(target))
}

pub(super) fn socks_to(gateway: u16, command: u8, target: &[u8]) -> io::Result<(TcpStream, u16)> {
    let mut stream = connect(gateway)?;
    stream.write_all(b"\x05\x01\x00")?;
    let mut hello = [0; 2];
    stream.read_exact(&mut hello)?;
    ensure(hello == [5, 0], || {
        format!("Invalid SOCKS greeting from {gateway}: {hello:?}")
    })?;
    stream.write_all(&[&[5, command, 0][..], target].concat())?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply)?;
    if reply[..3] != [5, 0, 0] {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS reply from {gateway}: {reply:?}"),
        ));
    }
    let size = match reply[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut size = [0];
            stream.read_exact(&mut size)?;
            usize::from(size[0])
        }
        other => {
            return Err(io::Error::other(format!(
                "Invalid SOCKS address type {other}"
            )));
        }
    };
    let mut bytes = [0; 257];
    stream.read_exact(&mut bytes[..size + 2])?;
    Ok((stream, u16::from_be_bytes([bytes[size], bytes[size + 1]])))
}

pub(super) fn tcp(gateway: u16, target: u16, bytes: &[u8]) -> io::Result<()> {
    let (mut stream, _) = socks(gateway, 1, target)?;
    stream.write_all(bytes)?;
    let mut reply = vec![0; bytes.len()];
    stream.read_exact(&mut reply)?;
    ensure(reply == bytes, || {
        format!("Wrong TCP payload from {gateway}")
    })
}

pub(super) fn udp(gateway: u16, target: u16) -> io::Result<()> {
    let client = UdpSocket::bind((HOST, 0))?;
    client.set_read_timeout(Some(TIMEOUT))?;
    let (_control, relay) = socks(gateway, 3, client.local_addr()?.port())?;
    let request = [&[0, 0, 0][..], &address(target), DATA].concat();
    let relay = SocketAddr::from((HOST, relay));
    client.send_to(&request, relay)?;
    let mut reply = [0; 512];
    let (size, source) = client.recv_from(&mut reply)?;
    ensure(source == relay && reply[..size] == request, || {
        format!("Wrong UDP payload from {gateway}")
    })
}
