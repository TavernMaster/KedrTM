use super::{
    ensure,
    fixtures::{HOST, socks_to},
    http,
    runtime::{destination, socks},
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket as AsyncUdp,
    sync::watch,
};
use tokio_rustls::TlsAcceptor;

pub(super) type Endpoint = (&'static str, u16);
pub(super) type ClientTls = StreamOwned<ClientConnection, TcpStream>;

#[derive(Clone, Default)]
pub(super) enum Mode {
    #[default]
    Pass,
    Refuse,
    Slow,
    Hold(Pause),
}

#[derive(Clone)]
pub(super) struct Pause {
    arrived: Arc<watch::Sender<bool>>,
    released: Arc<watch::Sender<bool>>,
}

impl Pause {
    pub(super) fn new() -> Self {
        Self {
            arrived: Arc::new(watch::channel(false).0),
            released: Arc::new(watch::channel(false).0),
        }
    }

    pub(super) async fn wait(&self, seconds: u64) -> io::Result<()> {
        Self::signal(&self.arrived, seconds).await
    }

    pub(super) async fn hold(&self, seconds: u64) -> io::Result<()> {
        self.arrived.send_replace(true);
        Self::signal(&self.released, seconds).await
    }

    pub(super) fn release(&self) {
        self.released.send_replace(true);
    }

    async fn signal(channel: &watch::Sender<bool>, seconds: u64) -> io::Result<()> {
        tokio::time::timeout(
            Duration::from_secs(seconds),
            channel.subscribe().wait_for(|ready| *ready),
        )
        .await?
        .map_err(io::Error::other)?;
        Ok(())
    }
}

#[derive(Default)]
struct State {
    modes: BTreeMap<(String, u16), Mode>,
    requests: BTreeMap<(String, u16), Traffic>,
}

#[derive(Default)]
struct Traffic {
    connections: usize,
    payloads: Vec<Vec<u8>>,
}

pub(super) struct Gate {
    state: Arc<Mutex<State>>,
    service: http::Server,
}

impl Gate {
    pub(super) fn start(marker: u8, tls: TlsAcceptor) -> io::Result<Self> {
        let state = Arc::new(Mutex::new(State::default()));
        let shared = Arc::clone(&state);
        let service = http::spawn((HOST, 0).into(), move |mut stream| {
            let state = Arc::clone(&shared);
            let tls = tls.clone();
            async move {
                let _ = tokio::time::timeout(Duration::from_secs(30), async {
                    let version = stream.read_u8().await?;
                    let mut offered = vec![0; usize::from(stream.read_u8().await?)];
                    stream.read_exact(&mut offered).await?;
                    ensure(version == 5 && offered.contains(&0), || {
                        "Missing SOCKS no-auth greeting".into()
                    })?;
                    stream.write_all(b"\x05\x00").await?;
                    let mut command = [0; 4];
                    stream.read_exact(&mut command).await?;
                    ensure(command[..3] == [5, 1, 0], || {
                        format!("Unexpected SOCKS command: {command:?}")
                    })?;
                    let host = match command[3] {
                        1 => {
                            let mut address = [0; 4];
                            stream.read_exact(&mut address).await?;
                            Ipv4Addr::from(address).to_string()
                        }
                        3 => {
                            let mut host = vec![0; usize::from(stream.read_u8().await?)];
                            stream.read_exact(&mut host).await?;
                            String::from_utf8(host).map_err(io::Error::other)?
                        }
                        _ => {
                            return Err(io::Error::other(format!(
                                "Unsupported SOCKS target: {command:?}"
                            )));
                        }
                    };
                    let key = (host, stream.read_u16().await?);
                    let mode = {
                        let mut state = state.lock().unwrap();
                        state.requests.entry(key.clone()).or_default().connections += 1;
                        state.modes.get(&key).cloned().unwrap_or_default()
                    };
                    stream
                        .write_all(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x01")
                        .await?;
                    if stream.peek(&mut [0]).await? == 0 {
                        return Ok(());
                    }
                    match mode {
                        Mode::Refuse => {
                            let _ = stream.read(&mut [0; 4096]).await;
                            return Ok(());
                        }
                        Mode::Slow => tokio::time::sleep(Duration::from_millis(5500)).await,
                        Mode::Hold(pause) => pause.hold(7).await?,
                        Mode::Pass => {}
                    }
                    let mut tls = tls.accept(stream).await?;
                    let mut answer = [0; 1025];
                    answer[0] = marker;
                    loop {
                        let size = tls.read(&mut answer[1..]).await?;
                        if size == 0 {
                            return Ok(());
                        }
                        state
                            .lock()
                            .unwrap()
                            .requests
                            .entry(key.clone())
                            .or_default()
                            .payloads
                            .push(answer[1..=size].to_vec());
                        tls.write_all(&answer[..=size]).await?;
                    }
                })
                .await;
                Ok(())
            }
        })?;
        Ok(Self { state, service })
    }

    pub(super) fn address(&self) -> SocketAddr {
        self.service.address
    }

    pub(super) fn mode(&self, (host, port): Endpoint, mode: Mode) {
        self.state
            .lock()
            .unwrap()
            .modes
            .insert((host.into(), port), mode);
    }

    pub(super) fn traffic(&self, (host, port): Endpoint) -> (usize, Vec<Vec<u8>>) {
        self.state
            .lock()
            .unwrap()
            .requests
            .get(&(host.into(), port))
            .map(|traffic| (traffic.connections, traffic.payloads.clone()))
            .unwrap_or_default()
    }
}

pub(super) fn client_config(ca: &Path) -> io::Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(ca).map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    Ok(Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

pub(super) fn client_tls(
    edge: u16,
    config: &Arc<ClientConfig>,
    (host, port): Endpoint,
) -> io::Result<ClientTls> {
    let stream = socks(edge, host, port)?;
    stream.set_read_timeout(Some(Duration::from_secs(9)))?;
    stream.set_write_timeout(Some(Duration::from_secs(9)))?;
    let name = ServerName::try_from(host).map_err(io::Error::other)?;
    let session = ClientConnection::new(Arc::clone(config), name).map_err(io::Error::other)?;
    Ok(StreamOwned::new(session, stream))
}

pub(super) fn send(client: &mut ClientTls, payload: &[u8], marker: u8) -> io::Result<()> {
    client.write_all(payload)?;
    let mut response = vec![0; 1 + payload.len()];
    client.read_exact(&mut response)?;
    ensure(response[0] == marker && response[1..] == *payload, || {
        format!("Wrong transport response: {response:?}")
    })
}

pub(super) fn refused(edge: u16, config: &Arc<ClientConfig>, endpoint: Endpoint) -> io::Result<()> {
    let mut client = client_tls(edge, config, endpoint)?;
    let exchanged = (|| {
        client.write_all(b"refused client payload")?;
        client.read(&mut [0])
    })();
    match exchanged {
        Ok(0) => Ok(()),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::InvalidData
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
        Ok(_) => Err(io::Error::other(format!(
            "Unexpected reply from {endpoint:?}"
        ))),
    }
}

pub(super) async fn udp_echo() -> io::Result<SocketAddr> {
    let listener = AsyncUdp::bind((HOST, 0)).await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        let mut data = [0; 65536];
        data[0] = b'U';
        while let Ok((size, peer)) = listener.recv_from(&mut data[1..]).await {
            let _ = listener.send_to(&data[..size + 1], peer).await;
        }
    });
    Ok(address)
}

pub(super) struct Flow {
    _control: TcpStream,
    pub(super) socket: UdpSocket,
}

impl Flow {
    pub(super) fn start(edge: u16) -> io::Result<Self> {
        let socket = UdpSocket::bind((HOST, 0))?;
        let peer = destination("127.0.0.1", socket.local_addr()?.port())?;
        let (control, relay) = socks_to(edge, 3, &peer)?;
        socket.connect((HOST, relay))?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        Ok(Self {
            _control: control,
            socket,
        })
    }

    pub(super) fn send(&self, (host, port): Endpoint, payload: &[u8]) -> io::Result<()> {
        self.send_via((host, port), payload, b'U')
    }

    pub(super) fn send_via(
        &self,
        (host, port): (&str, u16),
        payload: &[u8],
        marker: u8,
    ) -> io::Result<()> {
        let prefix = [&[0, 0, 0][..], &destination(host, port)?].concat();
        self.socket.send(&[prefix.as_slice(), payload].concat())?;
        let mut reply = [0; 65536];
        let size = self.socket.recv(&mut reply).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "UDP echo for {:?} at {host}:{port}: {error}",
                    String::from_utf8_lossy(payload)
                ),
            )
        })?;
        ensure(
            reply[..size] == [prefix.as_slice(), &[marker], payload].concat(),
            || format!("Wrong UDP reply: {:?}", &reply[..size]),
        )
    }
}
