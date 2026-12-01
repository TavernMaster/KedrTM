use crate::capture::BYPASS_MARK;
use crate::policy;
use crate::transport::carrier::connect_marked;
use crate::transport::profiles::invalid;
use aes::Aes192;
use aes_gcm::aead::{Aead, KeyInit, consts::U12};
use aes_gcm::{AesGcm, Nonce};
use hkdf::Hkdf;
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use socket2::SockRef;
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;

const SALT: usize = 24;
const TAG: usize = 16;
const MAX_CHUNK: usize = 0x3fff;
const MAX_PACKET: usize = 65_507;
const START_TIMEOUT: Duration = Duration::from_secs(10);
type Cipher = AesGcm<Aes192, U12>;
type Salts = HashSet<[u8; SALT]>;

#[derive(Deserialize, Serialize)]
pub struct Config {
    pub port: u16,
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub udp: bool,
}

struct Shared {
    config: Config,
    key: [u8; SALT],
    recent_salts: Mutex<(Salts, Salts)>,
}

pub fn run(path: &Path) -> io::Result<()> {
    let data = policy::read_regular(path, 70_000)?;
    let config: Config =
        serde_json::from_slice(&data).map_err(|_| invalid("Invalid AES-192-GCM adapter config"))?;
    if config.port == 0
        || config.server_port == 0
        || config.server.is_empty()
        || config.password.is_empty()
    {
        return Err(invalid("Incomplete AES-192-GCM adapter config"));
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(serve(config))
}

async fn serve(config: Config) -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, config.port)).await?;
    let shared = Arc::new(Shared {
        key: password_key(config.password.as_bytes()),
        config,
        recent_salts: Mutex::default(),
    });
    let slots = Arc::new(Semaphore::new(256));
    loop {
        let (stream, peer) = listener.accept().await?;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _ = handle(stream, peer, &shared).await;
        });
    }
}

async fn handle(mut local: TcpStream, peer: SocketAddr, shared: &Shared) -> io::Result<()> {
    let (command, address) = timeout(START_TIMEOUT, handshake(&mut local)).await??;
    match command {
        1 => {
            let remote = match timeout(
                START_TIMEOUT,
                connect_marked(&shared.config.server, shared.config.server_port),
            )
            .await
            {
                Ok(Ok(socket)) => socket,
                _ => {
                    reply(&mut local, 5, None).await?;
                    return Ok(());
                }
            };
            let (mut input, mut output) = local.into_split();
            let (mut peer_in, mut peer_out) = remote.into_split();
            reply(&mut output, 0, None).await?;
            tokio::try_join!(
                upload(&mut input, &mut peer_out, &address, shared),
                download(&mut peer_in, &mut output, shared)
            )?;
        }
        3 if shared.config.udp => relay_datagrams(local, peer, &address, shared).await?,
        _ => reply(&mut local, 7, None).await?,
    }
    Ok(())
}

async fn handshake(socket: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    let version = socket.read_u8().await?;
    let length = socket.read_u8().await? as usize;
    let mut methods = vec![0_u8; length];
    socket.read_exact(&mut methods).await?;
    if version != 5 || !methods.contains(&0) {
        socket.write_all(&[5, 255]).await?;
        return Err(invalid("Unsupported SOCKS authentication"));
    }
    socket.write_all(&[5, 0]).await?;
    let mut request = [0; 4];
    socket.read_exact(&mut request).await?;
    if request[0] != 5 || request[2] != 0 {
        return Err(invalid("Invalid SOCKS request"));
    }
    let mut address = vec![request[3]];
    if request[3] == 3 {
        address.push(socket.read_u8().await?);
    }
    let size = address_size(&address).ok_or_else(|| invalid("Invalid SOCKS address"))?;
    let filled = address.len();
    address.resize(size, 0);
    socket.read_exact(&mut address[filled..]).await?;
    Ok((request[1], address))
}

fn address_size(address: &[u8]) -> Option<usize> {
    match *address.first()? {
        1 => Some(7),
        3 => address
            .get(1)
            .copied()
            .filter(|length| *length != 0)
            .map(|length| length as usize + 4),
        4 => Some(19),
        _ => None,
    }
}

async fn reply(
    stream: &mut (impl AsyncWrite + Unpin),
    code: u8,
    relay: Option<SocketAddr>,
) -> io::Result<()> {
    let relay = relay.unwrap_or(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0));
    let mut bytes = vec![5, code, 0];
    match relay.ip() {
        IpAddr::V4(address) => {
            bytes.push(1);
            bytes.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            bytes.push(4);
            bytes.extend_from_slice(&address.octets());
        }
    }
    bytes.extend_from_slice(&relay.port().to_be_bytes());
    stream.write_all(&bytes).await
}

fn password_key(password: &[u8]) -> [u8; SALT] {
    let first = Md5::digest(password);
    let mut second = Md5::new();
    second.update(first);
    second.update(password);
    let mut key = [0; SALT];
    key[..16].copy_from_slice(&first);
    key[16..].copy_from_slice(&second.finalize()[..8]);
    key
}

fn make_cipher(key: &[u8; SALT], salt: &[u8; SALT]) -> Cipher {
    let mut session = [0; SALT];
    Hkdf::<Sha1>::new(Some(salt), key)
        .expand(b"ss-subkey", &mut session)
        .expect("24-byte HKDF key");
    Cipher::new_from_slice(&session).expect("24-byte AES-192 key")
}

struct Session {
    cipher: Cipher,
    counter: u64,
}

impl Session {
    fn new(key: &[u8; SALT], salt: &[u8; SALT]) -> Self {
        Self {
            cipher: make_cipher(key, salt),
            counter: 0,
        }
    }

    fn next_nonce(&mut self) -> io::Result<[u8; 12]> {
        let mut nonce = [0; 12];
        nonce[..8].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| invalid("Shadowsocks counter exhausted"))?;
        Ok(nonce)
    }

    fn seal(&mut self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = self.next_nonce()?;
        self.cipher
            .encrypt(&Nonce::from(nonce), plaintext)
            .map_err(|_| invalid("Shadowsocks encryption failed"))
    }

    fn open(&mut self, ciphertext: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = self.next_nonce()?;
        self.cipher
            .decrypt(&Nonce::from(nonce), ciphertext)
            .map_err(|_| invalid("Shadowsocks authentication failed"))
    }
}

fn new_salt() -> io::Result<[u8; SALT]> {
    let mut salt = [0; SALT];
    getrandom::fill(&mut salt).map_err(|_| io::Error::other("Random source unavailable"))?;
    Ok(salt)
}

fn remember_salt(shared: &Shared, salt: [u8; SALT]) -> io::Result<()> {
    let mut salts = shared.recent_salts.lock().unwrap();
    if salts.0.contains(&salt) || salts.1.contains(&salt) {
        return Err(invalid("Repeated Shadowsocks salt"));
    }
    if salts.0.len() == 16_384 {
        salts.1 = std::mem::take(&mut salts.0);
    }
    salts.0.insert(salt);
    Ok(())
}

async fn upload(
    local: &mut (impl AsyncRead + Unpin),
    remote: &mut (impl AsyncWrite + Unpin),
    address: &[u8],
    shared: &Shared,
) -> io::Result<()> {
    let salt = new_salt()?;
    let mut session = Session::new(&shared.key, &salt);
    remote.write_all(&salt).await?;
    send_chunk(remote, &mut session, address).await?;
    let mut data = vec![0; MAX_CHUNK];
    loop {
        let size = local.read(&mut data).await?;
        if size == 0 {
            return remote.shutdown().await;
        }
        send_chunk(remote, &mut session, &data[..size]).await?;
    }
}

async fn send_chunk(
    remote: &mut (impl AsyncWrite + Unpin),
    session: &mut Session,
    data: &[u8],
) -> io::Result<()> {
    remote
        .write_all(&session.seal(&(data.len() as u16).to_be_bytes())?)
        .await?;
    remote.write_all(&session.seal(data)?).await
}

async fn download(
    remote: &mut (impl AsyncRead + Unpin),
    local: &mut (impl AsyncWrite + Unpin),
    shared: &Shared,
) -> io::Result<()> {
    let mut salt = [0; SALT];
    if remote.read(&mut salt[..1]).await? == 0 {
        return local.shutdown().await;
    }
    remote.read_exact(&mut salt[1..]).await?;
    let mut session = Session::new(&shared.key, &salt);
    let mut first = true;
    let mut header = [0; 2 + TAG];
    let mut body = vec![0; MAX_CHUNK + TAG];
    loop {
        if remote.read(&mut header[..1]).await? == 0 {
            return local.shutdown().await;
        }
        remote.read_exact(&mut header[1..]).await?;
        let length = session.open(&header)?;
        let length = u16::from_be_bytes(length.try_into().expect("two-byte length")) as usize;
        if length > MAX_CHUNK {
            return Err(invalid("Oversized Shadowsocks chunk"));
        }
        remote.read_exact(&mut body[..length + TAG]).await?;
        let data = session.open(&body[..length + TAG])?;
        if first {
            remember_salt(shared, salt)?;
            first = false;
        }
        local.write_all(&data).await?;
    }
}

async fn relay_datagrams(
    mut control: TcpStream,
    peer: SocketAddr,
    declared: &[u8],
    shared: &Shared,
) -> io::Result<()> {
    let local = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = timeout(START_TIMEOUT, async {
        tokio::net::lookup_host((shared.config.server.as_str(), shared.config.server_port))
            .await?
            .next()
            .ok_or_else(|| invalid("Shadowsocks server did not resolve"))
    })
    .await??;
    let bind = if address.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let remote = UdpSocket::bind((bind, 0)).await?;
    SockRef::from(&remote).set_mark(BYPASS_MARK)?;
    remote.connect(address).await?;
    reply(&mut control, 0, Some(local.local_addr()?)).await?;
    let mut local_data = vec![0; MAX_PACKET];
    let mut remote_data = vec![0; MAX_PACKET];
    let declared_port = u16::from_be_bytes(declared[declared.len() - 2..].try_into().unwrap());
    let mut client = (declared_port != 0).then(|| SocketAddr::new(peer.ip(), declared_port));
    let mut control_data = [0; 1];
    loop {
        tokio::select! {
            closed = control.read(&mut control_data) => {
                closed?;
                return Ok(());
            }
            incoming = local.recv_from(&mut local_data) => {
                let (size, source) = incoming?;
                let data = &local_data[..size];
                if source.ip() != peer.ip() || client.is_some_and(|locked| locked != source)
                    || size + SALT + TAG > MAX_PACKET + 3 || !data.starts_with(&[0, 0, 0])
                    || address_size(&data[3..]).is_none_or(|address| size < address + 3)
                {
                    continue;
                }
                client = Some(source);
                let salt = new_salt()?;
                let mut packet = Vec::with_capacity(size + SALT + TAG - 3);
                packet.extend_from_slice(&salt);
                packet.extend_from_slice(&Session::new(&shared.key, &salt).seal(&data[3..])?);
                remote.send(&packet).await?;
            }
            incoming = remote.recv(&mut remote_data) => {
                let size = incoming?;
                let Some(client) = client else { continue; };
                if size <= SALT + TAG {
                    continue;
                }
                let salt = remote_data[..SALT].try_into().unwrap();
                let Ok(data) = Session::new(&shared.key, &salt).open(&remote_data[SALT..size]) else { continue; };
                if address_size(&data).is_none_or(|address| data.len() < address)
                    || remember_salt(shared, salt).is_err()
                {
                    continue;
                }
                let mut packet = vec![0, 0, 0];
                packet.extend_from_slice(&data);
                local.send_to(&packet, client).await?;
            }
        }
    }
}
