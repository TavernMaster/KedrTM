use crate::capture::BYPASS_MARK;
use crate::egress::connect_tcp_socket;
use crate::profiles::invalid;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) enum Target {
    Address(SocketAddr),
    Domain(String, u16),
}

impl Target {
    pub fn port(&self) -> u16 {
        match self {
            Self::Address(address) => address.port(),
            Self::Domain(_, port) => *port,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Address(address) => Some(address.ip()),
            Self::Domain(..) => None,
        }
    }

    pub fn domain(&self) -> &str {
        match self {
            Self::Address(_) => "",
            Self::Domain(domain, _) => domain,
        }
    }

    pub fn authority(&self) -> String {
        match self {
            Self::Address(address) => address.to_string(),
            Self::Domain(host, port) => format!("{host}:{port}"),
        }
    }

    async fn read(stream: &mut (impl AsyncRead + Unpin), kind: u8) -> io::Result<Self> {
        match kind {
            1 => {
                let mut raw = [0; 4];
                stream.read_exact(&mut raw).await?;
                let port = stream.read_u16().await?;
                Ok(Self::Address(SocketAddr::new(
                    Ipv4Addr::from(raw).into(),
                    port,
                )))
            }
            4 => {
                let mut raw = [0; 16];
                stream.read_exact(&mut raw).await?;
                let port = stream.read_u16().await?;
                Ok(Self::Address(SocketAddr::new(
                    Ipv6Addr::from(raw).into(),
                    port,
                )))
            }
            3 => {
                let length = usize::from(stream.read_u8().await?);
                if length == 0 {
                    return Err(invalid("Empty SOCKS destination"));
                }
                let mut name = vec![0; length];
                stream.read_exact(&mut name).await?;
                let name =
                    std::str::from_utf8(&name).map_err(|_| invalid("Invalid SOCKS destination"))?;
                let port = stream.read_u16().await?;
                let name = idna::domain_to_ascii(name.trim_end_matches('.'))
                    .ok()
                    .filter(|value| {
                        !value.is_empty()
                            && value.len() <= 253
                            && !value.contains(['/', ':', '@', '\0', ' '])
                    })
                    .ok_or_else(|| invalid("Invalid SOCKS destination"))?;
                Ok(Self::Domain(name, port))
            }
            _ => Err(invalid("Unknown SOCKS address type")),
        }
    }

    fn encode(&self, output: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Address(SocketAddr::V4(address)) => {
                output.push(1);
                output.extend_from_slice(&address.ip().octets());
            }
            Self::Address(SocketAddr::V6(address)) => {
                output.push(4);
                output.extend_from_slice(&address.ip().octets());
            }
            Self::Domain(name, _) => {
                output.extend_from_slice(&[
                    3,
                    u8::try_from(name.len()).map_err(|_| invalid("Invalid SOCKS destination"))?,
                ]);
                output.extend_from_slice(name.as_bytes());
            }
        }
        output.extend_from_slice(&self.port().to_be_bytes());
        Ok(())
    }
}

pub(super) enum Incoming {
    Connect(Target),
    Associate(Target),
}

pub(super) async fn accept(stream: &mut TcpStream) -> io::Result<Incoming> {
    let mut head = [0; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] == 0 {
        return Err(invalid("Invalid SOCKS greeting"));
    }
    let mut methods = vec![0; usize::from(head[1])];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 255]).await?;
        return Err(invalid("Unsupported SOCKS authentication"));
    }
    stream.write_all(&[5, 0]).await?;
    let mut request = [0; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != 5 || request[2] != 0 || !matches!(request[1], 1 | 3) {
        respond(stream, 7).await?;
        return Err(invalid("Unsupported SOCKS command"));
    }
    let target = Target::read(stream, request[3]).await?;
    if request[1] == 3 {
        return Ok(Incoming::Associate(target));
    }
    if target.port() == 0 {
        return Err(invalid("Invalid SOCKS destination port"));
    }
    Ok(Incoming::Connect(target))
}

pub(super) async fn respond(stream: &mut TcpStream, status: u8) -> io::Result<()> {
    stream.write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

pub(super) async fn relay(stream: &mut TcpStream, address: SocketAddr) -> io::Result<()> {
    let mut header = vec![5, 0, 0];
    Target::Address(address).encode(&mut header)?;
    stream.write_all(&header).await
}

pub(super) fn udp_packet(target: &Target, data: &[u8]) -> io::Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(data.len() + 22);
    packet.extend_from_slice(&[0, 0, 0]);
    target.encode(&mut packet)?;
    packet.extend_from_slice(data);
    Ok(packet)
}

pub(super) async fn decode_udp(mut input: &[u8]) -> io::Result<(Target, &[u8])> {
    let Some([0, 0, 0, kind, payload @ ..]) = input.get(..) else {
        return Err(invalid("Invalid SOCKS UDP datagram"));
    };
    let kind = *kind;
    input = payload;
    let target = Target::read(&mut input, kind).await?;
    if target.port() == 0 {
        return Err(invalid("Invalid UDP destination port"));
    }
    Ok((target, input))
}

pub(super) async fn connect(port: u16, target: &Target) -> io::Result<TcpStream> {
    request(port, 1, target).await.map(|(stream, _)| stream)
}

async fn request(port: u16, command: u8, target: &Target) -> io::Result<(TcpStream, Target)> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_mark(BYPASS_MARK)?;
    let mut stream = connect_tcp_socket(socket, address, Duration::from_secs(4)).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting != [5, 0] {
        return Err(io::Error::other("Upstream SOCKS handshake failed"));
    }
    let mut request = vec![5, command, 0];
    target.encode(&mut request)?;
    stream.write_all(&request).await?;
    let mut response = [0; 4];
    stream.read_exact(&mut response).await?;
    if response[..3] != [5, 0, 0] {
        return Err(io::Error::other("Upstream SOCKS connection failed"));
    }
    let bound = Target::read(&mut stream, response[3]).await?;
    Ok((stream, bound))
}

pub(super) struct Association {
    control: TcpStream,
    socket: UdpSocket,
}

impl Association {
    pub async fn open(port: u16) -> io::Result<Self> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_mark(BYPASS_MARK)?;
        socket.set_nonblocking(true)?;
        socket.bind(&socket2::SockAddr::from(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            0,
        ))))?;
        let socket = UdpSocket::from_std(socket.into())?;
        let (control, relay) = request(port, 3, &Target::Address(socket.local_addr()?)).await?;
        let relay = match relay {
            Target::Address(SocketAddr::V4(relay))
                if relay.port() != 0
                    && (relay.ip().is_loopback() || relay.ip().is_unspecified()) =>
            {
                (Ipv4Addr::LOCALHOST, relay.port())
            }
            _ => return Err(invalid("Invalid SOCKS UDP relay address")),
        };
        socket.connect(relay).await?;
        Ok(Self { control, socket })
    }

    pub async fn send(&self, target: &Target, data: &[u8]) -> io::Result<()> {
        self.socket.send(&udp_packet(target, data)?).await?;
        Ok(())
    }

    pub async fn receive(&mut self, packet: &mut [u8]) -> io::Result<usize> {
        let mut control = [0];
        let size = tokio::select! {
            result = self.socket.recv(packet) => result?,
            result = self.control.read(&mut control) => {
                result?;
                return Err(io::Error::other("Upstream SOCKS UDP association closed"));
            }
        };
        let header = match packet.get(..size) {
            Some([0, 0, 0, 1, ..]) => 10,
            Some([0, 0, 0, 4, ..]) => 22,
            Some([0, 0, 0, 3, name, ..]) => 7 + usize::from(*name),
            _ => return Err(invalid("Invalid SOCKS UDP datagram")),
        };
        if header > size {
            return Err(invalid("Truncated SOCKS UDP datagram"));
        }
        packet.copy_within(header..size, 0);
        Ok(size - header)
    }
}
