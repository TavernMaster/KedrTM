use crate::capture::{self, BYPASS_MARK, RxOverflow};
use crate::transport::egress::connect_tcp_socket;
use crate::transport::profiles::invalid;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) enum Target {
    Address(SocketAddr),
    Domain(String, u16),
    Pinned(SocketAddr, String),
}

impl Target {
    pub fn port(&self) -> u16 {
        match self {
            Self::Address(address) | Self::Pinned(address, _) => address.port(),
            Self::Domain(_, port) => *port,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Address(address) | Self::Pinned(address, _) => Some(address.ip()),
            Self::Domain(..) => None,
        }
    }

    pub fn domain(&self) -> &str {
        match self {
            Self::Address(_) => "",
            Self::Domain(domain, _) | Self::Pinned(_, domain) => domain,
        }
    }

    pub fn authority(&self) -> String {
        match self {
            Self::Address(address) | Self::Pinned(address, _) => address.to_string(),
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
            Self::Address(SocketAddr::V4(address)) | Self::Pinned(SocketAddr::V4(address), _) => {
                output.push(1);
                output.extend_from_slice(&address.ip().octets());
            }
            Self::Address(SocketAddr::V6(address)) | Self::Pinned(SocketAddr::V6(address), _) => {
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
    udp_packet_into(target, data, &mut packet)?;
    Ok(packet)
}

pub(super) fn udp_packet_into(
    target: &Target,
    data: &[u8],
    packet: &mut Vec<u8>,
) -> io::Result<()> {
    packet.clear();
    packet.extend_from_slice(&[0, 0, 0]);
    target.encode(packet)?;
    packet.extend_from_slice(data);
    Ok(())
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

pub(super) const LOCAL_CONNECT_WAIT: Duration = Duration::from_secs(4);
// A stalled SYN to a managed loopback proxy can delay use of an available reserve.
pub(super) const FAILOVER_CONNECT_WAIT: Duration = Duration::from_millis(350);

pub(super) async fn connect(
    port: u16,
    target: &Target,
    connect_wait: Duration,
) -> io::Result<TcpStream> {
    request(port, 1, target, connect_wait)
        .await
        .map(|(stream, _)| stream)
}

async fn request(
    port: u16,
    command: u8,
    target: &Target,
    connect_wait: Duration,
) -> io::Result<(TcpStream, Target)> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_mark(BYPASS_MARK)?;
    let mut stream = connect_tcp_socket(socket, address, connect_wait).await?;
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
    if response[0] != 5 || response[2] != 0 {
        return Err(invalid("Invalid upstream SOCKS response"));
    }
    if response[1] != 0 {
        let kind = match response[1] {
            1 => io::ErrorKind::ConnectionAborted,
            2 => io::ErrorKind::PermissionDenied,
            3 => io::ErrorKind::NetworkUnreachable,
            4 => io::ErrorKind::HostUnreachable,
            5 => io::ErrorKind::ConnectionRefused,
            6 => io::ErrorKind::TimedOut,
            7 | 8 => io::ErrorKind::Unsupported,
            _ => io::ErrorKind::InvalidData,
        };
        return Err(io::Error::new(
            kind,
            format!("Upstream SOCKS reply {}", response[1]),
        ));
    }
    let bound = Target::read(&mut stream, response[3]).await?;
    Ok((stream, bound))
}

pub(super) struct Association {
    control: TcpStream,
    socket: Arc<UdpSocket>,
    drops: Option<RxOverflow>,
    closed: Option<ClosedAssociation>,
}

struct ClosedAssociation {
    remaining: usize,
    error: Option<io::Error>,
}

impl ClosedAssociation {
    fn error(&mut self) -> io::Error {
        self.error.take().unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "Upstream SOCKS UDP association closed",
            )
        })
    }
}

impl Association {
    // Cover a full local UDP receive buffer while bounding reads from a
    // relay that keeps sending after closing its control connection.
    const CLOSE_DRAIN_LIMIT: usize = 4096;

    pub fn datagrams(&self) -> &Arc<UdpSocket> {
        &self.socket
    }

    pub fn accepts_upload(&self) -> bool {
        self.closed.is_none()
    }

    pub async fn open(port: u16) -> io::Result<Self> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_mark(BYPASS_MARK)?;
        socket.set_nonblocking(true)?;
        socket.bind(&socket2::SockAddr::from(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            0,
        ))))?;
        let socket = UdpSocket::from_std(socket.into())?;
        let (control, relay) = request(
            port,
            3,
            &Target::Address(socket.local_addr()?),
            LOCAL_CONNECT_WAIT,
        )
        .await?;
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
        Ok(Self {
            control,
            socket: Arc::new(socket),
            drops: None,
            closed: None,
        })
    }

    pub fn track_overflow(&mut self, capacity: usize) -> io::Result<()> {
        capture::reserve_udp_receive_buffer(
            &socket2::SockRef::from(self.socket.as_ref()),
            capacity,
        )?;
        capture::track_udp_overflow(self.socket.as_ref())?;
        self.drops = Some(RxOverflow::default());
        Ok(())
    }

    pub fn take_overflow(&mut self) -> u64 {
        self.drops.as_mut().map_or(0, RxOverflow::take)
    }

    pub async fn send(&self, target: &Target, data: &[u8]) -> io::Result<()> {
        self.socket.send(&udp_packet(target, data)?).await?;
        Ok(())
    }

    pub async fn receive(
        &mut self,
        packet: &mut [u8],
        malformed: &AtomicU64,
    ) -> io::Result<Range<usize>> {
        let mut control = [0];
        let mut skipped = 0;
        loop {
            let size = if let Some(closed) = &mut self.closed {
                if closed.remaining == 0 {
                    return Err(closed.error());
                }
                // TCP EOF and UDP readability can be reported in either order.
                // Read the socket directly so pending packets survive even
                // when Tokio has only seen the TCP notification.
                let result = self
                    .drops
                    .as_mut()
                    .unwrap_or(&mut RxOverflow::default())
                    .receive_ready(&self.socket, packet);
                match result {
                    Ok(size) => {
                        closed.remaining -= 1;
                        size
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        closed.remaining = 0;
                        return Err(closed.error());
                    }
                    Err(error) => return Err(error),
                }
            } else {
                tokio::select! {
                    result = async {
                        if let Some(drops) = self.drops.as_mut() {
                            drops.receive(&self.socket, packet).await
                        } else {
                            self.socket.recv(packet).await
                        }
                    } => result?,
                    result = self.control.read(&mut control) => {
                        self.closed = Some(ClosedAssociation {
                            remaining: Self::CLOSE_DRAIN_LIMIT,
                            error: result.err(),
                        });
                        continue;
                    }
                }
            };
            let header = match packet.get(..size) {
                Some([0, 0, 0, 1, ..]) => Some(10),
                Some([0, 0, 0, 4, ..]) => Some(22),
                Some([0, 0, 0, 3, name, ..]) => Some(7 + usize::from(*name)),
                _ => None,
            };
            if let Some(header) = header.filter(|&header| header <= size) {
                return Ok(header..size);
            }
            malformed.fetch_add(1, Relaxed);
            skipped += 1;
            if skipped == capture::UDP_BATCH_SIZE {
                skipped = 0;
                tokio::task::yield_now().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn relay_close_preserves_queued_udp_replies() -> io::Result<()> {
        for track_overflow in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let control = TcpStream::connect(listener.local_addr()?).await?;
            let (mut upstream, _) = listener.accept().await?;
            let relay = UdpSocket::bind("127.0.0.1:0").await?;
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            let address = socket.local_addr()?;
            socket.connect(relay.local_addr()?).await?;
            let mut association = Association {
                control,
                socket: Arc::new(socket),
                drops: None,
                closed: None,
            };
            if track_overflow {
                association.track_overflow(1 << 18)?;
            }
            let target = Target::Address("192.0.2.1:443".parse().unwrap());
            for sequence in 0..64_u8 {
                relay
                    .send_to(&udp_packet(&target, &[sequence])?, address)
                    .await?;
            }
            upstream.shutdown().await?;
            association.socket.readable().await?;
            association.control.readable().await?;

            let mut buffer = [0; 128];
            let malformed = AtomicU64::new(0);
            for sequence in 0..64_u8 {
                let payload = association.receive(&mut buffer, &malformed).await?;
                assert_eq!(&buffer[payload], &[sequence]);
            }
            let error = tokio::time::timeout(
                Duration::from_secs(1),
                association.receive(&mut buffer, &malformed),
            )
            .await?
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            assert!(!association.accepts_upload());
            assert_eq!(malformed.load(Relaxed), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn malformed_udp_replies_keep_the_association_open() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let control = TcpStream::connect(listener.local_addr()?).await?;
        let (upstream, _) = listener.accept().await?;
        let relay = UdpSocket::bind("127.0.0.1:0").await?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let address = socket.local_addr()?;
        socket.connect(relay.local_addr()?).await?;
        let mut association = Association {
            control,
            socket: Arc::new(socket),
            drops: None,
            closed: None,
        };
        let mut received = [0; 512];
        let malformed = AtomicU64::new(0);
        let bad = [b"\0".as_slice(), b"\0\0\0\x03\x10", b"\0\0\0\x04"];
        for index in 0..=capture::UDP_BATCH_SIZE {
            relay.send_to(bad[index % bad.len()], address).await?;
        }
        for target in [
            Target::Address("192.0.2.1:53".parse().unwrap()),
            Target::Address("[2001:db8::1]:53".parse().unwrap()),
            Target::Domain("fixture.test".to_owned(), 53),
        ] {
            relay
                .send_to(&udp_packet(&target, b"reply")?, address)
                .await?;
            let range = tokio::time::timeout(
                Duration::from_secs(1),
                association.receive(&mut received, &malformed),
            )
            .await??;
            assert_eq!(&received[range], b"reply");
        }
        assert_eq!(
            malformed.load(Relaxed),
            (capture::UDP_BATCH_SIZE + 1) as u64
        );
        drop(upstream);
        let closed = tokio::time::timeout(
            Duration::from_secs(1),
            association.receive(&mut received, &malformed),
        )
        .await?;
        assert_eq!(closed.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        Ok(())
    }
}
