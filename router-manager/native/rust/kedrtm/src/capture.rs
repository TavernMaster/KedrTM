use crate::policy;
use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrIn, recvmsg, setsockopt, sockopt};
use serde_json::{Value, json};
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::{self, IoSliceMut, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::thread;
use std::time::{Duration, Instant};

pub(super) const BYPASS_MARK: u32 = 0x0020_0000;
pub(super) const DIRECT_MARK: u32 = 0x0080_0000;
const FIREWALL: &str = include_str!("capture.nft");

pub struct TcpCapture(TcpListener);
pub struct UdpCapture(UdpSocket);
pub(super) struct AsyncUdpCapture {
    socket: tokio::net::UdpSocket,
    address: SocketAddr,
}

pub struct Datagram {
    pub source: SocketAddrV4,
    pub destination: SocketAddrV4,
    pub size: usize,
}

impl TcpCapture {
    pub fn bind(address: SocketAddrV4) -> io::Result<Self> {
        let socket = transparent_socket(Type::STREAM, Protocol::TCP)?;
        socket.bind(&SockAddr::from(address))?;
        socket.listen(128)?;
        Ok(Self(socket.into()))
    }

    pub fn accept(&self) -> io::Result<(TcpStream, SocketAddr, SocketAddr)> {
        let (stream, source) = self.0.accept()?;
        let destination = stream.local_addr()?;
        if destination == self.0.local_addr()? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TCP stream was not intercepted",
            ));
        }
        SockRef::from(&stream).set_mark(BYPASS_MARK)?;
        Ok((stream, source, destination))
    }

    pub fn into_async(self) -> io::Result<tokio::net::TcpListener> {
        self.0.set_nonblocking(true)?;
        tokio::net::TcpListener::from_std(self.0)
    }
}

impl UdpCapture {
    pub fn bind(address: SocketAddrV4) -> io::Result<Self> {
        let socket = transparent_socket(Type::DGRAM, Protocol::UDP)?;
        setsockopt(&socket, sockopt::Ipv4OrigDstAddr, &true)?;
        socket.bind(&SockAddr::from(address))?;
        Ok(Self(socket.into()))
    }

    pub fn receive(&self, data: &mut [u8]) -> io::Result<Datagram> {
        receive_udp(self.0.as_raw_fd(), self.0.local_addr()?, data)
    }

    pub fn into_async(self) -> io::Result<AsyncUdpCapture> {
        let address = self.0.local_addr()?;
        self.0.set_nonblocking(true)?;
        let socket = tokio::net::UdpSocket::from_std(self.0)?;
        Ok(AsyncUdpCapture { socket, address })
    }
}

impl AsyncUdpCapture {
    pub async fn receive(&self, data: &mut [u8]) -> io::Result<Datagram> {
        self.socket
            .async_io(tokio::io::Interest::READABLE, || {
                receive_udp(self.socket.as_raw_fd(), self.address, data)
            })
            .await
    }
}

fn receive_udp(fd: RawFd, listener: SocketAddr, data: &mut [u8]) -> io::Result<Datagram> {
    let mut vectors = [IoSliceMut::new(data)];
    let mut control = nix::cmsg_space!(libc::sockaddr_in);
    let message = recvmsg::<SockaddrIn>(fd, &mut vectors, Some(&mut control), MsgFlags::empty())?;
    if message
        .flags
        .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Truncated transparent UDP packet",
        ));
    }
    let source = message
        .address
        .map(SocketAddrV4::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Missing UDP source address"))?;
    let original = message.cmsgs()?.find_map(|control| match control {
        ControlMessageOwned::Ipv4OrigDstAddr(address) => Some(SocketAddrV4::new(
            Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()),
            u16::from_be(address.sin_port),
        )),
        _ => None,
    });
    let destination = original
        .filter(|address| SocketAddr::V4(*address) != listener)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Missing UDP original destination",
            )
        })?;
    Ok(Datagram {
        source,
        destination,
        size: message.bytes,
    })
}

pub fn udp_reply(packet: &Datagram, data: &[u8]) -> io::Result<()> {
    let socket = transparent_socket(Type::DGRAM, Protocol::UDP)?;
    socket.bind(&SockAddr::from(packet.destination))?;
    socket.send_to(data, &SockAddr::from(packet.source))?;
    Ok(())
}

pub(super) fn udp_reply_socket(address: SocketAddrV4) -> io::Result<tokio::net::UdpSocket> {
    let socket = transparent_socket(Type::DGRAM, Protocol::UDP)?;
    socket.bind(&SockAddr::from(address))?;
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket.into())
}

fn transparent_socket(kind: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, kind, Some(protocol))?;
    socket.set_ip_transparent_v4(true)?;
    socket.set_reuse_address(true)?;
    socket.set_mark(BYPASS_MARK)?;
    Ok(socket)
}

pub(crate) fn firewall(document: &Value) -> Result<String, &'static str> {
    policy::validate(document)?;
    let network = document["network"].as_object().unwrap();
    let wan = network["wan"].as_str().unwrap();
    let lan = network
        .get("lan_devices")
        .and_then(Value::as_array)
        .filter(|devices| (1..=32).contains(&devices.len()))
        .ok_or("Select LAN devices for capture")?;
    if lan.iter().any(|device| device == wan) {
        return Err("WAN must not be captured as LAN");
    }
    let lan = lan
        .iter()
        .map(|name| format!("\"{}\"", name.as_str().unwrap()))
        .collect::<Vec<_>>();
    let (_, subnets) = policy::network::validate(network)?;
    if subnets.len() > 128 {
        return Err("Select LAN IPv4 subnets");
    }
    let subnets = subnets
        .iter()
        .map(|subnet| subnet.capture_cidr().ok_or("Invalid LAN capture subnet"))
        .collect::<Result<Vec<_>, _>>()?;
    let port = network
        .get("tproxy_port")
        .map_or(Some(1602), Value::as_u64)
        .filter(|port| (1024..=65535).contains(port))
        .ok_or("Invalid transparent listener")?;
    let block = if network.get("block_quic").and_then(Value::as_bool) == Some(true) {
        "  iifname @lan_devices udp dport 443 counter drop\n"
    } else {
        ""
    };
    let mut intent = String::new();
    for queue in 210..=241 {
        let mark = zapret_mark(queue);
        writeln!(intent, "  meta mark & 0x3f000000 == {mark:#x} ct mark set (ct mark & 0xc07fffff) | {mark:#x} meta mark set (meta mark & 0xc0ffffff) | 0x00200000 return").unwrap();
    }
    let (outgoing, incoming) = nfqueue_rules(document, wan);
    Ok(FIREWALL
        .replace("@LAN_DEVICES@", &distinct(lan).join(", "))
        .replace("@LAN_SUBNETS@", &distinct(subnets).join(", "))
        .replace("@ZAPRET_INTENT@", &intent)
        .replace("@WAN@", wan)
        .replace("@PORT@", &port.to_string())
        .replace("@BLOCK_QUIC@", block)
        .replace("@DPI_OUT@", &outgoing)
        .replace("@DPI_IN@", &incoming))
}

fn distinct(values: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    values
        .into_iter()
        .filter(|value| seen.insert(value.clone()))
        .collect()
}

pub(super) fn zapret_mark(queue: u16) -> u32 {
    (u32::from(queue - 210) << 25) | 0x0100_0000
}

fn nfqueue_rules(document: &Value, wan: &str) -> (String, String) {
    let mut outgoing = String::new();
    let mut incoming = String::new();
    for method in document["methods"].as_array().unwrap() {
        if method["kind"] != "zapret" || method["enabled"] == false {
            continue;
        }
        let queue = u16::try_from(method["queue_num"].as_u64().unwrap()).unwrap();
        let mark = zapret_mark(queue);
        let guard = format!(
            "meta mark & 0x40000000 == 0 ct mark & 0x00800000 == 0 ct mark & 0x3f000000 == {mark:#x}"
        );
        for (protocol, ports) in [
            ("tcp", "{ 80, 443, 8443 }"),
            ("udp", "{ 19294-19344, 50000-65535 }"),
        ] {
            writeln!(outgoing, "  oifname \"{wan}\" {guard} {protocol} dport {ports} ct original packets 0-20 counter queue num {queue} bypass").unwrap();
            writeln!(incoming, "  iifname \"{wan}\" {guard} {protocol} sport {ports} ct reply packets 0-20 counter queue num {queue} bypass").unwrap();
        }
    }
    (outgoing, incoming)
}

pub fn serve_plan(input: impl Read, mut output: impl Write) -> io::Result<()> {
    let raw = policy::read_bounded(input, 8 * 1024 * 1024)?;
    let document = serde_json::from_slice::<Value>(&raw);
    let result = document
        .as_ref()
        .map_err(|_| "Invalid KedrTM policy")
        .and_then(firewall);
    let body = match result {
        Ok(firewall) => json!({"result":{"firewall":firewall, "routes":[
            ["ip","-4","route","add","local","default","dev","lo","table","206"],
            ["ip","-4","rule","add","priority","103","fwmark","0x80000/0x80000","lookup","206"]
        ]}}),
        Err(error) => json!({"error":error}),
    };
    serde_json::to_writer(&mut output, &body)?;
    writeln!(output)
}

pub fn probe(address: &OsStr) -> io::Result<()> {
    let address: SocketAddrV4 = address
        .to_str()
        .and_then(|value| value.parse().ok())
        .filter(|address: &SocketAddrV4| address.ip().is_loopback() && address.port() >= 1024)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid loopback capture address",
            )
        })?;
    let tcp = TcpCapture::bind(address)?;
    let udp = UdpCapture::bind(address)?;
    tcp.0.set_nonblocking(true)?;
    udp.0.set_read_timeout(Some(Duration::from_secs(10)))?;
    println!("capture ready");
    let thread = thread::spawn(move || -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut stream, source, destination) = loop {
            match tcp.accept() {
                Ok(connection) => break connection,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(error) => return Err(error),
            }
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut data = [0];
        stream.read_exact(&mut data)?;
        stream.write_all(&data)?;
        println!("tcp {source} {destination}");
        Ok(())
    });
    let mut data = [0; 65_535];
    let packet = udp.receive(&mut data)?;
    udp_reply(&packet, &data[..packet.size])?;
    println!("udp {} {}", packet.source, packet.destination);
    thread
        .join()
        .map_err(|_| io::Error::other("TCP capture probe failed"))?
}
