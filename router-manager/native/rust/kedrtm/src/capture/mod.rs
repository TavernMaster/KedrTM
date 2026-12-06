use crate::policy;
use nix::sys::socket::{
    ControlMessageOwned, MsgFlags, SockaddrIn, cmsg_space, recvmsg, setsockopt, sockopt,
};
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
const MIN_UDP_RECEIVE_BUFFER: usize = 4 << 20;
const MAX_UDP_RECEIVE_BUFFER: usize = 32 << 20;
pub(super) const UDP_BATCH_SIZE: usize = 16;
pub(super) const UDP_CAPTURE_BATCH_SIZE: usize = 64;
const UDP_WIRE_SIZE: usize = 65535;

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

pub(super) struct DatagramBatch<const COUNT: usize> {
    buffers: [Vec<u8>; COUNT],
    packets: [Option<Datagram>; COUNT],
    received: usize,
    drops: RxOverflow,
}

#[repr(C)]
struct Controls<const SIZE: usize> {
    _alignment: [libc::cmsghdr; 0],
    bytes: [u8; SIZE],
}

impl<const SIZE: usize> Controls<SIZE> {
    const EMPTY: Self = Self {
        _alignment: [],
        bytes: [0; SIZE],
    };
}

#[derive(Default)]
pub(super) struct RxOverflow {
    last: u32,
    pending: u64,
}

impl RxOverflow {
    fn observe(&mut self, count: u32) {
        self.pending += u64::from(count.wrapping_sub(self.last));
        self.last = count;
    }

    pub fn take(&mut self) -> u64 {
        std::mem::take(&mut self.pending)
    }

    pub async fn receive(
        &mut self,
        socket: &tokio::net::UdpSocket,
        data: &mut [u8],
    ) -> io::Result<usize> {
        socket
            .async_io(tokio::io::Interest::READABLE, || {
                self.receive_ready(socket, data)
            })
            .await
    }

    pub fn receive_ready(
        &mut self,
        socket: &tokio::net::UdpSocket,
        data: &mut [u8],
    ) -> io::Result<usize> {
        let mut buffers = [IoSliceMut::new(data)];
        let mut control = Controls::<{ cmsg_space::<u32>() }>::EMPTY;
        let message = recvmsg::<()>(
            socket.as_raw_fd(),
            &mut buffers,
            Some(&mut control.bytes),
            MsgFlags::MSG_DONTWAIT,
        )?;
        for item in message.cmsgs()? {
            if let ControlMessageOwned::RxqOvfl(count) = item {
                self.observe(count);
            }
        }
        Ok(message.bytes)
    }
}

pub(super) fn track_udp_overflow(socket: &impl std::os::fd::AsFd) -> io::Result<()> {
    setsockopt(socket, sockopt::RxqOvfl, &1).map_err(Into::into)
}

impl<const COUNT: usize> DatagramBatch<COUNT> {
    pub fn new() -> Self {
        Self {
            buffers: std::array::from_fn(|_| vec![0; UDP_WIRE_SIZE]),
            packets: std::array::from_fn(|_| None),
            received: 0,
            drops: RxOverflow::default(),
        }
    }

    pub fn take_overflow(&mut self) -> u64 {
        self.drops.take()
    }

    pub fn packets(&self) -> impl Iterator<Item = (&Datagram, &[u8])> {
        self.packets[..self.received]
            .iter()
            .zip(&self.buffers)
            .filter_map(|(packet, data)| {
                let packet = packet.as_ref()?;
                Some((packet, &data[..packet.size]))
            })
    }

    pub async fn receive_plain(
        &mut self,
        socket: &tokio::net::UdpSocket,
        listener: SocketAddr,
    ) -> io::Result<usize> {
        socket
            .async_io(tokio::io::Interest::READABLE, || {
                self.receive(socket.as_raw_fd(), listener, false)
            })
            .await
    }

    fn receive(
        &mut self,
        fd: RawFd,
        listener: SocketAddr,
        original_destination: bool,
    ) -> io::Result<usize> {
        // All members are C integers or addresses. The kernel writes the sender
        // and original destination into memory owned by this call.
        let mut senders: [libc::sockaddr_in; COUNT] = unsafe { std::mem::zeroed() };
        let mut controls = [const {
            Controls::<{ cmsg_space::<libc::sockaddr_in>() + cmsg_space::<u32>() }>::EMPTY
        }; COUNT];
        let mut messages: [libc::mmsghdr; COUNT] = unsafe { std::mem::zeroed() };
        let mut vectors = self.buffers.each_mut().map(|buffer| libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        });
        for index in 0..COUNT {
            let header = &mut messages[index].msg_hdr;
            header.msg_name = (&raw mut senders[index]).cast();
            header.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            header.msg_iov = &raw mut vectors[index];
            header.msg_iovlen = 1;
            header.msg_control = controls[index].bytes.as_mut_ptr().cast();
            header.msg_controllen = if original_destination {
                controls[index].bytes.len()
            } else {
                cmsg_space::<u32>()
            } as _;
        }
        // Each msghdr points to a separate initialized buffer of the advertised
        // size. No pointer is kept by the kernel after this nonblocking call.
        let received = unsafe {
            libc::recvmmsg(
                fd,
                messages.as_mut_ptr(),
                COUNT as libc::c_uint,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if received < 0 {
            return Err(io::Error::last_os_error());
        }
        self.received = received as usize;
        let plain_destination = match listener {
            SocketAddr::V4(address) => Some(address),
            SocketAddr::V6(_) => None,
        };
        for index in 0..self.received {
            let destination = batch_controls(&messages[index].msg_hdr, &mut self.drops);
            let destination = if original_destination {
                destination.filter(|value| SocketAddr::V4(*value) != listener)
            } else {
                plain_destination
            };
            self.packets[index] = batch_datagram(&messages[index], &senders[index], destination);
        }
        Ok(self.received)
    }
}

fn batch_controls(message: &libc::msghdr, drops: &mut RxOverflow) -> Option<SocketAddrV4> {
    if message.msg_flags & libc::MSG_CTRUNC != 0 {
        return None;
    }
    let mut destination = None;
    // SAFETY: the msghdr points to its aligned stack buffer after recvmmsg.
    // CMSG_NXTHDR bounds traversal, and the kernel supplies each header's length.
    unsafe {
        let mut current = libc::CMSG_FIRSTHDR(message);
        while let Some(control) = current.as_ref() {
            let data = libc::CMSG_DATA(current);
            match (control.cmsg_level, control.cmsg_type) {
                (libc::SOL_SOCKET, libc::SO_RXQ_OVFL)
                    if control.cmsg_len >= libc::CMSG_LEN(std::mem::size_of::<u32>() as _) as _ =>
                {
                    drops.observe(data.cast::<u32>().read_unaligned());
                }
                (libc::IPPROTO_IP, libc::IP_ORIGDSTADDR)
                    if control.cmsg_len
                        >= libc::CMSG_LEN(std::mem::size_of::<libc::sockaddr_in>() as _) as _ =>
                {
                    let address = data.cast::<libc::sockaddr_in>().read_unaligned();
                    if address.sin_family == libc::AF_INET as libc::sa_family_t {
                        destination = Some(socket_address(&address));
                    }
                }
                _ => (),
            }
            current = libc::CMSG_NXTHDR(message, current);
        }
    }
    destination
}

fn batch_datagram(
    message: &libc::mmsghdr,
    source: &libc::sockaddr_in,
    destination: Option<SocketAddrV4>,
) -> Option<Datagram> {
    let header = &message.msg_hdr;
    if header.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
        || (header.msg_namelen as usize) < std::mem::size_of::<libc::sockaddr_in>()
        || source.sin_family != libc::AF_INET as libc::sa_family_t
    {
        return None;
    }
    let source = socket_address(source);
    Some(Datagram {
        source,
        destination: destination?,
        size: message.msg_len as usize,
    })
}

fn socket_address(address: &libc::sockaddr_in) -> SocketAddrV4 {
    SocketAddrV4::new(
        Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()),
        u16::from_be(address.sin_port),
    )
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
        reserve_udp_receive_buffer(&socket, udp_capture_receive_buffer())?;
        socket.bind(&SockAddr::from(address))?;
        Ok(Self(socket.into()))
    }

    pub fn receive_buffer_size(&self) -> io::Result<usize> {
        SockRef::from(&self.0).recv_buffer_size()
    }

    pub fn receive(&self, data: &mut [u8]) -> io::Result<Datagram> {
        receive_udp(self.0.as_raw_fd(), self.0.local_addr()?, data)
    }

    pub fn into_async(self) -> io::Result<AsyncUdpCapture> {
        let address = self.0.local_addr()?;
        track_udp_overflow(&self.0)?;
        self.0.set_nonblocking(true)?;
        let socket = tokio::net::UdpSocket::from_std(self.0)?;
        Ok(AsyncUdpCapture { socket, address })
    }
}

fn udp_capture_receive_buffer() -> usize {
    // Scale only the shared capture socket. Its limit is allocated on demand.
    crate::process::total_memory_kib().map_or(MIN_UDP_RECEIVE_BUFFER, |total| {
        (total / 32)
            .saturating_mul(1024)
            .clamp(MIN_UDP_RECEIVE_BUFFER, MAX_UDP_RECEIVE_BUFFER)
    })
}

pub(super) fn reserve_udp_receive_buffer(socket: &Socket, capacity: usize) -> io::Result<()> {
    // Linux doubles SO_RCVBUF and may clamp the request to net.core.rmem_max.
    socket.set_recv_buffer_size(capacity / 2)?;
    if socket.recv_buffer_size()? < capacity {
        let size = (capacity / 2) as libc::c_int;
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                (&raw const size).cast(),
                std::mem::size_of_val(&size) as libc::socklen_t,
            )
        };
        if result == -1 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::PermissionDenied {
                return Err(error);
            }
        }
    }
    Ok(())
}

impl AsyncUdpCapture {
    pub fn kernel_drops(&self, reported: u64) -> u64 {
        // SO_RXQ_OVFL arrives with the next enqueued packet. SO_MEMINFO also
        // sees a final burst of drops on a socket that has since gone idle.
        let mut info = [0u32; libc::SK_MEMINFO_DROPS as usize + 1];
        let size = std::mem::size_of_val(&info) as libc::socklen_t;
        let mut len = size;
        // SAFETY: info is writable for size bytes and the socket remains open.
        let result = unsafe {
            libc::getsockopt(
                self.socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MEMINFO,
                info.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if result == 0 && len == size {
            let current = info[libc::SK_MEMINFO_DROPS as usize];
            reported + u64::from(current.wrapping_sub(reported as u32))
        } else {
            reported
        }
    }

    pub async fn receive(
        &self,
        batch: &mut DatagramBatch<UDP_CAPTURE_BATCH_SIZE>,
    ) -> io::Result<usize> {
        self.socket
            .async_io(tokio::io::Interest::READABLE, || {
                batch.receive(self.socket.as_raw_fd(), self.address, true)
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
        ControlMessageOwned::Ipv4OrigDstAddr(address) => Some(socket_address(&address)),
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    const BURST: usize = 64;

    async fn fill_queue(original_destination: bool) -> (UdpSocket, UdpSocket, SocketAddr) {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = receiver.local_addr().unwrap();
        SockRef::from(&receiver).set_recv_buffer_size(4096).unwrap();
        track_udp_overflow(&receiver).unwrap();
        if original_destination {
            setsockopt(&receiver, sockopt::Ipv4OrigDstAddr, &true).unwrap();
        }
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        sender.connect(address).await.unwrap();
        for _ in 0..BURST {
            sender.send(&[0; 1200]).await.unwrap();
        }
        (receiver, sender, address)
    }

    #[tokio::test]
    async fn connected_receive_reports_exact_kernel_overflow_once() {
        let (socket, sender, _) = fill_queue(false).await;
        let mut tracker = RxOverflow::default();
        let mut packet = [0; 1500];
        let mut delivered = 0;
        while let Ok(size) = timeout(
            Duration::from_millis(40),
            tracker.receive(&socket, &mut packet),
        )
        .await
        {
            assert_eq!(size.unwrap(), 1200);
            delivered += 1;
        }
        assert!(delivered < BURST);
        for expected in [BURST - delivered, 0] {
            sender.send(&[1]).await.unwrap();
            assert_eq!(
                timeout(
                    Duration::from_secs(1),
                    tracker.receive(&socket, &mut packet)
                )
                .await
                .unwrap()
                .unwrap(),
                1
            );
            assert_eq!(tracker.take(), expected as u64);
        }
    }

    #[tokio::test]
    async fn batched_capture_keeps_original_destination_and_reports_kernel_overflow() {
        let (socket, sender, destination) = fill_queue(true).await;
        let capture = AsyncUdpCapture {
            socket,
            address: "0.0.0.0:0".parse().unwrap(),
        };
        let mut batch = DatagramBatch::new();
        let mut delivered = 0;
        while let Ok(count) = timeout(Duration::from_millis(40), capture.receive(&mut batch)).await
        {
            let count = count.unwrap();
            assert_eq!(
                batch
                    .packets()
                    .filter(|(packet, _)| SocketAddr::V4(packet.destination) == destination)
                    .count(),
                count
            );
            delivered += count;
        }
        assert!(delivered < BURST);
        assert_eq!(capture.kernel_drops(0), (BURST - delivered) as u64);
        sender.send(&[1]).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), capture.receive(&mut batch))
                .await
                .unwrap()
                .unwrap(),
            1
        );
        assert_eq!(batch.take_overflow(), (BURST - delivered) as u64);
        assert_eq!(
            capture.kernel_drops((BURST - delivered) as u64),
            (BURST - delivered) as u64
        );
    }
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
    let (store_profile, load_profile) = zapret_profile_marks();
    Ok(FIREWALL
        .replace("@LAN_DEVICES@", &distinct(lan).join(", "))
        .replace("@LAN_SUBNETS@", &distinct(subnets).join(", "))
        .replace("@ZAPRET_INTENT@", &intent)
        .replace("@ZAPRET_STORE_PROFILE@", &store_profile)
        .replace("@ZAPRET_LOAD_PROFILE@", &load_profile)
        .replace("@WAN@", wan)
        .replace("@PORT@", &port.to_string())
        .replace("@BLOCK_QUIC@", block)
        .replace("@DPI_OUT@", &outgoing)
        .replace("@DPI_IN@", &incoming))
}

fn zapret_profile_marks() -> (String, String) {
    use crate::transport::zapret::{PRESETS, PROFILE_MASK, mark_at};
    let preserve = !PROFILE_MASK;
    let mut store = String::new();
    let mut load = String::new();
    for (index, _) in PRESETS.iter().enumerate() {
        let mark = mark_at(index);
        writeln!(store, "  meta mark & {PROFILE_MASK:#x} == {mark:#x} ct mark set (ct mark & {preserve:#x}) | {mark:#x} return").unwrap();
        writeln!(load, "  ct mark & {PROFILE_MASK:#x} == {mark:#x} meta mark set (meta mark & {preserve:#x}) | {mark:#x} return").unwrap();
    }
    writeln!(store, "  ct mark set ct mark & {preserve:#x}").unwrap();
    writeln!(load, "  meta mark set meta mark & {preserve:#x}").unwrap();
    (store, load)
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
