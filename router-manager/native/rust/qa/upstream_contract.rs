//! Runs against the pinned, unmodified xray-rust binary in an isolated test network.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(5);
const CONNECT: u8 = 1;
const UDP_ASSOCIATE: u8 = 3;
const DNS_QUERY: &[u8] =
    b"\x01\x02\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x04test\x00\x00\x01\x00\x01";

fn loopback(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
}

fn backend(tcp: TcpListener, marker: u8) -> io::Result<SocketAddr> {
    let address = tcp.local_addr()?;
    let udp = UdpSocket::bind(address)?;
    thread::spawn(move || {
        for stream in tcp.incoming() {
            let Ok(mut stream) = stream else { break };
            thread::spawn(move || {
                let mut request = [0u8];
                while stream.read_exact(&mut request).is_ok() {
                    if stream.write_all(&[marker, request[0]]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    thread::spawn(move || {
        let mut request = [0u8; 512];
        while let Ok((size, peer)) = udp.recv_from(&mut request) {
            if &request[..size] == DNS_QUERY {
                let mut response = DNS_QUERY.to_vec();
                response[2..4].copy_from_slice(&[0x81, 0x80]);
                response[7] = 1;
                response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4]);
                response.extend_from_slice(&[192, 0, 2, marker]);
                udp.send_to(&response, peer).expect("send test DNS answer");
            }
        }
    });
    Ok(address)
}

struct Upstream {
    child: Child,
    config: PathBuf,
}

impl Drop for Upstream {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.config);
    }
}

fn start_upstream(
    executable: &Path,
    sockets: [TcpListener; 2],
    backends: [SocketAddr; 2],
) -> io::Result<(Upstream, [SocketAddr; 2])> {
    let addresses = [sockets[0].local_addr()?, sockets[1].local_addr()?];
    let config = env::temp_dir().join(format!("kedrtm-contract-{}.json", std::process::id()));
    let mut config_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&config)?;
    write!(
        config_file,
        r#"{{"inbounds":[
                {{"tag":"p1","protocol":"socks","listen":"127.0.0.1","port":{},"settings":{{"auth":"noauth","udp":true}}}},
                {{"tag":"p2","protocol":"socks","listen":"127.0.0.1","port":{},"settings":{{"auth":"noauth","udp":true}}}}
              ],"outbounds":[
                {{"tag":"t1","protocol":"freedom","settings":{{"redirect":"{}"}}}},
                {{"tag":"t2","protocol":"freedom","settings":{{"redirect":"{}"}}}}
              ],"routing":{{"rules":[
                {{"type":"field","inboundTag":["p1"],"outboundTag":"t1"}},
                {{"type":"field","inboundTag":["p2"],"outboundTag":"t2"}}
              ]}}}}"#,
        addresses[0].port(),
        addresses[1].port(),
        backends[0],
        backends[1]
    )?;
    drop(config_file);

    drop(sockets);
    let mut upstream = Upstream {
        child: Command::new(executable)
            .args(["run", "-config"])
            .arg(&config)
            .spawn()
            .inspect_err(|_| {
                let _ = fs::remove_file(&config);
            })?,
        config,
    };
    let start = Instant::now();
    for address in addresses {
        loop {
            if TcpStream::connect(address).is_ok() {
                break;
            }
            if upstream.child.try_wait()?.is_some() || start.elapsed() >= DEADLINE {
                return Err(io::Error::other(
                    "xray-rust did not start accepting connections",
                ));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    Ok((upstream, addresses))
}

fn socks_request(
    gateway: SocketAddr,
    command: u8,
    target: SocketAddrV4,
) -> io::Result<(TcpStream, SocketAddrV4)> {
    let mut stream = TcpStream::connect_timeout(&gateway, DEADLINE)?;
    stream.set_read_timeout(Some(DEADLINE))?;
    stream.set_write_timeout(Some(DEADLINE))?;
    stream.write_all(&[5, 1, 0])?;
    let mut choice = [0; 2];
    stream.read_exact(&mut choice)?;
    assert_eq!(choice, [5, 0], "SOCKS5 negotiation");

    let mut request = Vec::from([5, command, 0, 1]);
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request)?;
    let mut reply = [0; 10];
    stream.read_exact(&mut reply)?;
    assert_eq!(&reply[..4], &[5, 0, 0, 1], "SOCKS5 request reply");
    let ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    Ok((stream, SocketAddrV4::new(ip, port)))
}

fn tcp_exchange(stream: &mut TcpStream, request: u8) -> io::Result<u8> {
    stream.write_all(&[request])?;
    let mut first_reply = [0];
    stream.read_exact(&mut first_reply)?;
    let mut echo = [0];
    stream.read_exact(&mut echo)?;
    assert_eq!(echo[0], request);
    Ok(first_reply[0])
}

struct DnsAssociation {
    _control: TcpStream,
    socket: UdpSocket,
}

impl DnsAssociation {
    fn new(gateway: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(loopback(0))?;
        socket.set_read_timeout(Some(DEADLINE))?;
        let source = loopback(socket.local_addr()?.port());
        let (control, relay) = socks_request(gateway, UDP_ASSOCIATE, source)?;
        assert!(relay.ip().is_loopback() || relay.ip().is_unspecified());
        socket.connect(loopback(relay.port()))?;
        Ok(Self {
            _control: control,
            socket,
        })
    }

    fn query(&self) -> io::Result<u8> {
        let mut request = Vec::from([0, 0, 0, 1, 127, 0, 0, 1, 0, 53]);
        request.extend_from_slice(DNS_QUERY);
        self.socket.send(&request)?;
        let mut reply = [0; 512];
        let size = self.socket.recv(&mut reply)?;
        assert!(size >= 10, "short SOCKS5 UDP reply");
        assert_eq!(&reply[..4], &[0, 0, 0, 1], "SOCKS5 UDP reply");
        let dns = &reply[10..size];
        assert_eq!(dns.len(), DNS_QUERY.len() + 16);
        assert_eq!(&dns[..4], &[0x01, 0x02, 0x81, 0x80], "DNS ID and flags");
        assert_eq!(&dns[dns.len() - 4..dns.len() - 1], &[192, 0, 2]);
        Ok(dns[dns.len() - 1])
    }
}

fn main() -> io::Result<()> {
    let executable = env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .expect("path to xray-rust");
    let first = backend(TcpListener::bind(loopback(0))?, 1)?;
    let second = backend(TcpListener::bind(loopback(0))?, 2)?;
    let listen = [
        TcpListener::bind(loopback(0))?,
        TcpListener::bind(loopback(0))?,
    ];
    let (_upstream, [primary, reserve]) = start_upstream(&executable, listen, [first, second])?;

    let destination = loopback(53);
    let (mut established, _) = socks_request(primary, CONNECT, destination)?;
    let old_dns = DnsAssociation::new(primary)?;
    assert_eq!(tcp_exchange(&mut established, b'P')?, 1);
    assert_eq!(old_dns.query()?, 1);

    let (mut newly_routed, _) = socks_request(reserve, CONNECT, destination)?;
    let new_dns = DnsAssociation::new(reserve)?;
    assert_eq!(tcp_exchange(&mut newly_routed, b'R')?, 2);
    assert_eq!(tcp_exchange(&mut established, b'S')?, 1);
    assert_eq!(new_dns.query()?, 2);
    assert_eq!(old_dns.query()?, 1);
    println!(
        "TCP first reply, new TCP route, established TCP route and UDP DNS associations passed"
    );
    Ok(())
}
