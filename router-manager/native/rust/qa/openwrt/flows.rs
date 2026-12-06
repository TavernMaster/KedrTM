use super::{ROOT, dns, require};
use serde_json::{Value, json};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket as AsyncUdp};

pub(super) const ORIGIN: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
pub(super) const DNS_PORT: u16 = 17753;
pub(super) const DNS: SocketAddrV4 = SocketAddrV4::new(ORIGIN, DNS_PORT);
pub(super) const ANSWER: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const LAN: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 47, 1), 53);
const DESTINATION: SocketAddrV4 = SocketAddrV4::new(ORIGIN, 17754);
const WAN: &str = "198.51.100.1";

pub(super) async fn resolver(
    address: SocketAddrV4,
    answer: Ipv4Addr,
    ready: &Path,
) -> io::Result<()> {
    let tcp = TcpListener::bind(address).await?;
    let udp = AsyncUdp::bind(address).await?;
    fs::write(ready, [])?;
    tokio::try_join!(dns::tcp(tcp, answer), dns::udp(udp, answer))?;
    Ok(())
}

fn payload(source: &str, data: &[u8]) -> Vec<u8> {
    [source.as_bytes(), b":", data].concat()
}

async fn tcp_origin(listener: TcpListener) -> io::Result<()> {
    loop {
        let (mut stream, peer) = listener.accept().await?;
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(7), async {
                let mut data = [0; 7];
                stream.read_exact(&mut data).await?;
                stream
                    .write_all(&payload(&peer.ip().to_string(), &data))
                    .await
            })
            .await;
        });
    }
}

async fn udp_origin(socket: AsyncUdp) -> io::Result<()> {
    let mut data = vec![0; u16::MAX as usize];
    loop {
        let (size, peer) = socket.recv_from(&mut data).await?;
        socket
            .send_to(&payload(&peer.ip().to_string(), &data[..size]), peer)
            .await?;
    }
}

pub(super) async fn origin() -> io::Result<()> {
    let tcp = TcpListener::bind(DESTINATION).await?;
    let udp = AsyncUdp::bind(DESTINATION).await?;
    fs::write(Path::new(ROOT).join("origin.ready"), [])?;
    tokio::try_join!(tcp_origin(tcp), udp_origin(udp))?;
    Ok(())
}

pub(super) fn check(tcp: bool, timeout: Duration) -> io::Result<()> {
    let data = if tcp { b"lab-tcp" } else { b"lab-udp" };
    let expected = payload(WAN, data);
    if tcp {
        let mut connection = dns::connect(DESTINATION.into(), timeout)?;
        connection.write_all(data)?;
        let mut reply = vec![0; expected.len()];
        connection.read_exact(&mut reply)?;
        require(reply == expected, || {
            format!("Unexpected TCP origin reply: {reply:?}")
        })?;
    } else {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        socket.set_read_timeout(Some(timeout))?;
        socket.send_to(data, DESTINATION)?;
        let mut reply = [0; 256];
        let (size, sender) = socket.recv_from(&mut reply)?;
        require(
            sender == DESTINATION.into() && reply[..size] == expected,
            || {
                format!(
                    "Unexpected UDP origin reply from {sender}: {:?}",
                    &reply[..size]
                )
            },
        )?;
    }
    Ok(())
}

pub(super) fn client() -> io::Result<Value> {
    dns::check(LAN, false, "lan-udp.example.org", ANSWER)?;
    dns::check(LAN, true, "lan-tcp.example.org", ANSWER)?;
    for tcp in [true, false] {
        check(tcp, Duration::from_secs(7))?;
    }
    Ok(json!({"dns_tcp":ANSWER,"dns_udp":ANSWER,"tcp_source":WAN,"udp_source":WAN}))
}
