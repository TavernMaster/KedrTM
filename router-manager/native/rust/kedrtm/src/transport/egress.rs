use crate::capture::{BYPASS_MARK, DIRECT_MARK, zapret_mark};
use crate::policy;
use serde_json::{Value, json};
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(4);

pub(crate) struct Egress<'a> {
    interface: &'a str,
    mark: u32,
}

impl<'a> Egress<'a> {
    pub fn direct(wan: &'a str) -> Self {
        Self {
            interface: wan,
            mark: BYPASS_MARK | DIRECT_MARK,
        }
    }

    pub fn from_policy(policy: &'a Value, id: &str) -> io::Result<Self> {
        Self::for_route(policy, id, None)
    }

    pub fn for_route(policy: &'a Value, id: &str, profile_mark: Option<u32>) -> io::Result<Self> {
        let wan = policy["network"]["wan"].as_str().unwrap();
        if id == "direct" {
            return Ok(Self::direct(wan));
        }
        let method = policy["methods"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Unknown egress method"))?;
        if method["enabled"] == false {
            return Err(io::Error::other("Egress method is disabled"));
        }
        match method["kind"].as_str().unwrap() {
            "amnezia" | "warp" => Ok(Self {
                interface: method["interface"].as_str().unwrap(),
                mark: BYPASS_MARK,
            }),
            "zapret" => {
                let queue = u16::try_from(method["queue_num"].as_u64().unwrap()).unwrap();
                Ok(Self {
                    interface: wan,
                    mark: BYPASS_MARK | zapret_mark(queue) | profile_mark.unwrap_or_default(),
                })
            }
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Method does not use a bound socket",
            )),
        }
    }

    fn socket(&self, target: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
        let socket = Socket::new(Domain::for_address(target), kind, Some(protocol))?;
        socket.bind_device(Some(self.interface.as_bytes()))?;
        socket.set_mark(self.mark)?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        Ok(socket)
    }

    fn tcp(&self, target: SocketAddr) -> io::Result<TcpStream> {
        let socket = self.socket(target, Type::STREAM, Protocol::TCP)?;
        socket.connect_timeout(&SockAddr::from(target), TIMEOUT)?;
        Ok(socket.into())
    }

    pub async fn tcp_async(&self, target: SocketAddr) -> io::Result<tokio::net::TcpStream> {
        let socket = self.socket(target, Type::STREAM, Protocol::TCP)?;
        connect_tcp_socket(socket, target, TIMEOUT).await
    }

    fn udp(&self, target: SocketAddr) -> io::Result<UdpSocket> {
        let socket = self.socket(target, Type::DGRAM, Protocol::UDP)?;
        socket.connect(&SockAddr::from(target))?;
        Ok(socket.into())
    }

    pub fn udp_async(&self, target: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
        let socket = self.udp(target)?;
        socket.set_nonblocking(true)?;
        tokio::net::UdpSocket::from_std(socket)
    }
}

pub(crate) async fn connect_tcp_socket(
    socket: Socket,
    target: SocketAddr,
    timeout: Duration,
) -> io::Result<tokio::net::TcpStream> {
    socket.set_nonblocking(true)?;
    match socket.connect(&SockAddr::from(target)) {
        Ok(()) => (),
        Err(error) if error.raw_os_error() == Some(libc::EINPROGRESS) => (),
        Err(error) => return Err(error),
    }
    let stream = tokio::net::TcpStream::from_std(socket.into())?;
    tokio::time::timeout(timeout, stream.writable()).await??;
    if let Some(error) = stream.take_error()? {
        return Err(error);
    }
    Ok(stream)
}

pub fn probe(
    policy_path: &Path,
    method: &OsStr,
    protocol: &OsStr,
    target: &OsStr,
    marker: &OsStr,
) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "Invalid egress probe input");
    let method = method.to_str().ok_or_else(invalid)?;
    let address = target
        .to_str()
        .and_then(|text| text.parse::<SocketAddr>().ok())
        .ok_or_else(invalid)?;
    let &[marker] = marker.as_encoded_bytes() else {
        return Err(invalid());
    };
    let (_, policy) = policy::load_file(policy_path)?;
    let egress = Egress::from_policy(&policy, method)?;
    let mut reply = [0; 1];
    let (source, mark, device) = if protocol == "tcp" {
        let mut stream = egress.tcp(address)?;
        stream.write_all(&[marker])?;
        stream.read_exact(&mut reply)?;
        let socket = SockRef::from(&stream);
        (stream.local_addr()?, socket.mark()?, socket.device()?)
    } else if protocol == "udp" {
        let socket = egress.udp(address)?;
        socket.send(&[marker])?;
        if socket.recv(&mut reply)? != 1 {
            return Err(io::Error::other("Missing UDP response byte"));
        }
        let descriptor = SockRef::from(&socket);
        (
            socket.local_addr()?,
            descriptor.mark()?,
            descriptor.device()?,
        )
    } else {
        return Err(invalid());
    };
    if reply != [marker] {
        return Err(io::Error::other("Unexpected egress probe response"));
    }
    let interface = device
        .as_deref()
        .and_then(|device| std::str::from_utf8(device).ok());
    println!(
        "{}",
        json!({"source": source, "mark": mark, "interface": interface})
    );
    Ok(())
}
