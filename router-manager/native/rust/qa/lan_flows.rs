use std::env;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::net::{SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(4);

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if let [command, device] = args.as_slice()
        && command == "tun-holder"
    {
        return tun_holder(device);
    }
    if let [command, gateway, target, marker] = args.as_slice()
        && command == "socks-client"
    {
        let gateway = gateway.parse().map_err(io::Error::other)?;
        let target = target.parse().map_err(io::Error::other)?;
        let &[marker] = marker.as_bytes() else {
            return Err(io::Error::other("expected one marker byte"));
        };
        return socks_client(gateway, target, marker);
    }
    if let [command, address, rounds] = args.as_slice()
        && matches!(command.as_str(), "udp-stream-server" | "udp-stream-client")
    {
        let address = address.parse().map_err(io::Error::other)?;
        let rounds = rounds.parse().map_err(io::Error::other)?;
        if rounds == 0 {
            return Err(io::Error::other("Expected a positive UDP round count"));
        }
        return if command == "udp-stream-server" {
            udp_stream_server(address, rounds)
        } else {
            udp_stream_client(address, rounds)
        };
    }
    let [command, address, marker] = args.as_slice() else {
        return Err(io::Error::other(
            "expected command, IPv4 address and marker byte",
        ));
    };
    let address: SocketAddrV4 = address.parse().map_err(io::Error::other)?;
    let &[marker] = marker.as_bytes() else {
        return Err(io::Error::other("expected one marker byte"));
    };
    match command.as_str() {
        "tcp-server" => {
            let listener = TcpListener::bind(address)?;
            println!("ready");
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(TIMEOUT))?;
            let mut payload = [0];
            stream.read_exact(&mut payload)?;
            assert_eq!(payload, [marker]);
            stream.write_all(&payload)?;
        }
        "udp-server" => {
            let socket = UdpSocket::bind(address)?;
            socket.set_read_timeout(Some(TIMEOUT))?;
            println!("ready");
            let mut payload = [0; 32];
            let (size, source) = socket.recv_from(&mut payload)?;
            assert_eq!(&payload[..size], &[marker]);
            socket.send_to(&payload[..size], source)?;
        }
        "tcp-client" => {
            let mut stream = TcpStream::connect_timeout(&address.into(), TIMEOUT)?;
            stream.set_read_timeout(Some(TIMEOUT))?;
            stream.write_all(&[marker])?;
            let mut reply = [0];
            stream.read_exact(&mut reply)?;
            assert_eq!(reply, [marker]);
        }
        "udp-client" => {
            let socket = UdpSocket::bind("0.0.0.0:0")?;
            socket.set_read_timeout(Some(TIMEOUT))?;
            socket.send_to(&[marker], address)?;
            let mut reply = [0; 32];
            let (size, source) = socket.recv_from(&mut reply)?;
            assert_eq!(source, address.into());
            assert_eq!(&reply[..size], &[marker]);
        }
        _ => return Err(io::Error::other("unknown flow command")),
    }
    Ok(())
}

fn burst_size(round: u32) -> u32 {
    if round % 128 == 127 { 48 } else { 1 }
}

fn udp_stream_server(address: SocketAddrV4, rounds: u32) -> io::Result<()> {
    let socket = UdpSocket::bind(address)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    println!("ready");
    let expected: u32 = (0..rounds).map(burst_size).sum();
    let mut peer = None;
    let mut packet = [0; 128];
    for received in 0..expected {
        let (size, source) = socket.recv_from(&mut packet).map_err(|error| {
            io::Error::other(format!("Upstream received {received}/{expected}: {error}"))
        })?;
        assert_eq!(
            source,
            *peer.get_or_insert(source),
            "UDP flow changed upstream port"
        );
        socket.send_to(&packet[..size], source)?;
    }
    println!(
        "Upstream received {expected}/{expected} from {}",
        peer.unwrap()
    );
    Ok(())
}

fn udp_stream_client(address: SocketAddrV4, rounds: u32) -> io::Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(address)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    let expected: u32 = (0..rounds).map(burst_size).sum();
    let received = std::thread::scope(|scope| -> io::Result<u32> {
        let reader = scope.spawn(|| -> io::Result<u32> {
            let mut seen = vec![false; expected as usize];
            let mut reply = [0; 128];
            let mut received = 0;
            while received < expected {
                match socket.recv(&mut reply) {
                    Ok(size) => {
                        assert_eq!(size, reply.len());
                        let number = u32::from_be_bytes(reply[..4].try_into().unwrap()) as usize;
                        if !std::mem::replace(&mut seen[number], true) {
                            received += 1;
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                        ) =>
                    {
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(received)
        });
        let mut sequence = 0u32;
        let mut packet = [0; 128];
        for round in 0..rounds {
            let started = Instant::now();
            for _ in 0..burst_size(round) {
                packet[..4].copy_from_slice(&sequence.to_be_bytes());
                socket.send(&packet)?;
                sequence += 1;
            }
            std::thread::sleep(Duration::from_millis(8).saturating_sub(started.elapsed()));
        }
        reader.join().unwrap()
    })?;
    println!("Client received {received}/{expected}");
    if received != expected {
        return Err(io::Error::other("UDP stream lost datagrams"));
    }
    Ok(())
}

fn tun_holder(device: &str) -> io::Result<()> {
    unsafe extern "C" {
        fn ioctl(fd: i32, request: std::ffi::c_ulong, arg: *mut u8) -> i32;
    }
    if device.is_empty() || device.len() > 15 {
        return Err(io::Error::other("invalid TUN fixture interface name"));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    let mut request = [0; 40];
    request[..device.len()].copy_from_slice(device.as_bytes());
    request[16..18].copy_from_slice(&0x1001_i16.to_ne_bytes());
    if unsafe { ioctl(file.as_raw_fd(), 0x4004_54ca, request.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    loop {
        std::thread::park();
    }
}

fn socks_client(gateway: SocketAddrV4, target: SocketAddrV4, marker: u8) -> io::Result<()> {
    let mut stream = TcpStream::connect_timeout(&gateway.into(), TIMEOUT)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.write_all(&[5, 1, 0])?;
    let mut choice = [0; 2];
    stream.read_exact(&mut choice)?;
    assert_eq!(choice, [5, 0]);
    let port = target.port().to_be_bytes();
    let [a, b, c, d] = target.ip().octets();
    stream.write_all(&[5, 1, 0, 1, a, b, c, d, port[0], port[1]])?;
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    assert_eq!(header[..3], [5, 0, 0]);
    let length = match header[3] {
        1 => 4,
        4 => 16,
        _ => return Err(io::Error::other("unexpected SOCKS reply address")),
    };
    let mut rest = [0; 18];
    stream.read_exact(&mut rest[..length + 2])?;
    stream.write_all(&[marker])?;
    let mut reply = [0];
    stream.read_exact(&mut reply)?;
    assert_eq!(reply, [marker]);
    Ok(())
}
