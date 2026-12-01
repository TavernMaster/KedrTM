use super::{HANDSHAKE, RuntimePlan, dial, socks::Target, transfer_tcp, udp};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::runtime::Handle;

const SOCKET: &str = "/var/run/kedrtm-vpn-egress.sock";
const MAX_FRAME: usize = 65535 + 272;

pub(super) fn listen() -> io::Result<Option<UnixListener>> {
    if !Path::new("/etc/openwrt_release").is_file() {
        return Ok(None);
    }
    match fs::symlink_metadata(SOCKET) {
        Ok(file) if file.uid() == 0 && file.file_type().is_socket() => {
            match std::os::unix::net::UnixStream::connect(SOCKET) {
                Ok(_) => return Err(io::ErrorKind::AddrInUse.into()),
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(SOCKET)?
                }
                Err(error) => return Err(error),
            }
        }
        Ok(_) => return Err(io::Error::other("Invalid VPN egress socket path")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(SOCKET)?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o666))?;
    Ok(Some(listener))
}

pub(super) async fn accept(listener: Option<&UnixListener>) -> io::Result<UnixStream> {
    match listener {
        Some(listener) => listener.accept().await.map(|(stream, _)| stream),
        None => std::future::pending().await,
    }
}

fn vpn_uid() -> Option<u32> {
    fs::read_to_string("/etc/passwd")
        .ok()?
        .lines()
        .find_map(|line| {
            let mut fields = line.split(':');
            (fields.next()? == "kedrtm-vpn").then(|| fields.nth(1)?.parse().ok())?
        })
}

pub(super) async fn serve(
    mut stream: UnixStream,
    state: Arc<RuntimePlan>,
    reactor: Handle,
) -> io::Result<()> {
    let uid = stream.peer_cred()?.uid();
    if uid != 0 && vpn_uid() != Some(uid) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    match tokio::time::timeout(HANDSHAKE, stream.read_u8()).await?? {
        1 => {
            let frame = tokio::time::timeout(HANDSHAKE, read_frame(&mut stream)).await??;
            let (target, payload) = parse_target(&frame)?;
            let wan = state.policy()["network"]["wan"].as_str().unwrap();
            if !payload.is_empty() || !allowed_interface_target(target.ip().unwrap(), wan)? {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let peer = SocketAddr::from(([127, 0, 0, 2], 0));
            let changes = state.policy_changes();
            match dial(&state, peer, target).await {
                Ok((outbound, observer, recorded, flow, route)) => {
                    stream.write_u8(0).await?;
                    transfer_tcp(
                        &mut stream,
                        outbound,
                        observer,
                        recorded,
                        &state,
                        changes,
                        &flow,
                        &route,
                    )
                    .await
                }
                Err(error) => {
                    let _ = stream.write_u8(1).await;
                    Err(error)
                }
            }
        }
        2 => udp::serve_vpn(stream, state, reactor).await,
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

pub(super) async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let size = reader.read_u32().await? as usize;
    if size == 0 || size > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut frame = vec![0; size];
    reader.read_exact(&mut frame).await?;
    Ok(frame)
}

pub(super) async fn write_datagram(
    writer: &mut (impl AsyncWrite + Unpin),
    peer: SocketAddr,
    data: &[u8],
) -> io::Result<()> {
    let mut header = Vec::with_capacity(19);
    match peer.ip() {
        IpAddr::V4(ip) => {
            header.push(1);
            header.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            header.push(4);
            header.extend_from_slice(&ip.octets());
        }
    }
    header.extend_from_slice(&peer.port().to_be_bytes());
    writer.write_u32((header.len() + data.len()) as u32).await?;
    writer.write_all(&header).await?;
    writer.write_all(data).await
}

pub(super) fn parse_target(mut frame: &[u8]) -> io::Result<(Target, &[u8])> {
    let (kind, data) = frame.split_first().ok_or(io::ErrorKind::InvalidData)?;
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let ip = match kind {
        1 => {
            let (addr, rest) = data.split_at_checked(4).ok_or_else(invalid)?;
            frame = rest;
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(addr).unwrap()))
        }
        4 => {
            let (addr, rest) = data.split_at_checked(16).ok_or_else(invalid)?;
            frame = rest;
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(addr).unwrap())).to_canonical()
        }
        _ => return Err(invalid()),
    };
    let [high, low, name_len, rest @ ..] = frame else {
        return Err(invalid());
    };
    let port = u16::from_be_bytes([*high, *low]);
    let (name, payload) = rest
        .split_at_checked(usize::from(*name_len))
        .ok_or_else(invalid)?;
    if port == 0
        || !public(ip)
        || !name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok((
        Target::Pinned(
            SocketAddr::new(ip, port),
            String::from_utf8_lossy(name).into_owned(),
        ),
        payload,
    ))
}

fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !matches!(
                (a, b, c),
                (0 | 10 | 127 | 224..=255, _, _)
                    | (100, 64..=127, _)
                    | (169, 254, _)
                    | (172, 16..=31, _)
                    | (192, 0, 0 | 2)
                    | (192, 88, 99)
                    | (192, 168, _)
                    | (198, 18 | 19, _)
                    | (198, 51, 100)
                    | (203, 0, 113)
            )
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            a & 0xe000 == 0x2000
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                && a != 0x3fff
        }
    }
}

pub(super) fn allowed_interface_target(ip: IpAddr, wan: &str) -> io::Result<bool> {
    let mut addresses = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addresses) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut allowed = true;
    let mut current = addresses;
    while !current.is_null() {
        // The address list and the socket addresses it owns stay live until freeifaddrs.
        let interface = unsafe { &*current };
        current = interface.ifa_next;
        if interface.ifa_addr.is_null() {
            continue;
        }
        let family = unsafe { (*interface.ifa_addr).sa_family as i32 };
        let host_only = interface.ifa_netmask.is_null()
            || interface.ifa_flags & libc::IFF_POINTOPOINT as u32 != 0
            || !interface.ifa_name.is_null()
                && unsafe {
                    std::ffi::CStr::from_ptr(interface.ifa_name).to_bytes() == wan.as_bytes()
                };
        let same = match (ip, family) {
            (IpAddr::V4(ip), libc::AF_INET) => unsafe {
                let addr = (*interface.ifa_addr.cast::<libc::sockaddr_in>())
                    .sin_addr
                    .s_addr;
                let mask = if host_only {
                    u32::MAX
                } else {
                    (*interface.ifa_netmask.cast::<libc::sockaddr_in>())
                        .sin_addr
                        .s_addr
                };
                (u32::from_ne_bytes(ip.octets()) ^ addr) & mask == 0
            },
            (IpAddr::V6(ip), libc::AF_INET6) => unsafe {
                let addr = (*interface.ifa_addr.cast::<libc::sockaddr_in6>())
                    .sin6_addr
                    .s6_addr;
                let mask = if host_only {
                    [255; 16]
                } else {
                    (*interface.ifa_netmask.cast::<libc::sockaddr_in6>())
                        .sin6_addr
                        .s6_addr
                };
                (u128::from_ne_bytes(ip.octets()) ^ u128::from_ne_bytes(addr))
                    & u128::from_ne_bytes(mask)
                    == 0
            },
            _ => false,
        };
        if same {
            allowed = false;
            break;
        }
    }
    unsafe { libc::freeifaddrs(addresses) };
    Ok(allowed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destination_retains_the_routing_name_and_pins_the_ip() {
        let (target, bytes) =
            parse_target(b"\x01\x01\x01\x01\x01\x01\xbb\x0bexample.comabc").unwrap();
        assert_eq!(target.domain(), "example.com");
        assert_eq!(target.authority(), "1.1.1.1:443");
        assert_eq!(bytes, b"abc");
        assert!(parse_target(b"\x01\xc0\xa8\x01\x01\x00\x50\x00").is_err());
        assert!(parse_target(b"\x01\xc6\x12\x00\x01\x00\x50\x00").is_err());
        assert!(!allowed_interface_target(Ipv4Addr::LOCALHOST.into(), "wan").unwrap());
    }
}
