use super::model::{Connection, Tuple};
use hickory_proto::op::Message;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Cursor, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

const MAX_PCAP_FRAME: usize = 4096;
const MAX_CONNTRACK: u64 = 24 << 20;

pub(super) fn conntrack(
    path: &Path,
    eligible: impl Fn(IpAddr) -> bool,
) -> io::Result<Vec<Connection>> {
    let file = File::open(path)?;
    let mut rows = Vec::new();
    for line in BufReader::new(file.take(MAX_CONNTRACK + 1)).lines() {
        let line = line?;
        if let Some(row) = parse_conntrack(&line, &eligible) {
            rows.push(row);
        }
        if rows.len() >= 6000 {
            break;
        }
    }
    Ok(rows)
}

fn parse_conntrack(line: &str, eligible: &impl Fn(IpAddr) -> bool) -> Option<Connection> {
    let mut words = line.split_ascii_whitespace();
    let family = words.next()?;
    if !matches!(family, "ipv4" | "ipv6") {
        return None;
    }
    let network = words.nth(1)?;
    words.nth(1)?;
    let mut next = words.next()?;
    let state = match network {
        "tcp" => {
            let state = next;
            next = words.next()?;
            state
        }
        "udp" | "icmp" | "icmpv6" => {
            if line.contains("[UNREPLIED]") {
                "UNREPLIED"
            } else {
                "TRACKED"
            }
        }
        _ => return None,
    };
    let mut source = 0;
    let mut destination = 0;
    let mut reply_packets = None;
    let mut shared = Tuple {
        network: network.to_owned(),
        ..Tuple::default()
    };
    let (mut upload, mut download) = (None, None);
    for (name, value) in std::iter::once(next)
        .chain(words)
        .filter_map(|value| value.split_once('='))
    {
        match (name, source) {
            ("src", 0) => {
                let ip = value.parse().ok()?;
                if !eligible(ip) {
                    return None;
                }
                shared.source_ip = ip.to_string();
                source = 1;
            }
            ("src", _) => source += 1,
            ("dst", _) => {
                destination += 1;
                if destination == 1 {
                    shared.destination_ip = value.parse::<IpAddr>().ok()?.to_string();
                }
            }
            ("sport", 1) => shared.source_port = value.parse().ok()?,
            ("dport", 1) => shared.destination_port = value.parse().ok()?,
            ("bytes", 1) => upload = value.parse::<u64>().ok(),
            ("bytes", 2) => download = value.parse::<u64>().ok(),
            ("packets", 2) => reply_packets = value.parse().ok(),
            _ => (),
        }
    }
    if source < 2 || destination < 2 {
        return None;
    }
    Some(Connection {
        key: shared.key(),
        tuple: shared,
        state: state.to_owned(),
        origin: "conntrack".to_owned(),
        upload: upload.unwrap_or_default(),
        download: download.unwrap_or_default(),
        reply_packets,
        counters_known: upload.is_some() && download.is_some(),
        active: true,
        ..Connection::default()
    })
}

pub(super) struct Packet {
    pub connection: Tuple,
    pub flags: u8,
    pub sni: Option<String>,
    pub dns: Option<Message>,
}

pub(super) fn pcap(
    mut input: impl Read,
    mut ready: impl FnMut(),
    mut packet: impl FnMut(f64, Packet),
) -> io::Result<()> {
    let mut preamble = [0; 24];
    input.read_exact(&mut preamble)?;
    let (little, nanos) = match &preamble[0..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let word = |word: &[u8]| {
        let bytes = word.try_into().unwrap();
        if little {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        }
    };
    let link = word(&preamble[20..24]) & 0xffff;
    if !matches!(link, 1 | 113 | 276) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    ready();
    let mut raw = [0; MAX_PCAP_FRAME];
    let mut header = [0; 16];
    loop {
        input.read_exact(&mut header)?;
        let length = word(&header[8..12]) as usize;
        if length > raw.len() || length as u32 > word(&header[12..16]) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        input.read_exact(&mut raw[..length])?;
        let fraction = f64::from(word(&header[4..8]));
        let time = f64::from(word(&header[0..4])) + fraction / if nanos { 1e9 } else { 1e6 };
        if let Some(parsed) = frame(&raw[..length], link) {
            packet(time, parsed);
        }
    }
}

fn read_number(bytes: &[u8], index: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(index..index + 2)?.try_into().ok()?,
    ))
}

fn frame(bytes: &[u8], link: u32) -> Option<Packet> {
    let (field, start) = match link {
        1 => (12, 14),
        113 => (14, 16),
        _ => (0, 20),
    };
    let mut family = read_number(bytes, field)?;
    let mut data = bytes.get(start..)?;
    for _ in 0..2 {
        if matches!(family, 0x8100 | 0x88a8) {
            family = read_number(data, 2)?;
            data = data.get(4..)?;
        }
    }
    let (source, destination, proto, payload) = match family {
        0x0800 => {
            let header = usize::from(*data.first()? & 15) * 4;
            if header < 20 || read_number(data, 6)? & 0x1fff != 0 {
                return None;
            }
            let source = Ipv4Addr::from(<[u8; 4]>::try_from(data.get(12..16)?).ok()?);
            let destination = Ipv4Addr::from(<[u8; 4]>::try_from(data.get(16..20)?).ok()?);
            let length = data.len().min(usize::from(read_number(data, 2)?));
            (
                IpAddr::from(source),
                IpAddr::from(destination),
                *data.get(9)?,
                data.get(header..length)?,
            )
        }
        0x86dd => {
            let source = Ipv6Addr::from(<[u8; 16]>::try_from(data.get(8..24)?).ok()?);
            let destination = Ipv6Addr::from(<[u8; 16]>::try_from(data.get(24..40)?).ok()?);
            let length = data.len().min(40 + usize::from(read_number(data, 4)?));
            let mut payload = data.get(40..length)?;
            let mut proto = *data.get(6)?;
            for _ in 0..8 {
                let next = match proto {
                    0 | 43 | 60 => (usize::from(*payload.get(1)?) + 1) * 8,
                    44 if read_number(payload, 2)? & 0xfff8 == 0 => 8,
                    _ => break,
                };
                proto = *payload.first()?;
                payload = payload.get(next..)?;
            }
            (source.into(), destination.into(), proto, payload)
        }
        _ => return None,
    };
    let source_port = read_number(payload, 0)?;
    let destination_port = read_number(payload, 2)?;
    let (network, flags, sni, dns) = match proto {
        6 => {
            let tcp_header = usize::from(payload.get(12)? >> 4) * 4;
            if tcp_header < 20 {
                return None;
            }
            let body = payload.get(tcp_header..)?;
            let sni = (destination_port == 443)
                .then(|| server_name(body))
                .flatten();
            let dns = if source_port == 53 || destination_port == 53 {
                read_number(body, 0)
                    .and_then(|length| body.get(2..2 + usize::from(length)))
                    .and_then(|data| Message::from_vec(data).ok())
            } else {
                None
            };
            ("tcp", *payload.get(13)?, sni, dns)
        }
        17 if source_port == 53 || destination_port == 53 => {
            let length = usize::from(read_number(payload, 4)?);
            (
                "udp",
                0,
                None,
                Message::from_vec(payload.get(8..length)?).ok(),
            )
        }
        _ => return None,
    };
    Some(Packet {
        connection: Tuple {
            network: network.to_owned(),
            source_ip: source.to_string(),
            source_port,
            destination_ip: destination.to_string(),
            destination_port,
        },
        flags,
        sni,
        dns,
    })
}

fn server_name(body: &[u8]) -> Option<String> {
    if body.first()? != &22 {
        return None;
    }
    let mut acceptor = rustls::server::Acceptor::default();
    acceptor.read_tls(&mut Cursor::new(body)).ok()?;
    let hello = acceptor.accept().ok()??;
    crate::policy::network::dns_name(hello.client_hello().server_name()?).ok()
}

pub(super) fn labels(devices: &Value, hints: &Value) -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    let mut mapped = BTreeMap::new();
    for row in devices.as_array().into_iter().flatten() {
        let Some(name) = row["name"].as_str() else {
            continue;
        };
        if let Some(mac) = row["mac"].as_str() {
            mapped.insert(mac.to_ascii_lowercase(), name);
        }
        if let Some(ip) = row["ip"].as_str().and_then(|ip| ip.parse::<IpAddr>().ok()) {
            names.insert(ip.to_string(), name.to_owned());
        }
    }
    for (mac, label) in hints.as_object().into_iter().flatten() {
        let name = mapped
            .get(&mac.to_ascii_lowercase())
            .copied()
            .or_else(|| {
                label["name"]
                    .as_str()
                    .map(|name| name.trim_end_matches(".lan"))
            })
            .filter(|name| !name.is_empty())
            .unwrap_or(mac);
        for address in ["ipaddrs", "ip6addrs"]
            .iter()
            .flat_map(|key| label[*key].as_array().into_iter().flatten())
        {
            if let Some(ip) = address.as_str().and_then(|ip| ip.parse::<IpAddr>().ok()) {
                names
                    .entry(ip.to_string())
                    .or_insert_with(|| name.to_owned());
            }
        }
    }
    names
}
