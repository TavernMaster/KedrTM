use super::{Row, Validation, check_flag, fields, text};
use serde_json::Value;
use std::collections::HashSet;
use std::net::Ipv4Addr;

const PRIVATE_NETWORKS: &[(u32, u8)] = &[
    (0x0000_0000, 8),
    (0x0a00_0000, 8),
    (0x7f00_0000, 8),
    (0xa9fe_0000, 16),
    (0xac10_0000, 12),
    (0xc000_0200, 24),
    (0xc0a8_0000, 16),
    (0xc612_0000, 15),
    (0xc633_6400, 24),
    (0xcb00_7100, 24),
    (0xf000_0000, 4),
];

pub(crate) struct Subnet {
    network: u32,
    width: u8,
}

impl Subnet {
    pub(crate) fn contains(&self, address: Ipv4Addr) -> bool {
        u32::from(address) & mask(self.width) == self.network
    }

    pub(crate) fn capture_cidr(&self) -> Option<String> {
        let address = Ipv4Addr::from(self.network);
        (!address.is_loopback() && !address.is_multicast())
            .then(|| format!("{address}/{}", self.width))
    }
}

pub(crate) fn validate(row: &Row) -> Result<(HashSet<u16>, Vec<Subnet>), &'static str> {
    if !fields(
        row,
        "wan lan_devices lan_ipv4 dns dns_address dns_port tproxy_port api_address api_port probe_port block_quic",
    ) {
        return Err("Invalid network settings");
    }
    check_flag(row, "block_quic", "Invalid QUIC flag")?;
    if let Some(devices) = row.get("lan_devices") {
        let devices = devices
            .as_array()
            .filter(|devices| !devices.is_empty())
            .ok_or("Invalid LAN devices")?;
        for device in devices {
            check_interface(device.as_str().unwrap_or_default())?;
        }
    }
    check_interface(text(row, "wan"))?;
    let subnets = row
        .get("lan_ipv4")
        .and_then(Value::as_array)
        .filter(|rows| !rows.is_empty())
        .ok_or("LAN IPv4 subnets unavailable")?
        .iter()
        .map(parse_subnet)
        .collect::<Result<Vec<_>, _>>()?;
    for (field, error) in [
        ("dns_address", "Invalid IPv4 address"),
        ("api_address", "Invalid IPv4 address"),
    ] {
        if row
            .get(field)
            .is_some_and(|address| ipv4(address).is_none())
        {
            return Err(error);
        }
    }
    let mut ports = HashSet::new();
    for (field, default) in [("dns_port", 53), ("tproxy_port", 1602), ("api_port", 9090)] {
        ports.insert(row.get(field).map_or(Ok(default), port)?);
    }
    if let Some(probe) = row.get("probe_port").filter(|value| truthy(value)) {
        ports.insert(port(probe)?);
    }
    if let Some(dns) = row.get("dns") {
        validate_dns(dns)?;
    }
    Ok((ports, subnets))
}

pub(crate) fn same_except_dns(left: &Value, right: &Value) -> bool {
    let unchanged = |left: &Value, right: &Value| {
        left.as_object()
            .unwrap()
            .iter()
            .all(|(name, value)| name == "dns" || right.get(name) == Some(value))
    };
    unchanged(left, right) && unchanged(right, left)
}

pub(super) fn ipv4(value: &Value) -> Option<Ipv4Addr> {
    match value {
        Value::String(value) => value.parse().ok(),
        Value::Bool(value) => Some(Ipv4Addr::from(u32::from(*value))),
        _ => value
            .as_u64()
            .and_then(|number| u32::try_from(number).ok())
            .map(Ipv4Addr::from),
    }
}

pub(crate) fn check_interface(name: &str) -> Validation {
    if !(1..=15).contains(&name.len())
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte))
    {
        return Err("Invalid network device");
    }
    Ok(())
}

pub(super) fn port(value: &Value) -> Result<u16, &'static str> {
    value
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .ok_or("Invalid listener port")
}

pub(super) fn validate_excluded(value: &Value, subnets: &[Subnet]) -> Validation {
    let devices = value.as_array().ok_or("Invalid excluded devices")?;
    if devices.len() > 128 {
        return Err("Select LAN devices for the exception");
    }
    for device in devices {
        let address = device
            .as_str()
            .ok_or("Invalid excluded devices")?
            .parse::<Ipv4Addr>()
            .map(u32::from)
            .map_err(|_| "Invalid device address")?;
        if !subnets.iter().any(|subnet| {
            let mask = mask(subnet.width);
            address & mask == subnet.network
                && address != subnet.network
                && address & !mask != !mask
        }) {
            return Err("Device is outside the LAN subnet");
        }
    }
    Ok(())
}

fn parse_subnet(value: &Value) -> Result<Subnet, &'static str> {
    let invalid = "Invalid LAN network";
    let (address, width) = match value.as_str().and_then(|text| text.split_once('/')) {
        Some((address, bits)) => (address.parse::<Ipv4Addr>().ok(), parse_width(bits)),
        None => (ipv4(value), Some(32)),
    };
    let address = u32::from(address.ok_or(invalid)?);
    let width = width.ok_or(invalid)?;
    if address & !mask(width) != 0 {
        return Err(invalid);
    }
    let private = if width >= 24 && address & mask(24) == 0xc000_0000 {
        let last = address | !mask(width);
        !matches!(address & 255, 9 | 10) && !matches!(last & 255, 9 | 10)
    } else {
        PRIVATE_NETWORKS
            .iter()
            .any(|&(network, prefix)| width >= prefix && address & mask(prefix) == network)
    };
    if width < 8 || !private {
        return Err("LAN network must be a private IPv4 subnet");
    }
    Ok(Subnet {
        network: address,
        width,
    })
}

fn parse_width(bits: &str) -> Option<u8> {
    if !bits.contains('.') {
        return bits
            .trim_start_matches('0')
            .parse()
            .ok()
            .or_else(|| (!bits.is_empty() && bits.bytes().all(|byte| byte == b'0')).then_some(0))
            .filter(|width| *width <= 32);
    }
    let bits = u32::from(bits.parse::<Ipv4Addr>().ok()?);
    [bits, !bits].into_iter().find_map(|bits| {
        let leading = bits.leading_ones() as u8;
        (bits == mask(leading)).then_some(leading)
    })
}

fn mask(width: u8) -> u32 {
    u32::MAX.checked_shl(u32::from(32 - width)).unwrap_or(0)
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64().is_some_and(|v| v != 0.0),
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    }
}

pub(super) fn validate_dns(value: &Value) -> Validation {
    let row = value.as_object().filter(|row| {
        fields(row, "upstream bootstrap fakeip_ttl reject_https block_application_dns independent_cache")
    }).ok_or("Invalid network DNS settings")?;
    for (key, bootstrap) in [("upstream", false), ("bootstrap", true)] {
        if let Some(resolver) = row.get(key) {
            validate_dns_resolver(resolver, bootstrap)?;
        }
    }
    if row
        .get("fakeip_ttl")
        .is_some_and(|ttl| !ttl.as_u64().is_some_and(|ttl| (1..=86400).contains(&ttl)))
    {
        return Err("Invalid FakeIP TTL");
    }
    for key in ["reject_https", "block_application_dns", "independent_cache"] {
        check_flag(row, key, "Invalid DNS flag")?;
    }
    Ok(())
}

pub(super) fn validate_dns_resolver(value: &Value, bootstrap: bool) -> Validation {
    let row = value
        .as_object()
        .filter(|row| fields(row, "type server server_port path tls"))
        .ok_or("Invalid DNS resolver settings")?;
    let kind = text(row, "type");
    if !matches!(kind, "udp" | "tcp" | "tls" | "https") {
        return Err("Unsupported DNS protocol");
    }
    let server = dns_name(text(row, "server"))?;
    if bootstrap && server.parse::<Ipv4Addr>().is_err() {
        return Err("Bootstrap DNS must use an IPv4 address");
    }
    if let Some(value) = row.get("server_port") {
        port(value).map_err(|_| "Invalid DNS server port")?;
    }
    if let Some(value) = row.get("path") {
        if kind != "https" {
            return Err("Only HTTPS DNS has a path");
        }
        if !value.as_str().is_some_and(|path| {
            path.starts_with('/')
                && path.chars().count() <= 2048
                && !path.chars().any(|char| char < ' ' || char.is_whitespace())
        }) {
            return Err("Invalid DNS-over-HTTPS path");
        }
    }
    if let Some(tls) = row.get("tls") {
        let tls = tls
            .as_object()
            .filter(|row| row.len() == 1 && row.contains_key("server_name"))
            .filter(|_| matches!(kind, "tls" | "https"))
            .ok_or("Invalid DNS TLS settings")?;
        dns_name(text(tls, "server_name"))?;
    }
    Ok(())
}

pub(crate) fn dns_name(name: &str) -> Result<String, &'static str> {
    let name = name.trim_end_matches('.');
    let name = if name.is_ascii() {
        name.to_ascii_lowercase()
    } else {
        let transitional = name
            .replace(['ß', 'ẞ'], "ss")
            .replace('ς', "σ")
            .replace(['\u{200c}', '\u{200d}'], "");
        idna::domain_to_ascii(&transitional).map_err(|_| "Invalid DNS server")?
    };
    if name.len() > 253
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err("Invalid DNS server");
    }
    Ok(name)
}
