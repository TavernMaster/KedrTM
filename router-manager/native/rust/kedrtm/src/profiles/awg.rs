use super::invalid;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const SAVED: &str = "<saved>";
const INTERFACE: &str = "PrivateKey Address DNS MTU ListenPort Jc Jmin Jmax S1 S2 S3 S4 H1 H2 H3 H4 I1 I2 I3 I4 I5 Table HeaderProtectionKey ContentPaddingAddition RekeyAfterTime RekeyTimeout RejectAfterTime KeepaliveTimeout MaxHandshakeAttempts RandomTrailers DisableCookies";
const PEER: &str =
    "PublicKey PresharedKey AllowedIPs Endpoint PersistentKeepalive AdvancedSecurity";
const PRIVATE_FIELDS: [&str; 3] = ["PrivateKey", "PresharedKey", "HeaderProtectionKey"];
type Section = BTreeMap<&'static str, String>;

pub(crate) struct Profile {
    interface: Section,
    peers: Vec<Section>,
    raw: String,
    pub addresses: Vec<String>,
    pub mtu: Option<u32>,
}

impl Profile {
    pub fn parse(raw: &str, previous: Option<&Self>) -> io::Result<Self> {
        if raw.len() > 65536 {
            return Err(invalid("AmneziaWG profile is too large"));
        }
        let raw = raw.replace("\r\n", "\n").replace(
            [
                '\r', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}',
                '\u{2029}',
            ],
            "\n",
        );
        let mut sections = Vec::<Section>::new();
        for line in raw.lines().map(str::trim) {
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            if line.eq_ignore_ascii_case(if sections.is_empty() {
                "[Interface]"
            } else {
                "[Peer]"
            }) {
                sections.push(Section::new());
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| invalid("Invalid AmneziaWG profile syntax"))?;
            let active = if sections.len() == 1 { INTERFACE } else { PEER };
            let key = active
                .split_ascii_whitespace()
                .find(|item| item.eq_ignore_ascii_case(key.trim()))
                .ok_or_else(|| invalid("Unsupported AmneziaWG profile field"))?;
            let section = sections
                .last_mut()
                .ok_or_else(|| invalid("AmneziaWG profile needs an interface"))?;
            let value = value.trim();
            if value.is_empty()
                || value.chars().any(char::is_control)
                || section.insert(key, value.to_owned()).is_some()
            {
                return Err(invalid("Invalid or duplicate AmneziaWG field"));
            }
        }
        if !(2..=33).contains(&sections.len()) {
            return Err(invalid(
                "AmneziaWG profile needs one interface and up to 32 peers",
            ));
        }
        let mut peers = sections.split_off(1);
        let mut interface = sections.pop().unwrap();
        for field in ["PrivateKey", "HeaderProtectionKey"] {
            restore(
                &mut interface,
                field,
                previous.and_then(|old| old.interface.get(field)),
            )?;
        }
        if let Some(old) = previous {
            for section in &mut peers {
                let key = section.get("PublicKey");
                let mut matches = old
                    .peers
                    .iter()
                    .filter(|peer| peer.get("PublicKey") == key)
                    .filter_map(|peer| peer.get("PresharedKey"));
                let original = matches.next();
                if matches.any(|value| Some(value) != original) {
                    return Err(invalid("Saved AmneziaWG peers have conflicting keys"));
                }
                restore(section, "PresharedKey", original)?;
            }
        }
        key(required(&interface, "PrivateKey")?)?;
        if let Some(value) = interface.get("HeaderProtectionKey") {
            option(value, false)?;
        }
        let addresses = list(required(&interface, "Address")?, |value| {
            let (ip, length) = prefix(value)?;
            if !ip.is_ipv4() {
                return Err(invalid("IPv6 AmneziaWG interface addresses are disabled"));
            }
            Ok(format!("{ip}/{length}"))
        })?;
        if interface
            .get("Table")
            .is_some_and(|value| !value.eq_ignore_ascii_case("off"))
        {
            return Err(invalid(
                "Only Table=off is supported for owned AmneziaWG routes",
            ));
        }
        if let Some(value) = interface.get("DNS") {
            list(value, |address| {
                address
                    .parse::<IpAddr>()
                    .map_err(|_| invalid("Invalid AmneziaWG DNS address"))
            })?;
        }
        let mtu = interface
            .get("MTU")
            .map(|value| number(value, 576, 65535))
            .transpose()?;
        if let Some(value) = interface.get("ListenPort") {
            number(value, 1, 65535)?;
        }
        for name in "Jc Jmin Jmax S1 S2 S3 S4".split_ascii_whitespace() {
            if let Some(value) = interface.get(name) {
                number(value, 0, 65535)?;
            }
        }
        for name in ["H1", "H2", "H3", "H4"] {
            if let Some(value) = interface.get(name) {
                range(value, u32::MAX)?;
            }
        }
        for name in [
            "I1",
            "I2",
            "I3",
            "I4",
            "I5",
            "ContentPaddingAddition",
            "RekeyAfterTime",
            "RekeyTimeout",
            "RejectAfterTime",
            "KeepaliveTimeout",
            "MaxHandshakeAttempts",
        ] {
            if let Some(value) = interface.get(name) {
                option(value, name.starts_with('I'))?;
            }
        }
        for name in ["RandomTrailers", "DisableCookies"] {
            if let Some(value) = interface.get_mut(name) {
                *value = boolean(value)?.into();
            }
        }
        for peer in &mut peers {
            key(required(peer, "PublicKey")?)?;
            if let Some(value) = peer.get("PresharedKey") {
                key(value)?;
            }
            let ips = list(required(peer, "AllowedIPs")?, |value| {
                let (ip, length) = prefix(value)?;
                let subnet = match ip {
                    IpAddr::V4(ip) => IpAddr::from(Ipv4Addr::from(
                        u32::from(ip) & (u32::MAX.checked_shl(32 - length).unwrap_or(0)),
                    )),
                    IpAddr::V6(ip) => IpAddr::from(Ipv6Addr::from(
                        u128::from(ip) & (u128::MAX.checked_shl(128 - length).unwrap_or(0)),
                    )),
                };
                Ok(format!("{subnet}/{length}"))
            })?;
            peer.insert("AllowedIPs", ips.join(","));
            if let Some(value) = peer.get_mut("AdvancedSecurity") {
                *value = boolean(value)?.into();
            }
            if let Some(value) = peer.get_mut("PersistentKeepalive") {
                if value.eq_ignore_ascii_case("off") {
                    *value = "0".into();
                }
                range(value, 65535)?;
            }
            if let Some(value) = peer.get("Endpoint") {
                let (host, port) = value
                    .rsplit_once(':')
                    .ok_or_else(|| invalid("Invalid AmneziaWG endpoint"))?;
                if host.starts_with('[') || host.contains(':') {
                    return Err(invalid("IPv6 AmneziaWG tunnel endpoints are disabled"));
                }
                super::super::policy::network::dns_name(host).map_err(invalid)?;
                number(port, 1, 65535)?;
            }
        }
        let restored = render(&raw, &interface, &peers, false)?;
        Ok(Self {
            interface,
            peers,
            raw: restored,
            addresses,
            mtu,
        })
    }

    pub fn raw(&self) -> &str {
        &self.raw
    }

    pub fn public(&self) -> io::Result<String> {
        render(&self.raw, &self.interface, &self.peers, true)
    }

    pub fn native(&self) -> String {
        let mut output = format!("[Interface]\nFwMark={}\n", crate::capture::BYPASS_MARK);
        for field in INTERFACE
            .split_ascii_whitespace()
            .filter(|field| !matches!(*field, "Address" | "DNS" | "MTU" | "Table"))
        {
            if let Some(value) = self.interface.get(field) {
                let _ = writeln!(&mut output, "{field}={value}");
            }
        }
        for peer in &self.peers {
            output.push_str("[Peer]\n");
            for field in PEER.split_ascii_whitespace() {
                if let Some(value) = peer.get(field) {
                    let _ = writeln!(&mut output, "{field}={value}");
                }
            }
        }
        output
    }
}

fn key(value: &str) -> io::Result<()> {
    if !STANDARD.decode(value).is_ok_and(|bytes| bytes.len() == 32) {
        return Err(invalid("Invalid AmneziaWG key encoding"));
    }
    Ok(())
}

fn required<'a>(section: &'a Section, name: &str) -> io::Result<&'a str> {
    section
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| invalid("Missing required AmneziaWG field"))
}

fn restore(section: &mut Section, name: &'static str, previous: Option<&String>) -> io::Result<()> {
    if section.get(name).is_some_and(|value| value == SAVED) {
        let previous = previous.ok_or_else(|| invalid("Enter the missing AmneziaWG key"))?;
        section.insert(name, previous.clone());
    }
    Ok(())
}

fn render(raw: &str, interface: &Section, peers: &[Section], public: bool) -> io::Result<String> {
    let mut active = interface;
    let mut peers_next = peers.iter();
    let secrets = std::iter::once(interface)
        .chain(peers)
        .flat_map(|section| PRIVATE_FIELDS.iter().filter_map(|field| section.get(field)))
        .collect::<Vec<_>>();
    let mut output = String::new();
    for line in raw.split_inclusive('\n') {
        let clean = line.trim();
        if clean.eq_ignore_ascii_case("[Peer]") {
            active = peers_next
                .next()
                .ok_or_else(|| invalid("Invalid saved AmneziaWG peer order"))?;
        }
        if clean.starts_with(['#', ';']) && public {
            let mut comment = line.to_owned();
            for secret in &secrets {
                comment = comment.replace(secret.as_str(), SAVED);
            }
            output.push_str(&comment);
        } else if let Some((key, value)) = line.split_once('=')
            && let Some(field) = PRIVATE_FIELDS
                .iter()
                .find(|name| name.eq_ignore_ascii_case(key.trim()))
            && (public || value.trim() == SAVED)
        {
            let replacement = if public {
                SAVED
            } else {
                required(active, field)?
            };
            let leading = value.len() - value.trim_start().len();
            let trailing = value.len() - value.trim_end().len();
            let _ = write!(
                output,
                "{key}={}{}{}",
                &value[..leading],
                replacement,
                &value[value.len() - trailing..]
            );
        } else {
            output.push_str(line);
        }
    }
    Ok(output)
}

fn list<T>(value: &str, convert: impl Fn(&str) -> io::Result<T>) -> io::Result<Vec<T>> {
    value.split(',').map(str::trim).map(convert).collect()
}

fn number(text: &str, low: u32, high: u32) -> io::Result<u32> {
    text.parse::<u32>()
        .ok()
        .filter(|value| {
            text.bytes().all(|byte| byte.is_ascii_digit()) && (low..=high).contains(value)
        })
        .ok_or_else(|| invalid("Invalid AmneziaWG numeric value"))
}

fn prefix(value: &str) -> io::Result<(IpAddr, u32)> {
    let (address, mask) = value
        .split_once('/')
        .map_or((value, None), |(address, mask)| (address, Some(mask)));
    let address = address
        .parse::<IpAddr>()
        .map_err(|_| invalid("Invalid AmneziaWG IP address"))?;
    let max = if address.is_ipv4() { 32 } else { 128 };
    let length = match mask {
        Some(mask) if address.is_ipv4() && mask.contains('.') => {
            let bits = u32::from(
                mask.parse::<Ipv4Addr>()
                    .map_err(|_| invalid("Invalid AmneziaWG network mask"))?,
            );
            let width = bits.leading_ones();
            if bits != u32::MAX.checked_shl(32 - width).unwrap_or(0) {
                return Err(invalid("Invalid AmneziaWG network mask"));
            }
            width
        }
        Some(mask) => number(mask, 0, max)?,
        None => max,
    };
    Ok((address, length))
}

fn range(text: &str, max: u32) -> io::Result<()> {
    let (low, high) = text.split_once('-').unwrap_or((text, text));
    number(high, number(low, 0, max)?, max)?;
    Ok(())
}

fn option(text: &str, template: bool) -> io::Result<()> {
    let allowed: &[u8] = if template {
        b"<>=,;:+/._ -"
    } else {
        b"+/=_.,: -"
    };
    if text.len() > 4096
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || allowed.contains(&byte))
    {
        return Err(invalid("Invalid AmneziaWG option"));
    }
    Ok(())
}

fn boolean(text: &str) -> io::Result<&'static str> {
    match text.to_ascii_lowercase().as_str() {
        "on" | "true" | "1" => Ok("on"),
        "off" | "false" | "0" => Ok("off"),
        _ => Err(invalid("Invalid AmneziaWG boolean")),
    }
}
