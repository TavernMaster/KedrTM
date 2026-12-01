use super::{Row, Validation, check_flag, fields, network, text, valid_id};
use crate::transport::profiles::subscription;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

const SHARED: &str = "id label kind enabled managed autostart credential_ref";
const ALL_SETTINGS: &str = "bootstrap_method dns interface socks_port mtproto_port license_configured fallback underlay dc_ips queue_num strategy mtu sni";

pub(super) fn validate<'a>(
    rows: &'a [Value],
    ports: &mut HashSet<u16>,
) -> Result<HashMap<&'a str, &'a str>, &'static str> {
    let mut methods = HashMap::new();
    let mut interfaces = HashSet::new();
    let mut queues = HashSet::new();
    for value in rows {
        let row = value
            .as_object()
            .filter(|row| permitted(row, ALL_SETTINGS))
            .ok_or("Invalid method fields; use a private profile for credentials")?;
        let id = text(row, "id");
        let kind = text(row, "kind");
        if !valid_id(id) {
            return Err("Invalid policy identifier");
        }
        let xray = kind == "vless" && row.get("socks_port").is_some_and(|value| !value.is_null());
        let settings = match kind {
            "amnezia" => "interface mtu dns",
            "warp" => "interface mtu sni license_configured bootstrap_method dns",
            "zapret" => "queue_num strategy dns",
            "telegram_ws" => "socks_port mtproto_port fallback underlay dc_ips",
            "vless" if xray => "dns socks_port",
            "vless"
            | "vmess"
            | "shadowsocks"
            | "trojan"
            | "anytls"
            | "socks"
            | "http"
            | "ssh"
            | "shadowtls"
            | subscription::KIND => "dns",
            _ => return Err("Invalid or duplicate method"),
        };
        if settings == "dns" || xray {
            validate_proxy(row, ports, xray)?;
        }
        if !permitted(row, settings) {
            return Err("Settings do not belong to the selected method kind");
        }
        if id == "direct" || methods.insert(id, row).is_some() {
            return Err("Invalid or duplicate method");
        }
        validate_shared(row)?;
        match kind {
            "warp" | "amnezia" => {
                let interface = text(row, "interface");
                network::check_interface(interface)?;
                if !interfaces.insert(interface) {
                    return Err("Methods share a network device");
                }
            }
            "zapret" => {
                row.get("queue_num")
                    .and_then(Value::as_u64)
                    .filter(|queue| (210..=241).contains(queue))
                    .filter(|queue| queues.insert(*queue))
                    .ok_or("Methods share an NFQUEUE or use an invalid queue")?;
                if row.get("strategy").is_some_and(|value| {
                    value
                        .as_str()
                        .and_then(crate::transport::zapret::mark)
                        .is_none()
                }) {
                    return Err("Unknown zapret strategy");
                }
            }
            "telegram_ws" => validate_telegram(row, ports)?,
            _ => {}
        }
    }
    validate_dependencies(&methods)?;
    Ok(methods
        .into_iter()
        .map(|(id, row)| (id, text(row, "kind")))
        .collect())
}

fn permitted(row: &Row, settings: &str) -> bool {
    row.keys().all(|key| {
        SHARED
            .split_ascii_whitespace()
            .chain(settings.split_ascii_whitespace())
            .any(|allowed| key == allowed)
    })
}

fn validate_shared(row: &Row) -> Validation {
    if row.get("label").is_some_and(|value| {
        !value.as_str().is_some_and(|label| {
            !label.is_empty() && label.chars().count() <= 128 && !label.chars().any(|c| c < ' ')
        })
    }) {
        return Err("Invalid method name");
    }
    for (key, error) in [
        ("autostart", "Invalid autostart flag"),
        ("managed", "Invalid method ownership"),
        ("license_configured", "Invalid license metadata"),
        ("enabled", "Invalid method enabled flag"),
    ] {
        check_flag(row, key, error)?;
    }
    if row.contains_key("credential_ref") && !valid_id(text(row, "credential_ref")) {
        return Err("Invalid policy identifier");
    }
    if row.get("mtu").is_some_and(|value| {
        !value
            .as_u64()
            .is_some_and(|mtu| (576..=65535).contains(&mtu))
    }) {
        return Err("Invalid method MTU");
    }
    if row.get("sni").is_some_and(|value| {
        !value.as_str().is_some_and(|name| {
            name.chars().count() <= 253
                && !name
                    .chars()
                    .any(|c| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
        })
    }) {
        return Err("Invalid TLS server name");
    }
    if let Some(dns) = row.get("dns") {
        network::validate_dns_resolver(dns, false)?;
    }
    Ok(())
}

fn validate_proxy(row: &Row, ports: &mut HashSet<u16>, xray: bool) -> Validation {
    if xray
        && !row
            .get("socks_port")
            .and_then(|value| network::port(value).ok())
            .filter(|port| (30000..32768).contains(port))
            .is_some_and(|port| ports.insert(port))
    {
        return Err("Invalid or shared xray-rust listener port");
    }
    let reference = text(row, "credential_ref");
    if !reference.strip_prefix("c_").is_some_and(|token| {
        token.len() == 32
            && token
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }) || row.get("managed").and_then(Value::as_bool) != Some(true)
        || (!xray && row.get("autostart").and_then(Value::as_bool) == Some(true))
    {
        return Err("A proxy requires an owned private profile");
    }
    Ok(())
}

fn validate_telegram(row: &Row, ports: &mut HashSet<u16>) -> Validation {
    if let Some(mapping) = row.get("dc_ips") {
        let mapping = mapping
            .as_object()
            .filter(|mapping| mapping.len() <= 7)
            .ok_or("Invalid Telegram DC overrides")?;
        if !fields(mapping, "0 1 2 3 4 5 203") || mapping.values().any(|value| !value.is_string()) {
            return Err("Invalid Telegram DC override");
        }
        if mapping.values().any(|value| network::ipv4(value).is_none()) {
            return Err("Invalid IPv4 address");
        }
    }
    for key in ["socks_port", "mtproto_port"] {
        let port = row
            .get(key)
            .ok_or("Invalid listener port")
            .and_then(network::port)?;
        if port < 1024 || !ports.insert(port) {
            return Err("Methods share a listener port");
        }
    }
    Ok(())
}

fn validate_dependencies(methods: &HashMap<&str, &Row>) -> Validation {
    let tunnel = |id| {
        methods
            .get(id)
            .is_some_and(|row| matches!(text(row, "kind"), "warp" | "amnezia"))
    };
    for row in methods
        .values()
        .filter(|row| text(row, "kind") == "telegram_ws")
    {
        let underlay = row.get("underlay").map_or(Some("direct"), Value::as_str);
        if underlay.is_none_or(|id| id != "direct" && !tunnel(id)) {
            return Err("Telegram underlay must name DIRECT, WARP or AmneziaWG");
        }
        let fallback = text(row, "fallback");
        if fallback != "direct"
            && methods
                .get(fallback)
                .is_none_or(|row| text(row, "kind") == "telegram_ws")
        {
            return Err("Telegram fallback must name DIRECT or a non-Telegram method");
        }
    }
    let mut checked = HashSet::new();
    for &method in methods.keys() {
        let mut current = method;
        let mut path = HashSet::new();
        while !checked.contains(current) {
            if !path.insert(current) {
                return Err("Invalid or cyclic registration method");
            }
            let next = methods[current]
                .get("bootstrap_method")
                .map_or(Some("direct"), Value::as_str)
                .filter(|id| *id == "direct" || tunnel(id))
                .ok_or("Invalid or cyclic registration method")?;
            if next == "direct" {
                break;
            }
            current = next;
        }
        checked.extend(path);
    }
    Ok(())
}
