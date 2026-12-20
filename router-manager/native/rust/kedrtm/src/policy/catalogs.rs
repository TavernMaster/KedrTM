use super::{check_flag, fields, text, valid_id};
use base64::{Engine, engine::general_purpose::STANDARD};
use icu_normalizer::ComposingNormalizer;
use serde_json::Value;
use std::collections::HashSet;
use std::net::Ipv6Addr;
use std::path::Path;

pub(super) fn validate(rows: &[Value]) -> Result<HashSet<&str>, &'static str> {
    let mut catalog_ids = HashSet::new();
    let mut pinned = HashSet::new();
    for value in rows {
        let row = value.as_object().filter(|row| {
            fields(row, "id label collection distribution_hidden path url format fakeip download_method update_interval ownership_scope user_created icon journal_addresses")
        }).ok_or("Invalid catalog fields")?;
        check_flag(row, "user_created", "Invalid catalog origin")?;
        check_flag(row, "distribution_hidden", "Invalid rule visibility")?;
        if let Some(icon) = row.get("icon") {
            validate_icon(icon)?;
        }
        if row.get("collection").is_some_and(|value| {
            !value.as_str().is_some_and(|collection| {
                !collection.trim().is_empty()
                    && collection.chars().count() <= 64
                    && !collection.chars().any(|c| c < ' ')
            })
        }) {
            return Err("Invalid rule collection");
        }
        let id = text(row, "id");
        if let Some(addresses) = row.get("journal_addresses") {
            let addresses = addresses
                .as_array()
                .filter(|items| !items.is_empty())
                .ok_or("Invalid journal addresses")?;
            if crate::catalog::geoip::country(id).is_some() {
                return Err("Cannot pin an address to a GeoIP rule");
            }
            for value in addresses {
                let address = value.as_str().ok_or("Invalid journal address")?;
                if !valid_journal_address(address) || !pinned.insert(address) {
                    return Err("Invalid or duplicate journal address");
                }
            }
        }
        if !valid_id(id) {
            return Err("Invalid policy identifier");
        }
        let path = row.get("path");
        let url = row.get("url");
        if path.is_some() == url.is_some()
            || !catalog_ids.insert(id)
            || row
                .get("format")
                .is_some_and(|format| format != "source" && format != "binary")
            || row.get("fakeip").is_some_and(|value| !value.is_boolean())
        {
            return Err("Invalid or duplicate catalog");
        }
        if let Some(path) = path {
            if !path
                .as_str()
                .is_some_and(|path| Path::new(path).is_absolute() && !path.contains('\n'))
            {
                return Err("Invalid catalog path");
            }
        } else if !valid_url(text(row, "url")) {
            return Err("Invalid catalog URL");
        }
        if row.get("ownership_scope").is_some_and(|scope| {
            !scope.is_null()
                && !matches!(
                    scope.as_str(),
                    Some("aggregate" | "category" | "ecosystem" | "provider" | "service")
                )
        }) {
            return Err("Invalid catalog ownership scope");
        }
    }
    Ok(catalog_ids)
}

// Exact domains use the editor's '=' notation. A bare domain includes subdomains.
pub(crate) fn valid_journal_address(address: &str) -> bool {
    if let Ok(ip) = address.parse::<std::net::IpAddr>() {
        return ip.to_string() == address
            && !matches!(ip, std::net::IpAddr::V4(v4) if matches!(v4.octets(), [198, 18 | 19, ..]));
    }
    let host = address.strip_prefix('=').unwrap_or(address);
    host.len() <= 253
        && host.parse::<std::net::IpAddr>().is_err()
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

pub(crate) fn validate_icon(icon: &Value) -> Result<(), &'static str> {
    const ERROR: &str = "Invalid rule icon";
    const MAX_BYTES: usize = 12 * 1024;
    const MAX_SIDE: u32 = 48;
    let encoded = icon
        .as_str()
        .filter(|value| value.len() <= MAX_BYTES.div_ceil(3) * 4)
        .ok_or(ERROR)?;
    let png = STANDARD.decode(encoded).map_err(|_| ERROR)?;
    if png.len() > MAX_BYTES
        || png.len() < 45
        || !png.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
        || !png.ends_with(b"\0\0\0\0IEND\xaeB\x60\x82")
    {
        return Err(ERROR);
    }
    for side in png[16..24].chunks_exact(4) {
        if !(1..=MAX_SIDE).contains(&u32::from_be_bytes(side.try_into().unwrap())) {
            return Err(ERROR);
        }
    }
    Ok(())
}

pub(crate) fn valid_url(url: &str) -> bool {
    let sanitized = url.replace(['\n', '\r', '\t'], "");
    let Some((scheme, reference)) = sanitized
        .trim_start_matches(|character| character <= ' ')
        .split_once("://")
    else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let (reference, fragment) = reference.split_once('#').unwrap_or((reference, ""));
    if !fragment.is_empty() {
        return false;
    }
    let mut authority = reference.split(['/', '?']).next().unwrap_or_default();
    let normalized = authority.replace(['@', ':'], "");
    if ComposingNormalizer::new_nfkc()
        .normalize(&normalized)
        .contains(['/', '?', '#', '@', ':'])
    {
        return false;
    }
    if let Some((user, host)) = authority.rsplit_once('@') {
        if !matches!(user, "" | ":") {
            return false;
        }
        authority = host;
    }
    if authority.contains(['[', ']']) {
        return authority
            .strip_prefix('[')
            .and_then(|value| value.split_once(']'))
            .is_some_and(|(host, _)| {
                let address = host.split_once('%').map_or(host, |(address, _)| address);
                address.parse::<Ipv6Addr>().is_ok()
                    || host
                        .strip_prefix('v')
                        .and_then(|value| value.split_once('.'))
                        .is_some_and(|(version, value)| {
                            !version.is_empty()
                                && version.bytes().all(|byte| byte.is_ascii_hexdigit())
                                && !value.is_empty()
                        })
            });
    }
    authority
        .split(':')
        .next()
        .is_some_and(|host| !host.is_empty())
}
