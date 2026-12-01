use super::{SavedProfile, credential_path, invalid};
use crate::policy;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use reqwest::{Url, redirect};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::Path;
use std::time::Duration;

pub(crate) const KIND: &str = "vless_subscription";
const BODY_LIMIT: usize = 1 << 20;
const PROFILE_LIMIT: u64 = 3 << 20;
const SERVER_LIMIT: usize = 256;

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Subscription {
    kind: String,
    url: String,
    skipped: usize,
    pub servers: Vec<Server>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Server {
    pub id: String,
    label: String,
    pub enabled: bool,
    proxy: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    custom_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    custom_proxy: Option<Map<String, Value>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Edit {
    id: String,
    label: Option<String>,
    enabled: Option<bool>,
    link: Option<String>,
}

pub(crate) fn parent(id: &str) -> &str {
    id.split_once("--").map_or(id, |(parent, _)| parent)
}

impl Subscription {
    pub fn open(vault: &Path, method: &Value) -> io::Result<Self> {
        let reference = method["credential_ref"].as_str().unwrap_or_default();
        let bytes = policy::read_regular(&credential_path(vault, reference)?, PROFILE_LIMIT)?;
        let profile: Self = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("Invalid saved VLESS subscription"))?;
        if profile.kind != KIND {
            return Err(invalid("Private profile type mismatch"));
        }
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> io::Result<()> {
        let mut ids = HashSet::new();
        if self.servers.len() > SERVER_LIMIT
            || !self.servers.iter().any(|server| server.enabled)
            || self.servers.iter().any(|server| {
                server.id.len() != 24
                    || !server.id.bytes().all(|byte| byte.is_ascii_hexdigit())
                    || !ids.insert(&server.id)
                    || server.profile().is_err()
            })
        {
            return Err(invalid(
                "A VLESS subscription requires at least one valid enabled server",
            ));
        }
        if serde_json::to_vec(self)?.len() as u64 + 1 > PROFILE_LIMIT {
            return Err(invalid("VLESS subscription profile is too large"));
        }
        Ok(())
    }

    pub fn public(&self) -> Value {
        let servers = self
            .servers
            .iter()
            .map(|server| {
                let proxy = server.fields();
                json!({"id":server.id,"label":server.custom_label.as_ref().unwrap_or(&server.label),
                "enabled":server.enabled,"server":proxy["server"],"port":proxy["server_port"],
                "transport":proxy["transport"],"custom_link":server.custom_proxy.is_some()})
            })
            .collect::<Vec<_>>();
        json!({"servers":servers,"skipped":self.skipped})
    }

    pub fn edit(&mut self, edits: Vec<Edit>) -> io::Result<()> {
        let mut seen = HashSet::new();
        for edit in edits {
            let server = self
                .servers
                .iter_mut()
                .find(|server| server.id == edit.id)
                .filter(|_| seen.insert(edit.id))
                .ok_or_else(|| invalid("Unknown or duplicate VLESS subscription server"))?;
            if let Some(label) = edit.label {
                let label = label.trim();
                if label.chars().count() > 128 || label.chars().any(char::is_control) {
                    return Err(invalid("Invalid VLESS server name"));
                }
                server.custom_label =
                    (!label.is_empty() && label != server.label).then(|| label.to_owned());
            }
            if let Some(enabled) = edit.enabled {
                server.enabled = enabled;
            }
            if let Some(link) = edit.link {
                server.custom_proxy = if link.trim().is_empty() {
                    None
                } else {
                    Some(parse_link(link.trim())?.proxy)
                };
            }
        }
        Ok(())
    }

    pub fn download(address: Option<&str>, previous: Option<&Self>) -> io::Result<Self> {
        let address = address
            .or_else(|| previous.map(|old| old.url.as_str()))
            .ok_or_else(|| invalid("Enter an HTTPS VLESS subscription URL"))?;
        let url = Url::parse(address.trim())
            .ok()
            .filter(https)
            .ok_or_else(|| invalid("Enter an HTTPS VLESS subscription URL"))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let body = runtime.block_on(fetch(url.clone()))?;
        let mut profile = parse_body(url.to_string(), &body)?;
        if let Some(old) = previous {
            let previous: BTreeMap<_, _> = old
                .servers
                .iter()
                .map(|server| (&server.id, server))
                .collect();
            for server in &mut profile.servers {
                if let Some(old) = previous.get(&server.id) {
                    server.enabled = old.enabled;
                    server.custom_label.clone_from(&old.custom_label);
                    server.custom_proxy.clone_from(&old.custom_proxy);
                }
            }
        }
        Ok(profile)
    }
}

impl Server {
    fn fields(&self) -> &Map<String, Value> {
        self.custom_proxy.as_ref().unwrap_or(&self.proxy)
    }

    pub fn profile(&self) -> io::Result<SavedProfile> {
        SavedProfile::from_fields("vless", self.fields().clone())
    }

    pub(crate) fn host(&self) -> &str {
        self.fields()["server"].as_str().unwrap()
    }
}

fn https(url: &Url) -> bool {
    url.scheme() == "https"
        && url.has_host()
        && url.as_str().len() <= 4096
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

async fn fetch(url: Url) -> io::Result<Vec<u8>> {
    let failure = || io::Error::other("VLESS subscription HTTPS request failed");
    let client = reqwest::Client::builder()
        .no_proxy()
        .referer(false)
        .redirect(redirect::Policy::custom(|attempt| {
            if attempt.previous().len() <= 5 && https(attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("Invalid subscription redirect")
            }
        }))
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|_| failure())?;
    let mut response = client
        .get(url)
        .header("User-Agent", "v2rayN/7.0 KedrTM")
        .header("Accept", "text/plain, */*")
        .header("Accept-Encoding", "identity")
        .send()
        .await
        .map_err(|_| failure())?;
    if !response.status().is_success() {
        return Err(failure());
    }
    let oversized = || invalid("VLESS subscription exceeds 1 MiB");
    if response
        .content_length()
        .is_some_and(|size| size > BODY_LIMIT as u64)
    {
        return Err(oversized());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| failure())? {
        if chunk.len() > BODY_LIMIT - bytes.len() {
            return Err(oversized());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn parse_body(url: String, bytes: &[u8]) -> io::Result<Subscription> {
    let bad = || invalid("Subscription contains no supported VLESS servers");
    let raw = std::str::from_utf8(bytes).map_err(|_| bad())?;
    let raw = raw.trim_start_matches('\u{feff}').trim();
    let decoded;
    let list = if raw
        .lines()
        .any(|line| line.trim_start().starts_with("vless://"))
    {
        raw
    } else {
        let encoded: Vec<_> = raw
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        decoded = [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
            .iter()
            .find_map(|variant| variant.decode(&encoded).ok())
            .ok_or_else(bad)?;
        std::str::from_utf8(&decoded).map_err(|_| bad())?
    };
    let mut servers = Vec::new();
    let mut seen = HashSet::new();
    let mut skipped = 0;
    for line in list.trim_start_matches('\u{feff}').lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_link(line) {
            Ok(server) if seen.insert(server.id.clone()) => servers.push(server),
            Ok(_) => {}
            Err(_) => skipped += 1,
        }
        if servers.len() > SERVER_LIMIT {
            return Err(invalid(
                "A VLESS subscription can contain up to 256 servers",
            ));
        }
    }
    if servers.is_empty() {
        return Err(bad());
    }
    Ok(Subscription {
        kind: KIND.to_owned(),
        url,
        skipped,
        servers,
    })
}

fn parse_link(link: &str) -> io::Result<Server> {
    let bad = || invalid("Unsupported or invalid VLESS server link");
    let rest = link
        .strip_prefix("vless://")
        .filter(|rest| rest.len() <= 8192)
        .ok_or_else(bad)?;
    if rest.chars().any(char::is_control) || rest.contains('\\') {
        return Err(bad());
    }
    // The HTTPS parser normalizes DNS names and IPv6 literals in the VLESS authority.
    let url = Url::parse(&format!("https://{rest}")).map_err(|_| bad())?;
    let host = url.host().ok_or_else(bad)?.to_string();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if url.password().is_some() || url.path() != "/" {
        return Err(bad());
    }
    let mut query = BTreeMap::new();
    for (key, value) in url.query_pairs() {
        query.entry(key).or_insert(value);
    }
    let option = |key| query.get(key).map(|value| value.as_ref()).unwrap_or("");
    let transport = match option("type") {
        "" | "raw" | "tcp" => "tcp",
        "splithttp" | "xhttp" => "xhttp",
        kind @ ("grpc" | "ws" | "httpupgrade") => kind,
        _ => return Err(bad()),
    };
    if !matches!(option("headerType"), "" | "none")
        || ["fm", "ech", "pqv", "pcs", "vcn"]
            .iter()
            .any(|key| !option(key).is_empty())
    {
        return Err(bad());
    }
    let security = option("security");
    let mut fields = json!({"server":host,"server_port":url.port().unwrap_or(443),
        "uuid":url.username().to_ascii_lowercase(),"transport":transport})
    .as_object()
    .unwrap()
    .clone();
    let encryption = option("encryption");
    if !matches!(encryption, "" | "none") {
        fields.insert("vless_encryption".to_owned(), json!(encryption));
    }
    let extra = option("extra");
    if !extra.is_empty() {
        let extra = serde_json::from_str::<Value>(extra)
            .or_else(|_| serde_json::from_str(&decode_label(extra)))
            .map_err(|_| bad())?;
        if !extra.is_null() && extra.as_object().is_none_or(|fields| !fields.is_empty()) {
            fields.insert("xhttp_extra".to_owned(), extra);
        }
    }
    match security {
        "tls" | "reality" => {
            fields.insert("transport_security".to_owned(), json!(security));
        }
        "" | "none" => {}
        _ => return Err(bad()),
    }
    for (key, param) in [
        ("flow", "flow"),
        ("sni", "sni"),
        ("path", "path"),
        ("host", "host"),
        ("service_name", "serviceName"),
        ("reality_public_key", "pbk"),
        ("reality_short_id", "sid"),
        ("fingerprint", "fp"),
        ("tls_alpn", "alpn"),
    ] {
        let value = option(param);
        if !value.is_empty() {
            fields.insert(key.to_owned(), json!(value));
        }
    }
    match (transport, option("mode")) {
        ("xhttp", mode) if !mode.is_empty() => {
            fields.insert("xhttp_mode".to_owned(), json!(mode));
        }
        ("grpc", "multi") => {
            fields.insert("grpc_multi_mode".to_owned(), json!(true));
        }
        (_, "") | ("grpc", "gun") => {}
        _ => return Err(bad()),
    }
    SavedProfile::validate_value("vless", fields.clone()).map_err(|_| bad())?;
    let digest = Sha256::digest(serde_json::to_vec(&fields)?);
    let label: String = url
        .fragment()
        .map(decode_label)
        .unwrap_or_default()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(128)
        .collect();
    let label = if label.trim().is_empty() {
        host.to_owned()
    } else {
        label.trim().to_owned()
    };
    Ok(Server {
        id: hex::encode(&digest[..12]),
        label,
        enabled: true,
        proxy: fields,
        custom_label: None,
        custom_proxy: None,
    })
}

fn decode_label(fragment: &str) -> String {
    let escaped = fragment.replace('+', "%2B").replace('&', "%26");
    form_urlencoded::parse(format!("label={escaped}").as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &str = "vless://11111111-2222-4333-8444-555555555555@first.example:8443?type=raw&security=tls&sni=cdn.example&alpn=h2%2Chttp%2F1.1#%D0%A3%D0%B7%D0%B5%D0%BB+1";
    const GRPC: &str = "vless://66666666-2222-4333-8444-555555555555@[2001:db8::1]:443?type=grpc&serviceName=stream&mode=multi#Second";

    #[test]
    fn imports_plain_and_wrapped_lists_without_exposing_credentials() {
        let url = "https://example.com/sub/secret-token";
        let list = format!("{RAW}\r\n{GRPC}\r\n{RAW}\r\nss://ignored");
        let plain = parse_body(url.into(), list.as_bytes()).unwrap();
        let encoded = URL_SAFE_NO_PAD.encode(list.as_bytes());
        let wrapped = parse_body(url.into(), encoded.as_bytes()).unwrap();
        assert!(plain == wrapped);
        assert_eq!(plain.skipped, 1);
        assert_eq!(plain.servers.len(), 2);
        assert_eq!(plain.servers[0].label, "Узел+1");
        assert_eq!(plain.servers[0].fields()["tls_alpn"], "h2,http/1.1");
        assert_eq!(plain.servers[1].fields()["grpc_multi_mode"], true);
        assert_eq!(plain.servers[1].fields()["server"], "2001:db8::1");
        let safe = plain.public().to_string();
        assert!(!safe.contains("secret-token"));
        assert!(!safe.contains("11111111-2222"));
        assert!(parse_body(url.into(), b"expired subscription").is_err());
    }

    #[test]
    fn imports_encrypted_xhttp_with_extra_padding() {
        let encryption = format!(
            "mlkem768x25519plus.native.0rtt.{}",
            URL_SAFE_NO_PAD.encode([7; 1184])
        );
        let link = format!(
            "vless://11111111-2222-4333-8444-555555555555@first.example:443?type=xhttp&security=reality&sni=cdn.example&pbk={}&encryption={encryption}&extra=%257B%2522xPaddingBytes%2522%253A%252225-50%2522%257D",
            URL_SAFE_NO_PAD.encode([9; 32])
        );
        let subscription = parse_body("https://example.com/sub".into(), link.as_bytes()).unwrap();
        let profile = subscription.servers[0].profile().unwrap();
        assert_eq!(profile.text("vless_encryption"), encryption);
        assert_eq!(
            profile.value("xhttp_extra").unwrap()["xPaddingBytes"],
            "25-50"
        );
        let public = subscription.public();
        assert_eq!(public["skipped"], 0);
        assert!(!public.to_string().contains(&encryption));
        assert!(parse_link(&link.replace("xPaddingBytes", "downloadSettings")).is_err());
    }

    #[test]
    fn edits_and_restores_servers_without_changing_their_identity() {
        let list = format!("{RAW}\n{GRPC}");
        let mut profile = parse_body("https://example.com/sub".into(), list.as_bytes()).unwrap();
        let id = profile.servers[0].id.clone();
        profile
            .edit(vec![Edit {
                id: id.clone(),
                label: Some("Custom".into()),
                enabled: Some(false),
                link: Some(GRPC.into()),
            }])
            .unwrap();
        let public = profile.public();
        assert_eq!(public["servers"][0]["id"], id);
        assert_eq!(public["servers"][0]["label"], "Custom");
        assert_eq!(public["servers"][0]["server"], "2001:db8::1");
        assert_eq!(public["servers"][0]["enabled"], false);
        profile
            .edit(vec![Edit {
                id,
                label: Some(String::new()),
                enabled: None,
                link: Some(String::new()),
            }])
            .unwrap();
        assert_eq!(profile.public()["servers"][0]["server"], "first.example");
    }
}
