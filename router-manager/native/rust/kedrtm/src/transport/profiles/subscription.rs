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

    pub(in crate::transport) fn skip_rejected(&mut self, rejected: Vec<usize>) -> io::Result<()> {
        let rejected: HashSet<_> = rejected.into_iter().collect();
        if rejected.is_empty() {
            return Ok(());
        }
        let mut index = 0;
        self.servers.retain(|server| {
            let skip = rejected.contains(&index) && server.custom_proxy.is_none();
            index += 1;
            self.skipped += usize::from(skip);
            !skip
        });
        if !self.servers.iter().any(|server| server.enabled) {
            return Err(invalid(
                "No enabled subscription servers supported by the installed XRay module",
            ));
        }
        Ok(())
    }

    // Older versions ignored these parameters. Match an unambiguous upgrade
    // by the old digest so it keeps the same listener, edits and enabled state.
    fn restore_edits(&mut self, old: &Self) -> io::Result<()> {
        let mut previous = BTreeMap::new();
        for server in &old.servers {
            previous.insert(server_id(&server.proxy)?, server);
        }
        let ids = self
            .servers
            .iter()
            .map(|s| s.id.clone())
            .collect::<HashSet<_>>();
        let mut upgrades = BTreeMap::new();
        for (index, server) in self.servers.iter().enumerate() {
            if previous.contains_key(&server.id) {
                continue;
            }
            let mut legacy = server.proxy.clone();
            for key in [
                "reality_spider_x",
                "grpc_authority",
                "ws_heartbeat_period",
                "tls_cipher_suites",
            ] {
                legacy.remove(key);
            }
            if legacy.len() != server.proxy.len() {
                let key = server_id(&legacy)?;
                if !ids.contains(&key) && previous.contains_key(&key) {
                    upgrades
                        .entry(key)
                        .and_modify(|candidate| *candidate = None)
                        .or_insert(Some(index));
                }
            }
        }
        for (key, index) in upgrades {
            if let Some(index) = index {
                previous.insert(self.servers[index].id.clone(), previous[&key]);
            }
        }
        for server in &mut self.servers {
            if let Some(old) = previous.get(&server.id) {
                if !ids.contains(&old.id) {
                    server.id.clone_from(&old.id);
                }
                server.enabled = old.enabled;
                server.custom_label.clone_from(&old.custom_label);
                server.custom_proxy.clone_from(&old.custom_proxy);
            }
        }
        Ok(())
    }

    pub fn download(
        address: Option<&str>,
        previous: Option<&Self>,
        executable: &Path,
    ) -> io::Result<Self> {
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
            profile.restore_edits(old)?;
        }
        crate::transport::xray_config::check_subscription(executable, &mut profile)?;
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

fn server_id(fields: &Map<String, Value>) -> io::Result<String> {
    let digest = Sha256::digest(serde_json::to_vec(fields)?);
    Ok(hex::encode(&digest[..12]))
}

fn parse_link(link: &str) -> io::Result<Server> {
    let bad = || invalid("Unsupported or invalid VLESS server link");
    let rest = link
        .strip_prefix("vless://")
        .filter(|rest| rest.len() <= 16_384)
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
    // Share links use URI escaping. A literal '+' can be part of Base64.
    let raw = url.query().unwrap_or_default().replace('+', "%2B");
    let mut query = BTreeMap::new();
    for (key, value) in form_urlencoded::parse(raw.as_bytes()) {
        let key = key.to_ascii_lowercase();
        if query.insert(key, value).is_some() {
            return Err(bad());
        }
    }
    let option = |key| query.get(key).map(|value| value.as_ref()).unwrap_or("");
    let transport = match option("type") {
        "" | "raw" | "tcp" => "tcp",
        "splithttp" | "xhttp" => "xhttp",
        "websocket" | "ws" => "ws",
        "mkcp" | "kcp" => "kcp",
        kind @ ("grpc" | "httpupgrade") => kind,
        _ => return Err(bad()),
    };
    if !matches!(option("headertype"), "" | "none")
        || !matches!(option("allowinsecure"), "" | "false" | "0")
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
    for (param, field) in [("extra", "xhttp_extra"), ("fm", "finalmask")] {
        let value = option(param);
        if !value.is_empty() {
            let object = serde_json::from_str::<Value>(value)
                .or_else(|_| serde_json::from_str(&decode_label(value)))
                .map_err(|_| bad())?;
            if param == "extra" && object.is_null() {
                continue;
            }
            if !object.as_object().ok_or_else(bad)?.is_empty() {
                fields.insert(field.to_owned(), object);
            }
        }
    }
    for (param, field) in [
        ("heartbeatperiod", "ws_heartbeat_period"),
        ("mtu", "kcp_mtu"),
        ("tti", "kcp_tti"),
    ] {
        let value = option(param);
        if value.is_empty() {
            continue;
        }
        if !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(bad());
        }
        fields.insert(
            field.into(),
            json!(value.parse::<u32>().map_err(|_| bad())?),
        );
    }
    match security {
        "tls" | "reality" => {
            fields.insert("transport_security".to_owned(), json!(security));
            if security == "reality" && option("sni").is_empty() {
                fields.insert("sni".into(), json!(host));
            }
        }
        "" | "none" => {}
        _ => return Err(bad()),
    }
    for (key, param) in [
        ("flow", "flow"),
        ("sni", "sni"),
        ("path", "path"),
        ("host", "host"),
        ("service_name", "servicename"),
        ("grpc_authority", "authority"),
        ("reality_public_key", "pbk"),
        ("reality_short_id", "sid"),
        ("reality_mldsa65_verify", "pqv"),
        ("reality_spider_x", "spx"),
        ("fingerprint", "fp"),
        ("tls_alpn", "alpn"),
        ("tls_pinned_peer_cert_sha256", "pcs"),
        ("tls_verify_peer_cert_by_name", "vcn"),
        ("tls_ech_config_list", "ech"),
        ("tls_ech_query", "echquery"),
        ("tls_cipher_suites", "cs"),
    ] {
        let value = option(param);
        if !value.is_empty() && !(security == "reality" && param == "alpn" && value == "h2") {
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
        id: server_id(&fields)?,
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
    fn imports_encrypted_reality_with_pqv_alongside_existing_servers() {
        let public_key = URL_SAFE_NO_PAD.encode([9; 32]);
        let verify = URL_SAFE_NO_PAD.encode([0xfb; 1952]);
        let encryption = URL_SAFE_NO_PAD.encode([7; 1184]);
        let endpoint = "vless://11111111-2222-4333-8444-555555555555@first.example";
        let reality = format!(
            "security=reality&sni=cdn.example&pbk={public_key}&sid=0011223344556677&fp=chrome"
        );
        let xhttp = format!(
            "{endpoint}:443?type=xhttp&{reality}&encryption=mlkem768x25519plus.native.0rtt.{encryption}&extra=%7B%22xPaddingBytes%22%3A%2225-50%22%7D"
        );
        let old = format!(
            "{endpoint}:8443?type=tcp&flow=xtls-rprx-vision&{reality}\n{xhttp}&mode=stream-up"
        );
        let list = format!("{xhttp}&mode=auto&pqv={verify}\n{old}");
        let url = "https://example.com/sub";
        let previous = parse_body(url.into(), old.as_bytes()).unwrap();
        let encoded = STANDARD.encode(list);
        let feed = parse_body(url.into(), encoded.as_bytes()).unwrap();
        assert_eq!(feed.skipped, 0);
        assert_eq!(feed.servers.len(), 3);
        assert!(feed.servers[1..] == previous.servers);
        let profile = feed.servers[0].profile().unwrap();
        assert_eq!(profile.text("reality_mldsa65_verify"), verify);
        assert_eq!(profile.text("xhttp_mode"), "auto");
        assert!(!feed.public().to_string().contains(&verify));
        let saved: Subscription =
            serde_json::from_slice(&serde_json::to_vec(&feed).unwrap()).unwrap();
        assert!(saved == feed);
    }

    #[test]
    fn skips_invalid_pqv_without_losing_other_servers() {
        let key = URL_SAFE_NO_PAD.encode([9; 32]);
        let verify = URL_SAFE_NO_PAD.encode([1; 1952]);
        let link = format!(
            "vless://11111111-2222-4333-8444-555555555555@first.example?type=tcp&security=reality&sni=cdn.example&pbk={key}"
        );
        let without = parse_link(&link).unwrap();
        assert!(without == parse_link(&format!("{link}&pqv=")).unwrap());
        for invalid in [
            format!("{link}&pqv={key}"),
            format!("{link}&pqv={verify}="),
            format!("{link}&pqv=!{}", &verify[1..]),
            format!("{link}&pqv=&pqv={verify}"),
            format!("{}&pqv={verify}", GRPC.split_once('#').unwrap().0),
            format!("{}&pqv={verify}", RAW.split_once('#').unwrap().0),
        ] {
            let list = format!("{invalid}\n{link}");
            let feed = parse_body("https://example.com/sub".into(), list.as_bytes()).unwrap();
            assert_eq!(feed.skipped, 1);
            assert_eq!(feed.servers.len(), 1);
            assert!(feed.servers[0] == without);
        }
    }

    #[test]
    fn imports_tls_and_carrier_options_without_exposing_values() {
        let hash = ["ab"; 32].join(":");
        let ech = "AD/+DQA7AAAgACAJAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAEAAQAMY292ZXIuZG9tYWluAAA=";
        let endpoint = "vless://11111111-2222-4333-8444-555555555555@first.example?security=tls";
        let ws = format!(
            "{endpoint}&type=websocket&heartbeatPeriod=30&pcs={hash}&vcn=a.test,b.test&ech={ech}&echQuery=full&cs=TLS_AES_128_GCM_SHA256"
        );
        let grpc = format!(
            "{endpoint}&TYPE=grpc&serviceName=test&Authority=cdn.test:443&mode=multi&fm=%7B%22tcp%22%3A%5B%7B%22type%22%3A%22fragment%22%7D%5D%7D"
        );
        let list = format!("{ws}\n{grpc}\n{RAW}");
        let mut feed = parse_body("https://example.com/sub".into(), list.as_bytes()).unwrap();
        assert_eq!(feed.skipped, 0);
        let first = feed.servers[0].fields();
        assert_eq!(first["transport"], "ws");
        assert_eq!(first["tls_ech_config_list"], ech);
        assert_eq!(first["tls_ech_query"], "full");
        assert_eq!(first["tls_cipher_suites"], "TLS_AES_128_GCM_SHA256");
        assert_eq!(first["tls_pinned_peer_cert_sha256"], hash);
        assert_eq!(first["tls_verify_peer_cert_by_name"], "a.test,b.test");
        assert_eq!(first["ws_heartbeat_period"], 30);
        let second = feed.servers[1].fields();
        assert_eq!(second["service_name"], "test");
        assert_eq!(second["grpc_authority"], "cdn.test:443");
        assert_eq!(second["finalmask"]["tcp"][0]["type"], "fragment");
        let public = feed.public().to_string();
        for secret in [ech, &hash, "cdn.test", "a.test", "fragment"] {
            assert!(!public.contains(secret));
        }
        feed.skip_rejected(vec![0, 0, 1]).unwrap();
        assert_eq!(feed.skipped, 2);
        assert_eq!(feed.servers.len(), 1);
        assert!(feed.servers[0] == parse_link(RAW).unwrap());
    }

    #[test]
    fn rejects_invalid_or_incompatible_link_options() {
        let endpoint = "vless://11111111-2222-4333-8444-555555555555@first.example?";
        for query in [
            "security=tls&pcs=abcd",
            "security=tls&vcn=fromMitm",
            "security=tls&vcn=cdn.example,,bad",
            "security=tls&pcs=&PCS=abcd",
            "security=tls&ech=broken",
            "security=tls&echQuery=full",
            "security=tls&allowInsecure=true",
            "security=tls&spx=%2F",
            "security=tls&fm=%7B%22sockopt%22:1%7D",
            "security=tls&fm=%7B%22udp%22:%5B%7B%22type%22:%22realm%22%7D%5D%7D",
            "security=tls&heartbeatPeriod=30",
            "security=tls&mtu=1350",
            "security=tls&type=kcp&mtu=8193",
            "security=tls&type=kcp&tti=0",
            "security=tls&type=mkcp&tti=1001",
            "security=tls&type=ws&heartbeatPeriod=-1",
            "security=tls&type=ws&authority=wrong.test",
            "security=tls&authority=bad",
            "security=none&vcn=test.example",
        ] {
            assert!(
                parse_link(&format!("{endpoint}{query}")).is_err(),
                "{query}"
            );
        }
        let kcp = parse_link(&format!("{endpoint}type=mkcp&security=tls&mtu=1350&tti=50")).unwrap();
        assert_eq!(kcp.fields()["transport"], "kcp");
        assert_eq!(kcp.fields()["kcp_mtu"], 1350);
        assert_eq!(kcp.fields()["kcp_tti"], 50);
        let pbk = URL_SAFE_NO_PAD.encode([9; 32]);
        let raw = format!(
            "{endpoint}security=reality&pbk={pbk}&flow=xtls-rprx-vision-udp443&alpn=h2&spx=%2Fpath%3Fa%3Db"
        );
        let node = parse_link(&raw).unwrap();
        assert_eq!(node.fields()["reality_spider_x"], "/path?a=b");
        assert_eq!(node.fields()["sni"], "first.example");
        assert!(parse_link(&format!("{raw}&vcn=test.example")).is_err());
    }

    #[test]
    fn newly_recognized_options_preserve_existing_server_edits_across_refreshes() {
        let feed =
            |list: String| parse_body("https://example.com/sub".into(), list.as_bytes()).unwrap();
        let mut before = feed(format!("{RAW}\n{GRPC}"));
        before.servers[1].enabled = false;
        before.servers[1].custom_label = Some("Disabled".into());
        let link = GRPC.replace("#Second", "&authority=cdn.test#Second");
        let mut first = feed(format!("{RAW}\n{link}"));
        first.restore_edits(&before).unwrap();
        assert_eq!(first.servers[1].id, before.servers[1].id);
        assert!(!first.servers[1].enabled);
        assert_eq!(first.servers[1].fields()["grpc_authority"], "cdn.test");
        let mut second = feed(format!("{RAW}\n{link}"));
        second.restore_edits(&first).unwrap();
        assert!(first == second);
        let mut split = feed(format!("{RAW}\n{GRPC}\n{link}"));
        split.restore_edits(&before).unwrap();
        assert!(!split.servers[1].enabled);
        assert!(split.servers[2].enabled);
        assert_ne!(split.servers[1].id, split.servers[2].id);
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
