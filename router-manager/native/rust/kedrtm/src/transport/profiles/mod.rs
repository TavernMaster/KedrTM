use crate::policy;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub(crate) mod awg;
pub(crate) mod subscription;

const CREDENTIAL_LIMIT: u64 = 70_000;
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
pub struct SavedProfile {
    kind: String,
    proxy: Map<String, Value>,
}

impl SavedProfile {
    pub fn validate_value(kind: &str, proxy: Map<String, Value>) -> io::Result<()> {
        Self::from_fields(kind, proxy).map(drop)
    }

    pub(super) fn from_fields(kind: &str, proxy: Map<String, Value>) -> io::Result<Self> {
        let profile = Self {
            kind: kind.to_owned(),
            proxy,
        };
        profile.validate().map_err(invalid)?;
        Ok(profile)
    }

    pub fn fields(&self) -> &Map<String, Value> {
        &self.proxy
    }

    pub fn open(vault: &Path, reference: &str, kind: &str) -> io::Result<Self> {
        let path = credential_path(vault, reference)?;
        let raw = policy::read_regular(&path, CREDENTIAL_LIMIT)?;
        let profile: Self =
            serde_json::from_slice(&raw).map_err(|_| invalid("Invalid saved proxy profile"))?;
        if profile.kind != kind {
            return Err(invalid("Private profile type mismatch"));
        }
        profile.validate().map_err(invalid)?;
        Ok(profile)
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn text(&self, key: &str) -> &str {
        self.proxy
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    pub fn value(&self, key: &str) -> Option<&Value> {
        self.proxy.get(key)
    }

    pub fn port(&self) -> u16 {
        self.value("server_port")
            .and_then(Value::as_u64)
            .and_then(|value| value.try_into().ok())
            .unwrap()
    }

    pub fn uses_tls(&self) -> bool {
        matches!(self.kind(), "anytls" | "shadowtls")
            || (self.kind() == "vless" && !self.text("transport_security").is_empty())
            || self
                .value("tls")
                .and_then(Value::as_bool)
                .unwrap_or(self.kind() == "trojan")
    }

    fn validate(&self) -> Result<()> {
        let fields = match self.kind() {
            "vless" => {
                "uuid flow transport_security vless_encryption fingerprint finalmask \
                 reality_public_key reality_short_id reality_mldsa65_verify reality_spider_x \
                 tls_alpn tls_pinned_peer_cert_sha256 tls_verify_peer_cert_by_name \
                 tls_cipher_suites tls_ech_config_list tls_ech_query xhttp_mode xhttp_extra \
                 grpc_multi_mode grpc_authority ws_heartbeat_period kcp_mtu kcp_tti"
            }
            "vmess" => "uuid security alter_id",
            "trojan" | "anytls" => "password",
            "shadowsocks" => "method password",
            "http" | "socks" => "username password",
            "ssh" => "username password private_key private_key_passphrase host_key",
            "shadowtls" => "method password shadow_version shadow_password",
            _ => return Err("Invalid proxy profile"),
        };
        let streaming = matches!(self.kind(), "vless" | "vmess" | "trojan");
        let has_tls = !matches!(self.kind(), "ssh" | "socks" | "shadowsocks");
        let allowed = self.proxy.keys().all(|key| match key.as_str() {
            "server" | "server_port" => true,
            "transport" | "path" | "host" | "service_name" => streaming,
            "tls" | "sni" => has_tls,
            _ => fields.split_ascii_whitespace().any(|field| field == key),
        });
        if !valid_host(self.text("server")) || !allowed {
            return Err("Invalid proxy fields or server address");
        }
        if !self
            .value("server_port")
            .and_then(Value::as_u64)
            .is_some_and(|port| (1..=65535).contains(&port))
        {
            return Err("Invalid proxy port");
        }
        for (key, value) in &self.proxy {
            if matches!(
                key.as_str(),
                "server_port"
                    | "tls"
                    | "alter_id"
                    | "shadow_version"
                    | "grpc_multi_mode"
                    | "xhttp_extra"
                    | "finalmask"
                    | "ws_heartbeat_period"
                    | "kcp_mtu"
                    | "kcp_tti"
            ) {
                continue;
            }
            let limit = match key.as_str() {
                "private_key" => 16_384,
                "vless_encryption" => 8192,
                _ => 4096,
            };
            if !value.as_str().is_some_and(|text| {
                text.len() <= limit
                    && !text.chars().any(|c| {
                        c.is_control() && !(key == "private_key" && matches!(c, '\n' | '\r'))
                    })
            }) {
                return Err("Invalid proxy field");
            }
        }
        if self.value("tls").is_some_and(|tls| !tls.is_boolean()) {
            return Err("Invalid proxy TLS setting");
        }
        let sni = self.text("sni");
        if !sni.is_empty() && (!self.uses_tls() || !valid_host(sni)) {
            return Err("Invalid proxy TLS server name");
        }
        if streaming {
            self.validate_transport()?;
        }
        self.validate_authentication()
    }

    fn validate_transport(&self) -> Result<()> {
        let transport = self.text("transport");
        if !(matches!(
            transport,
            "" | "tcp" | "ws" | "grpc" | "http" | "httpupgrade"
        ) || self.kind() == "vless" && matches!(transport, "xhttp" | "kcp"))
        {
            return Err("Unsupported proxy transport");
        }
        let path = self.text("path");
        let host = self.text("host");
        let http = matches!(transport, "ws" | "http" | "httpupgrade" | "xhttp");
        if !path.is_empty() && (!http || !path.starts_with('/') || path.contains([' ', '#'])) {
            return Err("Invalid transport path");
        }
        if !host.is_empty() && (!http || !valid_host(host)) {
            return Err("Invalid transport host");
        }
        if !self.text("service_name").is_empty() && transport != "grpc" {
            return Err("Service name requires gRPC");
        }
        if self.kind() == "vless" {
            self.validate_vless()?;
            let flow = self.text("flow");
            if !flow.is_empty()
                && (!matches!(flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443")
                    || matches!(self.text("vless_encryption"), "" | "none")
                        && (!self.uses_tls() || !matches!(transport, "" | "tcp" | "kcp")))
            {
                return Err("Invalid VLESS flow or transport for XTLS Vision");
            }
        }
        Ok(())
    }

    fn validate_vless(&self) -> Result<()> {
        let security = self.text("transport_security");
        let transport = self.text("transport");
        let mode = self.text("xhttp_mode");
        if !matches!(security, "" | "tls" | "reality") {
            return Err("Invalid VLESS transport security");
        }
        if !mode.is_empty()
            && (transport != "xhttp"
                || !matches!(mode, "auto" | "stream-one" | "stream-up" | "packet-up"))
        {
            return Err("Invalid XHTTP mode");
        }
        if transport == "xhttp" && security.is_empty() {
            return Err("XHTTP requires TLS or REALITY");
        }
        if self
            .value("xhttp_extra")
            .is_some_and(|extra| transport != "xhttp" || !valid_xhttp_extra(extra))
        {
            return Err("Invalid XHTTP extra settings");
        }
        let encryption = self.text("vless_encryption");
        if !matches!(encryption, "" | "none") && !valid_vless_encryption(encryption) {
            return Err("Invalid VLESS encryption settings");
        }
        if self
            .value("finalmask")
            .is_some_and(|mask| !valid_finalmask(mask))
        {
            return Err("Invalid VLESS FinalMask settings");
        }
        let authority = self.text("grpc_authority");
        if !authority.is_empty()
            && (transport != "grpc"
                || !authority.bytes().all(|c| c.is_ascii_graphic())
                || authority.contains(['/', '#', '?', '@']))
        {
            return Err("Invalid gRPC authority");
        }
        if self.value("ws_heartbeat_period").is_some_and(|period| {
            transport != "ws" || !period.as_u64().is_some_and(|n| n <= u32::MAX.into())
        }) {
            return Err("Invalid WebSocket heartbeat period");
        }
        for (field, range) in [("kcp_mtu", 21..=8192), ("kcp_tti", 10..=1000)] {
            if self.value(field).is_some_and(|value| {
                transport != "kcp" || !value.as_u64().is_some_and(|n| range.contains(&n))
            }) {
                return Err("Invalid mKCP MTU or TTI");
            }
        }
        self.validate_vless_tls()?;
        let fingerprint = self.text("fingerprint");
        let key = self.text("reality_public_key");
        let short_id = self.text("reality_short_id");
        let verify = self.text("reality_mldsa65_verify");
        if self
            .value("grpc_multi_mode")
            .is_some_and(|value| transport != "grpc" || !value.is_boolean())
        {
            return Err("Invalid gRPC mode");
        }
        // The installed Xray module validates the actual fingerprint catalog,
        // which also includes versioned browser profiles.
        if !fingerprint.is_empty()
            && (!self.uses_tls()
                || fingerprint.len() > 64
                || (security == "reality" && fingerprint.eq_ignore_ascii_case("unsafe"))
                || !fingerprint
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')))
        {
            return Err("Select a supported TLS fingerprint");
        }
        let alpn = self.text("tls_alpn");
        if !alpn.is_empty()
            && (security == "reality"
                || !self.uses_tls()
                || !alpn.split(',').all(|value| {
                    !value.is_empty()
                        && value.len() <= 255
                        && value.bytes().all(|byte| byte.is_ascii_graphic())
                }))
        {
            return Err("Invalid VLESS TLS ALPN");
        }
        let spider = self.text("reality_spider_x");
        if !spider.is_empty() && !spider.starts_with('/') {
            return Err("Invalid REALITY spider path");
        }
        if security != "reality" {
            return if !key.is_empty()
                || !short_id.is_empty()
                || !verify.is_empty()
                || !spider.is_empty()
            {
                Err("REALITY settings require REALITY transport security")
            } else {
                Ok(())
            };
        }
        if !matches!(transport, "" | "tcp" | "xhttp" | "grpc") || self.text("sni").is_empty() {
            return Err("REALITY requires RAW, XHTTP or gRPC and a server name (SNI)");
        }
        if !URL_SAFE_NO_PAD.decode(key).is_ok_and(|key| key.len() == 32)
            || !hex::decode(short_id).is_ok_and(|id| id.len() <= 8)
        {
            return Err("Invalid REALITY public key or short ID");
        }
        if !verify.is_empty()
            && !URL_SAFE_NO_PAD
                .decode(verify)
                .is_ok_and(|key| key.len() == 1952)
        {
            return Err("Invalid REALITY ML-DSA-65 verification key (pqv)");
        }
        Ok(())
    }

    fn validate_vless_tls(&self) -> Result<()> {
        let pins = self.text("tls_pinned_peer_cert_sha256");
        let names = self.text("tls_verify_peer_cert_by_name");
        let ech = self.text("tls_ech_config_list");
        let query = self.text("tls_ech_query");
        let ciphers = self.text("tls_cipher_suites");
        if (!self.uses_tls() || self.text("transport_security") == "reality")
            && [pins, names, ech, query, ciphers]
                .iter()
                .any(|value| !value.is_empty())
        {
            return Err("TLS settings require TLS transport security");
        }
        if !pins.is_empty()
            && !pins.split(',').all(|pin| {
                let hash = pin.trim().replace(':', "");
                hash.len() == 64 && hash.bytes().all(|c| c.is_ascii_hexdigit())
            })
        {
            return Err("Invalid TLS certificate SHA-256 fingerprint (pcs)");
        }
        if !names.is_empty()
            && !names
                .split(',')
                .map(str::trim)
                .all(|name| valid_host(name) && !name.eq_ignore_ascii_case("frommitm"))
        {
            return Err("Invalid TLS certificate verification name (vcn)");
        }
        if !query.is_empty() && (ech.is_empty() || !matches!(query, "none" | "half" | "full")) {
            return Err("Invalid ECH query mode");
        }
        if !ech.is_empty()
            && !base64::engine::general_purpose::STANDARD
                .decode(ech)
                .is_ok_and(|bytes| {
                    bytes.len() > 6
                        && usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) == bytes.len() - 2
                })
        {
            return Err("Expected a Base64 ECHConfigList");
        }
        if !ciphers.is_empty()
            && !ciphers.split(':').all(|name| {
                name.starts_with("TLS_")
                    && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            })
        {
            return Err("Invalid TLS cipher suite list");
        }
        Ok(())
    }

    fn validate_authentication(&self) -> Result<()> {
        let password = self.text("password");
        match self.kind() {
            "vless" | "vmess" => {
                let uuid = self.text("uuid");
                if uuid.len() != 36
                    || !uuid.bytes().enumerate().all(|(index, byte)| {
                        if matches!(index, 8 | 13 | 18 | 23) {
                            byte == b'-'
                        } else {
                            byte.is_ascii_hexdigit()
                        }
                    })
                {
                    return Err("Enter a valid proxy UUID");
                }
                if self.kind() == "vmess"
                    && (!matches!(
                        self.text("security"),
                        "" | "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero"
                    ) || self
                        .value("alter_id")
                        .is_some_and(|value| value.as_u64().is_none_or(|id| id > 65535)))
                {
                    return Err("Invalid VMess encryption settings");
                }
            }
            "shadowsocks" | "shadowtls" => {
                if password.is_empty()
                    || !matches!(
                        self.text("method"),
                        "aes-128-gcm"
                            | "aes-192-gcm"
                            | "aes-256-gcm"
                            | "chacha20-ietf-poly1305"
                            | "xchacha20-ietf-poly1305"
                            | "2022-blake3-aes-128-gcm"
                            | "2022-blake3-aes-256-gcm"
                            | "2022-blake3-chacha20-poly1305"
                    )
                {
                    return Err("Select a Shadowsocks cipher and enter its password");
                }
                if self.kind() == "shadowtls" {
                    let version = self.value("shadow_version").map_or(Some(3), Value::as_u64);
                    if version.is_none_or(|version| {
                        !(1..=3).contains(&version)
                            || version > 1 && self.text("shadow_password").is_empty()
                    }) {
                        return Err("Enter valid ShadowTLS settings");
                    }
                }
            }
            "trojan" | "anytls" if password.is_empty() => return Err("Enter the proxy password"),
            "http" | "socks" if self.text("username").is_empty() && !password.is_empty() => {
                return Err("Enter a username for proxy authentication");
            }
            "ssh" => {
                let key = self.text("private_key");
                if self.text("username").is_empty()
                    || self.text("host_key").is_empty()
                    || (password.is_empty() && key.is_empty())
                    || (key.is_empty() && !self.text("private_key_passphrase").is_empty())
                {
                    return Err("SSH requires a username, authentication and a server host key");
                }
            }
            _ => {}
        }
        Ok(())
    }
}

// Restrict masks to transforms on the selected endpoint. The Xray parser
// checks their ranges, sequencing and compatibility with the carrier.
fn valid_finalmask(mask: &Value) -> bool {
    mask.as_object().is_some_and(|fields| {
        fields.iter().all(|(name, value)| match name.as_str() {
            "tcp" | "udp" => value.as_array().is_some_and(|masks| {
                masks.iter().all(|entry| {
                    let kind = entry["type"].as_str().unwrap_or_default();
                    match name.as_str() {
                        "tcp" => matches!(kind, "fragment" | "header-custom" | "sudoku" | "xmc"),
                        _ => matches!(
                            kind,
                            "noise" | "header-custom" | "salamander" | "sudoku" | "mkcp-legacy"
                        ),
                    }
                })
            }),
            "quicParams" => value
                .as_object()
                .is_some_and(|params| !params.contains_key("udpHop")),
            _ => false,
        }) && serde_json::to_vec(mask).is_ok_and(|bytes| bytes.len() <= 4096)
    })
}

fn valid_xhttp_extra(extra: &Value) -> bool {
    // Keep the carrier on the profile's endpoint. An independent download
    // stack requires separate validation of its transport and socket options.
    const FIELDS: &str = "headers xPaddingBytes xPaddingObfsMode xPaddingKey xPaddingHeader xPaddingPlacement xPaddingMethod uplinkHTTPMethod sessionIDPlacement sessionIDKey sessionIDTable sessionIDLength seqPlacement seqKey uplinkDataPlacement uplinkDataKey uplinkChunkSize noGRPCHeader noSSEHeader scMaxEachPostBytes scMinPostsIntervalMs scMaxConcurrentPosts scMaxBufferedPosts scStreamUpServerSecs serverMaxHeaderBytes h2Params xmux h2StreamReceiveWindow";
    extra.as_object().is_some_and(|fields| {
        fields
            .keys()
            .all(|key| FIELDS.split_ascii_whitespace().any(|field| field == key))
            && serde_json::to_vec(extra).is_ok_and(|bytes| bytes.len() <= 4096)
    })
}

fn valid_vless_encryption(value: &str) -> bool {
    let mut parts = value.split('.');
    if parts.next() != Some("mlkem768x25519plus")
        || !matches!(parts.next(), Some("native" | "xorpub" | "random"))
        || !matches!(parts.next(), Some("0rtt" | "1rtt"))
    {
        return false;
    }
    let keys = parts.skip_while(|part| part.len() < 20).collect::<Vec<_>>();
    (1..=8).contains(&keys.len())
        && keys
            .iter()
            .all(|key| matches!(key.len(), 43 | 1579) && URL_SAFE_NO_PAD.decode(key).is_ok())
}

pub(crate) fn credential_path(vault: &Path, reference: &str) -> io::Result<PathBuf> {
    if !reference
        .strip_prefix("c_")
        .is_some_and(crate::catalog::storage::version)
    {
        return Err(invalid("Method requires a saved private profile"));
    }
    Ok(vault.join(format!("{reference}.json")))
}

pub(crate) fn credential(vault: &Path, method: &Value) -> io::Result<Value> {
    let path = credential_path(vault, method["credential_ref"].as_str().unwrap_or_default())?;
    let content = policy::read_regular(&path, CREDENTIAL_LIMIT)?;
    let profile: Value = serde_json::from_slice(&content)?;
    if !profile["kind"].is_string() || profile["kind"] != method["kind"] {
        return Err(invalid("Private profile type mismatch"));
    }
    Ok(profile)
}

fn valid_host(name: &str) -> bool {
    name.parse::<IpAddr>().is_ok()
        || (name.len() <= 253
            && name.trim_end_matches('.').split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && label.as_bytes()[0].is_ascii_alphanumeric()
                    && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            }))
}

pub fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
