use crate::capture::BYPASS_MARK;
use crate::policy;
use crate::transport::compat::{self, Adapter};
use crate::transport::profiles::{
    SavedProfile, invalid,
    subscription::{self, Subscription},
};
use crate::transport::upstream;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

struct Config {
    document: Value,
    listeners: BTreeMap<String, u16>,
    adapters: Vec<Adapter>,
}

pub fn write(policy_path: &Path, vault: &Path, executable: &Path, output: &Path) -> io::Result<()> {
    let (_, policy) = policy::load_file(policy_path)?;
    let config = compile(&policy, vault, None, |_| true)?;
    let directory = output_parent(output);
    let mut staged = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer_pretty(staged.as_file_mut(), &config.document)?;
    staged.as_file_mut().write_all(b"\n")?;
    staged.as_file().sync_all()?;
    upstream::check_config(executable, staged.path())?;
    staged.persist_noclobber(output)?;
    println!("{}", json!({"listeners": config.listeners}));
    Ok(())
}

pub fn write_bundle(
    policy_path: &Path,
    vault: &Path,
    executable: &Path,
    compat_executable: &Path,
    output: &Path,
) -> io::Result<()> {
    let manifest = build_bundle(policy_path, vault, executable, compat_executable, output)?;
    println!("{manifest}");
    Ok(())
}

pub(crate) fn build_bundle(
    policy_path: &Path,
    vault: &Path,
    executable: &Path,
    compat_executable: &Path,
    output: &Path,
) -> io::Result<Value> {
    let (_, policy) = policy::load_file(policy_path)?;
    build_selected(
        &policy,
        vault,
        executable,
        compat_executable,
        output,
        |_| true,
    )
}

pub(crate) fn build_selected(
    policy: &Value,
    vault: &Path,
    executable: &Path,
    compat_executable: &Path,
    output: &Path,
    include: impl Fn(&Value) -> bool,
) -> io::Result<Value> {
    let parent = output_parent(output).canonicalize()?;
    let name = output
        .file_name()
        .ok_or_else(|| invalid("Missing bundle name"))?;
    let output = parent.join(name);
    let config = compile(policy, vault, Some(&output), include)?;
    let staged = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&parent)?;
    let core_config = staged.path().join("xray.json");
    write_json(&core_config, &config.document)?;
    upstream::check_config(executable, &core_config)?;

    let mut adapters = BTreeMap::new();
    let mut programs = BTreeMap::new();
    for adapter in config.adapters {
        let path = staged.path().join(format!("compat-{}.json", adapter.id));
        if let Some((key_path, content)) = adapter.ssh_key {
            let path = staged.path().join(key_path.file_name().unwrap());
            let mut key = new_private_file(&path)?;
            key.write_all(content.as_bytes())?;
            if !content.ends_with('\n') {
                key.write_all(b"\n")?;
            }
            key.sync_all()?;
        }
        write_json(&path, &adapter.config)?;
        if matches!(adapter.program, "compat" | "shadow3") {
            compat::check_config(compat_executable, adapter.program, staged.path(), &path)?;
        }
        programs.insert(adapter.id.clone(), adapter.program);
        adapters.insert(adapter.id, adapter.port);
    }
    let manifest = json!({
        "listeners": config.listeners, "adapters": adapters, "adapter_programs": programs,
    });
    write_json(&staged.path().join("listeners.json"), &manifest)?;
    File::open(staged.path())?.sync_all()?;
    publish_bundle(staged.path(), &output)?;
    let _ = staged.keep();
    File::open(parent)?.sync_all()?;
    Ok(manifest)
}

pub(crate) fn write_managed(
    policy: &Value,
    method: &Value,
    vault: &Path,
    executable: &Path,
    output: &Path,
) -> io::Result<()> {
    let mut desired = policy.clone();
    let mut selected = method.clone();
    selected["enabled"] = json!(true);
    desired["methods"] = json!([selected]);
    let config = compile(&desired, vault, None, |_| true)?;
    let mut staged = tempfile::NamedTempFile::new_in(output_parent(output))?;
    serde_json::to_writer(staged.as_file_mut(), &config.document)?;
    staged.as_file().sync_all()?;
    upstream::check_config(executable, staged.path())?;
    staged.persist_noclobber(output)?;
    File::open(output_parent(output))?.sync_all()
}

fn output_parent(output: &Path) -> &Path {
    output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn publish_bundle(staged: &Path, output: &Path) -> io::Result<()> {
    let source = CString::new(staged.as_os_str().as_bytes())?;
    let destination = CString::new(output.as_os_str().as_bytes())?;
    // Linux offers an atomic directory rename that refuses existing output.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn new_private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .mode(0o600)
        .write(true)
        .create_new(true)
        .open(path)
}

fn write_json(path: &Path, value: &Value) -> io::Result<()> {
    let mut file = new_private_file(path)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()
}

fn compile(
    policy: &Value,
    vault: &Path,
    bundle: Option<&Path>,
    include: impl Fn(&Value) -> bool,
) -> io::Result<Config> {
    let (mut reserved, _) =
        policy::network::validate(policy["network"].as_object().unwrap()).map_err(invalid)?;
    let methods = policy["methods"].as_array().unwrap();
    for method in methods {
        if let Some(port) = field_port(method, "socks_port") {
            reserved.insert(port);
        }
        if let Some(port) = field_port(method, "mtproto_port") {
            reserved.insert(port);
        }
    }
    let mut available = (30000..32768).filter(|port| !reserved.contains(port));
    let mut inbounds = Vec::new();
    let mut outbounds = vec![json!({"tag":"kedrtm-unused","protocol":"blackhole"})];
    let mut rules = Vec::new();
    let mut balancers = Vec::new();
    let mut listeners = BTreeMap::new();
    let mut adapters = Vec::new();
    for method in methods {
        let kind = method["kind"].as_str().unwrap();
        if !include(method)
            || method["enabled"] == false
            || matches!(kind, "warp" | "amnezia" | "zapret" | "telegram_ws")
        {
            continue;
        }
        let id = method["id"].as_str().unwrap();
        if kind == subscription::KIND {
            let profile = Subscription::open(vault, method)?;
            let mut selector = Vec::new();
            for server in profile.servers.iter().filter(|server| server.enabled) {
                let node = format!("{id}--{}", server.id);
                let port = available
                    .next()
                    .ok_or_else(|| invalid("No private xray-rust listener port available"))?;
                let inbound = format!("kedrtm-local-{node}");
                let outbound = format!("method-{node}");
                outbounds.push(render_outbound(&server.profile()?, &outbound, None)?);
                inbounds.push(socks_inbound(&inbound, port, true));
                rules.push(json!({"type":"field","inboundTag":[inbound],"outboundTag":outbound}));
                selector.push(outbound);
                listeners.insert(node, port);
            }
            let port = available
                .next()
                .ok_or_else(|| invalid("No private xray-rust listener port available"))?;
            let inbound = format!("kedrtm-local-{id}");
            let pool = format!("pool-{id}");
            inbounds.push(socks_inbound(&inbound, port, true));
            rules.push(json!({"type":"field","inboundTag":[inbound],"balancerTag":pool}));
            balancers
                .push(json!({"tag":pool, "selector":selector, "strategy":{"type":"roundRobin"}}));
            listeners.insert(id.to_owned(), port);
            continue;
        }
        let credential = method["credential_ref"].as_str().unwrap();
        let profile = SavedProfile::open(vault, credential, kind)?;
        let port = field_port(method, "socks_port")
            .or_else(|| available.next())
            .ok_or_else(|| invalid("No private xray-rust listener port available"))?;
        let inbound = format!("kedrtm-local-{id}");
        let outbound = format!("method-{id}");
        if compat::required(&profile) {
            let directory = bundle.ok_or_else(|| invalid("This policy requires a proxy bundle"))?;
            let adapter_port = available
                .next()
                .ok_or_else(|| invalid("No private compatibility listener port available"))?;
            let mut adapter = compat::compile(
                id,
                &profile,
                adapter_port,
                directory.join(format!("compat-{id}.key")),
            )?;
            let chain_ss = profile.kind() == "shadowtls" && profile.text("method") == "aes-192-gcm";
            if chain_ss || compat::legacy_upgrade(&profile) {
                let port = available
                    .next()
                    .ok_or_else(|| invalid("No port for chained adapter"))?;
                adapter.id = format!("{id}-transport");
                adapters.push(adapter);
                adapter = if chain_ss {
                    compat::ss192_over_carrier(id, port, adapter_port, profile.text("password"))?
                } else {
                    compat::vmess_over_carrier(id, &profile, port, adapter_port)?
                };
            }
            if matches!(adapter.program, "carrier" | "shadow3") {
                outbounds.push(render_outbound(&profile, &outbound, Some(adapter_port))?);
            } else {
                outbounds.push(json!({
                    "tag": outbound,
                    "protocol": "socks",
                    "settings": {"address": "127.0.0.1", "port": adapter.port},
                    "streamSettings": {"sockopt": {"mark": BYPASS_MARK}},
                }));
            }
            adapters.push(adapter);
        } else {
            outbounds.push(render_outbound(&profile, &outbound, None)?);
        }
        inbounds.push(socks_inbound(
            &inbound,
            port,
            !matches!(kind, "http" | "ssh" | "shadowtls"),
        ));
        rules.push(json!({"type":"field","inboundTag":[inbound],"outboundTag":outbound}));
        listeners.insert(id.to_owned(), port);
    }
    if inbounds.is_empty() {
        return Err(invalid("No enabled proxy profile for xray-rust"));
    }
    // Keep the normal five-minute idle window while a client that finished
    // its upload is still waiting for a response.
    let mut document = json!({
        "log": {"loglevel":"warning"},
        "policy": {"levels":{"0":{"downlinkOnly":300}}},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules":rules}
    });
    if !balancers.is_empty() {
        document["routing"]["balancers"] = json!(balancers);
    }
    Ok(Config {
        document,
        listeners,
        adapters,
    })
}

/// Check optional link settings in one run against the installed module.
/// Older modules can reject newer TLS keys without losing the entire list.
pub(crate) fn check_subscription(executable: &Path, feed: &mut Subscription) -> io::Result<()> {
    let outbounds = feed
        .servers
        .iter()
        .map(|server| render_outbound(&server.profile()?, &format!("node-{}", server.id), None))
        .collect::<io::Result<Vec<_>>>()?;
    let config = tempfile::NamedTempFile::new()?;
    serde_json::to_writer(
        config.as_file(),
        &json!({
            "inbounds":[socks_inbound("kedrtm-local-check", 1080, true)],
            "outbounds":outbounds,
        }),
    )?;
    feed.skip_rejected(upstream::rejected_outbounds(executable, config.path())?)
}

fn socks_inbound(tag: &str, port: u16, udp: bool) -> Value {
    json!({"tag":tag,"protocol":"socks","listen":"127.0.0.1","port":port,
        "settings":{"auth":"noauth","udp":udp}})
}

fn field_port(value: &Value, name: &str) -> Option<u16> {
    value[name].as_u64().and_then(|port| port.try_into().ok())
}

fn render_outbound(
    profile: &SavedProfile,
    tag: &str,
    local_carrier: Option<u16>,
) -> io::Result<Value> {
    let kind = if local_carrier.is_some() && profile.kind() == "shadowtls" {
        "shadowsocks"
    } else {
        profile.kind()
    };
    let (server, port) = match local_carrier {
        Some(port) => ("127.0.0.1", port),
        None => (profile.text("server"), profile.port()),
    };
    let mut settings = Map::from_iter([
        ("address".to_owned(), json!(server)),
        ("port".to_owned(), json!(port)),
    ]);
    match kind {
        "vless" => {
            settings.insert("id".into(), json!(profile.text("uuid")));
            settings.insert(
                "encryption".into(),
                json!(default_text(profile.text("vless_encryption"), "none")),
            );
            if !profile.text("flow").is_empty() {
                settings.insert("flow".into(), json!(profile.text("flow")));
            }
        }
        "vmess" => {
            if profile
                .value("alter_id")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                != 0
            {
                return Err(invalid(
                    "Legacy VMess AlterID requires a compatibility transport",
                ));
            }
            settings.insert("id".into(), json!(profile.text("uuid")));
            let security = default_text(profile.text("security"), "auto");
            settings.insert("security".into(), json!(security));
        }
        "shadowsocks" => {
            if profile.text("method") == "aes-192-gcm" {
                return Err(invalid(
                    "Shadowsocks AES-192-GCM requires a compatibility transport",
                ));
            }
            settings.insert("method".into(), json!(profile.text("method")));
            settings.insert("password".into(), json!(profile.text("password")));
        }
        "trojan" => {
            settings.insert("password".into(), json!(profile.text("password")));
        }
        "http" | "socks" => {
            let username = profile.text("username");
            if !username.is_empty() {
                settings.insert("user".into(), json!(username));
                settings.insert("pass".into(), json!(profile.text("password")));
            }
        }
        "anytls" | "ssh" | "shadowtls" => {
            return Err(invalid("Proxy kind requires a compatibility transport"));
        }
        _ => return Err(invalid("Invalid proxy profile kind")),
    }

    let stream = if local_carrier.is_some() {
        json!({"network":"raw","sockopt":{"mark":BYPASS_MARK}})
    } else {
        render_stream(profile)?
    };
    Ok(json!({"tag":tag,"protocol":kind,"settings":settings,"streamSettings":stream}))
}

fn render_stream(profile: &SavedProfile) -> io::Result<Value> {
    let transport = match profile.text("transport") {
        "" | "tcp" => "raw",
        "http" => {
            return Err(invalid(
                "Legacy HTTP/2 carrier requires a compatibility transport",
            ));
        }
        transport => transport,
    };
    let security = if profile.text("transport_security") == "reality" {
        "reality"
    } else if profile.uses_tls() {
        "tls"
    } else {
        "none"
    };
    let mut stream =
        json!({"network":transport,"security":security,"sockopt":{"mark":BYPASS_MARK}});
    if let Some(mask) = profile.value("finalmask") {
        stream["finalmask"] = mask.clone();
    }
    if security == "reality" {
        stream["realitySettings"] = json!({"serverName":profile.text("sni"),"publicKey":profile.text("reality_public_key"),
            "shortId":profile.text("reality_short_id"),"fingerprint":default_text(profile.text("fingerprint"),"chrome")});
        for (field, key) in [
            ("reality_mldsa65_verify", "mldsa65Verify"),
            ("reality_spider_x", "spiderX"),
        ] {
            if !profile.text(field).is_empty() {
                stream["realitySettings"][key] = json!(profile.text(field));
            }
        }
    } else if security == "tls" {
        let mut settings = Map::new();
        for (field, key) in [
            ("sni", "serverName"),
            ("fingerprint", "fingerprint"),
            ("tls_pinned_peer_cert_sha256", "pinnedPeerCertSha256"),
            ("tls_verify_peer_cert_by_name", "verifyPeerCertByName"),
            ("tls_cipher_suites", "cipherSuites"),
            ("tls_ech_config_list", "echConfigList"),
            ("tls_ech_query", "echForceQuery"),
        ] {
            if !profile.text(field).is_empty() {
                settings.insert(key.to_owned(), json!(profile.text(field)));
            }
        }
        if !profile.text("tls_alpn").is_empty() {
            settings.insert(
                "alpn".to_owned(),
                json!(profile.text("tls_alpn").split(',').collect::<Vec<_>>()),
            );
        }
        if !settings.is_empty() {
            stream["tlsSettings"] = Value::Object(settings);
        }
    }
    let path = default_text(profile.text("path"), "/");
    let host = profile.text("host");
    match transport {
        "xhttp" => {
            stream["xhttpSettings"] = json!({"path":path,"host":host,"mode":default_text(profile.text("xhttp_mode"),"auto")});
            if let Some(extra) = profile.value("xhttp_extra") {
                stream["xhttpSettings"]["extra"] = extra.clone();
            }
        }
        "kcp" => {
            for (field, key) in [("kcp_mtu", "mtu"), ("kcp_tti", "tti")] {
                if let Some(value) = profile.value(field) {
                    stream["kcpSettings"][key] = value.clone();
                }
            }
        }
        "grpc" => {
            stream["grpcSettings"] = json!({"serviceName":profile.text("service_name")});
            if !profile.text("grpc_authority").is_empty() {
                stream["grpcSettings"]["authority"] = json!(profile.text("grpc_authority"));
            }
            if let Some(mode) = profile.value("grpc_multi_mode") {
                stream["grpcSettings"]["multiMode"] = mode.clone();
            }
        }
        "ws" | "httpupgrade" => {
            let key = if transport == "ws" {
                "wsSettings"
            } else {
                "httpupgradeSettings"
            };
            stream[key] = json!({"path":path});
            if let Some(period) = profile.value("ws_heartbeat_period") {
                stream[key]["heartbeatPeriod"] = period.clone();
            }
            if !host.is_empty() {
                stream[key]["host"] = json!(host);
            }
        }
        _ => {}
    }
    Ok(stream)
}

fn default_text<'a>(value: &'a str, default: &'a str) -> &'a str {
    if value.is_empty() { default } else { value }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

    #[test]
    fn renders_tls_and_transport_options_in_their_own_blocks() {
        let hash = "ab".repeat(32);
        let mut fields = json!({
            "server":"first.example", "server_port":443, "sni":"cdn.example",
            "uuid":"11111111-2222-4333-8444-555555555555", "transport":"grpc",
            "transport_security":"tls", "grpc_authority":"cdn.test:443",
            "tls_pinned_peer_cert_sha256":hash, "tls_verify_peer_cert_by_name":"a.test,b.test",
            "tls_cipher_suites":"TLS_AES_128_GCM_SHA256",
            "finalmask":{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"100-200","delay":"1-2"}}]}
        });
        let stream = |fields: &Value| {
            render_stream(
                &SavedProfile::from_fields("vless", fields.as_object().unwrap().clone()).unwrap(),
            )
            .unwrap()
        };
        let grpc = stream(&fields);
        assert_eq!(grpc["grpcSettings"]["authority"], "cdn.test:443");
        assert_eq!(grpc["tlsSettings"]["pinnedPeerCertSha256"], hash);
        assert_eq!(grpc["tlsSettings"]["verifyPeerCertByName"], "a.test,b.test");
        assert_eq!(
            grpc["tlsSettings"]["cipherSuites"],
            "TLS_AES_128_GCM_SHA256"
        );
        assert_eq!(grpc["finalmask"], fields["finalmask"]);
        fields.as_object_mut().unwrap().remove("grpc_authority");
        fields["transport"] = json!("ws");
        fields["ws_heartbeat_period"] = json!(30);
        assert_eq!(stream(&fields)["wsSettings"]["heartbeatPeriod"], 30);
    }

    #[test]
    fn renders_optional_reality_verification_key_in_xray_settings() {
        let verify = URL_SAFE_NO_PAD.encode([0xff; 1952]);
        let mut fields = json!({
            "server":"first.example", "server_port":443, "sni":"cdn.example",
            "uuid":"11111111-2222-4333-8444-555555555555", "transport":"xhttp",
            "transport_security":"reality", "reality_public_key":URL_SAFE_NO_PAD.encode([9; 32])
        });
        let stream = |fields: &Value| {
            let profile =
                SavedProfile::from_fields("vless", fields.as_object().unwrap().clone()).unwrap();
            render_stream(&profile).unwrap()
        };
        let mut expected = stream(&fields);
        assert!(expected["realitySettings"].get("mldsa65Verify").is_none());
        fields["reality_mldsa65_verify"] = json!(verify);
        expected["realitySettings"]["mldsa65Verify"] = json!(verify);
        assert_eq!(stream(&fields), expected);
    }
}
