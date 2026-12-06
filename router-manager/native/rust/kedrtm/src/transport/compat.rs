use crate::capture::BYPASS_MARK;
use crate::transport::carrier::{self, Carrier};
use crate::transport::profiles::{SavedProfile, invalid};
use crate::transport::ss192;
use serde_json::{Map, Value, json};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub struct Adapter {
    pub id: String,
    pub port: u16,
    pub config: Value,
    pub ssh_key: Option<(PathBuf, String)>,
    pub program: &'static str,
}

pub fn required(profile: &SavedProfile) -> bool {
    matches!(profile.kind(), "anytls" | "ssh" | "shadowtls")
        || profile.text("method") == "aes-192-gcm"
        || profile.text("transport") == "http"
        || alter_id(profile) != 0
}

pub(crate) fn requires_module(vault: &Path, method: &Value) -> io::Result<bool> {
    let kind = method["kind"].as_str().unwrap_or_default();
    if !matches!(kind, "anytls" | "ssh" | "shadowtls" | "vmess") {
        return Ok(false);
    }
    let reference = method["credential_ref"]
        .as_str()
        .ok_or_else(|| invalid("Missing proxy credential reference"))?;
    let profile = SavedProfile::open(vault, reference, kind)?;
    Ok(profile_requires_module(kind, profile.fields()))
}

pub(crate) fn profile_requires_module(kind: &str, fields: &Map<String, Value>) -> bool {
    match kind {
        "shadowtls" => !matches!(
            fields.get("shadow_version").and_then(Value::as_u64),
            Some(1 | 2)
        ),
        "vmess" => fields.get("alter_id").and_then(Value::as_u64).unwrap_or(0) != 0,
        "anytls" | "ssh" => true,
        _ => false,
    }
}

pub fn legacy_upgrade(profile: &SavedProfile) -> bool {
    alter_id(profile) != 0 && profile.text("transport") == "httpupgrade"
}

fn alter_id(profile: &SavedProfile) -> u64 {
    profile
        .value("alter_id")
        .and_then(Value::as_u64)
        .unwrap_or(0)
}

pub fn compile(
    id: &str,
    profile: &SavedProfile,
    port: u16,
    key_path: PathBuf,
) -> io::Result<Adapter> {
    let kind = profile.kind();
    if kind == "shadowsocks" && profile.text("method") == "aes-192-gcm" {
        return Ok(Adapter {
            id: id.to_owned(),
            port,
            config: serde_json::to_value(ss192::Config {
                port,
                server: profile.text("server").to_owned(),
                server_port: profile.port(),
                password: profile.text("password").to_owned(),
                udp: true,
            })?,
            ssh_key: None,
            program: "ss192",
        });
    }
    let authority = || fallback_text(profile.text("host"), profile.text("server")).to_owned();
    let path = || fallback_text(profile.text("path"), "/").to_owned();
    let carrier = if profile.text("transport") == "http" && alter_id(profile) == 0 {
        Some(Carrier::H2 {
            authority: authority(),
            path: path(),
            tls: profile.uses_tls(),
        })
    } else if legacy_upgrade(profile) {
        Some(Carrier::HttpUpgrade {
            authority: authority(),
            path: path(),
            tls: profile.uses_tls(),
        })
    } else if kind == "shadowtls" {
        match profile.value("shadow_version").and_then(Value::as_u64) {
            Some(1) => Some(Carrier::ShadowV1),
            Some(2) => Some(Carrier::ShadowV2 {
                password: profile.text("shadow_password").to_owned(),
            }),
            _ => None,
        }
    } else {
        None
    };
    if let Some(carrier) = carrier {
        return Ok(Adapter {
            id: id.to_owned(),
            port,
            config: serde_json::to_value(carrier::Config {
                port,
                server: profile.text("server").to_owned(),
                server_port: profile.port(),
                sni: fallback_text(profile.text("sni"), profile.text("server")).to_owned(),
                carrier,
            })?,
            ssh_key: None,
            program: "carrier",
        });
    }
    if kind == "shadowtls" {
        let sni = fallback_text(profile.text("sni"), profile.text("server"));
        return Ok(Adapter {
            id: id.to_owned(),
            port,
            config: json!({
                "port": port, "server": profile.text("server"), "server_port": profile.port(),
                "sni": sni, "password": profile.text("shadow_password"), "mark": BYPASS_MARK,
            }),
            ssh_key: None,
            program: "shadow3",
        });
    }
    let udp = !matches!(kind, "http" | "ssh" | "shadowtls");
    let mut remote = json!({
        "name": "remote", "type": kind,
        "server": profile.text("server"), "port": profile.port(),
    });
    let mut ssh_key = None;
    match kind {
        "anytls" => {
            remote["password"] = json!(profile.text("password"));
            remote["udp"] = json!(true);
            set_text(&mut remote, "sni", profile.text("sni"));
        }
        "ssh" => {
            remote["username"] = json!(profile.text("username"));
            remote["host-key"] = json!([profile.text("host_key")]);
            set_text(&mut remote, "password", profile.text("password"));
            let key = profile.text("private_key");
            if !key.is_empty() {
                if !key.starts_with("-----BEGIN ") {
                    return Err(invalid("SSH private key must be saved as key content"));
                }
                let path = key_path
                    .to_str()
                    .ok_or_else(|| invalid("SSH key path is not UTF-8"))?;
                remote["private-key"] = json!(path);
                set_text(
                    &mut remote,
                    "private-key-passphrase",
                    profile.text("private_key_passphrase"),
                );
                ssh_key = Some((key_path, key.to_owned()));
            }
        }
        "vmess" => configure_vmess(&mut remote, profile, false)?,
        _ => {
            return Err(invalid(
                "Profile requires an unavailable compatibility transport",
            ));
        }
    }

    Ok(socks_sidecar(id, port, udp, remote, ssh_key))
}

fn socks_sidecar(
    id: &str,
    port: u16,
    udp: bool,
    remote: Value,
    ssh_key: Option<(PathBuf, String)>,
) -> Adapter {
    let config = json!({
        "bind-address": "127.0.0.1",
        "allow-lan": false,
        "log-level": "off",
        "profile": {"store-selected": false, "store-fake-ip": false, "store-smart-stats": false},
        "dns": {"enable": false},
        "ipv6": true,
        "routing-mark": BYPASS_MARK,
        "listeners": [{
            "name": "kedrtm-compat", "type": "socks", "listen": "127.0.0.1", "port": port, "udp": udp
        }],
        "proxies": [remote],
        "rules": ["MATCH,remote"],
    });
    Adapter {
        id: id.to_owned(),
        port,
        config,
        ssh_key,
        program: "compat",
    }
}

pub fn vmess_over_carrier(
    id: &str,
    profile: &SavedProfile,
    port: u16,
    remote_port: u16,
) -> io::Result<Adapter> {
    let mut remote =
        json!({ "name": "remote", "type": "vmess", "server": "127.0.0.1", "port": remote_port });
    configure_vmess(&mut remote, profile, true)?;
    Ok(socks_sidecar(id, port, true, remote, None))
}

fn configure_vmess(
    remote: &mut Value,
    profile: &SavedProfile,
    local_carrier: bool,
) -> io::Result<()> {
    remote["uuid"] = json!(profile.text("uuid"));
    remote["tls"] = json!(!local_carrier && profile.uses_tls());
    remote["udp"] = json!(true);
    remote["alter-id"] = json!(alter_id(profile));
    let cipher = profile.text("security");
    remote["cipher"] = json!(fallback_text(cipher, "auto"));
    if local_carrier {
        return Ok(());
    }
    set_text(remote, "server-name", profile.text("sni"));
    match profile.text("transport") {
        "" | "tcp" => {}
        "http" => {
            remote["network"] = json!("h2");
            let mut options = json!({});
            set_text(&mut options, "path", profile.text("path"));
            let host = profile.text("host");
            if !host.is_empty() {
                options["host"] = json!([host]);
            }
            remote["h2-opts"] = options;
        }
        "grpc" => {
            remote["network"] = json!("grpc");
            remote["grpc-opts"] = json!({"grpc-service-name": profile.text("service_name")});
        }
        "ws" => {
            remote["network"] = json!("ws");
            let mut options = json!({});
            set_text(&mut options, "path", profile.text("path"));
            let host = profile.text("host");
            if !host.is_empty() {
                options["headers"] = json!({"Host": host});
            }
            remote["ws-opts"] = options;
        }
        _ => return Err(invalid("Unavailable compatibility carrier")),
    }
    Ok(())
}

fn set_text(document: &mut Value, name: &str, value: &str) {
    if !value.is_empty() {
        document[name] = json!(value);
    }
}

fn fallback_text<'a>(text: &'a str, default: &'a str) -> &'a str {
    if text.is_empty() { default } else { text }
}

pub fn ss192_over_carrier(id: &str, port: u16, remote: u16, password: &str) -> io::Result<Adapter> {
    Ok(Adapter {
        id: id.to_owned(),
        port,
        config: serde_json::to_value(ss192::Config {
            port,
            server: "127.0.0.1".to_owned(),
            server_port: remote,
            password: password.to_owned(),
            udp: false,
        })?,
        ssh_key: None,
        program: "ss192",
    })
}

pub fn check_config(
    executable: &Path,
    program: &str,
    directory: &Path,
    config: &Path,
) -> io::Result<()> {
    let mut command = Command::new(executable);
    if program == "shadow3" {
        command.arg("--kedrtm-shadow3");
    }
    let status = command
        .arg("--test-config")
        .arg("--strict-config")
        .arg("--directory")
        .arg(directory)
        .arg("--config")
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(invalid("Compatibility transport rejected the profile"));
    }
    Ok(())
}
