//! Local setup and traffic proof for the disposable APK acceptance guests.

mod dns;
#[path = "openwrt/flows.rs"]
mod flows;
#[path = "openwrt/luci.rs"]
mod luci;
#[path = "openwrt/measure.rs"]
mod measure;
#[path = "openwrt/modules.rs"]
mod modules;
mod process;
#[path = "openwrt/rollback.rs"]
mod rollback;

use serde_json::{Value, json};
use std::env;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

const CONFIG: &str = "/etc/kedrtm/controller.json";
const ROOT: &str = "/tmp/kedrtm-fresh-qa";
const RECOVERY: &str = "/root/kedrtm-qa-recovery";
const FRESH_MARKER: (&str, &str) = (
    "/root/kedrtm-rust-fresh-guest",
    "KedrTM Rust fresh disposable guest",
);
const RECOVERY_MARKER: (&str, &str) = (
    "/root/kedrtm-rust-r103-guest",
    "KedrTM Rust isolated r103 fixture",
);

fn require(condition: bool, message: impl FnOnce() -> String) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::other(message()))
    }
}

fn guard(markers: &[(&str, &str)]) -> io::Result<()> {
    require(
        Path::new("/etc/openwrt_release").is_file()
            && markers.iter().any(|(path, expected)| {
                fs::read_to_string(path).is_ok_and(|value| value.trim() == *expected)
            }),
        || "Expected a marked disposable OpenWrt guest".into(),
    )
}

fn command(arguments: &[&str], seconds: u64) -> io::Result<Vec<u8>> {
    process::run(Command::new(arguments[0]).args(&arguments[1..]), seconds)
}

fn read_json(path: impl AsRef<Path>) -> io::Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn private_json(path: &Path, value: &Value) -> io::Result<()> {
    let mut data = serde_json::to_vec(value)?;
    data.push(b'\n');
    write_private(path, &data)
}

fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("Missing JSON directory"))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    temporary.write_all(data)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    fs::File::open(parent)?.sync_all()
}

fn rpc(method: &str, params: Value, seconds: u64) -> io::Result<Value> {
    let timeout = (seconds - 4).to_string();
    let output = command(
        &[
            "ubus",
            "-t",
            &timeout,
            "call",
            "luci.kedrtm",
            method,
            &params.to_string(),
        ],
        seconds,
    )?;
    let value: Value = serde_json::from_slice(&output)?;
    require(value["error"].is_null() || value["error"] == false, || {
        format!("{method}: {value}")
    })?;
    Ok(value)
}

fn before() -> io::Result<Value> {
    require(
        !Path::new("/etc/kedrtm/policy.json").exists()
            && !Path::new("/etc/kedrtm/rust-package-transaction.json").exists(),
        || "Expected a clean first-use KedrTM installation".into(),
    )?;
    let output = command(&["apk", "list", "--installed"], 15)?;
    let names = String::from_utf8_lossy(&output);
    let packages: Vec<_> = names
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    require(
        packages.contains(&"luci-app-kedrtm-0.4.0-r1")
            && !packages
                .iter()
                .any(|name| name.starts_with("podkop-") || name.starts_with("luci-app-podkop-")),
        || "Expected the standalone 0.4.0-r1 APK".into(),
    )?;
    let tables = command(&["nft", "list", "tables"], 15)?;
    require(
        !String::from_utf8_lossy(&tables).contains("table inet kedrtm"),
        || "KedrTM capture is already active".into(),
    )?;
    let status = rpc("power_status", json!({}), 15)?;
    require(
        status["phase"] == "disabled" && status["enabled"] == false,
        || format!("Unexpected first-use status: {status}"),
    )?;
    Ok(status)
}

fn seed() -> io::Result<()> {
    before()?;
    let mut config = read_json(CONFIG)?;
    let lan: Value = serde_json::from_slice(&command(&["ifstatus", "lan"], 15)?)?;
    let device = lan["l3_device"]
        .as_str()
        .ok_or_else(|| io::Error::other("LAN has no L3 device"))?;
    config["initial_network"] = json!({
        "wan":"kf_wan", "lan_devices":[device, "kf_lan"],
        "lan_ipv4":["10.0.2.0/24", "192.168.47.0/24"],
        "dns":{"upstream":{"type":"udp","server":flows::ORIGIN,"server_port":flows::DNS_PORT}}
    });
    let path = Path::new(CONFIG);
    let temporary = path.with_extension("lab");
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = (|| -> io::Result<()> {
        serde_json::to_writer(&mut output, &config)?;
        output.write_all(b"\n")?;
        output.sync_all()?;
        fs::rename(&temporary, path)?;
        fs::File::open("/etc/kedrtm")?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let value = match args.as_slice() {
        [domain, action] if domain == "luci" => {
            guard(&[luci::MARKER])?;
            luci::run(action).await?
        }
        [domain, action] if domain == "measure" => {
            guard(&[FRESH_MARKER, RECOVERY_MARKER])?;
            Some(measure::run(action)?)
        }
        [domain, action] if domain == "rollback" => {
            guard(&[RECOVERY_MARKER])?;
            Some(rollback::run(action)?)
        }
        [domain, args @ ..] if domain == "modules" => modules::run(args)?,
        [action] => {
            guard(&[FRESH_MARKER, RECOVERY_MARKER])?;
            match action.as_str() {
                "before" => Some(before()?),
                "seed" => {
                    seed()?;
                    None
                }
                "resolver" => {
                    flows::resolver(
                        flows::DNS,
                        flows::ANSWER,
                        &Path::new(ROOT).join("resolver.ready"),
                    )
                    .await?;
                    None
                }
                "origin" => {
                    flows::origin().await?;
                    None
                }
                "client" => Some(flows::client()?),
                _ => return Err(io::Error::other("Unknown OpenWrt fixture action")),
            }
        }
        _ => {
            return Err(io::Error::other(
                "Usage: kedrtm-openwrt-qa before|seed|resolver|origin|client, luci seed|listen|serve, measure idle|measure|probe|probe-all, rollback interrupt|restore, or modules check|browser-seed|browser-repo VERSION",
            ));
        }
    };
    if let Some(value) = value {
        println!("{value}");
    }
    Ok(())
}
