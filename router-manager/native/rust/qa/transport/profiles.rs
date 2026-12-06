use super::{ensure, fixtures::*, process};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::{self, Read, Write},
    net::Shutdown,
    path::Path,
    process::Command,
    time::Duration,
};

pub(super) fn verify(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    oracle: &Path,
) -> io::Result<()> {
    let root = fixture.root();
    let target = fixture.echo()?;
    let cover = fixture.cover(false)?;
    let raw_keys = process::run(Command::new(oracle).arg("x25519"), 10)?;
    let raw_keys = String::from_utf8_lossy(&raw_keys);
    let keys: BTreeMap<_, _> = raw_keys
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_ascii_lowercase(), value.trim()))
        .collect();
    let public = ["publickey", "password (publickey)", "password"]
        .iter()
        .find_map(|key| keys.get(*key))
        .ok_or_else(|| io::Error::other("Oracle did not print an X25519 public key"))?;
    let private = keys
        .get("privatekey")
        .ok_or_else(|| io::Error::other("Oracle did not print an X25519 private key"))?;
    let cases = [
        (
            "vless",
            json!({"uuid":UUID, "transport":"xhttp", "transport_security":"reality",
            "path":"/contract", "sni":SNI, "reality_public_key":public,
            "reality_short_id":"0011223344556677", "xhttp_mode":"stream-one"}),
            json!({"clients":[{"id":UUID}], "decryption":"none"}),
        ),
        (
            "vmess",
            json!({"uuid":UUID, "alter_id":0}),
            json!({"clients":[{"id":UUID}]}),
        ),
        (
            "trojan",
            json!({"password":"fixture-trojan", "tls":false}),
            json!({"clients":[{"password":"fixture-trojan"}]}),
        ),
        (
            "shadowsocks",
            json!({"method":"aes-128-gcm", "password":"fixture-ss"}),
            json!({"method":"aes-128-gcm", "password":"fixture-ss", "network":"tcp,udp"}),
        ),
        (
            "socks",
            json!({"username":"fixture", "password":"fixture-socks"}),
            json!({"auth":"password", "udp":true, "accounts":[{"user":"fixture", "pass":"fixture-socks"}]}),
        ),
        (
            "http",
            json!({"username":"fixture", "password":"fixture-http"}),
            json!({"accounts":[{"user":"fixture", "pass":"fixture-http"}]}),
        ),
    ];
    let mut profiles = Vec::new();
    let mut inbounds: Vec<Value> = Vec::new();
    let mut ports = Vec::new();
    for (kind, client, settings) in cases {
        let port = fixture.port()?;
        ports.push(port);
        let mut profile = Profile::new(kind, kind, client, port);
        let mut inbound =
            json!({"tag":kind, "protocol":kind, "listen":HOST, "port":port, "settings":settings});
        if kind == "vless" {
            profile.socks_port = Some(VLESS_PORT);
            inbound["streamSettings"] = json!({
                "network":"xhttp", "security":"reality",
                "xhttpSettings":{"path":"/contract","mode":"stream-one"},
                "realitySettings":{"target":format!("{HOST}:{cover}"),"serverNames":[SNI],
                    "privateKey":private,"shortIds":["0011223344556677"]}
            });
        }
        profiles.push(profile);
        inbounds.push(inbound);
    }
    let (policy, vault) = fixture.policy(&profiles)?;
    let config = root.join("server.json");
    write_json(
        &config,
        &json!({"log":{"loglevel":"warning"},"policy":{"levels":{"0":{"downlinkOnly":10}}},"inbounds":inbounds,
        "outbounds":[{"protocol":"freedom","tag":"direct","settings":{
            "finalRules":[{"action":"allow","ip":[format!("{HOST}/32")]}]}}]}),
    )?;
    let mut server = fixture.start(
        "server",
        Command::new(oracle).args(["run", "-config"]).arg(config),
    )?;
    server.ready(ports)?;
    let config = root.join("proxy.json");
    let mut build = Command::new(wrapper);
    build
        .arg("xray-config")
        .args([&policy, &vault, xray, &config]);
    let ports = listeners(&json_command(&mut build)?, "listeners")?;
    ensure(
        ports.len() == 6
            && ports.get("vless") == Some(&VLESS_PORT)
            && ports.values().collect::<HashSet<_>>().len() == 6,
        || format!("Unexpected profile listeners: {ports:?}"),
    )?;
    ensure(mode(&config)? == 0o600, || {
        "Published configuration requires mode 0600".into()
    })?;
    let before = fs::read(&config)?;
    rejected(&mut build, 10)?;
    ensure(fs::read(&config)? == before, || {
        "Rejected publication changed the live configuration".into()
    })?;
    let mut client = fixture.start(
        "client",
        Command::new(wrapper).arg("run-xray").args([xray, &config]),
    )?;
    client.ready(ports.values().copied())?;
    delayed_download(fixture, ports["vless"])?;
    for (name, port) in ports {
        tcp(port, target, DATA).map_err(|err| io::Error::other(format!("{name} TCP: {err}")))?;
        if name != "http" {
            udp(port, target).map_err(|err| io::Error::other(format!("{name} UDP: {err}")))?;
        }
        println!(
            "{name} TCP passed{}",
            if name == "http" { "" } else { ", UDP passed" }
        );
    }
    Ok(())
}

fn delayed_download(fixture: &Fixture, gateway: u16) -> io::Result<()> {
    let server = fixture.listener()?;
    let port = server.local_addr()?.port();
    server.set_nonblocking(true)?;
    let server = tokio::net::TcpListener::from_std(server)?;
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut stream, _) = server.accept().await?;
        let mut request = vec![0; DATA.len()];
        stream.read_exact(&mut request).await?;
        tokio::time::sleep(Duration::from_secs(2)).await;
        stream.write_all(&request).await
    });
    let (mut stream, _) = socks(gateway, 1, port)?;
    stream.write_all(DATA)?;
    stream.shutdown(Shutdown::Write)?;
    let mut response = vec![0; DATA.len()];
    stream.read_exact(&mut response)?;
    ensure(response == DATA, || {
        "VLESS lost the delayed response after TCP half-close".into()
    })
}
