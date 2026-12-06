use super::{ensure, fixtures::*, process};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::Path,
    process::Command,
};

fn public_key(path: &Path) -> io::Result<String> {
    let contents = fs::read_to_string(path)?;
    let parts: Vec<_> = contents.split_whitespace().take(2).collect();
    ensure(parts.len() == 2, || {
        format!("Malformed SSH key {}", path.display())
    })?;
    Ok(parts.join(" "))
}

fn ssh(fixture: &Fixture) -> io::Result<(Service, [Profile; 2])> {
    let root = fixture.root();
    let host_key = root.join("host-key");
    let client_key = root.join("client-key");
    let passphrase = "fixture-client-key";
    for (key, secret) in [(&host_key, ""), (&client_key, passphrase)] {
        process::run(
            Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", secret, "-f"])
                .arg(key),
            20,
        )?;
    }
    let authorized = client_key.with_extension("pub");
    let port = fixture.port()?;
    let config = root.join("sshd.conf");
    fs::write(
        &config,
        format!(
            "Port {port}\nListenAddress {HOST}\nHostKey {}\nAuthorizedKeysFile {}\nPidFile {}\n\
         PermitRootLogin prohibit-password\nPasswordAuthentication no\nPubkeyAuthentication yes\n\
         UsePAM yes\nStrictModes no\nAllowTcpForwarding yes\n",
            host_key.display(),
            authorized.display(),
            root.join("sshd.pid").display()
        ),
    )?;
    fs::create_dir_all("/run/sshd")?;
    let mut daemon = fixture.start(
        "sshd",
        Command::new("/usr/sbin/sshd")
            .args(["-D", "-e", "-f"])
            .arg(config),
    )?;
    daemon.ready([port])?;
    let client = json!({"username":"root", "host_key":public_key(&host_key.with_extension("pub"))?,
        "private_key":fs::read_to_string(client_key)?, "private_key_passphrase":passphrase});
    let mut wrong = client.clone();
    wrong["host_key"] = json!(public_key(&authorized)?);
    Ok((
        daemon,
        [
            Profile::new("ssh", "ssh", client, port),
            Profile::new("ssh_wrong", "ssh", wrong, port),
        ],
    ))
}

fn sing(fixture: &Fixture, sing_box: &Path) -> io::Result<(Service, Vec<Profile>)> {
    let root = fixture.root();
    let cover = fixture.cover(true)?;
    let tls = json!({"enabled":true,"certificate_path":root.join("cover.crt"),"key_path":root.join("cover.key")});
    let http = json!({"type":"http", "host":["fixture.test"],"path":"/transport"});
    let cases = [
        (
            "legacy",
            "vmess",
            json!({"uuid":UUID,"alter_id":2}),
            json!({"users":[{"uuid":UUID,"alterId":2}]}),
        ),
        (
            "legacy_upgrade",
            "vmess",
            json!({"uuid":UUID,"alter_id":2,"transport":"httpupgrade","path":"/legacy","host":"fixture.test"}),
            json!({"users":[{"uuid":UUID,"alterId":2}],"transport":{"type":"httpupgrade","path":"/legacy","host":"fixture.test"}}),
        ),
        (
            "h2_vmess",
            "vmess",
            json!({"uuid":UUID,"transport":"http","path":"/transport","host":"fixture.test"}),
            json!({"users":[{"uuid":UUID}],"transport":http}),
        ),
        (
            "h2_trojan",
            "trojan",
            json!({"password":"fixture-legacy-trojan","transport":"http","tls":false,
            "path":"/transport","host":"fixture.test"}),
            json!({"users":[{"password":"fixture-legacy-trojan"}],"transport":http}),
        ),
        (
            "h2_vless",
            "vless",
            json!({"uuid":UUID,"transport":"http","path":"/transport","host":"fixture.test"}),
            json!({"users":[{"uuid":UUID}],"transport":http}),
        ),
        (
            "h2_tls",
            "vless",
            json!({"uuid":UUID,"transport":"http","path":"/transport","host":"fixture.test","tls":true,"sni":SNI}),
            json!({"users":[{"uuid":UUID}],"transport":http,"tls":tls}),
        ),
        (
            "anytls",
            "anytls",
            json!({"password":"fixture-anytls","sni":SNI}),
            json!({"users":[{"password":"fixture-anytls"}],"tls":tls}),
        ),
        (
            "aes192",
            "shadowsocks",
            json!({"method":"aes-192-gcm","password":"fixture-aes-192"}),
            json!({"method":"aes-192-gcm","password":"fixture-aes-192"}),
        ),
    ];
    let encrypted = fixture.port()?;
    let mut inbounds = vec![
        json!({"type":"shadowsocks","tag":"encrypted","method":"aes-128-gcm",
        "password":"fixture-ss","listen":HOST,"listen_port":encrypted}),
    ];
    let mut ports = vec![encrypted];
    let mut profiles = Vec::new();
    for (name, kind, client, mut inbound) in cases {
        let port = fixture.port()?;
        inbound["type"] = json!(kind);
        inbound["tag"] = json!(name);
        inbound["listen"] = json!(HOST);
        inbound["listen_port"] = json!(port);
        inbounds.push(inbound);
        profiles.push(Profile::new(name, kind, client, port));
        ports.push(port);
    }
    for (name, version, method, password, detour) in [
        ("shadow", 3, "aes-128-gcm", "fixture-ss", "encrypted"),
        ("shadow1", 1, "aes-128-gcm", "fixture-ss", "encrypted"),
        ("shadow2", 2, "aes-128-gcm", "fixture-ss", "encrypted"),
        (
            "shadow_aes192",
            3,
            "aes-192-gcm",
            "fixture-aes-192",
            "aes192",
        ),
    ] {
        let port = fixture.port()?;
        let mut client =
            json!({"password":password,"method":method,"shadow_version":version,"sni":SNI});
        let mut inbound = json!({"type":"shadowtls","version":version,"tag":name,"listen":HOST,
            "listen_port":port,"handshake":{"server":HOST,"server_port":cover},"detour":detour});
        if version > 1 {
            client["shadow_password"] = json!("fixture-shadow");
        }
        match version {
            2 => inbound["password"] = json!("fixture-shadow"),
            3 => inbound["users"] = json!([{"password":"fixture-shadow"}]),
            _ => {}
        }
        ports.push(port);
        inbounds.push(inbound);
        profiles.push(Profile::new(name, "shadowtls", client, port));
    }
    let config = root.join("server.json");
    write_json(
        &config,
        &json!({"log":{"level":"warn","disabled":false},"inbounds":inbounds,"outbounds":[{"type":"direct"}]}),
    )?;
    let mut daemon = fixture.start(
        "sing",
        Command::new(sing_box).args(["run", "-c"]).arg(config),
    )?;
    daemon.ready(ports)?;
    Ok((daemon, profiles))
}

fn snapshot(bundle: &Path) -> io::Result<BTreeMap<std::ffi::OsString, Vec<u8>>> {
    bundle
        .read_dir()?
        .map(|file| {
            let file = file?;
            ensure(mode(&file.path())? == 0o600, || {
                format!(
                    "Published file {} requires mode 0600",
                    file.path().display()
                )
            })?;
            Ok((file.file_name(), fs::read(file.path())?))
        })
        .collect()
}

pub(super) fn verify(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    adapter: &Path,
    sing_box: &Path,
) -> io::Result<()> {
    let root = fixture.root();
    let target = fixture.echo()?;
    let (_sing, mut profiles) = sing(fixture, sing_box)?;
    let (_ssh, ssh_profiles) = ssh(fixture)?;
    profiles.extend(ssh_profiles);
    profiles.sort_by_key(|profile| profile.name);
    let (policy, vault) = fixture.policy(&profiles)?;
    let bundle = root.join("bundle");
    let mut build = Command::new(wrapper);
    build
        .arg("xray-bundle")
        .args([&policy, &vault, xray, adapter, &bundle]);
    let manifest = json_command(&mut build)?;
    ensure(
        manifest == read_json(&bundle.join("listeners.json"))?,
        || "On-disk listener manifest differs".into(),
    )?;
    let ports = listeners(&manifest, "listeners")?;
    let adapters = listeners(&manifest, "adapters")?;
    let names: BTreeSet<_> = profiles.iter().map(|profile| profile.name).collect();
    let transport_stages = ["shadow_aes192-transport", "legacy_upgrade-transport"];
    let expected_adapters: BTreeSet<_> = names.iter().copied().chain(transport_stages).collect();
    ensure(
        ports.keys().map(String::as_str).collect::<BTreeSet<_>>() == names
            && adapters.keys().map(String::as_str).collect::<BTreeSet<_>>() == expected_adapters,
        || format!("Unexpected listeners: {manifest}"),
    )?;
    let occupied: BTreeSet<_> = ports.values().chain(adapters.values()).collect();
    ensure(
        occupied.len() == profiles.len() * 2 + transport_stages.len(),
        || "Duplicate bundle listener port".into(),
    )?;
    ensure(mode(&bundle)? == 0o700, || {
        "Bundle requires mode 0700".into()
    })?;
    let before = snapshot(&bundle)?;
    rejected(&mut build, 10)?;
    ensure(snapshot(&bundle)? == before, || {
        "Rejected publication changed the bundle".into()
    })?;
    let config = bundle.join("xray.json");
    let mut core = fixture.start(
        "xray",
        Command::new(wrapper).arg("run-xray").args([xray, &config]),
    )?;
    core.ready(ports.values().copied())?;
    let mut stages = Vec::new();
    let ca = root.join("cover-ca.crt");
    for (name, port) in adapters {
        let config = bundle.join(format!("compat-{name}.json"));
        if name == "anytls" {
            ensure(
                read_json(&config)?["proxies"][0]
                    .get("skip-cert-verify")
                    .is_none(),
                || "AnyTLS configuration contains a certificate verification override".into(),
            )?;
        }
        let state = root.join(format!("state-{name}"));
        fs::create_dir(&state)?;
        let program = &manifest["adapter_programs"][&name];
        let mut command = match program.as_str() {
            Some(program @ ("ss192" | "carrier")) => {
                let mut command = Command::new(wrapper);
                command.arg(format!("run-{program}")).arg(&config);
                command
            }
            Some("compat") => {
                let mut command = Command::new(adapter);
                command
                    .arg("--directory")
                    .arg(state)
                    .arg("--config")
                    .arg(config);
                command
            }
            Some("shadow3") => {
                let mut command = Command::new(adapter);
                command.args(["--kedrtm-shadow3", "--config"]).arg(config);
                command
            }
            _ => {
                return Err(io::Error::other(format!(
                    "Unknown adapter {name}: {program}"
                )));
            }
        };
        let mut child = fixture.start(
            &name,
            command
                .env("SSL_CERT_FILE", &ca)
                .env("KEDRTM_COMPAT_CA_FILE", &ca),
        )?;
        child.ready([port])?;
        stages.push(child);
    }
    let large: Vec<_> = (0..=255).cycle().take(256 * 1024).collect();
    for profile in profiles {
        let port = ports[profile.name];
        if profile.name == "ssh_wrong" {
            match tcp(port, target, DATA) {
                Ok(()) => return Err(io::Error::other("SSH accepted a different host key")),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::UnexpectedEof
                    ) => {}
                Err(err) => return Err(err),
            }
            println!("ssh_wrong host key mismatch rejected");
            continue;
        }
        for _ in 0..if profile.name == "legacy" { 16 } else { 1 } {
            tcp(port, target, DATA)
                .map_err(|err| io::Error::other(format!("{} TCP: {err}", profile.name)))?;
        }
        if matches!(profile.name, "aes192" | "h2_tls") {
            tcp(port, target, &large)
                .map_err(|err| io::Error::other(format!("{} bulk TCP: {err}", profile.name)))?;
        }
        let datagrams = !matches!(profile.kind, "ssh" | "shadowtls");
        if datagrams {
            udp(port, target)
                .map_err(|err| io::Error::other(format!("{} UDP: {err}", profile.name)))?;
        }
        println!(
            "{} TCP passed{}",
            profile.name,
            if datagrams { ", UDP passed" } else { "" }
        );
    }
    Ok(())
}
