use super::{
    catalog_wire::{compile, encode, sha},
    ensure,
    fixtures::{Fixture, HOST, Service, poll, socks_to, write_json},
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub(super) const TOKEN: &str = "local-QA-catalog-token";

pub(super) enum PathKind {
    Redirect(SocketAddr),
    Socks(SocketAddr),
    Direct,
    Closed,
}

fn echo(fixture: &Fixture, marker: u8) -> io::Result<SocketAddr> {
    let listener = fixture.listener()?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let listener = TcpListener::from_std(listener)?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(echo_stream(stream, marker));
        }
    });
    Ok(address)
}

pub(super) async fn echo_stream(mut stream: tokio::net::TcpStream, marker: u8) -> io::Result<()> {
    let mut input = [0; 512];
    let mut answer = [0; 1024];
    loop {
        let size = stream.read(&mut input).await?;
        if size == 0 {
            return Ok(());
        }
        for (pair, &byte) in answer[..2 * size].chunks_exact_mut(2).zip(&input[..size]) {
            pair.copy_from_slice(&[marker, byte]);
        }
        stream.write_all(&answer[..2 * size]).await?;
    }
}

pub(super) struct Transport {
    pub(super) ports: [u16; 2],
    _service: Service,
}

impl Transport {
    pub(super) fn start(fixture: &Fixture, wrapper: &Path, xray: &Path) -> io::Result<Self> {
        let (service, ports) = Self::start_paths(
            fixture,
            wrapper,
            xray,
            &[
                ("first".into(), PathKind::Redirect(echo(fixture, b'A')?)),
                ("second".into(), PathKind::Redirect(echo(fixture, b'B')?)),
            ],
        )?;
        Ok(Self {
            ports: [ports["first"], ports["second"]],
            _service: service,
        })
    }

    pub(super) fn start_paths(
        fixture: &Fixture,
        wrapper: &Path,
        xray: &Path,
        paths: &[(String, PathKind)],
    ) -> io::Result<(Service, BTreeMap<String, u16>)> {
        let mut settings =
            json!({"log":{"loglevel":"error"},"inbounds":[],"outbounds":[],"routing":{"rules":[]}});
        let mut ports = BTreeMap::new();
        for (name, destination) in paths {
            let port = fixture.port()?;
            ports.insert(name.clone(), port);
            let (inbound, outbound) = (format!("in-{name}"), format!("out-{name}"));
            settings["inbounds"].as_array_mut().unwrap().push(json!({
                "tag":inbound,"listen":HOST,"port":port,"protocol":"socks","settings":{"auth":"noauth","udp":true}
            }));
            let path = match destination {
                PathKind::Redirect(destination) => {
                    json!({"tag":outbound,"protocol":"freedom","settings":{"redirect":destination.to_string()}})
                }
                PathKind::Socks(destination) => {
                    json!({"tag":outbound,"protocol":"socks","settings":{
                    "servers":[{"address":destination.ip(),"port":destination.port()}]}})
                }
                PathKind::Closed => json!({"tag":outbound,"protocol":"blackhole"}),
                PathKind::Direct => json!({"tag":outbound,"protocol":"freedom"}),
            };
            settings["outbounds"].as_array_mut().unwrap().push(path);
            settings["routing"]["rules"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "type":"field","inboundTag":[inbound],"outboundTag":outbound
                }));
        }
        let config = fixture.root().join("xray.json");
        write_json(&config, &settings)?;
        let mut service = fixture.start(
            "transport",
            Command::new(wrapper).arg("run-xray").args([xray, &config]),
        )?;
        service.ready(ports.values().copied())?;
        Ok((service, ports))
    }
}

pub(super) struct Runtime {
    service: Service,
    api: SocketAddr,
    pub(super) socks: u16,
    pub(super) dns: Option<SocketAddrV4>,
    client: reqwest::Client,
}

impl Runtime {
    pub(super) fn start(
        fixture: &Fixture,
        wrapper: &Path,
        config: &Path,
        label: &str,
        ca: Option<&Path>,
    ) -> io::Result<Self> {
        let mut command = Command::new(wrapper);
        command.arg("core-run").arg(config);
        if let Some(ca) = ca {
            command.env("SSL_CERT_FILE", ca);
        }
        Self::launch(fixture, label, &mut command)
    }

    pub(super) fn launch(
        fixture: &Fixture,
        label: &str,
        command: &mut Command,
    ) -> io::Result<Self> {
        let log = fixture.root().join(format!("{label}.log"));
        let mut service = fixture.start(label, command)?;
        let endpoints: Value = poll(8, || {
            service.running()?;
            Ok(fs::read_to_string(&log)?
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .find(|line| line.get("api").is_some() && line.get("socks").is_some()))
        })?;
        let address = |key: &str| {
            endpoints[key]
                .as_str()
                .unwrap_or_default()
                .parse::<SocketAddr>()
                .map_err(io::Error::other)
        };
        let api = address("api")?;
        let socks = address("socks")?;
        let dns: Option<SocketAddrV4> = serde_json::from_value(endpoints["dns"].clone())?;
        ensure(api.ip() == HOST && socks.ip() == HOST, || {
            format!("Runtime did not bind loopback: {endpoints}")
        })?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(8))
            .build()
            .map_err(io::Error::other)?;
        Ok(Self {
            service,
            api,
            socks: socks.port(),
            dns,
            client,
        })
    }

    pub(super) fn pid(&self) -> u32 {
        self.service.0.id()
    }

    pub(super) fn stop(&mut self, seconds: u64) -> io::Result<()> {
        self.service.stop(seconds)
    }

    pub(super) fn crash(&mut self) -> io::Result<()> {
        self.service.crash()
    }

    pub(super) async fn call(
        &self,
        path: &str,
        request: Option<&Value>,
        authorized: bool,
    ) -> io::Result<(u16, Value)> {
        let url = format!("http://{}{path}", self.api);
        let mut packet = match request {
            Some(body) => self.client.post(url).body(encode(body)),
            None => self.client.get(url),
        }
        .header(reqwest::header::CONTENT_TYPE, "application/json");
        if authorized {
            packet = packet.bearer_auth(TOKEN);
        }
        let response = packet.send().await.map_err(io::Error::other)?;
        let status = response.status().as_u16();
        let body = response.bytes().await.map_err(io::Error::other)?;
        Ok((status, serde_json::from_slice(&body)?))
    }

    pub(super) async fn reload(
        &self,
        generation: &str,
        catalog: &str,
        contents: &[u8],
    ) -> io::Result<(u16, Value)> {
        self.call(
            "/kedrtm/catalogs/reload",
            Some(&json!({
                "generation":generation,"hashes":{catalog:sha(contents)}
            })),
            true,
        )
        .await
    }
}

pub(super) fn slot(wrapper: &Path, source: &Value, binary: bool) -> io::Result<Vec<u8>> {
    if binary {
        compile(wrapper, source)
    } else {
        Ok(encode(source))
    }
}

pub(super) fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut staged = tempfile::NamedTempFile::new_in(
        path.parent()
            .ok_or_else(|| io::Error::other("Missing slot parent"))?,
    )?;
    staged.write_all(bytes)?;
    staged.persist(path).map_err(|err| err.error)?;
    Ok(())
}

pub(super) fn socks(gateway: u16, host: &str, port: u16) -> io::Result<TcpStream> {
    Ok(socks_to(gateway, 1, &destination(host, port)?)?.0)
}

pub(super) fn destination(host: &str, port: u16) -> io::Result<Vec<u8>> {
    let mut target = match host.parse::<Ipv4Addr>() {
        Ok(ip) => [&[1][..], &ip.octets()].concat(),
        Err(_) => {
            let length = u8::try_from(host.len()).map_err(io::Error::other)?;
            [&[3, length][..], host.as_bytes()].concat()
        }
    };
    target.extend_from_slice(&port.to_be_bytes());
    Ok(target)
}

pub(super) fn exchange(stream: &mut TcpStream, marker: u8, message: &[u8]) -> io::Result<()> {
    stream.write_all(message)?;
    let mut reply = vec![0; message.len() * 2];
    stream.read_exact(&mut reply)?;
    ensure(
        reply
            .chunks_exact(2)
            .zip(message)
            .all(|(pair, &byte)| pair == [marker, byte]),
        || {
            format!(
                "Wrong route for {}: {:?}",
                String::from_utf8_lossy(message),
                reply
            )
        },
    )
}

pub(super) fn config(
    root: &Path,
    generation: &str,
    policy: &Value,
    listeners: &Value,
    slots: &Value,
    hashes: &Value,
) -> io::Result<PathBuf> {
    let policy_path = root.join("policy.json");
    let manifest = root.join("listeners.json");
    let config = root.join("config.json");
    write_json(&policy_path, policy)?;
    write_json(&manifest, &json!({"listeners":listeners}))?;
    write_json(
        &config,
        &json!({
            "generation":generation,"policy":policy_path,"slots":slots,"hashes":hashes,
            "listeners":manifest,"socks":"127.0.0.1:0","control":"127.0.0.1:0","control_token":TOKEN
        }),
    )?;
    Ok(config)
}
