use crate::capture::BYPASS_MARK;
use crate::policy;
use crate::transport::profiles::invalid;
use bytes::Bytes;
use h2::{RecvStream, SendStream};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use socket2::SockRef;
use std::env;
use std::future::poll_fn;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{self as async_io, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

mod shadow_v2;

const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Carrier {
    H2 {
        authority: String,
        path: String,
        tls: bool,
    },
    HttpUpgrade {
        authority: String,
        path: String,
        tls: bool,
    },
    ShadowV1,
    ShadowV2 {
        password: String,
    },
}

#[derive(Deserialize, Serialize)]
pub struct Config {
    pub port: u16,
    pub server: String,
    pub server_port: u16,
    pub sni: String,
    pub carrier: Carrier,
}

pub fn run(path: &Path) -> io::Result<()> {
    let data = policy::read_regular(path, 70_000)?;
    let config: Config =
        serde_json::from_slice(&data).map_err(|_| invalid("Invalid carrier config"))?;
    if config.port == 0 || config.server_port == 0 || config.server.is_empty() {
        return Err(invalid("Incomplete carrier config"));
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(serve(config))
}

async fn serve(config: Config) -> io::Result<()> {
    let connector = match config.carrier {
        Carrier::H2 { tls: true, .. }
        | Carrier::HttpUpgrade { tls: true, .. }
        | Carrier::ShadowV1
        | Carrier::ShadowV2 { .. } => Some(build_tls(&config.carrier)?),
        Carrier::H2 { tls: false, .. } | Carrier::HttpUpgrade { tls: false, .. } => None,
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, config.port)).await?;
    let config = Arc::new(config);
    let slots = Arc::new(Semaphore::new(256));
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let config = config.clone();
        let connector = connector.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _ = handle(stream, &config, connector.as_ref()).await;
        });
    }
}

fn build_tls(carrier: &Carrier) -> io::Result<TlsConnector> {
    let versions = match carrier {
        Carrier::H2 { .. } | Carrier::HttpUpgrade { .. } | Carrier::ShadowV2 { .. } => {
            &[&rustls::version::TLS13, &rustls::version::TLS12][..]
        }
        Carrier::ShadowV1 => &[&rustls::version::TLS12][..],
    };
    let mut roots: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let ca =
        env::var_os("SSL_CERT_FILE").unwrap_or_else(|| "/etc/ssl/certs/ca-certificates.crt".into());
    if let Ok(certs) = CertificateDer::pem_file_iter(ca) {
        roots.add_parsable_certificates(certs.filter_map(Result::ok));
    }
    let mut client = ClientConfig::builder_with_protocol_versions(versions)
        .with_root_certificates(roots)
        .with_no_client_auth();
    match carrier {
        Carrier::H2 { .. } => client.alpn_protocols = vec![b"h2".to_vec()],
        Carrier::HttpUpgrade { .. } => client.alpn_protocols = vec![b"http/1.1".to_vec()],
        _ => {}
    }
    client.resumption = rustls::client::Resumption::disabled();
    Ok(TlsConnector::from(Arc::new(client)))
}

pub async fn connect_marked(host: &str, port: u16) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "Proxy server did not resolve");
    for address in tokio::net::lookup_host((host, port)).await? {
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        SockRef::from(&socket).set_mark(BYPASS_MARK)?;
        match socket.connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

async fn handle(
    mut local: TcpStream,
    config: &Config,
    connector: Option<&TlsConnector>,
) -> io::Result<()> {
    let remote = timeout(
        SETUP_TIMEOUT,
        connect_marked(&config.server, config.server_port),
    )
    .await??;
    let Some(connector) = connector else {
        return match &config.carrier {
            Carrier::H2 {
                authority, path, ..
            } => h2_relay(local, remote, authority, path).await,
            Carrier::HttpUpgrade {
                authority, path, ..
            } => upgrade_relay(local, remote, authority, path).await,
            _ => Err(invalid("Carrier requires TLS")),
        };
    };
    let name = ServerName::try_from(config.sni.clone()).map_err(io::Error::other)?;
    if let Carrier::ShadowV2 { password } = &config.carrier {
        return shadow_v2::relay(local, remote, connector, name, password).await;
    }
    let encrypted = timeout(SETUP_TIMEOUT, connector.connect(name, remote)).await??;
    match &config.carrier {
        Carrier::H2 {
            authority, path, ..
        } => {
            if encrypted.get_ref().1.alpn_protocol() != Some(b"h2") {
                return Err(invalid("Legacy TLS carrier requires ALPN h2"));
            }
            h2_relay(local, encrypted, authority, path).await
        }
        Carrier::HttpUpgrade {
            authority, path, ..
        } => upgrade_relay(local, encrypted, authority, path).await,
        Carrier::ShadowV1 => {
            let (mut remote, _) = encrypted.into_inner();
            async_io::copy_bidirectional(&mut local, &mut remote).await?;
            Ok(())
        }
        Carrier::ShadowV2 { .. } => unreachable!(),
    }
}

async fn upgrade_relay(
    mut local: TcpStream,
    mut remote: impl AsyncRead + AsyncWrite + Unpin,
    authority: &str,
    path: &str,
) -> io::Result<()> {
    let authority = http_authority(authority);
    let path: http::uri::PathAndQuery = path.parse().map_err(io::Error::other)?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
    );
    timeout(SETUP_TIMEOUT, async {
        remote.write_all(request.as_bytes()).await?;
        remote.flush().await?;
        let mut header = Vec::with_capacity(512);
        while !header.ends_with(b"\r\n\r\n") {
            if header.len() == 8192 {
                return Err(invalid("Oversized HTTPUpgrade response"));
            }
            header.push(remote.read_u8().await?);
        }
        let fields = std::str::from_utf8(&header).map_err(io::Error::other)?;
        let mut lines = fields.split("\r\n");
        let mut status = lines.next().unwrap_or_default().split_ascii_whitespace();
        if status.next() != Some("HTTP/1.1") || status.next() != Some("101") {
            return Err(invalid("HTTPUpgrade server refused switching protocols"));
        }
        let mut connection = false;
        let mut upgrade = false;
        for (name, value) in lines.filter_map(|line| line.split_once(':')) {
            if name.eq_ignore_ascii_case("Connection") {
                connection |= value
                    .split(',')
                    .any(|field| field.trim().eq_ignore_ascii_case("upgrade"));
            }
            if name.eq_ignore_ascii_case("Upgrade") {
                upgrade |= value.trim().eq_ignore_ascii_case("websocket");
            }
        }
        if !connection || !upgrade {
            return Err(invalid("Invalid HTTPUpgrade response"));
        }
        Ok(())
    })
    .await??;
    async_io::copy_bidirectional(&mut local, &mut remote).await?;
    Ok(())
}

fn http_authority(authority: &str) -> String {
    if authority.parse::<Ipv6Addr>().is_ok() {
        format!("[{authority}]")
    } else {
        authority.to_owned()
    }
}

async fn h2_relay(
    local: TcpStream,
    remote: impl AsyncRead + AsyncWrite + Unpin,
    authority: &str,
    path: &str,
) -> io::Result<()> {
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(http_authority(authority))
        .path_and_query(path)
        .build()
        .map_err(io::Error::other)?;
    let request = http::Request::get(uri)
        .version(http::Version::HTTP_2)
        .body(())
        .map_err(io::Error::other)?;
    let (mut sender, connection) = timeout(SETUP_TIMEOUT, h2::client::handshake(remote))
        .await?
        .map_err(io::Error::other)?;
    let (response, stream) = sender
        .send_request(request, false)
        .map_err(io::Error::other)?;
    let (input, output) = local.into_split();
    let relay = async {
        tokio::try_join!(h2_upload(input, stream), async {
            let response = timeout(SETUP_TIMEOUT, response)
                .await?
                .map_err(io::Error::other)?;
            if response.status() != http::StatusCode::OK {
                return Err(invalid("Legacy HTTP/2 carrier refused the stream"));
            }
            h2_download(output, response.into_body()).await
        })?;
        Ok::<(), io::Error>(())
    };
    tokio::select! {
        biased;
        outcome = relay => outcome,
        outcome = connection => {
            outcome.map_err(io::Error::other)?;
            Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Legacy HTTP/2 carrier closed early"))
        }
    }
}

async fn h2_upload(
    mut local: impl AsyncRead + Unpin,
    mut stream: SendStream<Bytes>,
) -> io::Result<()> {
    let mut buf = [0; 16_384];
    loop {
        let count = local.read(&mut buf).await?;
        if count == 0 {
            return stream
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other);
        }
        let mut pending = Bytes::copy_from_slice(&buf[..count]);
        while !pending.is_empty() {
            stream.reserve_capacity(pending.len());
            let available = poll_fn(|cx| stream.poll_capacity(cx))
                .await
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "Legacy HTTP/2 stream closed")
                })?
                .map_err(io::Error::other)?;
            if available > 0 {
                let length = available.min(pending.len());
                stream
                    .send_data(pending.split_to(length), false)
                    .map_err(io::Error::other)?;
            }
        }
    }
}

async fn h2_download(mut local: impl AsyncWrite + Unpin, mut stream: RecvStream) -> io::Result<()> {
    while let Some(chunk) = stream.data().await {
        let chunk = chunk.map_err(io::Error::other)?;
        local.write_all(&chunk).await?;
        stream
            .flow_control()
            .release_capacity(chunk.len())
            .map_err(io::Error::other)?;
    }
    local.shutdown().await
}
