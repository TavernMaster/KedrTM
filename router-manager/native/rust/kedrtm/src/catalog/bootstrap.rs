use super::download;
use crate::capture::{BYPASS_MARK, DIRECT_MARK};
use crate::transport::profiles::invalid;
use serde_json::Value;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_RESOLVER: &str = "https://1.1.1.1/dns-query";

struct Binding {
    interface: String,
    mark: u32,
}

impl Binding {
    async fn connect(&self, target: SocketAddrV4) -> io::Result<TcpStream> {
        let target = SocketAddr::V4(target);
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_nonblocking(true)?;
        socket.bind_device(Some(self.interface.as_bytes()))?;
        socket.set_mark(self.mark)?;
        match socket.connect(&SockAddr::from(target)) {
            Ok(()) => (),
            Err(error) if error.raw_os_error() == Some(libc::EINPROGRESS) => (),
            Err(error) => return Err(error),
        }
        let stream = TcpStream::from_std(socket.into())?;
        tokio::time::timeout(CONNECT_TIMEOUT, stream.writable()).await??;
        if let Some(error) = stream.take_error()? {
            return Err(error);
        }
        Ok(stream)
    }
}

pub(crate) struct ConnectProxy {
    pub url: String,
    task: JoinHandle<()>,
}

impl Drop for ConnectProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ConnectProxy {
    async fn start(binding: Arc<Binding>, resolver: Option<Arc<Resolver>>) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let url = format!("http://{}", listener.local_addr()?);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    result = listener.accept(), if connections.len() < 12 => {
                        let Ok((stream,_)) = result else { break };
                        let binding = binding.clone();
                        let resolver = resolver.clone();
                        connections.spawn(async move {
                            let _ = connect_request(stream,binding,resolver.as_deref()).await;
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => (),
                }
            }
        });
        Ok(Self { url, task })
    }
}

async fn connect_request(
    stream: TcpStream,
    binding: Arc<Binding>,
    resolver: Option<&Resolver>,
) -> io::Result<()> {
    let mut input = BufReader::new(stream);
    let authority = tokio::time::timeout(CONNECT_TIMEOUT, read_connect(&mut input)).await??;
    let port = authority
        .port_u16()
        .filter(|&port| port != 0)
        .ok_or_else(|| invalid("Missing catalog proxy port"))?;
    let domain = authority.host();
    let addresses = if let Ok(address) = domain.parse() {
        vec![address]
    } else {
        resolver
            .ok_or_else(|| invalid("Invalid bootstrap destination"))?
            .resolve(domain)
            .await?
    };
    let mut peer = None;
    for address in addresses.into_iter().take(8) {
        if let Ok(stream) = binding.connect(SocketAddrV4::new(address, port)).await {
            peer = Some(stream);
            break;
        }
    }
    let Some(mut peer) = peer else {
        input
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err(io::Error::other("Catalog proxy connection failed"));
    };
    input
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    tokio::time::timeout(
        Duration::from_secs(110),
        tokio::io::copy_bidirectional(&mut input, &mut peer),
    )
    .await??;
    Ok(())
}

async fn read_connect(input: &mut BufReader<TcpStream>) -> io::Result<http::uri::Authority> {
    let invalid_request = || invalid("Invalid catalog proxy request");
    let mut bytes = Vec::new();
    loop {
        let available = input.fill_buf().await?;
        if available.is_empty() {
            return Err(invalid_request());
        }
        let length = available
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(available.len(), |offset| offset + 1);
        if length > (16 << 10) - bytes.len() {
            return Err(invalid_request());
        }
        bytes.extend_from_slice(&available[..length]);
        input.consume(length);
        if bytes.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let request = std::str::from_utf8(&bytes).map_err(|_| invalid_request())?;
    let mut fields = request
        .lines()
        .next()
        .ok_or_else(invalid_request)?
        .split_ascii_whitespace();
    if fields.next() != Some("CONNECT") {
        return Err(invalid_request());
    }
    let authority = fields
        .next()
        .ok_or_else(invalid_request)?
        .parse::<http::uri::Authority>()
        .map_err(|_| invalid_request())?;
    if !matches!(fields.next(), Some("HTTP/1.1" | "HTTP/1.0")) || fields.next().is_some() {
        return Err(invalid_request());
    }
    Ok(authority)
}

struct Resolver {
    client: reqwest::Client,
    url: reqwest::Url,
    _proxy: ConnectProxy,
}

impl Resolver {
    async fn new(resolver: &str, interface: String) -> io::Result<Self> {
        let address = if resolver.is_empty() {
            DEFAULT_RESOLVER
        } else {
            resolver
        };
        let url = reqwest::Url::parse(address)
            .ok()
            .filter(|url| {
                url.scheme() == "https"
                    && url
                        .host_str()
                        .is_some_and(|host| host.parse::<Ipv4Addr>().is_ok())
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none()
            })
            .ok_or_else(|| invalid("Invalid catalog bootstrap resolver"))?;
        let proxy = ConnectProxy::start(
            Arc::new(Binding {
                interface,
                mark: BYPASS_MARK | DIRECT_MARK,
            }),
            None,
        )
        .await?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .proxy(
                reqwest::Proxy::https(&proxy.url)
                    .map_err(|_| invalid("Invalid catalog bootstrap proxy"))?,
            )
            .redirect(reqwest::redirect::Policy::none())
            .timeout(CONNECT_TIMEOUT)
            .pool_max_idle_per_host(0)
            .build()
            .map_err(io::Error::other)?;
        Ok(Self {
            client,
            url,
            _proxy: proxy,
        })
    }

    async fn resolve(&self, domain: &str) -> io::Result<Vec<Ipv4Addr>> {
        let (id, query) = dns_query(domain)?;
        let mut response = self
            .client
            .post(self.url.clone())
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(query)
            .send()
            .await
            .map_err(io::Error::other)?;
        if !response.status().is_success() {
            return Err(invalid("Catalog bootstrap resolver refused the query"));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(io::Error::other)? {
            if chunk.len() > 65535 - bytes.len() {
                return Err(invalid("Oversized catalog bootstrap DNS answer"));
            }
            bytes.extend_from_slice(&chunk);
        }
        ips(id, &bytes)
    }
}

fn dns_query(domain: &str) -> io::Result<([u8; 2], Vec<u8>)> {
    let mut id = [0; 2];
    getrandom::fill(&mut id)
        .map_err(|_| io::Error::other("Catalog bootstrap DNS random ID failed"))?;
    let mut query = Vec::from([id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() || domain.len() > 253 {
        return Err(invalid("Invalid catalog host"));
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(invalid("Invalid catalog host"));
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    Ok((id, query))
}

fn skip_name(bytes: &[u8], offset: &mut usize) -> io::Result<()> {
    let error = || invalid("Invalid catalog bootstrap DNS answer");
    loop {
        let length = *bytes.get(*offset).ok_or_else(error)?;
        *offset += 1;
        match length {
            0 => return Ok(()),
            1..=63 => *offset += usize::from(length),
            192..=255 => {
                let next = *bytes.get(*offset).ok_or_else(error)?;
                let target = (usize::from(length & 63) << 8) + usize::from(next);
                if target >= *offset - 1 {
                    return Err(error());
                }
                *offset += 1;
                return Ok(());
            }
            _ => return Err(error()),
        }
    }
}

fn ips(id: [u8; 2], bytes: &[u8]) -> io::Result<Vec<Ipv4Addr>> {
    let error = || invalid("Invalid catalog bootstrap DNS answer");
    let header = bytes.get(..12).ok_or_else(error)?;
    if header[..2] != id
        || header[2] & 0x82 != 0x80
        || header[3] & 15 != 0
        || header[4..6] != [0, 1]
    {
        return Err(error());
    }
    let count = u16::from_be_bytes(header[6..8].try_into().unwrap());
    let mut offset = 12;
    skip_name(bytes, &mut offset)?;
    offset += 4;
    let mut addresses = Vec::new();
    for _ in 0..count {
        skip_name(bytes, &mut offset)?;
        let record = bytes.get(offset..offset + 10).ok_or_else(error)?;
        offset += 10;
        let length = usize::from(u16::from_be_bytes(record[8..10].try_into().unwrap()));
        let value = bytes.get(offset..offset + length).ok_or_else(error)?;
        offset += length;
        if record[..4] == [0, 1, 0, 1] && length == 4 {
            addresses.push(Ipv4Addr::from(<[u8; 4]>::try_from(value).unwrap()));
        }
    }
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Catalog bootstrap found no IPv4 address",
        ));
    }
    Ok(addresses)
}

pub(super) async fn fetch(entry: &Value, policy: &Value, bootstrap: &str) -> io::Result<Vec<u8>> {
    let route = download::path(entry, policy)?;
    let interface = route["interface"].as_str().unwrap_or_default();
    let mark = route["mark"].as_u64().unwrap() as u32;
    let proxy = bound_proxy(interface, mark, bootstrap).await?;
    download::fetch(entry["url"].as_str().unwrap_or_default(), &proxy.url).await
}

pub(crate) async fn bound_proxy(
    interface: &str,
    mark: u32,
    bootstrap: &str,
) -> io::Result<ConnectProxy> {
    if interface.is_empty()
        || interface.len() > 15
        || !interface
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-'))
    {
        return Err(invalid("Invalid network device"));
    }
    let interface = interface.to_owned();
    let resolver = Resolver::new(bootstrap, interface.clone()).await?;
    ConnectProxy::start(
        Arc::new(Binding { interface, mark }),
        Some(Arc::new(resolver)),
    )
    .await
}

pub(crate) async fn resolve_ipv4(
    interface: &str,
    bootstrap: &str,
    hostname: &str,
) -> io::Result<Ipv4Addr> {
    resolve_ipv4_addresses(interface, bootstrap, hostname)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| invalid("Tunnel endpoint has no IPv4 address"))
}

pub(crate) async fn resolve_ipv4_addresses(
    interface: &str,
    bootstrap: &str,
    hostname: &str,
) -> io::Result<Vec<Ipv4Addr>> {
    if let Ok(address) = hostname.parse() {
        return Ok(vec![address]);
    }
    Resolver::new(bootstrap, interface.to_owned())
        .await?
        .resolve(hostname)
        .await
}
