use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

pub(super) struct Request {
    pub(super) method: String,
    pub(super) target: String,
    pub(super) headers: BTreeMap<String, String>,
    pub(super) bytes: Vec<u8>,
}

pub(super) async fn request(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Request> {
    let mut input = BufReader::new(stream);
    let mut line = String::new();
    input.read_line(&mut line).await?;
    let mut parts = line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::other("Missing HTTP method"))?
        .to_owned();
    let target = parts
        .next()
        .ok_or_else(|| io::Error::other("Missing HTTP target"))?
        .to_owned();
    let mut headers = BTreeMap::new();
    loop {
        line.clear();
        if input.read_line(&mut line).await? == 0 {
            return Err(io::Error::other("Truncated HTTP headers"));
        }
        if line == "\r\n" {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| io::Error::other("Malformed HTTP header"))?;
        headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
    }
    let length = headers
        .get("content-length")
        .map(|value| value.parse::<usize>())
        .transpose()
        .map_err(io::Error::other)?
        .unwrap_or_default();
    if length > 1 << 20 {
        return Err(io::Error::other("Unexpected HTTP fixture request size"));
    }
    let mut bytes = vec![0; length];
    input.read_exact(&mut bytes).await?;
    Ok(Request {
        method,
        target,
        headers,
        bytes,
    })
}

pub(super) struct Response {
    pub(super) status: &'static str,
    pub(super) headers: Vec<(&'static str, String)>,
    pub(super) bytes: Vec<u8>,
}

impl Response {
    pub(super) fn ok(bytes: Vec<u8>) -> Self {
        Self {
            status: "200 OK",
            headers: Vec::new(),
            bytes,
        }
    }

    pub(super) async fn send(mut self, stream: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        if !self
            .headers
            .iter()
            .any(|(name, _)| *name == "Content-Length")
        {
            self.headers
                .push(("Content-Length", self.bytes.len().to_string()));
        }
        let mut response = format!("HTTP/1.1 {}\r\nConnection: close\r\n", self.status);
        for (name, value) in self.headers {
            response.push_str(&format!("{name}: {value}\r\n"));
        }
        response.push_str("\r\n");
        stream.write_all(response.as_bytes()).await?;
        stream.write_all(&self.bytes).await?;
        stream.shutdown().await
    }
}

pub(super) struct Server {
    pub(super) address: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) fn spawn<F, Fut>(address: SocketAddr, handle: F) -> io::Result<Server>
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = io::Result<()>> + Send + 'static,
{
    let listen = std::net::TcpListener::bind(address)?;
    listen.set_nonblocking(true)?;
    let address = listen.local_addr()?;
    let listen = TcpListener::from_std(listen)?;
    let task = tokio::spawn(async move {
        while let Ok((peer, _)) = listen.accept().await {
            let call = handle(peer);
            tokio::spawn(async move {
                if let Err(err) = call.await {
                    eprintln!("HTTP fixture: {err}");
                }
            });
        }
    });
    Ok(Server { address, task })
}

async fn respond(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    reply: impl Fn(Request) -> io::Result<Response>,
) -> io::Result<()> {
    let request = request(&mut stream).await?;
    reply(request)?.send(&mut stream).await
}

pub(super) fn serve(
    address: SocketAddr,
    tls: Option<TlsAcceptor>,
    reply: impl Fn(Request) -> io::Result<Response> + Send + Sync + 'static,
) -> io::Result<Server> {
    let reply = Arc::new(reply);
    spawn(address, move |stream| {
        let reply = Arc::clone(&reply);
        let tls = tls.clone();
        async move {
            match tls {
                Some(tls) => respond(tls.accept(stream).await?, |request| reply(request)).await,
                None => respond(stream, |request| reply(request)).await,
            }
        }
    })
}
