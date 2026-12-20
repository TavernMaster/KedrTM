use super::{Config, RESPONSE_BOUND, model::Tuple, query, run as journal};
use crate::{controller, transport::profiles::invalid};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header, uri::Authority};
use http_body_util::Full;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use ipnet::IpNet;
use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::env;
use std::ffi::OsString;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::sync::{Semaphore, oneshot};

#[derive(Clone, Copy)]
pub(super) struct Endpoint {
    address: SocketAddr,
    pub lan: IpNet,
}

impl Endpoint {
    fn from_env() -> io::Result<Self> {
        let bind: IpAddr = env_or("PANEL_BIND", "127.0.0.1")?
            .parse()
            .map_err(|_| invalid("Invalid PANEL_BIND"))?;
        let port = env_or("PANEL_PORT", "9091")?
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| invalid("Invalid PANEL_PORT"))?;
        let lan: IpNet = env_or("PANEL_NETWORK", "192.168.1.0/24")?
            .parse()
            .map_err(|_| invalid("Invalid PANEL_NETWORK"))?;
        if lan.addr() != lan.network() {
            return Err(invalid("Invalid PANEL_NETWORK"));
        }
        Ok(Self {
            address: SocketAddr::new(bind, port),
            lan,
        })
    }

    pub fn is_collector(self, tuple: &Tuple) -> bool {
        tuple.network == "tcp"
            && tuple.destination_port == self.address.port()
            && tuple.destination_ip.parse::<IpAddr>().ok() == Some(self.address.ip())
    }

    fn accepts(self, peer: IpAddr, host: &str) -> bool {
        let peer = peer.to_canonical();
        (peer.is_loopback() || self.lan.contains(&peer))
            && host.parse::<Authority>().ok().is_some_and(|authority| {
                let host = authority.host().trim_matches(['[', ']']);
                matches!(host, "127.0.0.1" | "localhost" | "openwrt.lan")
                    || host.parse::<IpAddr>().ok() == Some(self.address.ip())
            })
    }
}

fn env_or(name: &str, fallback: &str) -> io::Result<String> {
    match env::var(name) {
        Ok(value) => Ok(value),
        Err(env::VarError::NotPresent) => Ok(fallback.to_owned()),
        Err(_) => Err(invalid("Invalid panel environment")),
    }
}

pub(crate) fn run(args: &[OsString]) -> io::Result<()> {
    let mut root = PathBuf::from("/");
    let mut base = env::current_exe()?
        .parent()
        .unwrap_or(Path::new("/"))
        .to_owned();
    let mut config = Config::default();
    let mut args = args.iter();
    while let Some(argument) = args.next() {
        match argument.to_str() {
            Some("-h" | "-help" | "--help") => {
                println!("Usage: router-panel panel-run [--root PATH] [--base PATH]");
                return Ok(());
            }
            Some("-root" | "--root") => {
                root = args
                    .next()
                    .ok_or_else(|| invalid("Missing panel root"))?
                    .into();
            }
            Some("-base" | "--base") => {
                base = args
                    .next()
                    .ok_or_else(|| invalid("Missing panel base"))?
                    .into();
            }
            Some("--no-capture") => config.capture = false,
            Some("--no-device-hints") => config.device_hints = false,
            _ => return Err(invalid("Unknown panel argument")),
        }
    }
    if !root.is_absolute() || !base.is_absolute() {
        return Err(invalid("Panel root and base must be absolute"));
    }
    config.socket = root.join("var/run/router-panel.sock");
    config.history = root.join("var/run/router-panel-history.json");
    config.legacy_restore = root.join("var/run/router-panel-restore.json");
    config.conntrack = root.join("proc/net/nf_conntrack");
    config.labels = base.join("devices.json");
    config.clash_root = Some(root.clone());
    config.standalone = Some(Endpoint::from_env()?);
    config.validate()?;
    let policy = root.join("etc/kedrtm/policy.json");
    journal(
        &config,
        &policy,
        |_| Ok(None),
        controller::journal_device_hints,
        |_| super::Inventory::default(),
    )
}

pub(super) struct Server {
    stop: Option<oneshot::Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl Server {
    pub fn bind(endpoint: Endpoint) -> io::Result<Socket> {
        let listener = Socket::new(
            Domain::for_address(endpoint.address),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        listener.set_reuse_address(true)?;
        listener.bind(&endpoint.address.into())?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    }

    pub fn start(listener: Socket, endpoint: Endpoint, socket: PathBuf) -> io::Result<Self> {
        listener.listen(128)?;
        let listener = TcpListener::from(listener);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (stop, stopped) = oneshot::channel();
        let worker = thread::Builder::new()
            .name("router-panel-http".into())
            .spawn(move || {
                if let Err(error) = runtime.block_on(serve(listener, endpoint, socket, stopped)) {
                    eprintln!("Router Panel HTTP: {error}");
                }
                runtime.shutdown_timeout(Duration::from_millis(250));
            })?;
        Ok(Self {
            stop: Some(stop),
            worker: Some(worker),
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

async fn serve(
    listener: TcpListener,
    endpoint: Endpoint,
    socket: PathBuf,
    mut stopped: oneshot::Receiver<()>,
) -> io::Result<()> {
    let listener = tokio::net::TcpListener::from_std(listener)?;
    let slots = Arc::new(Semaphore::new(8));
    let socket = Arc::new(socket);
    loop {
        let (stream, peer) = tokio::select! {
            _ = &mut stopped => return Ok(()),
            result = listener.accept() => result?,
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let socket = socket.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let service = service_fn(|request| reply(request, peer.ip(), endpoint, socket.clone()));
            let connection = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(3))
                .max_buf_size(16 << 10)
                .max_headers(64)
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service);
            let _ = tokio::time::timeout(Duration::from_secs(12), connection).await;
        });
    }
}

type Reply = Response<Full<Bytes>>;

async fn reply(
    request: Request<Incoming>,
    peer: IpAddr,
    endpoint: Endpoint,
    socket: Arc<PathBuf>,
) -> Result<Reply, Infallible> {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    if !host.is_some_and(|host| endpoint.accepts(peer, host)) || request.uri().authority().is_some()
    {
        return Ok(error(StatusCode::FORBIDDEN, "Invalid host or client"));
    }
    if request.method() != Method::GET {
        let mut reply = error(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
        reply
            .headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static("GET"));
        return Ok(reply);
    }
    let tab = match request.uri().path() {
        "/api/connections" => "connections",
        "/api/dns" => "dns",
        _ => return Ok(error(StatusCode::NOT_FOUND, "Not found")),
    };
    let raw = request.uri().query().unwrap_or_default();
    let params: BTreeMap<_, _> = form_urlencoded::parse(raw.as_bytes())
        .into_owned()
        .collect();
    let params = serde_json::to_string(&params).expect("String parameters are serializable");
    let request = json!({"tab":tab,"params":params}).to_string();
    let response = tokio::task::spawn_blocking(move || query(&socket, request.as_bytes())).await;
    Ok(match response {
        Ok(Ok(value)) => report(value),
        Ok(Err(err)) if err.kind() == io::ErrorKind::InvalidData => {
            error(StatusCode::BAD_REQUEST, "Invalid parameters")
        }
        _ => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Monitoring data unavailable",
        ),
    })
}

fn report(value: Value) -> Reply {
    if value["error"].is_string() {
        return error(StatusCode::BAD_REQUEST, "Invalid parameters");
    }
    let (body, kind) = match value["csv"].as_str() {
        Some(csv) => (csv.as_bytes().to_vec(), "text/csv; charset=utf-8"),
        None => (
            value.to_string().into_bytes(),
            "application/json; charset=utf-8",
        ),
    };
    if body.len() as u64 > RESPONSE_BOUND {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Monitoring response is too large",
        );
    }
    response(StatusCode::OK, kind, body)
}

fn error(status: StatusCode, message: &'static str) -> Reply {
    response(status, "text/plain; charset=utf-8", message)
}

fn response(status: StatusCode, kind: &'static str, body: impl Into<Bytes>) -> Reply {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, kind)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
        .body(Full::new(body.into()))
        .expect("Static Router Panel response headers are valid")
}
