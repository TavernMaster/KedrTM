use super::model::{Connection, Tuple, now};
use crate::routing::Flow;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{
    Arc, Mutex,
    atomic::{
        AtomicU8, AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
    },
};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const LIMIT: usize = 3200;
const CONNECTING: u8 = 0;
const ESTABLISHED: u8 = 1;
const CLOSED: u8 = 2;
const TCP_RESET: u8 = 3;
const CONNECT_ERROR: u8 = 4;
const FILTERED: u8 = 5;

#[derive(Default)]
pub(crate) struct Book(Mutex<VecDeque<Arc<Entry>>>);

struct Entry {
    row: Connection,
    upload: AtomicU64,
    download: AtomicU64,
    phase: AtomicU8,
    ended: AtomicU64,
}

pub(crate) struct Recorded(Arc<Entry>);

impl Book {
    pub fn start(
        &self,
        source: SocketAddr,
        original: Option<IpAddr>,
        flow: &Flow,
        method: &str,
        catalog: Option<&str>,
        document: &Value,
    ) -> Recorded {
        let start = now();
        let tuple = Tuple {
            network: flow.network.clone(),
            source_ip: source.ip().to_string(),
            source_port: source.port(),
            destination_ip: original.map(|ip| ip.to_string()).unwrap_or_default(),
            destination_port: flow.destination_port.unwrap_or_default(),
        };
        let definition = document["methods"]
            .as_array()
            .and_then(|items| items.iter().find(|item| item["id"] == method));
        let route = definition
            .and_then(|item| item["label"].as_str())
            .unwrap_or(if method == "direct" { "DIRECT" } else { method });
        let kind = match definition.and_then(|item| item["kind"].as_str()) {
            Some("zapret") => "zapret",
            Some(_) => "vpn",
            None if method == "direct" => "direct",
            None => "blocked",
        };
        let interface = definition
            .and_then(|item| item["interface"].as_str())
            .or_else(|| {
                matches!(kind, "direct" | "zapret")
                    .then(|| document["network"]["wan"].as_str())
                    .flatten()
            })
            .unwrap_or_default();
        let (rule, label) = catalog.map_or_else(
            || (String::new(), String::new()),
            |id| {
                let value = document["catalogs"]
                    .as_array()
                    .and_then(|items| items.iter().find(|item| item["id"] == id))
                    .and_then(|item| item["label"].as_str())
                    .unwrap_or(id);
                (format!("catalog-{id}"), value.to_owned())
            },
        );
        let tags = catalog
            .map(|id| vec![format!("catalog-{id}")])
            .unwrap_or_default();
        let names = if label.is_empty() {
            Vec::new()
        } else {
            vec![label.clone()]
        };
        let log = Arc::new(Entry {
            row: Connection {
                key: tuple.key(),
                tuple,
                host: flow.domain.clone(),
                host_source: if flow.domain.is_empty() {
                    ""
                } else if original.is_some() && flow.destination.is_none() {
                    "fakeip"
                } else {
                    "kedrtm"
                }
                .to_owned(),
                route: route.to_owned(),
                kind: kind.to_owned(),
                interface: interface.to_owned(),
                device: source.ip().to_string(),
                origin: "kedrtm".to_owned(),
                chains: vec![if method == "direct" {
                    "direct".to_owned()
                } else {
                    format!("method-{method}")
                }],
                state: "CONNECTING".to_owned(),
                rule,
                first_seen: start,
                time_source: "kedrtm".to_owned(),
                counters_known: true,
                known_route: true,
                collection_tags: tags,
                collection_names: names,
                collection_status: if label.is_empty() { "" } else { "api" }.to_owned(),
                collection: label,
                ..Connection::default()
            },
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            phase: AtomicU8::new(CONNECTING),
            ended: AtomicU64::new(0),
        });
        let mut rows = self.0.lock().unwrap();
        if rows.len() == LIMIT {
            if let Some(index) = rows
                .iter()
                .position(|row| row.phase.load(Relaxed) >= CLOSED)
            {
                rows.remove(index);
            } else {
                rows.pop_front();
            }
        }
        rows.push_back(log.clone());
        Recorded(log)
    }

    pub fn snapshot(&self, generation: &str) -> Value {
        let entries = self.0.lock().unwrap().iter().cloned().collect::<Vec<_>>();
        let time = now();
        json!({"generation":generation,"flows": entries.iter().map(|entry| entry.row(time)).collect::<Vec<_>>()})
    }
}

impl Entry {
    fn row(&self, sampled: f64) -> Connection {
        let mut row = self.row.clone();
        row.sampled = sampled;
        row.upload = self.upload.load(Relaxed);
        row.download = self.download.load(Relaxed);
        let phase = self.phase.load(Acquire);
        row.active = matches!(phase, CONNECTING | ESTABLISHED);
        row.last_seen = if row.active {
            sampled
        } else {
            let end = f64::from_bits(self.ended.load(Relaxed));
            end.max(row.first_seen)
        };
        row.state = match phase {
            CONNECTING => "CONNECTING",
            ESTABLISHED => "ESTABLISHED",
            TCP_RESET => "RESET",
            FILTERED => "REJECTED",
            _ => "CLOSED",
        }
        .to_owned();
        let failure = match phase {
            TCP_RESET => Some(("tcp_reset", "Сброс TCP")),
            CONNECT_ERROR => Some(("handshake_timeout", "Не удалось открыть соединение")),
            CLOSED if row.tuple.network == "tcp" && row.upload > 0 && row.download == 0 => {
                Some(("empty_response", "Соединение завершилось без ответа"))
            }
            _ => None,
        };
        if let Some((code, message)) = failure {
            row.failed = true;
            row.failure_code = code.to_owned();
            row.failure_reason = message.to_owned();
        }
        row.tcp_reset = phase == TCP_RESET;
        row.handshake_unanswered = phase == CONNECT_ERROR;
        row
    }
}

impl Recorded {
    pub fn connected(&self) {
        self.0.phase.store(ESTABLISHED, Relaxed);
    }

    pub fn failed(&self, error: &io::Error) {
        let phase = if error.kind() == io::ErrorKind::PermissionDenied {
            FILTERED
        } else if error.kind() == io::ErrorKind::ConnectionReset {
            TCP_RESET
        } else if self.0.phase.load(Relaxed) == CONNECTING {
            CONNECT_ERROR
        } else {
            CLOSED
        };
        self.0.ended.store(now().to_bits(), Relaxed);
        self.0.phase.store(phase, Release);
    }

    pub fn upload(&self, count: usize) {
        self.0.upload.fetch_add(count as u64, Relaxed);
    }

    pub fn download(&self, count: usize) {
        self.0.download.fetch_add(count as u64, Relaxed);
    }
}

impl Drop for Recorded {
    fn drop(&mut self) {
        let phase = self.0.phase.load(Relaxed);
        if matches!(phase, CONNECTING | ESTABLISHED) {
            self.0.ended.store(now().to_bits(), Relaxed);
            self.0.phase.store(CLOSED, Release);
        }
    }
}

pub(crate) struct TcpCounter<'a, T> {
    pub stream: &'a mut T,
    pub flow: Option<&'a Recorded>,
}

impl<T: AsyncRead + Unpin> AsyncRead for TcpCounter<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        ctx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut *self.stream).poll_read(ctx, buffer);
        if result.is_ready()
            && let Some(flow) = self.flow
        {
            flow.upload(buffer.filled().len() - before);
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TcpCounter<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        ctx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut *self.stream).poll_write(ctx, buffer);
        if let Poll::Ready(Ok(count)) = result
            && let Some(flow) = self.flow
        {
            flow.download(count);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(ctx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(ctx)
    }
}
