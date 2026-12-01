use super::delta::{Batch, Cursor};
use super::model::{Connection, Tuple, now};
use crate::catalog::storage;
use crate::routing::Flow;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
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
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const LIMIT: usize = 3200;
const CONNECTING: u8 = 0;
const ESTABLISHED: u8 = 1;
const CLOSED: u8 = 2;
const TCP_RESET: u8 = 3;
const CONNECT_ERROR: u8 = 4;
const FILTERED: u8 = 5;

pub(crate) struct Book {
    instance: String,
    table: Mutex<Table>,
    versions: Mutex<Versions>,
}

// The OpenWrt collector samples every two seconds. It keeps this lease
// alive while the optional service is running.
const COLLECTOR_LEASE: Duration = Duration::from_secs(8);

pub(crate) enum Recorder {
    Always(Arc<Book>),
    OnDemand(Mutex<Option<(Instant, Arc<Book>)>>),
}

impl Recorder {
    pub fn new(on_demand: bool) -> io::Result<Self> {
        if on_demand {
            return Ok(Self::OnDemand(Mutex::default()));
        }
        Ok(Self::Always(Arc::new(Book::new()?)))
    }

    pub fn active(&self) -> Option<Arc<Book>> {
        match self {
            Self::Always(book) => Some(book.clone()),
            Self::OnDemand(lease) => {
                let mut lease = lease.lock().unwrap();
                if lease
                    .as_ref()
                    .is_some_and(|(expiry, _)| Instant::now() >= *expiry)
                {
                    *lease = None;
                }
                lease.as_ref().map(|(_, book)| book.clone())
            }
        }
    }

    pub fn sample(&self, first: bool) -> io::Result<Arc<Book>> {
        match self {
            Self::Always(book) => Ok(book.clone()),
            Self::OnDemand(lease) => {
                let mut lease = lease.lock().unwrap();
                let now = Instant::now();
                if !first
                    && let Some((expiry, book)) = lease.as_mut()
                    && now < *expiry
                {
                    *expiry = now + COLLECTOR_LEASE;
                    return Ok(book.clone());
                }
                let book = Arc::new(Book::new()?);
                *lease = Some((now + COLLECTOR_LEASE, book.clone()));
                Ok(book)
            }
        }
    }
}

#[derive(Default)]
struct Table {
    next_id: u64,
    rows: VecDeque<Arc<Entry>>,
}

#[derive(Default)]
struct Versions {
    revision: u64,
    floor: u64,
    known: HashMap<u64, Version>,
    removed: VecDeque<(u64, u64)>,
}

struct Version {
    sampled: u64,
    changed: u64,
    counters: Counters,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Counters {
    upload: u64,
    download: u64,
    phase: u8,
    ended: u64,
}

struct Entry {
    id: u64,
    row: Connection,
    upload: AtomicU64,
    download: AtomicU64,
    phase: AtomicU8,
    ended: AtomicU64,
}

pub(crate) struct Recorded(Arc<Entry>);

impl Book {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            instance: storage::uuid()?,
            table: Mutex::default(),
            versions: Mutex::default(),
        })
    }

    pub fn start(
        &self,
        source: SocketAddr,
        original: Option<IpAddr>,
        flow: &Flow,
        method: &str,
        catalog: Option<&str>,
        document: &Value,
    ) -> Recorded {
        let method = crate::transport::profiles::subscription::parent(method);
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
        let entry = Entry {
            id: 0,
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
        };
        let mut table = self.table.lock().unwrap();
        table.next_id += 1;
        let log = Arc::new(Entry {
            id: table.next_id,
            ..entry
        });
        let rows = &mut table.rows;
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

    pub fn snapshot(&self, generation: &str, after: Option<&Cursor>) -> Batch {
        let mut versions = self.versions.lock().unwrap();
        let entries: Vec<_> = self.table.lock().unwrap().rows.iter().cloned().collect();
        versions.revision += 1;
        let revision = versions.revision;
        for entry in &entries {
            let counters = entry.counters();
            let version = versions.known.entry(entry.id).or_insert(Version {
                sampled: revision,
                changed: revision,
                counters,
            });
            version.sampled = revision;
            if version.counters != counters {
                version.counters = counters;
                version.changed = revision;
            }
        }
        let mut removed = Vec::new();
        versions.known.retain(|id, version| {
            if version.sampled != revision {
                removed.push((revision, *id));
                false
            } else {
                true
            }
        });
        versions.removed.extend(removed);
        while versions.removed.len() > LIMIT {
            versions.floor = versions.removed.pop_front().unwrap().0;
        }
        let since = after
            .filter(|after| {
                after.instance == self.instance
                    && (versions.floor..revision).contains(&after.revision)
            })
            .map(|after| after.revision);
        let removed = since.map_or_else(Vec::new, |since| {
            versions
                .removed
                .iter()
                .filter_map(|&(rev, id)| (rev > since).then_some(id))
                .collect()
        });
        let updates: Vec<_> = entries
            .into_iter()
            .filter_map(|entry| {
                let version = &versions.known[&entry.id];
                (!since.is_some_and(|since| version.changed <= since))
                    .then(|| (entry, version.counters))
            })
            .collect();
        drop(versions);
        let time = now();
        let (ids, flows) = updates
            .into_iter()
            .map(|(entry, counters)| (entry.id, entry.row(time, &counters)))
            .unzip();
        Batch {
            generation: generation.to_owned(),
            cursor: Some(Cursor {
                instance: self.instance.clone(),
                revision,
            }),
            reset: since.is_none(),
            removed,
            ids,
            flows,
        }
    }
}

impl Entry {
    fn counters(&self) -> Counters {
        let phase = self.phase.load(Acquire);
        Counters {
            upload: self.upload.load(Relaxed),
            download: self.download.load(Relaxed),
            phase,
            ended: if phase >= CLOSED {
                self.ended.load(Relaxed)
            } else {
                0
            },
        }
    }

    fn row(&self, sampled: f64, counters: &Counters) -> Connection {
        let mut row = self.row.clone();
        row.sampled = sampled;
        row.upload = counters.upload;
        row.download = counters.download;
        let phase = counters.phase;
        row.active = matches!(phase, CONNECTING | ESTABLISHED);
        row.last_seen = if row.active {
            sampled
        } else {
            let end = f64::from_bits(counters.ended);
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

#[cfg(test)]
mod tests {
    use super::super::delta::NativeJournal;
    use super::*;
    use serde_json::json;

    #[test]
    fn journal_delta_replays_updates_and_resynchronizes_after_restart() {
        let book = Book::new().unwrap();
        let flow: Flow = serde_json::from_value(json!({
            "network": "udp", "destination_port": 7478
        }))
        .unwrap();
        let transfer = book.start(
            "192.0.2.5:9100".parse().unwrap(),
            Some("198.51.100.6".parse().unwrap()),
            &flow,
            "direct",
            None,
            &Value::Null,
        );
        transfer.connected();
        let batch = book.snapshot("g", None);
        let cursor = batch.cursor.clone().unwrap();
        let wire = serde_json::to_vec(&batch).unwrap();
        let legacy: Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(legacy["flows"][0]["source_ip"], "192.0.2.5");
        let mut cache = NativeJournal::default();
        let mut kernel = Ok(Vec::new());
        let apply = |cache: &mut NativeJournal, batch, kernel: &mut io::Result<Vec<Connection>>| {
            cache
                .sample(Some(batch), kernel, |_| true)
                .unwrap()
                .unwrap()
        };
        let rows = apply(
            &mut cache,
            serde_json::from_slice(&wire).unwrap(),
            &mut kernel,
        );
        assert_eq!(rows.len(), 1);
        assert!(rows[0].active);
        let idle = book.snapshot("g", Some(&cursor));
        assert!(idle.flows.is_empty());
        assert!(apply(&mut cache, idle, &mut kernel)[0].active);

        transfer.upload(120);
        transfer.download(35);
        // Dropping a reply cannot move the receiver's cursor forward.
        assert_eq!(book.snapshot("g", Some(&cursor)).flows[0].upload, 120);
        let retry = book.snapshot("g", Some(&cursor));
        let retry_cursor = retry.cursor.clone().unwrap();
        assert_eq!(apply(&mut cache, retry, &mut kernel)[0].download, 35);
        drop(transfer);
        let closed = book.snapshot("g", Some(&retry_cursor));
        let closed_cursor = closed.cursor.clone().unwrap();
        let rows = apply(&mut cache, closed, &mut kernel);
        assert!(!rows[0].active);
        kernel.as_mut().unwrap().push(rows[0].clone());
        let unchanged = book.snapshot("g", Some(&closed_cursor));
        assert!(apply(&mut cache, unchanged, &mut kernel).is_empty());
        assert!(kernel.as_ref().unwrap().is_empty());

        let removed_id = book.table.lock().unwrap().rows.pop_front().unwrap().id;
        let removal = book.snapshot("g", Some(&closed_cursor));
        assert_eq!(removal.removed, [removed_id]);
        assert!(apply(&mut cache, removal, &mut kernel).is_empty());
        let restarted = Book::new().unwrap().snapshot("g", Some(&closed_cursor));
        assert!(restarted.reset);
        assert!(apply(&mut cache, restarted, &mut kernel).is_empty());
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
