use super::{Endpoint, Route, Sample, wall_time};
use crate::routing::ProbeTarget;
use crate::runtime::{ResolveError, probe::Targets, snapshot::RuntimePlan, socks::Target};
use rustls::server::Acceptor;
use std::io::{self, Cursor};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::time;

const RESPONSE_WAIT: Duration = Duration::from_secs(5);
const HELLO_LIMIT: usize = 16 << 10;

struct Hello {
    parser: Acceptor,
    fed: usize,
}

struct Evidence {
    done: bool,
    sent: Option<Instant>,
    server_name: Option<String>,
    hello: Option<Box<Hello>>,
}

pub(in crate::runtime) struct Client<'a> {
    state: &'a RuntimePlan,
    group: Arc<Targets>,
    route: Route,
    target: Target,
    fallback_name: Option<String>,
    started: Instant,
    evidence: Mutex<Evidence>,
    wrote: Notify,
}

impl<'a> Client<'a> {
    pub fn select(
        state: &'a RuntimePlan,
        group: &Arc<Targets>,
        target: &Target,
        known_name: &str,
        started: Instant,
    ) -> (Option<String>, Option<Self>) {
        let selected = group.observed.lock().unwrap();
        let method = group.path(selected.selection.selected).map(str::to_owned);
        let observation = (method.is_some()
            && group.passive
            && ProbeTarget::new(target.domain(), target.ip(), target.port()).is_some())
        .then(|| {
            let fallback_name = crate::policy::network::dns_name(known_name).ok();
            Self {
                state,
                group: group.clone(),
                route: selected.clients.route(selected.selection.selected),
                target: target.clone(),
                started,
                evidence: Mutex::new(Evidence {
                    done: false,
                    sent: None,
                    server_name: (target.port() == 443)
                        .then(|| fallback_name.clone())
                        .flatten(),
                    hello: None,
                }),
                fallback_name,
                wrote: Notify::new(),
            }
        });
        (method, observation)
    }

    pub fn dial_failed(&self, error: &io::Error) {
        if error.kind() != io::ErrorKind::Interrupted {
            let stage = if error
                .get_ref()
                .is_some_and(|source| source.is::<ResolveError>())
            {
                "dns"
            } else {
                "tcp_connect"
            };
            self.finish(Some(stage), false);
        }
    }

    fn sent(&self, bytes: &[u8]) {
        let mut evidence = self.evidence.lock().unwrap();
        if evidence.done || bytes.is_empty() {
            return;
        }
        if evidence.sent.is_none() {
            evidence.sent = Some(Instant::now());
            if bytes[0] == 22 {
                evidence.hello = Some(Box::new(Hello {
                    parser: Acceptor::default(),
                    fed: 0,
                }));
                evidence.server_name = self.fallback_name.clone();
            } else {
                evidence.server_name = None;
            }
            self.wrote.notify_one();
        }
        if let Some(mut hello) = evidence.hello.take() {
            let input = &bytes[..bytes.len().min(HELLO_LIMIT - hello.fed)];
            let mut reader = Cursor::new(input);
            while (reader.position() as usize) < input.len() {
                let Ok(length) = hello.parser.read_tls(&mut reader) else {
                    return;
                };
                if length == 0 {
                    return;
                }
                hello.fed += length;
                match hello.parser.accept() {
                    Ok(Some(accepted)) => {
                        if let Some(name) = accepted.client_hello().server_name() {
                            evidence.server_name = crate::policy::network::dns_name(name).ok();
                        }
                        return;
                    }
                    Ok(None) => (),
                    Err(_) => {
                        evidence.server_name = None;
                        return;
                    }
                }
            }
            if hello.fed < HELLO_LIMIT {
                evidence.hello = Some(hello);
            }
        }
    }

    fn finish(&self, stage: Option<&'static str>, needs_body: bool) {
        let sample = {
            let mut evidence = self.evidence.lock().unwrap();
            if evidence.done || needs_body && evidence.sent.is_none() {
                return;
            }
            evidence.done = true;
            evidence.hello = None;
            let at = Instant::now();
            Sample {
                endpoint: Endpoint {
                    destination: self.target.clone(),
                    server_name: evidence.server_name.take(),
                },
                at,
                checked: None,
                wall_time: wall_time(),
                latency: at.duration_since(self.started),
                stage,
                failures: u8::from(stage.is_some()),
                shared: false,
            }
        };
        let due = self.state.with_current_probe(&self.group, || {
            let mut observed = self.group.observed.lock().unwrap();
            observed.clients.route(observed.selection.selected) == self.route
                && observed.clients.record(sample)
        });
        if due == Some(true) {
            self.state.probe_wake.notify_one();
        }
    }

    async fn timeout(&self) {
        self.wrote.notified().await;
        let sent = self.evidence.lock().unwrap().sent.unwrap();
        time::sleep_until(time::Instant::from_std(sent + RESPONSE_WAIT)).await;
        self.finish(Some("first_response_timeout"), true);
    }

    pub async fn copy(
        self,
        inbound: &mut (impl AsyncRead + AsyncWrite + Unpin),
        outbound: TcpStream,
    ) -> io::Result<()> {
        let mut tracked = Tracked {
            socket: outbound,
            client: &self,
        };
        let transfer = tokio::io::copy_bidirectional(inbound, &mut tracked);
        tokio::pin!(transfer);
        tokio::select! {
            result = &mut transfer => result?,
            _ = self.timeout() => transfer.await?,
        };
        Ok(())
    }
}

struct Tracked<'a, 'b> {
    socket: TcpStream,
    client: &'a Client<'b>,
}

impl AsyncRead for Tracked<'_, '_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let wants_data = buf.remaining() > 0;
        let result = Pin::new(&mut this.socket).poll_read(cx, buf);
        if wants_data && result.is_ready() {
            if buf.filled().len() != before {
                this.client.finish(None, false);
            } else {
                this.client.finish(Some("first_response_closed"), true);
            }
        }
        result
    }
}

impl AsyncWrite for Tracked<'_, '_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.socket).poll_write(cx, bytes);
        if let Poll::Ready(Ok(length)) = result {
            this.client.sent(&bytes[..length]);
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(cx)
    }
}
