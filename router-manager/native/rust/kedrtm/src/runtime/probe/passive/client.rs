use super::{Endpoint, Route, Sample, TLS_RESPONSE_TIMEOUT, wall_time};
use crate::routing::ProbeTarget;
use crate::runtime::{
    ResolveError,
    probe::{Targets, Traffic},
    retryable_transport_error,
    snapshot::RuntimePlan,
    socks::Target,
};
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
pub(in crate::runtime) const TLS_RESPONSE_WAIT: Duration = Duration::from_secs(1);
const HELLO_LIMIT: usize = 16 << 10;

struct Hello {
    parser: Acceptor,
    fed: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Observation {
    Pending,
    TimedOut,
    TlsTimedOut(Instant),
    Replied,
    Failed,
}

struct Evidence {
    observation: Observation,
    reported: bool,
    sent: Option<Instant>,
    tls_hello_sent: Option<Instant>,
    server_name: Option<String>,
    hello: Option<Box<Hello>>,
}

pub(in crate::runtime) struct Client<'a> {
    state: &'a RuntimePlan,
    group: Arc<Targets>,
    route: Option<Route>,
    traffic: Option<Traffic>,
    target: Target,
    fallback_name: Option<String>,
    started: Instant,
    evidence: Mutex<Evidence>,
    wrote: Notify,
}

impl<'a> Client<'a> {
    pub fn observe(
        state: &'a RuntimePlan,
        group: Option<&Arc<Targets>>,
        method: &str,
        target: &Target,
        known_name: &str,
        started: Instant,
    ) -> Option<Self> {
        let group = group?;
        let traffic = Traffic::new(Some(group), method);
        let route = if group.passive
            && ProbeTarget::new(target.domain(), target.ip(), target.port()).is_some()
        {
            let observed = group.observed.lock().unwrap();
            let selected = observed.selection.selected;
            (group.path(selected) == Some(method)).then(|| observed.clients.route(selected))
        } else {
            None
        };
        (traffic.is_some() || route.is_some()).then(|| {
            let fallback_name = crate::policy::network::dns_name(known_name).ok();
            Self {
                state,
                group: group.clone(),
                route,
                traffic,
                target: target.clone(),
                started,
                evidence: Mutex::new(Evidence {
                    observation: Observation::Pending,
                    reported: false,
                    sent: None,
                    tls_hello_sent: None,
                    server_name: (target.port() == 443)
                        .then(|| fallback_name.clone())
                        .flatten(),
                    hello: None,
                }),
                fallback_name,
                wrote: Notify::new(),
            }
        })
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

    pub fn sent(&self, bytes: &[u8]) {
        let mut evidence = self.evidence.lock().unwrap();
        if evidence.observation != Observation::Pending || bytes.is_empty() {
            return;
        }
        if evidence.sent.is_none() {
            evidence.sent = Some(Instant::now());
            if bytes[0] == 22 && (self.route.is_some() || self.target.port() == 443) {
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
                        if evidence.server_name.is_some() {
                            evidence.tls_hello_sent = Some(Instant::now());
                            self.wrote.notify_one();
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

    fn finish(&self, stage: Option<&'static str>, needs_body: bool) -> bool {
        let (sample, report, learn) = {
            let mut evidence = self.evidence.lock().unwrap();
            let late_reply = self.group.auto_balance()
                && stage.is_none()
                && matches!(
                    evidence.observation,
                    Observation::TimedOut | Observation::TlsTimedOut(_)
                );
            if evidence.reported
                && !late_reply
                && (evidence.observation != Observation::Pending || self.route.is_none())
                || needs_body && evidence.sent.is_none()
            {
                return false;
            }
            let learn = late_reply
                || self.group.auto_balance()
                    && stage != Some("dns")
                    && evidence.observation == Observation::Pending;
            let timeout = matches!(stage, Some("first_response_timeout" | TLS_RESPONSE_TIMEOUT));
            let report =
                !evidence.reported && stage != Some("dns") && (!timeout || !self.group.passive);
            evidence.reported |= report;
            let sample = match (evidence.observation, stage) {
                (Observation::Pending, _) if self.route.is_some() => {
                    let sample = self.passive_sample(evidence.server_name.clone(), stage);
                    evidence.observation = match stage {
                        None => Observation::Replied,
                        Some("first_response_timeout") => Observation::TimedOut,
                        Some(TLS_RESPONSE_TIMEOUT) => Observation::TlsTimedOut(sample.at),
                        Some(_) => Observation::Failed,
                    };
                    if evidence.observation == Observation::Failed {
                        evidence.server_name = None;
                    }
                    Some((sample, None))
                }
                (Observation::Pending, _) if self.group.auto_balance() => {
                    evidence.observation = match stage {
                        None => Observation::Replied,
                        Some(_) if timeout => Observation::TimedOut,
                        Some(_) => Observation::Failed,
                    };
                    None
                }
                (Observation::TlsTimedOut(previous), None) => {
                    evidence.observation = Observation::Replied;
                    Some((
                        self.passive_sample(evidence.server_name.clone(), None),
                        Some(previous),
                    ))
                }
                (Observation::TimedOut, None) => {
                    evidence.observation = Observation::Replied;
                    None
                }
                _ => None,
            };
            evidence.hello = None;
            (sample, report, learn)
        };
        if learn && let Some(traffic) = &self.traffic {
            traffic.record_path(self.state, &self.target, self.started, stage.is_some());
        }
        if report && let Some(traffic) = &self.traffic {
            traffic.record(self.state, self.started, stage.is_some());
        }
        if let Some((sample, replaced)) = sample {
            self.record_passive(sample, replaced);
        }
        report
    }

    fn passive_sample(&self, server_name: Option<String>, stage: Option<&'static str>) -> Sample {
        let at = Instant::now();
        Sample {
            endpoint: Endpoint {
                destination: self.target.clone(),
                server_name,
            },
            at,
            checked: None,
            wall_time: wall_time(),
            latency: at.duration_since(self.started),
            stage,
            failures: u8::from(stage.is_some()),
            shared: false,
        }
    }

    fn record_passive(&self, sample: Sample, replaced: Option<Instant>) {
        let wake = self.state.with_current_probe(&self.group, || {
            let mut observed = self.group.observed.lock().unwrap();
            Some(observed.clients.route(observed.selection.selected)) == self.route
                && replaced.is_none_or(|at| {
                    observed
                        .clients
                        .samples
                        .iter()
                        .any(|current| current.at == at && current.endpoint == sample.endpoint)
                })
                && observed.clients.record(sample)
        });
        if wake == Some(true) {
            self.state.probe_wake.notify_one();
        }
    }

    fn followup_failure(&self, stage: &'static str, transport_error: bool) {
        let (server_name, stage) = {
            let mut evidence = self.evidence.lock().unwrap();
            let stage = match evidence.observation {
                Observation::TimedOut | Observation::TlsTimedOut(_) => stage,
                Observation::Replied if transport_error => "tcp_stream",
                _ => return,
            };
            evidence.observation = Observation::Failed;
            (evidence.server_name.take(), stage)
        };
        self.record_passive(self.passive_sample(server_name, Some(stage)), None);
    }

    fn outbound_failed(&self, stage: &'static str, needs_body: bool, error: Option<&io::Error>) {
        if error.is_some_and(|error| error.kind() == io::ErrorKind::Interrupted) {
            return;
        }
        let reset_after_reply = self.group.auto_balance()
            && error.is_some_and(retryable_transport_error)
            && self.evidence.lock().unwrap().observation == Observation::Replied;
        if reset_after_reply && let Some(traffic) = &self.traffic {
            traffic.record_path(self.state, &self.target, self.started, true);
        }
        let reported = self.finish(Some(stage), needs_body);
        // An established stream can reset after its first successful sample.
        // A regular EOF can confirm a failure after an unanswered request timed out.
        let transport_error = error.is_some_and(retryable_transport_error);
        if self.route.is_some() && (transport_error || error.is_none()) {
            self.followup_failure(stage, transport_error);
        } else if !self.group.passive
            && (transport_error || error.is_none() && reported)
            && let Some(traffic) = &self.traffic
        {
            traffic.request_active_check(self.state);
        }
    }

    pub fn tls_attempt_failed(&self, error: &io::Error) {
        if error.kind() == io::ErrorKind::TimedOut {
            self.missing_response(TLS_RESPONSE_TIMEOUT, true);
        } else {
            self.outbound_failed("first_response_closed", true, Some(error));
        }
    }

    fn missing_response(&self, stage: &'static str, tls: bool) {
        if self.finish(Some(stage), true)
            && let Some(traffic) = &self.traffic
        {
            let target = tls
                .then(|| {
                    ProbeTarget::new(self.target.domain(), self.target.ip(), self.target.port())
                })
                .flatten()
                .filter(|target| target.tls);
            traffic.request_active_tcp_check(self.state, target);
        }
    }

    async fn timeout(&self) {
        self.wrote.notified().await;
        let sent = self.evidence.lock().unwrap().sent.unwrap();
        loop {
            let tls_hello_sent = {
                let evidence = self.evidence.lock().unwrap();
                if evidence.observation != Observation::Pending || evidence.reported {
                    return;
                }
                evidence.tls_hello_sent
            };
            let (deadline, stage) = tls_hello_sent
                .map_or((sent + RESPONSE_WAIT, "first_response_timeout"), |at| {
                    (at + TLS_RESPONSE_WAIT, TLS_RESPONSE_TIMEOUT)
                });
            tokio::select! {
                biased;
                _ = self.wrote.notified(), if tls_hello_sent.is_none() => (),
                _ = time::sleep_until(time::Instant::from_std(deadline)) => {
                    self.missing_response(stage, tls_hello_sent.is_some());
                    return;
                }
            }
        }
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
        if self.route.is_some() || !self.group.passive || self.group.auto_balance() {
            tokio::select! {
                result = &mut transfer => result?,
                _ = self.timeout() => transfer.await?,
            };
        } else {
            transfer.await?;
        }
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
        if wants_data {
            match &result {
                Poll::Ready(Ok(())) if buf.filled().len() != before => {
                    this.client.finish(None, false);
                }
                Poll::Ready(Ok(())) => {
                    this.client
                        .outbound_failed("first_response_closed", true, None);
                }
                Poll::Ready(Err(error)) => {
                    this.client
                        .outbound_failed("first_response_closed", true, Some(error));
                }
                Poll::Pending => (),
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
        match &result {
            Poll::Ready(Ok(length)) => this.client.sent(&bytes[..*length]),
            Poll::Ready(Err(error)) if !bytes.is_empty() => {
                this.client.outbound_failed("tcp_write", false, Some(error));
            }
            _ => (),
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
