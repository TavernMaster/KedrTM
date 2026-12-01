use super::Targets;
use crate::routing::{ProbeHost, ProbeTarget};
use crate::runtime::{dial_method, snapshot::RuntimePlan, socks::Target};
use http::{Method, Request, header};
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::Serialize;
use serde_json::Value;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{self, MissedTickBehavior};
use tokio_rustls::TlsConnector;

const INTERVAL: Duration = Duration::from_secs(10);
const PROBE_WAIT: Duration = Duration::from_millis(1500);
const CONNECTION_LIMIT: usize = 4;
const GROUP_TASKS: usize = 8;
const FAILURE_LIMIT: usize = 8;

pub(in crate::runtime) struct ProbeSlots(Semaphore);

impl ProbeSlots {
    pub fn new() -> Self {
        Self(Semaphore::new(CONNECTION_LIMIT))
    }
}

#[derive(Clone, Serialize)]
pub(super) struct Measurement {
    pub(super) method: String,
    pub(super) attempts: u8,
    pub(super) failed: u8,
    #[serde(skip_serializing_if = "zero")]
    pub(super) unconfirmed: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) unavailable: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) failures: Vec<Failure>,
}

#[derive(Clone, Serialize)]
pub(super) struct Failure {
    pub(super) address: String,
    pub(super) time: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) stage: Option<&'static str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) shared: bool,
}

impl Measurement {
    pub(super) fn new(method: String) -> Self {
        Self {
            method,
            attempts: 0,
            failed: 0,
            unconfirmed: 0,
            latency_ms: None,
            unavailable: false,
            failures: Vec::new(),
        }
    }

    pub(super) fn finish_latency(&mut self, total: Duration) {
        let passed = self.attempts - self.failed;
        if passed != 0 {
            let average = total / u32::from(passed) + Duration::from_micros(500);
            self.latency_ms = Some((average.as_millis() as u64).max(1));
        }
    }
}

fn zero(count: &u8) -> bool {
    *count == 0
}

pub(super) enum Outcome {
    Passed(Duration),
    Failed,
    Unconfirmed,
}

pub(in crate::runtime) async fn run(state: Arc<RuntimePlan>) -> io::Result<()> {
    let mut timer = time::interval(INTERVAL);
    let mut policy = state.policy_changes();
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = timer.tick() => (),
            _ = policy.changed() => (),
        }
        let active = state
            .current()
            .probes
            .values()
            .filter(|group| !group.passive)
            .cloned()
            .collect::<Vec<_>>();
        let mut groups = JoinSet::new();
        for group in active {
            if groups.len() == GROUP_TASKS {
                groups
                    .join_next()
                    .await
                    .unwrap()
                    .map_err(io::Error::other)??;
            }
            groups.spawn(measure_group(state.clone(), group));
        }
        while let Some(result) = groups.join_next().await {
            result.map_err(io::Error::other)??;
        }
    }
}

async fn measure_group(state: Arc<RuntimePlan>, group: Arc<Targets>) -> io::Result<()> {
    if state.with_current_probe(&group, || ()).is_none() {
        return Ok(());
    }
    let (selected, mut selection) = {
        let observed = group.observed.lock().unwrap();
        let targets = group.selected_targets(&observed);
        let mut selection = observed.selection.clone();
        if observed.tested != targets {
            selection.reset_streaks();
        }
        (Arc::<[ProbeTarget]>::from(targets), selection)
    };
    if selected.is_empty() {
        return Ok(());
    }
    let mut workers = JoinSet::new();
    for (index, method) in group.methods.iter().cloned().enumerate() {
        let state = state.clone();
        let group = group.clone();
        let targets = selected.clone();
        workers.spawn(async move {
            let zapret_mark = group.zapret_marks.get(&method).copied();
            let sample = measure_path(
                &state,
                method,
                group.resolver.as_ref(),
                &targets,
                zapret_mark,
            )
            .await;
            (index, sample)
        });
    }
    let mut results = Vec::with_capacity(group.methods.len());
    while let Some(result) = workers.join_next().await {
        results.push(result.map_err(io::Error::other)?);
    }
    results.sort_by_key(|(index, _)| *index);
    let mut samples = results
        .into_iter()
        .map(|(_, sample)| sample)
        .collect::<Vec<_>>();
    let round = selection.observe(&mut samples);
    if selection.needs_direct(&round, group.single, group.kill_switch) {
        if state.with_current_probe(&group, || ()).is_none() {
            return Ok(());
        }
        samples.push(
            measure_path(
                &state,
                "direct".to_owned(),
                group.resolver.as_ref(),
                &selected,
                None,
            )
            .await,
        );
    }
    state.with_current_probe(&group, || {
        let mut observed = group.observed.lock().unwrap();
        if &*selected != group.selected_targets(&observed) {
            return;
        }
        let changed_targets = selection.apply(
            round,
            &samples,
            selected.len(),
            group.single,
            group.kill_switch,
            || group.rotate_targets(&mut observed),
        );
        if changed_targets {
            selection.reset_streaks();
        } else {
            if observed.tested == *selected {
                for fresh in &mut samples {
                    if let Some(previous) = observed
                        .measurements
                        .iter()
                        .find(|entry| entry.method == fresh.method)
                    {
                        let remaining = FAILURE_LIMIT.saturating_sub(fresh.failures.len());
                        fresh
                            .failures
                            .extend(previous.failures.iter().take(remaining).cloned());
                    }
                }
            }
            observed.tested = selected.to_vec();
            observed.measurements = samples;
        }
        let route_changed = observed.selection.route_changed(&selection, group.balance);
        observed.selection = selection;
        drop(observed);
        if route_changed {
            group.changes.send_replace(());
        }
    });
    Ok(())
}

async fn measure_path(
    state: &RuntimePlan,
    method: String,
    resolver: Option<&Value>,
    targets: &[ProbeTarget],
    zapret_mark: Option<u32>,
) -> Measurement {
    let mut sample = Measurement::new(method);
    let mut total = Duration::ZERO;
    for target in targets {
        let destination = match &target.host {
            ProbeHost::Address(address) => Target::Address(SocketAddr::new(*address, target.port)),
            ProbeHost::Domain(domain) => Target::Domain(domain.clone(), target.port),
        };
        let tls_name = target.tls.then(|| destination.domain());
        match sample_once(
            state,
            &sample.method,
            resolver,
            &destination,
            tls_name,
            true,
            zapret_mark,
        )
        .await
        {
            Outcome::Passed(delay) => {
                sample.attempts += 1;
                total += delay;
            }
            Outcome::Failed => {
                sample.attempts += 1;
                sample.failed += 1;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                sample.failures.push(Failure {
                    address: destination.authority(),
                    time: now.as_secs(),
                    stage: None,
                    shared: false,
                });
            }
            Outcome::Unconfirmed => sample.unconfirmed += 1,
        }
    }
    sample.finish_latency(total);
    sample
}

pub(super) async fn sample_once(
    state: &RuntimePlan,
    method: &str,
    resolver: Option<&Value>,
    destination: &Target,
    tls_name: Option<&str>,
    verify_http: bool,
    zapret_mark: Option<u32>,
) -> Outcome {
    let _slot = state
        .probe_slots
        .0
        .acquire()
        .await
        .expect("probe slots stay open");
    let check = async {
        let begin = Instant::now();
        let stream = dial_method(state, method, resolver, destination, zapret_mark).await?;
        if let Some(name) = tls_name {
            let delay = verify_tls(state.dns.tls(), stream, name, verify_http, begin).await?;
            return Ok::<_, io::Error>(Outcome::Passed(delay));
        }
        // The local gateway can acknowledge CONNECT while its remote dial or
        // protocol handshake is pending.
        if !state.listeners.contains_key(method) {
            return Ok(Outcome::Passed(begin.elapsed()));
        }
        if !verify_http
            && matches!(time::timeout(Duration::from_millis(250), stream.peek(&mut [0])).await, Ok(Ok(n)) if n > 0)
        {
            return Ok(Outcome::Passed(begin.elapsed()));
        }
        Ok(Outcome::Unconfirmed)
    };
    match time::timeout(PROBE_WAIT, check).await {
        Ok(Ok(sample)) => sample,
        _ => Outcome::Failed,
    }
}

async fn verify_tls(
    connector: &TlsConnector,
    stream: TcpStream,
    host: &str,
    verify_http: bool,
    started: Instant,
) -> io::Result<Duration> {
    let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    let stream = connector.connect(name, stream).await?;
    let delay = started.elapsed();
    if verify_http {
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(8192)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        let request = Request::builder()
            .method(Method::HEAD)
            .uri("/")
            .header(header::HOST, host)
            .header(header::CONNECTION, "close")
            .body(Empty::<bytes::Bytes>::new())
            .map_err(io::Error::other)?;
        let response = sender.send_request(request);
        tokio::pin!(connection, response);
        let result = tokio::select! {
            biased;
            response = &mut response => response,
            closed = &mut connection => {
                closed.map_err(io::Error::other)?;
                response.await
            }
        };
        result.map_err(io::Error::other)?;
    }
    Ok(delay)
}
