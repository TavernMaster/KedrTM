mod plan;
mod probe;
mod queue;

use super::{Settings, activation, generation, jobs};
use crate::{
    catalog::{self, Format, digest, storage},
    policy, process,
    routing::RuleSet,
    runtime,
    transport::{profiles::invalid, zapret},
};
use futures_util::{StreamExt, stream};
use plan::{DETAIL_LIMIT, Plan, Request};
use probe::{Concrete, RESOLUTION_BUDGET};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::DirBuilder;
use std::future::Future;
use std::io::{self, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{Instant, sleep, timeout_at};
use tokio_rustls::TlsConnector;

const REQUEST_MAX: u64 = 16 << 10;
const RULE_LIMIT: u64 = 8 << 20;
const CANCELLED: &str = "cancelled_or_state_changed";
const WATCH: Duration = Duration::from_millis(100);
const CONCURRENT_ADDRESSES: usize = 4;

struct Registry<'a> {
    settings: &'a Settings,
    configuration: &'a Path,
    root: PathBuf,
    lock: PathBuf,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
struct Evidence {
    revision: String,
    rule_revision: String,
    generation: Option<String>,
}

struct Inputs {
    evidence: Evidence,
    wan: String,
    matcher: RuleSet,
    plan: Plan,
}

#[derive(Deserialize, Serialize)]
struct Submission {
    #[serde(flatten)]
    request: Request,
    revision: String,
    #[serde(alias = "catalog_revision")]
    rule_revision: String,
    token: String,
}

#[derive(Deserialize, Serialize)]
struct Receipt {
    job: String,
    fingerprint: String,
}

impl Submission {
    fn fingerprint(&self) -> io::Result<String> {
        digest::measure(
            &serde_json::to_value(self)?,
            None,
            digest::Style {
                ascii: true,
                spaces: true,
            },
            REQUEST_MAX as usize,
        )
        .map(|(value, _)| value)
    }
}

impl<'a> Registry<'a> {
    fn new(settings: &'a Settings, configuration: &'a Path) -> Self {
        Self {
            settings,
            configuration,
            root: settings
                .benchmark_root
                .clone()
                .unwrap_or_else(|| settings.policy.with_file_name("benchmarks")),
            lock: settings
                .benchmark_lock
                .clone()
                .unwrap_or_else(|| settings.job_lock.with_file_name("kedrtm-benchmark.lock")),
        }
    }

    fn job(&self, id: &str) -> io::Result<PathBuf> {
        if !storage::version(id) {
            return Err(invalid("Invalid benchmark identifier"));
        }
        Ok(self.root.join(id))
    }

    fn token(&self, token: &str) -> PathBuf {
        self.root.join("tokens").join(format!("{token}.json"))
    }

    fn active(&self) -> io::Result<Option<String>> {
        #[derive(Deserialize)]
        struct Active {
            job: String,
        }
        Ok(jobs::optional::<Active>(&self.root.join("active.json"))?.map(|item| item.job))
    }

    fn stamp(
        &self,
        request: &Request,
        policy: &Value,
        revision: String,
    ) -> io::Result<(Evidence, Vec<Vec<u8>>)> {
        let generation = activation::active_generation(self.settings, self.configuration)?;
        let mut snapshots = None;
        if let Some(id) = &generation {
            let path = self.settings.generation_path(id)?;
            let manifest = storage::read(&path.join("manifest.json"))?;
            let slots = catalog::read_generation_slots(&path, &manifest)?;
            if slots.revision == revision {
                snapshots = Some(slots.sources);
            }
        }
        let mut sources = Vec::new();
        let mut hashes = Vec::new();
        let mut seeds = crate::catalog::Seeds::new(&self.settings.assets);
        for id in request.catalogs() {
            let entry = policy["catalogs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["id"] == id)
                .ok_or_else(|| invalid("Unknown benchmark catalog"))?;
            let bytes = match snapshots.as_ref().and_then(|sources| sources.get(id)) {
                Some(path) => policy::read_regular(path, RULE_LIMIT)?,
                None => generation::source(self.settings, entry, &mut seeds)?,
            };
            hashes.push((id, generation::hash(&bytes)));
            sources.push(bytes);
        }
        let rule_revision = if hashes.len() == 1 {
            hashes.remove(0).1
        } else {
            generation::hash(&serde_json::to_vec(&hashes)?)
        };
        Ok((
            Evidence {
                revision,
                rule_revision,
                generation,
            },
            sources,
        ))
    }

    fn inputs(&self, request: &Request) -> io::Result<Inputs> {
        request.validate()?;
        let (raw, policy) = policy::load_file(&self.settings.policy)?;
        if super::modules::disabled(self.settings, "zapret")?
            || !policy["methods"].as_array().unwrap().iter().any(|item| {
                item["id"] == request.method && item["kind"] == "zapret" && item["managed"] == true
            })
        {
            return Err(invalid("invalid_method"));
        }
        let (evidence, sources) = self.stamp(request, &policy, generation::hash(&raw))?;
        let source = if let [bytes] = sources.as_slice() {
            catalog::decode(bytes, Format::Auto)?
        } else {
            let mut rules = Vec::new();
            for bytes in sources {
                let mut source = catalog::decode(&bytes, Format::Auto)?;
                rules.append(
                    source["rules"]
                        .as_array_mut()
                        .ok_or_else(|| invalid("Invalid benchmark rules"))?,
                );
            }
            json!({"version":4,"rules":rules})
        };
        let matcher = RuleSet::compile(&source).map_err(invalid)?;
        let plan = Plan::build(request, &source, &matcher)?;
        Ok(Inputs {
            evidence,
            matcher,
            plan,
            wan: policy["network"]["wan"].as_str().unwrap().to_owned(),
        })
    }

    fn preview(&self, request: &Request) -> io::Result<Value> {
        let input = self.inputs(request)?;
        Ok(
            json!({"plan":input.plan.public()?,"revision":input.evidence.revision,
            "rule_revision":input.evidence.rule_revision,"routing_changed":false}),
        )
    }

    fn public(&self, id: &str) -> io::Result<Value> {
        let path = self.job(id)?;
        storage::dir(&path)?;
        let mut state: Value = storage::read(&path.join("status.json"))?;
        let finished = terminal(&state);
        let busy = self.active()?.as_deref() == Some(id)
            && (!finished || state["cleanup_required"] == true)
            && jobs::held(&self.lock)?;
        if !busy && !finished {
            state["phase"] = json!("interrupted");
            state["cleanup_required"] = json!(true);
        }
        let request: Value = storage::read(&path.join("request.json"))?;
        let mut result = json!({"job":id,"worker_active":busy});
        for key in [
            "phase",
            "strategy",
            "completed",
            "tested",
            "total",
            "strategies_total",
            "result",
            "reason",
            "cleanup_required",
        ] {
            if let Some(item) = state.get(key) {
                result[key] = item.clone();
            }
        }
        for key in ["method", "catalog", "related_catalogs", "revision"] {
            if let Some(item) = request.get(key) {
                result[key] = item.clone();
            }
        }
        if result.get("result").is_none()
            && let Some(report) = read_report(&path, state["phase"] == "complete")?
        {
            result["result"] = report;
        }
        Ok(result)
    }

    fn recover(&self, id: &str) -> io::Result<()> {
        let path = self.job(id)?;
        let status: Value = storage::read(&path.join("status.json"))?;
        if !terminal(&status) || status["cleanup_required"] == true {
            queue::clean(&path, id)?;
            phase(
                &path,
                "interrupted",
                json!({"reason":"worker_exited","cleanup_required":false}),
            )?;
        }
        Ok(())
    }

    fn duplicate(&self, token: &str, fingerprint: &str) -> io::Result<Option<Value>> {
        let Some(receipt) = jobs::optional::<Receipt>(&self.token(token))? else {
            return Ok(None);
        };
        if receipt.fingerprint != fingerprint {
            return Err(invalid("Request token belongs to another benchmark"));
        }
        self.public(&receipt.job).map(Some)
    }

    fn submit(&self, submission: Submission) -> io::Result<Value> {
        submission.request.validate()?;
        if !storage::version(&submission.token)
            || !storage::hash(&submission.revision)
            || !storage::hash(&submission.rule_revision)
        {
            return Err(invalid("Invalid benchmark revision/token"));
        }
        let fingerprint = submission.fingerprint()?;
        if let Some(existing) = self.duplicate(&submission.token, &fingerprint)? {
            return Ok(existing);
        }
        storage::mkdirs(&self.root.join("tokens"))?;
        let lock = policy::acquire_lock(&self.lock, None)?;
        if let Some(existing) = self.duplicate(&submission.token, &fingerprint)? {
            return Ok(existing);
        }
        if let Some(prior) = self.active()? {
            self.recover(&prior)?;
        }
        let input = self.inputs(&submission.request)?;
        if input.evidence.revision != submission.revision
            || input.evidence.rule_revision != submission.rule_revision
        {
            return Ok(
                json!({"error":"Policy or rule changed; preview again","preview_required":true}),
            );
        }
        if input.plan.targets.is_empty() {
            return Err(invalid("No benchmark targets"));
        }
        let id = storage::uuid()?;
        let path = self.job(&id)?;
        DirBuilder::new().mode(0o700).create(&path)?;
        storage::write_json(&path.join("request.json"), &submission)?;
        storage::write_json(&path.join("evidence.json"), &input.evidence)?;
        phase(&path, "queued", json!({}))?;
        storage::write_json(&self.root.join("active.json"), &json!({"job":id}))?;
        storage::create_json(
            &self.token(&submission.token),
            &Receipt {
                job: id.clone(),
                fingerprint,
            },
        )?;
        if let Err(error) = jobs::launch_worker(&path.join("worker.log"), &lock, |command| {
            command
                .arg("benchmark-worker")
                .arg(self.configuration)
                .arg(&id);
        }) {
            phase(
                &path,
                "launch_failed",
                json!({"reason":"worker_exited","cleanup_required":false}),
            )?;
            return Err(error);
        }
        Ok(json!({"job":id,"phase":"queued"}))
    }

    fn cancel(&self, id: &str) -> io::Result<Value> {
        let path = self.job(id)?;
        let current = self.public(id)?;
        if !terminal(&current) || current["cleanup_required"] == true {
            match policy::acquire_lock(&self.lock, None) {
                Ok(_lock) => self.recover(id)?,
                Err(_) if jobs::held(&self.lock)? => {
                    if self.active()?.as_deref() != Some(id) {
                        return Err(invalid("Another benchmark owns the worker"));
                    }
                    storage::write_json(&path.join("cancel.json"), &json!({"cancelled":true}))?;
                }
                Err(error) => return Err(error),
            }
        }
        self.public(id)
    }

    fn execute(&self, id: &str, directory: &Path) -> io::Result<()> {
        let submission: Submission = storage::read(&directory.join("request.json"))?;
        let evidence: Evidence = storage::read(&directory.join("evidence.json"))?;
        let input = self.inputs(&submission.request)?;
        if input.evidence != evidence {
            return Err(invalid(CANCELLED));
        }
        let session = Session {
            registry: self,
            directory,
            id,
            input,
            request: submission.request,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let completed = runtime.block_on(session.run())?;
        phase(
            directory,
            "complete",
            json!({"completed":completed,"cleanup_required":false}),
        )
    }
}

pub(super) fn recover_boot(settings: &Settings, configuration: &Path) -> io::Result<()> {
    let registry = Registry::new(settings, configuration);
    if let Some(job) = registry.active()? {
        let _lock = policy::acquire_lock(&registry.lock, None)?;
        registry.recover(&job)?;
    }
    Ok(())
}

pub(super) fn rpc(
    settings: &Settings,
    file: &Path,
    action: &str,
    input: impl Read,
    mut output: impl Write,
) -> io::Result<()> {
    let registry = Registry::new(settings, file);
    let reply = (|| {
        let mut value: Value = serde_json::from_slice(&policy::read_bounded(input, REQUEST_MAX)?)?;
        let row = value
            .as_object_mut()
            .ok_or_else(|| invalid("Invalid benchmark request"))?;
        row.remove("ubus_rpc_session");
        if action == "benchmark_current" && row.is_empty() {
            return found(&registry, registry.active()?);
        }
        if row.len() != 1 {
            return Err(invalid("Invalid benchmark request"));
        }
        let text = |key| {
            row.get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| invalid("Invalid benchmark request"))
        };
        match action {
            "benchmark_preview" => registry.preview(&serde_json::from_str(text("request")?)?),
            "benchmark_submit" => registry.submit(serde_json::from_str(text("request")?)?),
            "benchmark_status" => registry.public(text("job")?),
            "benchmark_cancel" => registry.cancel(text("job")?),
            "benchmark_lookup" => {
                let token = text("token")?;
                if !storage::version(token) {
                    return Err(invalid("Invalid benchmark token"));
                }
                let item =
                    jobs::optional::<Receipt>(&registry.token(token))?.map(|receipt| receipt.job);
                found(&registry, item)
            }
            _ => Err(invalid("Invalid benchmark operation")),
        }
    })()
    .unwrap_or_else(|error| json!({"error":error.to_string()}));
    serde_json::to_writer(&mut output, &reply)?;
    writeln!(output)
}

fn found(registry: &Registry, job: Option<String>) -> io::Result<Value> {
    let Some(job) = job else {
        return Ok(json!({"found":false}));
    };
    let mut item = registry.public(&job)?;
    item["found"] = json!(true);
    Ok(item)
}

pub(super) fn worker(
    settings: &Settings,
    file: &Path,
    id: &str,
    descriptor: i32,
) -> io::Result<()> {
    let registry = Registry::new(settings, file);
    let directory = registry.job(id)?;
    storage::dir(&directory)?;
    let _lock = policy::acquire_lock(&registry.lock, Some(descriptor))?;
    // SAFETY: The inherited descriptor was verified and duplicated by acquire_lock.
    drop(unsafe { OwnedFd::from_raw_fd(descriptor) });
    if registry.active()?.as_deref() != Some(id) {
        return Err(invalid("Benchmark worker was superseded"));
    }
    process::install_stop_handlers()?;
    phase(&directory, "preparing", json!({}))?;
    if let Err(error) = registry.execute(id, &directory) {
        let cleanup = queue::clean(&directory, id);
        let text = error.to_string();
        let (result, mut reason) = match text.as_str() {
            CANCELLED => ("cancelled", CANCELLED),
            "benchmark_time_budget" => ("error", "benchmark_time_budget"),
            "invalid_method" => ("error", "invalid_method"),
            "foreign_queues" => ("error", "foreign_queues"),
            "no_private_queue" => ("error", "no_private_queue"),
            "insufficient_memory" => ("error", "insufficient_memory"),
            _ => ("error", "benchmark_failed"),
        };
        if error.kind() == io::ErrorKind::TimedOut {
            reason = "benchmark_time_budget";
        }
        phase(
            &directory,
            result,
            json!({"reason":reason,"cleanup_required":cleanup.is_err()}),
        )?;
        cleanup?;
        return Err(error);
    }
    Ok(())
}

fn terminal(status: &Value) -> bool {
    matches!(
        status["phase"].as_str(),
        Some("complete" | "error" | "cancelled" | "interrupted" | "launch_failed")
    )
}

fn phase(path: &Path, phase: &str, mut fields: Value) -> io::Result<()> {
    fields["phase"] = json!(phase);
    storage::write_json(&path.join("status.json"), &fields)
}

fn row_path(path: &Path, index: usize) -> PathBuf {
    path.join(format!("result-{index}.json"))
}

fn read_report(path: &Path, complete: bool) -> io::Result<Option<Value>> {
    let Some(mut report) = jobs::optional::<Value>(&path.join("report.json"))? else {
        return Ok(None);
    };
    let count = report["plan"]["strategies"].as_array().map_or(0, Vec::len);
    let mut rows = Vec::new();
    for index in 0..count {
        let Some(row) = jobs::optional::<Value>(&row_path(path, index))? else {
            break;
        };
        rows.push(row);
    }
    if rows.is_empty() && !(complete && report["unresolved"] == report["plan"]["target_count"]) {
        return Ok(None);
    }
    rows.sort_by_key(|row| std::cmp::Reverse(row["successes"].as_u64()));
    let best = rows
        .first()
        .and_then(|row| row["successes"].as_u64())
        .unwrap_or_default();
    let tie = complete && best > 0 && rows.get(1).is_some_and(|row| row["successes"] == best);
    report["partial"] = json!(!complete);
    report["winner"] = if complete && best > 0 && !tie {
        rows[0]["strategy"].clone()
    } else {
        Value::Null
    };
    report["tie"] = json!(tie);
    report["results"] = json!(rows);
    Ok(Some(report))
}

struct Session<'a> {
    registry: &'a Registry<'a>,
    directory: &'a Path,
    id: &'a str,
    input: Inputs,
    request: Request,
}

impl Session<'_> {
    fn cancelled(&self) -> bool {
        process::stopping() || self.directory.join("cancel.json").is_file()
    }

    fn guard(&self, until: Instant) -> io::Result<()> {
        if Instant::now() >= until {
            return Err(invalid("benchmark_time_budget"));
        }
        let (raw, document) = policy::load_file(&self.registry.settings.policy)?;
        let revision = generation::hash(&raw);
        if self.cancelled()
            || revision != self.input.evidence.revision
            || self.registry.stamp(&self.request, &document, revision)?.0 != self.input.evidence
        {
            return Err(invalid(CANCELLED));
        }
        Ok(())
    }

    async fn watch<T>(&self, future: impl Future<Output = T>, until: Instant) -> io::Result<T> {
        tokio::pin!(future);
        loop {
            if self.cancelled() {
                return Err(invalid(CANCELLED));
            }
            tokio::select! {
                result = &mut future => return Ok(result),
                _ = sleep(WATCH) => {
                    if Instant::now() >= until {
                        return Err(invalid("benchmark_time_budget"));
                    }
                }
            }
        }
    }

    async fn run(&self) -> io::Result<usize> {
        queue::audit()?;
        let mut config = runtime::client_config();
        let resolver_tls = &TlsConnector::from(Arc::new(config.clone()));
        let total = self.input.plan.targets.len();
        let strategies_total = self.input.plan.strategies.len();
        let until = Instant::now() + Duration::from_secs(self.input.plan.budget);
        let mut next_check = Instant::now();
        let mut resolved = Vec::with_capacity(total);
        let mut resolutions = stream::iter(self.input.plan.targets.iter().enumerate())
            .map(|(index, target)| async move {
                let deadline = until.min(Instant::now() + RESOLUTION_BUDGET);
                let outcome = timeout_at(
                    deadline,
                    Concrete::resolve(&self.input.wan, target, resolver_tls),
                )
                .await;
                (index, outcome)
            })
            .buffer_unordered(CONCURRENT_ADDRESSES);
        while let Some((index, outcome)) = self.watch(resolutions.next(), until).await? {
            if Instant::now() >= next_check {
                self.guard(until)?;
                phase(
                    self.directory,
                    "preparing",
                    json!({"tested":resolved.len() + 1,"total":total}),
                )?;
                next_check = Instant::now() + Duration::from_secs(1);
            }
            let result = match outcome {
                Ok(Ok(target)) => Ok(target),
                Err(_) => Err("independent_dns_timeout"),
                Ok(Err(error)) => {
                    eprintln!("KedrTM benchmark resolver: {error}");
                    Err(match error.kind() {
                        io::ErrorKind::NotFound => "independent_dns_no_ipv4",
                        io::ErrorKind::TimedOut => "independent_dns_timeout",
                        _ => "independent_dns_failed",
                    })
                }
            };
            resolved.push((index, result));
        }
        resolved.sort_unstable_by_key(|(index, _)| *index);
        let mut concrete = Vec::new();
        let mut resolution = Vec::new();
        for (index, result) in resolved {
            match result {
                Ok(target) => concrete.push(target),
                Err(reason) if resolution.len() < DETAIL_LIMIT => resolution
                    .push(json!({"host":self.input.plan.targets[index].host,"reason":reason})),
                Err(_) => {}
            }
        }
        let unresolved = total - concrete.len();
        storage::create_json(
            &self.directory.join("report.json"),
            &json!({"measurement_version":4,"plan":self.input.plan.public()?,
                "resolution":resolution,"unresolved":unresolved,"routing_changed":false,
                "auto_apply":false,"voice_or_full_application_verified":false,"coverage_complete":false}),
        )?;
        if concrete.is_empty() {
            self.guard(until)?;
            return Ok(0);
        }
        // Each measured connection must negotiate TLS without tickets from earlier probes.
        config.resumption = rustls::client::Resumption::disabled();
        let tls = &TlsConnector::from(Arc::new(config));
        let mut baseline = vec![false; concrete.len()];
        for (completed, &strategy) in self.input.plan.strategies.iter().enumerate() {
            self.guard(until)?;
            phase(
                self.directory,
                "testing",
                json!({"strategy":strategy,"completed":completed,"tested":unresolved,"total":total,
                    "strategies_total":strategies_total}),
            )?;
            let result_path = row_path(self.directory, completed);
            let tls_actions = zapret::tls_actions(strategy);
            let queue = (strategy != "direct")
                .then(|| {
                    queue::Strategy::start(
                        self.directory,
                        self.id,
                        strategy,
                        &self.input.wan,
                        &concrete,
                        until.into_std(),
                    )
                })
                .transpose();
            let mut queue = match queue {
                Ok(queue) => queue,
                Err(error) => {
                    if matches!(
                        error.to_string().as_str(),
                        "foreign_queues" | "insufficient_memory" | "no_private_queue"
                    ) {
                        return Err(error);
                    }
                    eprintln!("KedrTM benchmark preset {strategy}: {error}");
                    queue::clean(self.directory, self.id)?;
                    storage::create_json(
                        &result_path,
                        &json!({"strategy":strategy,"samples":[],"queue_packets":0,
                            "generated_packets":0,"tls_actions":tls_actions,
                            "valid_measurement":false,"successes":0,"total":total}),
                    )?;
                    continue;
                }
            };
            let mut samples = vec![Vec::new(); concrete.len().min(DETAIL_LIMIT)];
            let mut tested = unresolved;
            let mut successes = 0;
            let mut max_success_ms = None;
            let mut gained = 0;
            let mut lost = 0;
            let mut checks = stream::iter(concrete.iter().enumerate())
                .map(|(index, target)| async move {
                    let mut succeeded = true;
                    let mut longest = None;
                    let mut details = Vec::new();
                    for _ in 0..self.request.repeats {
                        let deadline =
                            until.min(Instant::now() + Duration::from_secs(self.request.timeout));
                        let sample = target
                            .sample(&self.input.wan, &self.input.matcher, tls, deadline)
                            .await;
                        succeeded &= sample["success"] == true;
                        longest = longest.max(sample["duration_ms"].as_u64());
                        if index < DETAIL_LIMIT {
                            details.push(sample);
                        }
                        if self.request.quick && !succeeded {
                            break;
                        }
                    }
                    (index, succeeded, longest, details)
                })
                .buffer_unordered(CONCURRENT_ADDRESSES);
            while let Some((index, succeeded, longest, details)) =
                self.watch(checks.next(), until).await?
            {
                tested += 1;
                if Instant::now() >= next_check {
                    self.guard(until)?;
                    phase(
                        self.directory,
                        "testing",
                        json!({"strategy":strategy,"completed":completed,"tested":tested,
                            "total":total,"strategies_total":strategies_total}),
                    )?;
                    next_check = Instant::now() + Duration::from_secs(1);
                }
                successes += usize::from(succeeded);
                if succeeded {
                    max_success_ms = max_success_ms.max(longest);
                }
                if strategy == "direct" {
                    baseline[index] = succeeded;
                } else {
                    gained += usize::from(succeeded && !baseline[index]);
                    lost += usize::from(!succeeded && baseline[index]);
                }
                if let Some(slot) = samples.get_mut(index) {
                    *slot = details;
                }
            }
            let samples: Vec<_> = samples.into_iter().flatten().collect();
            let (packets, generated, valid) = queue
                .as_mut()
                .map_or(Ok((0, 0, strategy == "direct")), queue::Strategy::counts)?;
            drop(queue);
            queue::clean(self.directory, self.id)?;
            let comparison =
                (valid && strategy != "direct").then(|| json!({"gained":gained,"lost":lost}));
            storage::create_json(
                &result_path,
                &json!({"strategy":strategy,"samples":samples,"queue_packets":packets,
                    "generated_packets":generated,"tls_actions":tls_actions,
                    "max_success_ms":if valid { max_success_ms } else { None },
                    "valid_measurement":valid,"successes":if valid { successes } else { 0 },"total":total,
                    "comparison":comparison}),
            )?;
            if self.request.quick && valid && successes == concrete.len() {
                self.guard(until)?;
                return Ok(completed + 1);
            }
        }
        self.guard(until)?;
        Ok(strategies_total)
    }
}
