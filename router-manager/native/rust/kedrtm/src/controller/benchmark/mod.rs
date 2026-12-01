mod plan;
mod probe;
mod queue;

use super::{Settings, activation, generation, jobs};
use crate::{
    catalog::{self, Format, digest, storage},
    policy, process,
    routing::RuleSet,
    runtime,
    transport::profiles::invalid,
};
use plan::{Plan, Request, STRATEGIES};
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

    fn stamp(&self, id: &str, policy: &Value, revision: String) -> io::Result<(Evidence, Vec<u8>)> {
        let entry = policy["catalogs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .ok_or_else(|| invalid("Unknown benchmark catalog"))?;
        let generation = activation::active_generation(self.settings, self.configuration)?;
        let mut snapshot = None;
        if let Some(id) = &generation {
            let path = self.settings.generation_path(id)?;
            let manifest = storage::read(&path.join("manifest.json"))?;
            let slots = catalog::read_generation_slots(&path, &manifest)?;
            if slots.revision == revision {
                snapshot = slots.sources.get(entry["id"].as_str().unwrap()).cloned();
            }
        }
        let bytes = match snapshot {
            Some(path) => policy::read_regular(&path, RULE_LIMIT)?,
            None => generation::source(
                self.settings,
                entry,
                &mut crate::catalog::Seeds::new(&self.settings.assets),
            )?,
        };
        let rule_revision = generation::hash(&bytes);
        Ok((
            Evidence {
                revision,
                rule_revision,
                generation,
            },
            bytes,
        ))
    }

    fn inputs(&self, request: &Request) -> io::Result<Inputs> {
        request.validate()?;
        let (raw, policy) = policy::load_file(&self.settings.policy)?;
        if !policy["methods"].as_array().unwrap().iter().any(|item| {
            item["id"] == request.method && item["kind"] == "zapret" && item["managed"] == true
        }) {
            return Err(invalid("invalid_method"));
        }
        let (evidence, source) = self.stamp(&request.catalog, &policy, generation::hash(&raw))?;
        let source = catalog::decode(&source, Format::Auto)?;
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
        Ok(json!({"plan":input.plan,"revision":input.evidence.revision,
            "rule_revision":input.evidence.rule_revision,"routing_changed":false}))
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
            "result",
            "reason",
            "cleanup_required",
        ] {
            if let Some(item) = state.get(key) {
                result[key] = item.clone();
            }
        }
        for key in ["method", "catalog", "revision"] {
            if let Some(item) = request.get(key) {
                result[key] = item.clone();
            }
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
            return Err(invalid("Policy or rule changed; preview again"));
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
        let result = runtime.block_on(session.run())?;
        phase(
            directory,
            "complete",
            json!({"completed":result["results"].as_array().unwrap().len(),
            "result":result,"cleanup_required":false}),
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
            || self
                .registry
                .stamp(&self.request.catalog, &document, revision)?
                .0
                != self.input.evidence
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

    async fn run(&self) -> io::Result<Value> {
        queue::audit()?;
        let tls = TlsConnector::from(Arc::new(runtime::client_config()));
        let until = Instant::now() + Duration::from_secs(self.request.budget);
        let mut concrete = Vec::new();
        let mut resolution = Vec::new();
        for target in &self.input.plan.targets {
            self.guard(until)?;
            let deadline = until.min(Instant::now() + RESOLUTION_BUDGET);
            let run = timeout_at(deadline, Concrete::resolve(&self.input.wan, target, &tls));
            match self.watch(run, until).await? {
                Ok(Ok(target)) => concrete.push(target),
                failed => {
                    if let Ok(Err(error)) = failed {
                        eprintln!("KedrTM benchmark resolver: {error}");
                    }
                    resolution.push(json!({"host":target.host,"reason":"independent_dns_failed"}));
                }
            }
        }
        let mut results = Vec::new();
        let mut winners = Vec::new();
        let mut best = 0;
        if !concrete.is_empty() {
            for strategy in STRATEGIES {
                self.guard(until)?;
                phase(
                    self.directory,
                    "testing",
                    json!({"strategy":strategy,"completed":results.len()}),
                )?;
                let mut queue = (strategy != "direct")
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
                    .transpose()?;
                let mut samples = Vec::new();
                for _ in 0..self.request.repeats {
                    for target in &concrete {
                        self.guard(until)?;
                        let deadline =
                            until.min(Instant::now() + Duration::from_secs(self.request.timeout));
                        let sample =
                            target.sample(&self.input.wan, &self.input.matcher, &tls, deadline);
                        samples.push(self.watch(sample, until).await?);
                    }
                }
                let (packets, valid) = queue
                    .as_mut()
                    .map_or(Ok((0, true)), queue::Strategy::counts)?;
                drop(queue);
                queue::clean(self.directory, self.id)?;
                let successes = if valid {
                    samples
                        .iter()
                        .filter(|sample| sample["success"] == true)
                        .count()
                } else {
                    0
                };
                if successes > best {
                    best = successes;
                    winners.clear();
                }
                if successes > 0 && successes == best {
                    winners.push(strategy);
                }
                results.push(
                    json!({"strategy":strategy,"samples":samples,"queue_packets":packets,
                    "valid_measurement":valid,"successes":successes}),
                );
            }
        }
        self.guard(until)?;
        Ok(
            json!({"plan":self.input.plan,"resolution":resolution,"results":results,
            "winner":(winners.len() == 1).then(|| winners[0]),"tie":winners.len() > 1,
            "routing_changed":false,"auto_apply":false,
            "voice_or_full_application_verified":false,"coverage_complete":false}),
        )
    }
}
