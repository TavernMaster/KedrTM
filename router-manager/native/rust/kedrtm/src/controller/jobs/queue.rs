use super::{
    Job, Request, Settings, activation, generation, invalid, job, milestone, optional, policy,
    spawn_worker, storage, terminal, token_path,
};
use crate::controller::operating;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{DirBuilder, File};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_WAITING: usize = 8;
const QUEUE_LOCK_WAIT: Duration = Duration::from_secs(2);

#[derive(Deserialize, Serialize)]
struct Entry {
    job: String,
    token: String,
    fingerprint: String,
}

impl Entry {
    fn receipt(&self) -> Value {
        json!({"job":self.job,"fingerprint":self.fingerprint})
    }

    fn job<'a>(&'a self, settings: &'a Settings, control: &'a Path) -> Job<'a> {
        Job {
            settings,
            control,
            id: &self.job,
        }
    }
}

fn path(settings: &Settings) -> PathBuf {
    settings.jobs_root.join("queue.json")
}

fn lock_path(settings: &Settings) -> PathBuf {
    settings.jobs_root.join("submit.lock")
}

fn read(settings: &Settings) -> io::Result<Vec<Entry>> {
    let entries = optional::<Vec<Entry>>(&path(settings))?.unwrap_or_default();
    if entries.len() > MAX_WAITING
        || entries.iter().any(|entry| {
            !storage::version(&entry.job)
                || !storage::version(&entry.token)
                || !storage::hash(&entry.fingerprint)
        })
    {
        return Err(invalid("Invalid KedrTM job queue"));
    }
    Ok(entries)
}

fn lock(settings: &Settings) -> io::Result<File> {
    policy::acquire_lock_with_interval(
        &lock_path(settings),
        QUEUE_LOCK_WAIT,
        Duration::from_millis(5),
    )
}

pub(super) fn dispatch_lock(settings: &Settings) -> PathBuf {
    settings.jobs_root.join("dispatch.lock")
}

fn receipt(settings: &Settings, entries: &[Entry], token: &str) -> io::Result<Option<Value>> {
    if let Some(entry) = entries.iter().find(|entry| entry.token == token) {
        return Ok(Some(entry.receipt()));
    }
    optional(&token_path(settings, token))
}

pub(super) fn lookup(settings: &Settings, token: &str) -> io::Result<Option<Value>> {
    // The worker publishes the token receipt before removing the queue entry.
    receipt(settings, &read(settings)?, token)
}

pub(super) fn submit(
    settings: &Settings,
    file: &Path,
    token: &str,
    request: Request,
) -> io::Result<Value> {
    let fingerprint = request.fingerprint()?;
    storage::mkdirs(&settings.jobs_root.join("tokens"))?;
    let _queue_lock = lock(settings)?;
    let mut entries = read(settings)?;
    if let Some(saved) = receipt(settings, &entries, token)? {
        if saved["fingerprint"] != fingerprint {
            return Err(invalid("Job token was reused for another operation"));
        }
        let found = job(settings, file, saved.get("job"))?;
        let status: Value = storage::read(&found.path("status.json"))?;
        if let Some(head) = entries
            .first()
            .filter(|_| entries.iter().any(|entry| entry.job == found.id))
        {
            start(&head.job(settings, file))?;
        }
        return Ok(json!({"job":found.id,"phase":status["phase"],"duplicate":true}));
    }
    if settings.package_fenced() {
        return Err(invalid("KedrTM package maintenance is active"));
    }
    if entries.len() == MAX_WAITING {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    // Only try the execution lock while holding the queue lock. A worker may
    // already be holding the execution lock while it selects its next job.
    let job_lock = if entries.is_empty() {
        match policy::acquire_lock(&settings.job_lock, None) {
            Ok(job_lock) => {
                operating::require_terminal(settings, file)?;
                check_previous(settings, file, None)?;
                let (raw, document) = policy::load_file(&settings.policy)?;
                if !request.accepts_revision(&generation::hash(&raw), &document) {
                    return Err(invalid("policy_changed"));
                }
                if request.apply
                    && activation::dispatch(settings, file, "status", None, None)?["running"]
                        != true
                {
                    return Err(invalid("Active KedrTM ownership is required"));
                }
                Some(job_lock)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
            Err(error) => return Err(error),
        }
    } else {
        None
    };
    if job_lock.is_none() {
        operating::require_confirmed_policy(settings, file)?;
    }
    let id = storage::uuid()?;
    let work = Job {
        settings,
        control: file,
        id: &id,
    };
    DirBuilder::new().mode(0o700).create(work.path(""))?;
    let publish = (|| {
        // Neither file is visible through the queue until the new directory is durable.
        let mut files = storage::StagedFiles::default();
        files.write(&work.path("request.json"), &serde_json::to_vec(&request)?)?;
        files.write(&work.path("status.json"), br#"{"phase":"waiting"}"#)?;
        files.flush()?;
        storage::sync_dir(&work.path(""))?;
        storage::sync_dir(&settings.jobs_root)?;
        if job_lock.is_none() {
            // The dispatcher cannot inspect the queue until this lock is released.
            start(&work)?;
        }
        entries.push(Entry {
            job: id.clone(),
            token: token.to_owned(),
            fingerprint,
        });
        storage::write_json(&path(settings), &entries)
    })();
    if let Err(error) = publish {
        // A directory fsync can fail after publishing the new queue snapshot.
        // Only remove the request when the published snapshot excludes it.
        if read(settings).is_ok_and(|entries| entries.iter().all(|entry| entry.job != id)) {
            let _ = std::fs::remove_dir_all(work.path(""));
        }
        return Err(error);
    }
    let phase = if let Some(job_lock) = job_lock {
        work.launch("run", &job_lock).or_else(|_| start(&work))?;
        "queued"
    } else {
        "waiting"
    };
    Ok(json!({"job":id,"phase":phase}))
}

fn start(work: &Job<'_>) -> io::Result<()> {
    match policy::acquire_lock(&dispatch_lock(work.settings), None) {
        Ok(dispatch) => work.launch("drain", &dispatch),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Err(error) => Err(error),
    }
}

pub(in crate::controller) fn resume(settings: &Settings, file: &Path) -> io::Result<()> {
    if settings.package_fenced() || read(settings)?.is_empty() {
        return Ok(());
    }
    let _queue_lock = lock(settings)?;
    if let Some(entry) = read(settings)?.first() {
        start(&entry.job(settings, file))?;
    }
    Ok(())
}

fn promote(work: &Job<'_>, entry: &Entry) -> io::Result<()> {
    storage::write_json(
        &work.settings.jobs_root.join("active.json"),
        &json!({"job":work.id}),
    )?;
    work.phase("queued", json!({}))?;
    milestone("job_before_receipt");
    storage::write_json(&token_path(work.settings, &entry.token), &entry.receipt())
}

pub(super) fn includes_head(settings: &Settings, id: &str) -> io::Result<bool> {
    Ok(read(settings)?.first().is_some_and(|entry| entry.job == id))
}

fn job_head<'a>(work: &Job<'_>, entries: &'a [Entry]) -> io::Result<(&'a Entry, &'a [Entry])> {
    entries
        .split_first()
        .filter(|(entry, _)| entry.job == work.id)
        .ok_or_else(|| invalid("Job is no longer at the head of the queue"))
}

pub(super) fn begin(work: &Job<'_>) -> io::Result<()> {
    // The inherited execution lock protects the head. Submissions can append
    // to the queue while the active job pointer and token receipt are saved.
    let entries = read(work.settings)?;
    let (entry, _) = job_head(work, &entries)?;
    promote(work, entry)?;

    let _queue_lock = policy::wait_for_lock(&lock_path(work.settings))?;
    let latest = read(work.settings)?;
    let (_, remaining) = job_head(work, &latest)?;
    storage::write_json(&path(work.settings), &remaining)
}

fn check_previous(settings: &Settings, file: &Path, next: Option<&str>) -> io::Result<()> {
    let Some(active) = optional::<Value>(&settings.jobs_root.join("active.json"))? else {
        return Ok(());
    };
    let prior = job(settings, file, active.get("job"))?;
    let status: Value = storage::read(&prior.path("status.json"))?;
    let phase = status["phase"].as_str().unwrap_or_default();
    if terminal(phase) || (next == Some(prior.id) && matches!(phase, "waiting" | "queued")) {
        return Ok(());
    }
    if matches!(phase, "queued" | "preparing") {
        prior.phase("rejected", json!({"reason":"worker_stopped_before_commit"}))?;
        return Ok(());
    }
    Err(invalid("Previous job requires recovery"))
}

pub(super) fn drain(settings: &Settings, file: &Path, dispatch: File) -> io::Result<()> {
    loop {
        {
            let _queue_lock = policy::wait_for_lock(&lock_path(settings))?;
            if read(settings)?.is_empty() || settings.package_fenced() {
                // Release the dispatcher lock before letting a submitter enter.
                drop(dispatch);
                return Ok(());
            }
        }
        milestone("job_queue_waiting");
        // The queue already acknowledged these jobs. Wait for the holder to
        // release the lock even when no browser or watchdog is polling.
        let job_lock = policy::wait_for_lock(&settings.job_lock)?;
        let (id, mut child) = {
            let _queue_lock = policy::wait_for_lock(&lock_path(settings))?;
            if settings.package_fenced() {
                drop(dispatch);
                return Ok(());
            }
            let entries = read(settings)?;
            let Some(entry) = entries.first() else {
                drop(dispatch);
                return Ok(());
            };
            operating::require_terminal(settings, file)?;
            check_previous(settings, file, Some(&entry.job))?;
            let work = entry.job(settings, file);
            let child = spawn_worker(&work.path("worker.log"), &job_lock, |command| {
                command.arg("job-worker").arg(file).arg(work.id).arg("run");
            })?;
            (entry.job.clone(), child)
        };
        if !child.wait()?.success() && includes_head(settings, &id)? {
            return Err(io::Error::other("Queued KedrTM job could not start"));
        }
    }
}
