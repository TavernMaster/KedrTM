use super::{SOURCE_LIMIT, artifacts, digest, frame, schedule::Schedule, slots, storage};
use crate::{
    policy,
    process::ProcessId,
    transport::{profiles::invalid, supervisor},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::SocketAddrV4;
use std::os::fd::FromRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::Duration;

const INVALID: &str = "Invalid catalog publication request";
const OTHER: &str = "Another publication owns catalog admission";
const IDENTITY: &str = "Core identity changed during catalog publication";

#[derive(Deserialize)]
pub(super) struct Lock {
    path: PathBuf,
    fd: i32,
}

impl Lock {
    fn verify(&self, file: &File) -> io::Result<()> {
        let expected = fs::symlink_metadata(&self.path)?;
        let actual = file.metadata()?;
        if !expected.is_file() || (expected.dev(), expected.ino()) != (actual.dev(), actual.ino()) {
            return Err(invalid("Policy lock belongs to another resource"));
        }
        Ok(())
    }
}

pub(super) fn locks(locks: &[Lock]) -> io::Result<Vec<File>> {
    if locks.len() != 5 {
        return Err(invalid("Missing catalog publication locks"));
    }
    let mut descriptors = BTreeSet::new();
    let mut files = Vec::with_capacity(locks.len());
    for lock in locks {
        let refused = || invalid("Invalid catalog publication locks");
        if lock.fd < 3 || !descriptors.insert(lock.fd) || !lock.path.is_absolute() {
            return Err(refused());
        }
        // SAFETY: fcntl duplicates a valid inherited descriptor, and File owns only the duplicate.
        let fd = unsafe { libc::fcntl(lock.fd, libc::F_DUPFD_CLOEXEC, 3) };
        if fd < 0 {
            return Err(refused());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        lock.verify(&file).map_err(|_| refused())?;
        file.try_lock().map_err(|_| refused())?;
        files.push(file);
    }
    Ok(files)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    operation: String,
    #[serde(alias = "core_root")]
    core_root: PathBuf,
    #[serde(alias = "sync_root")]
    sync_root: PathBuf,
    marker: PathBuf,
    policy: PathBuf,
    backup: PathBuf,
    generation: String,
    proposal: String,
    #[serde(default)]
    revision: String,
    #[serde(default)]
    pid: u32,
    #[serde(default, rename = "start_ticks")]
    start_ticks: u64,
    #[serde(default)]
    cold: bool,
    #[serde(default)]
    seed: bool,
    record: slots::Record,
    #[serde(default)]
    api: String,
    #[serde(default)]
    controller: Option<PathBuf>,
    locks: Vec<Lock>,
    #[serde(default, alias = "after_size")]
    after_size: u64,
    #[serde(default)]
    entries: Vec<slots::Entry>,
}

struct Publication<'a> {
    request: &'a Request,
    store: slots::Store<'a>,
    lock: &'a File,
}

impl Request {
    fn run(&self, input: &mut impl Read) -> io::Result<Value> {
        if !storage::version(&self.generation)
            || !storage::version(&self.proposal)
            || [
                &self.core_root,
                &self.sync_root,
                &self.marker,
                &self.policy,
                &self.backup,
            ]
            .iter()
            .any(|path| !path.is_absolute())
            || self.cold && self.operation != "recover"
            || self
                .controller
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
        {
            return Err(invalid(INVALID));
        }
        let locks = locks(&self.locks)?;
        let generations = self.core_root.join("generations");
        storage::dir(&generations)?;
        let dir = generations.join(&self.generation);
        let publication = Publication {
            request: self,
            store: slots::Store::open(&dir, &self.record)?,
            lock: &locks[3],
        };
        publication.check_generation()?;
        if !self.cold {
            publication.check_identity()?;
        }
        match self.operation.as_str() {
            "publish" => publication.publish(input),
            "accept" => publication.accept(),
            "recover" => publication.recover(),
            _ => Err(invalid(INVALID)),
        }
    }
}

fn selected(
    head: &slots::Head,
    ids: impl IntoIterator<Item = impl AsRef<str>>,
) -> io::Result<slots::Hashes> {
    ids.into_iter()
        .map(|id| {
            let id = id.as_ref();
            Ok((
                id.to_owned(),
                head.hashes
                    .get(id)
                    .cloned()
                    .ok_or_else(|| invalid("Catalog not found"))?,
            ))
        })
        .collect()
}

impl Publication<'_> {
    fn check_generation(&self) -> io::Result<()> {
        let replaced = || storage::recovery("Another core generation replaced catalog publication");
        let state = if let Some(config) = &self.request.controller {
            crate::controller::catalog_owner(config, &self.request.core_root)?
                .filter(|row| row["switch_pending"] != true)
                .ok_or_else(replaced)?
        } else {
            storage::read::<Value>(&self.request.core_root.join("state.json"))
                .map_err(|_| replaced())?
        };
        if state["generation"] != self.request.generation {
            return Err(replaced());
        }
        if self.request.controller.is_some()
            && !self.request.cold
            && (state["identity"]["pid"] != self.request.pid
                || state["identity"]["start_ticks"] != self.request.start_ticks)
        {
            return Err(storage::recovery(IDENTITY));
        }
        if self.request.cold {
            let pid = state["pid"]
                .as_u64()
                .or_else(|| state["identity"]["pid"].as_u64());
            let ticks = state["start_ticks"]
                .as_u64()
                .or_else(|| state["identity"]["start_ticks"].as_u64());
            if let (Some(pid), Some(start_ticks)) =
                (pid.and_then(|pid| u32::try_from(pid).ok()), ticks)
                && (ProcessId { pid, start_ticks }).alive()
            {
                return Err(storage::recovery(
                    "Cold catalog recovery requires a stopped core",
                ));
            }
        }
        Ok(())
    }

    fn check_identity(&self) -> io::Result<SocketAddrV4> {
        let id = ProcessId {
            pid: self.request.pid,
            start_ticks: self.request.start_ticks,
        };
        let api = self
            .request
            .api
            .parse::<SocketAddrV4>()
            .ok()
            .filter(|address| *address.ip() == std::net::Ipv4Addr::LOCALHOST && address.port() != 0)
            .ok_or_else(|| storage::recovery(IDENTITY))?;
        if !id.alive() || !supervisor::owns_ports(id, &[api.port()]).unwrap_or(false) {
            return Err(storage::recovery(IDENTITY));
        }
        Ok(api)
    }

    fn verify(&self, expected: &slots::Hashes) -> io::Result<u64> {
        self.check_generation()?;
        let api = self.check_identity()?;
        let request =
            serde_json::to_vec(&json!({"generation":self.request.generation,"hashes":expected}))?;
        let verification =
            || storage::recovery("Catalog publication DNS or rule verification failed");
        let config = if self.request.controller.is_some() {
            let manifest = storage::read::<Value>(&self.store.directory.join("manifest.json"))?;
            if manifest["version"] != 3 || manifest["generation"] != self.request.generation {
                return Err(verification());
            }
            let config = crate::controller::catalog_control(self.store.directory, &manifest)?;
            if config["control"] != self.request.api || !config["control_token"].is_string() {
                return Err(verification());
            }
            config
        } else {
            storage::read::<Value>(&self.store.directory.join("config.json"))?
        };
        let checks = if self.request.controller.is_some() && config["lan_dns"].is_null() {
            2
        } else {
            4
        };
        let token = config["control_token"].as_str();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = runtime.block_on(async move {
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(2))
                .timeout(Duration::from_secs(75))
                .build()
                .map_err(|_| verification())?;
            let request = client
                .post(format!("http://{api}/kedrtm/catalogs/reload"))
                .header("Content-Type", "application/json")
                .body(request);
            let request = if let Some(token) = token {
                request.bearer_auth(token)
            } else {
                request
            };
            let mut response = request.send().await.map_err(|_| verification())?;
            if !response.status().is_success() {
                return Err(verification());
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| verification())? {
                if chunk.len() > (1 << 20) - bytes.len() {
                    return Err(verification());
                }
                bytes.extend_from_slice(&chunk);
            }
            serde_json::from_slice::<Value>(&bytes).map_err(|_| verification())
        })?;
        self.check_generation()?;
        self.check_identity()?;
        if result["generation"] != self.request.generation || result["hashes"] != json!(expected) {
            return Err(verification());
        }
        result["dns_checks"]
            .as_u64()
            .filter(|&count| count >= checks)
            .ok_or_else(verification)
    }

    fn marker(&self, update: &str) -> Value {
        let request = self.request;
        json!({"version":1,"core_root":request.core_root,"generation":request.generation,"update":update,"sync_root":request.sync_root,"proposal":request.proposal,"policy_path":request.policy})
    }

    fn finish_marker(&self, update: &str) -> io::Result<()> {
        if storage::read::<Value>(&self.request.marker).ok().as_ref() != Some(&self.marker(update))
        {
            return Err(storage::recovery(OTHER));
        }
        storage::remove_file(&self.request.marker)
    }

    fn save_policy(&self, raw: &[u8], expected: &str, revision: &str) -> io::Result<()> {
        if raw.is_empty()
            || raw.len() as u64 > SOURCE_LIMIT
            || !storage::hash(expected)
            || digest::sha256(raw) != revision
        {
            return Err(storage::recovery("Publication policy snapshot changed"));
        }
        let request = self.request;
        let old = storage::checked(
            &request.policy,
            expected,
            "Policy changed; reload before saving",
        )?;
        if expected == revision {
            return Ok(());
        }
        let candidate: Value =
            serde_json::from_slice(raw).map_err(|_| invalid("Invalid KedrTM policy"))?;
        policy::validate(&candidate).map_err(invalid)?;
        storage::mkdirs(&request.backup)?;
        let backup = request
            .backup
            .join(format!("policy-{}.json", storage::uuid()?));
        storage::write(&backup, &old)?;
        storage::sync_dir(storage::parent(&request.backup)?)?;
        storage::checked(
            &request.policy,
            expected,
            "Policy changed before replacement",
        )?;
        request.locks[3].verify(self.lock)?;
        storage::write(&request.policy, raw)
    }

    fn record_accepted(&self, revision: &str) -> io::Result<()> {
        let request = self.request;
        let (_, mut receipt, _) = artifacts::proposal(
            &request.sync_root,
            &request.proposal,
            artifacts::ReadMode::Receipt,
        )?;
        let policy_bytes = storage::checked(
            &request.policy,
            revision,
            "Policy changed before recording catalog acceptance",
        )?;
        let policy: Value =
            serde_json::from_slice(&policy_bytes).map_err(|_| invalid("Invalid KedrTM policy"))?;
        let id = receipt["id"].as_str().unwrap().to_owned();
        let item = policy["catalogs"]
            .as_array()
            .and_then(|items| items.iter().find(|item| item["id"] == id))
            .ok_or_else(|| invalid("Catalog not found"))?;
        let fingerprint = artifacts::source_revision(item)?;
        let mut schedule = Schedule::read(&request.sync_root)?;
        receipt["phase"] = json!("accepted");
        receipt["accepted_revision"] = json!(revision);
        let receipt_path = request
            .sync_root
            .join("proposals")
            .join(&request.proposal)
            .join("proposal.json");
        storage::write_json(&receipt_path, &receipt)?;
        let downloaded = receipt["downloaded_at"].as_f64().unwrap();
        let interval = receipt["interval"].as_f64().unwrap();
        schedule.catalogs.set(&id,json!({"entry":fingerprint,"phase":"accepted","last_attempt":downloaded,"last_success":downloaded,"next_check":downloaded+interval,"failures":0}));
        schedule.write(&request.sync_root)
    }

    fn accept(&self) -> io::Result<Value> {
        let request = self.request;
        let head = self.store.head(false, true)?;
        if request.revision != head.revision {
            return Err(invalid("Policy changed before catalog publication"));
        }
        self.verify(&selected(
            &head,
            request.entries.iter().map(|entry| &entry.id),
        )?)?;
        self.record_accepted(&head.revision)?;
        let mut result = json!({"phase":"unchanged","applied":true,"revision":head.revision,"core_restarted":false});
        if request.seed {
            result["seed_equivalent"] = json!(true);
            result["generation"] = json!(request.generation);
        }
        Ok(result)
    }

    fn commit(&self, update: &str, bytes: &[u8]) -> io::Result<Value> {
        let request = self.request;
        let marker = self.marker(update);
        storage::create_json(&request.marker, &marker).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                storage::recovery(OTHER)
            } else {
                error
            }
        })?;
        self.store.install(update)?;
        let (journal, _) = self.store.transaction(update)?;
        let expected = selected(&journal.after, &journal.changed)?;
        let dns_checks = self.verify(&expected)?;
        self.store.verified(update, &expected)?;
        self.save_policy(bytes, &request.revision, &journal.after.revision)?;
        self.store.commit(update, &journal.after.revision)?;
        self.record_accepted(&journal.after.revision)?;
        self.finish_marker(update)?;
        Ok(
            json!({"phase":"applied","applied":true,"revision":journal.after.revision,"generation":request.generation,"dns_checks":dns_checks,"core_restarted":false}),
        )
    }

    fn publish(&self, input: &mut impl Read) -> io::Result<Value> {
        let request = self.request;
        let before = storage::checked(
            &request.policy,
            &request.revision,
            "Policy changed before catalog publication",
        )?;
        let after = slots::exact_bytes(input, request.after_size)?;
        let update = self.store.stage(&before, &after, &request.entries, input)?;
        match self.commit(&update, &after) {
            Err(_)
                if storage::read::<Value>(&request.marker).ok().as_ref()
                    == Some(&self.marker(&update)) =>
            {
                let mut result = self.recover()?;
                result["publication_failed"] = json!(result["phase"] != "applied");
                Ok(result)
            }
            result => result,
        }
    }

    fn recover(&self) -> io::Result<Value> {
        let request = self.request;
        let marker: Value = storage::read(&request.marker)?;
        let update = marker["update"]
            .as_str()
            .filter(|id| storage::version(id))
            .filter(|id| marker == self.marker(id))
            .ok_or_else(|| storage::recovery("Catalog recovery belongs to another installation"))?;
        self.check_generation()?;
        if !request.cold {
            self.check_identity()?;
        }
        let (journal, phase) = self.store.transaction(update)?;
        let mut revision = digest::sha256(&storage::bytes(&request.policy)?);
        if self
            .store
            .pointer()?
            .is_some_and(|pending| pending != update)
        {
            return Err(storage::recovery(
                "Another publication owns the working slots",
            ));
        }
        let mut restored = self.store.recover(&revision, "")?;
        if restored["phase"] == "restore_policy" {
            let before = self
                .store
                .transaction_dir(update)?
                .join("policy-before.json");
            let raw = storage::checked(
                &before,
                &journal.before.revision,
                "Publication policy snapshot changed",
            )?;
            self.save_policy(&raw, &revision, &journal.before.revision)?;
            revision = journal.before.revision.clone();
            restored = self.store.recover(&revision, update)?;
        }
        let head: slots::Head = serde_json::from_value(restored["head"].clone()).map_err(|_| {
            storage::recovery("Catalog inverse did not restore the journalled head")
        })?;
        let committed = phase == slots::Phase::Committed && head == journal.after;
        if !committed && head != journal.before {
            return Err(storage::recovery(
                "Catalog inverse did not restore the journalled head",
            ));
        }
        if revision != head.revision {
            return Err(storage::recovery(
                "Desired policy changed after catalog inverse",
            ));
        }
        if !request.cold {
            self.verify(&selected(&head, &journal.changed)?)?;
        }
        if committed {
            self.record_accepted(&revision)?;
        } else if phase == slots::Phase::Staged {
            self.store.discard(update)?;
        }
        self.finish_marker(update)?;
        let outcome = if committed { "applied" } else { "rolled_back" };
        Ok(
            json!({"phase":outcome,"applied":committed,"revision":revision,"generation":request.generation,"cold_recovery":request.cold,"core_restarted":false}),
        )
    }
}

pub fn publication(mut input: impl Read, output: impl Write) -> io::Result<()> {
    let result = frame::read(&mut input, frame::LIMIT)
        .map_err(|_| invalid(INVALID))
        .and_then(|request| execute(request, &mut input));
    frame::reply(output, result)
}

pub(super) fn execute(request: Value, data: &mut impl Read) -> io::Result<Value> {
    serde_json::from_value::<Request>(request)
        .map_err(|_| invalid(INVALID))?
        .run(data)
}
