use super::{LOOPBACK, Locks, call, check, compile, encode, frame, http, read, sha, write};
use serde_json::{Value, json};
use std::fs;
use std::io::{self, Read, Seek, Write};
use std::net::SocketAddr;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

const ID: &str = "service";
const GENERATION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PROPOSAL: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

pub(super) fn after_rules() -> Value {
    json!({"version":3,"rules":[{"domain":"new.example.test"}]})
}

pub(super) struct Scenario<'a> {
    wrapper: &'a Path,
    root: &'a Path,
    pub(super) directory: PathBuf,
    pub(super) policy: PathBuf,
    pub(super) original: Vec<u8>,
    pub(super) replacement: Vec<u8>,
    pub(super) slot: PathBuf,
    manifest: Value,
    updated: Vec<u8>,
    initial: Vec<u8>,
    sync: PathBuf,
    marker: PathBuf,
}

impl<'a> Scenario<'a> {
    pub(super) fn prepare(
        wrapper: &'a Path,
        root: &'a Path,
        url: Option<String>,
    ) -> io::Result<Self> {
        let mut sample: Value =
            serde_json::from_str(include_str!("../fixtures/baseline-r103.json"))?;
        let policy = &mut sample["policy"];
        let seed = root.join("seed.srs");
        policy["catalogs"] = match url {
            Some(url) => {
                policy["network"]["wan"] = json!("lo");
                json!([{"id":ID,"fakeip":true,"url":url,"format":"source","update_interval":"1h"}])
            }
            None => json!([{"id":ID,"fakeip":true,"path":seed,"format":"binary"}]),
        };
        policy["assignments"]
            .as_array_mut()
            .unwrap()
            .retain(|row| row["catalog"] == ID);
        let original = encode(policy);
        policy["catalogs"][0]["label"] = json!("Обновлено");
        let updated = encode(policy);
        let after = after_rules();
        let initial = compile(
            wrapper,
            &json!({"version":3,"rules":[{"domain":"old.example.test"}]}),
        )?;
        let replacement = compile(wrapper, &after)?;
        fs::write(seed, &initial)?;
        let core = root.join("core");
        let directory = core.join("generations").join(GENERATION);
        fs::create_dir_all(directory.join("rules"))?;
        let policy = root.join("policy.json");
        write(&core.join("state.json"), &json!({"generation":GENERATION}))?;
        for path in [&policy, &directory.join("policy.json")] {
            fs::write(path, &original)?;
        }
        let capture = b"# empty test configuration\n";
        let config = b"{}";
        fs::write(directory.join("capture.nft"), capture)?;
        fs::write(directory.join("config.json"), config)?;
        let manifest = json!({
            "version":2,"policy_revision":sha(&original),"rule_slots":{"formats":{ID:"binary"}},
            "catalogs":{ID:sha(&initial)},
            "sha256":{"config.json":sha(config),"capture.nft":sha(capture),"policy.json":sha(&original)},
        });
        write(&directory.join("manifest.json"), &manifest)?;
        fs::write(directory.join("rules/service.srs"), &initial)?;
        let sync = root.join("sync");
        let entry = |bytes: &[u8]| json!([{"id":ID,"format":"binary","size":bytes.len()}]);
        let initialized = call(
            wrapper,
            "catalog-slots",
            &json!({
                "directory":directory,"record":manifest,"entries":entry(&initial),
                "operation":"initialize-snapshots","revision":sha(&original)
            }),
            &[],
            None,
        )?
        .value()?;
        check(initialized == json!({"formats":{ID:"binary"}}), || {
            format!("Unexpected initial slot: {initialized}")
        })?;
        let stored = call(
            wrapper,
            "catalog-store",
            &json!({
                "id":ID,"base_ruleset":after,"overlay":{"version":2,"operations":[]},
                "root":sync.join("proposals").join(PROPOSAL).join("catalogs"),
                "proposal":{"version":1,"phase":"prepared","id":ID,"base_revision":sha(&original),
                            "source_identity":"c".repeat(64),"interval":60.0,"downloaded_at":12345.5,"effective_changed":true}
            }),
            &[&replacement],
            None,
        )?;
        let receipt_path = stored.header["path"].as_str().ok_or_else(|| {
            io::Error::other(format!("Artifact was not stored: {}", stored.header))
        })?;
        check(
            stored.body.is_empty() && fs::read(receipt_path)? == replacement,
            || "Stored artifact bytes differ".into(),
        )?;
        Ok(Self {
            wrapper,
            root,
            slot: directory.join("live/service.srs"),
            directory,
            policy,
            original,
            manifest,
            replacement,
            updated,
            initial,
            sync,
            marker: root.join("catalog-publication-active.json"),
        })
    }

    fn slots(&self, mut request: Value, parts: &[&[u8]]) -> io::Result<super::Reply> {
        request["directory"] = json!(self.directory);
        request["record"] = self.manifest.clone();
        request["entries"] = self.entries();
        call(self.wrapper, "catalog-slots", &request, parts, None)
    }

    fn entries(&self) -> Value {
        json!([{"id":ID,"format":"binary","size":self.replacement.len()}])
    }

    fn request(&self, locks: &Locks, operation: &str) -> Value {
        json!({
            "operation":operation,"coreRoot":self.root.join("core"),"syncRoot":self.sync,"policy":self.policy,
            "backup":self.sync.join("policy-backups"),"marker":self.marker,"generation":GENERATION,
            "proposal":PROPOSAL,"record":self.manifest,"locks":locks.request,
        })
    }

    fn write_marker(&self, update: &Value) -> io::Result<()> {
        write(
            &self.marker,
            &json!({
                "version":1,"core_root":self.root.join("core"),"generation":GENERATION,"update":update,
                "sync_root":self.sync,"proposal":PROPOSAL,"policy_path":self.policy
            }),
        )
    }

    fn recover(&self, phase: &str, policy: &[u8], slot: &[u8]) -> io::Result<()> {
        let locks = Locks::take(self.root)?;
        let mut request = self.request(&locks, "recover");
        request["cold"] = json!(true);
        let result = call(
            self.wrapper,
            "catalog-publication",
            &request,
            &[],
            Some(&locks),
        )?
        .value()?;
        check(
            result["phase"] == phase
                && fs::read(&self.policy)? == policy
                && fs::read(&self.slot)? == slot
                && !self.marker.exists(),
            || format!("Unexpected catalog recovery: {result}"),
        )
    }

    pub(super) fn control(&self) -> io::Result<http::Server> {
        let slot = self.slot.clone();
        http::serve(LOOPBACK, None, move |request| {
            let mut body: Value = serde_json::from_slice(&request.bytes)?;
            check(
                request.method == "POST"
                    && request.target == "/kedrtm/catalogs/reload"
                    && body["generation"] == GENERATION
                    && body["hashes"] == json!({ID:sha(&fs::read(&slot)?)}),
                || format!("Wrong live verification request: {} {body}", request.target),
            )?;
            body["dns_checks"] = json!(4);
            Ok(http::Response::ok(encode(&body)))
        })
    }

    fn publish_request(&self, locks: &Locks, api: SocketAddr) -> io::Result<Value> {
        let mut request = self.request(locks, "publish");
        let (pid, ticks) = identity()?;
        request.as_object_mut().unwrap().extend(json!({
            "entries":self.entries(),"revision":sha(&self.original),"afterSize":self.updated.len(),
            "pid":pid,"start_ticks":ticks,"api":api.to_string()
        }).as_object().unwrap().clone());
        Ok(request)
    }

    fn publish(&self) -> io::Result<()> {
        let api = self.control()?;
        let locks = Locks::take(self.root)?;
        let request = self.publish_request(&locks, api.address)?;
        let reply = call(
            self.wrapper,
            "catalog-publication",
            &request,
            &[&self.updated, &self.replacement],
            Some(&locks),
        )?
        .value()?;
        check(
            reply["phase"] == "applied"
                && reply["dns_checks"] == 4
                && fs::read(&self.policy)? == self.updated
                && fs::read(&self.slot)? == self.replacement
                && !self.marker.exists(),
            || format!("Publish did not apply verified bytes: {reply}"),
        )
    }

    fn crash_during_verification(&self) -> io::Result<()> {
        let (entered, signal) = mpsc::channel();
        let api = http::spawn(LOOPBACK, move |mut peer| {
            let entered = entered.clone();
            async move {
                let request = http::request(&mut peer).await?;
                if request.method == "POST" && request.target == "/kedrtm/catalogs/reload" {
                    let _ = entered.send(());
                }
                // The fixture closes when the publishing process is killed.
                let mut byte = [0];
                use tokio::io::AsyncReadExt;
                let _ = peer.read(&mut byte).await;
                Ok(())
            }
        })?;
        let locks = Locks::take(self.root)?;
        let request = self.publish_request(&locks, api.address)?;
        let mut command = Command::new(self.wrapper);
        locks.inherit(&mut command);
        let mut request_file = tempfile::tempfile()?;
        request_file.write_all(&frame(&request, &[&self.updated, &self.replacement]))?;
        request_file.rewind()?;
        let mut log = tempfile::tempfile()?;
        let mut child = command
            .arg("catalog-publication")
            .stdin(request_file)
            .stdout(log.try_clone()?)
            .stderr(log.try_clone()?)
            .spawn()?;
        let receipt = signal.recv_timeout(Duration::from_secs(8));
        let state = (|| {
            check(
                receipt.is_ok()
                    && self.marker.is_file()
                    && fs::read(&self.slot)? == self.replacement
                    && fs::read(&self.policy)? == self.original,
                || "Publication did not reach live verification".into(),
            )
        })();
        let killed = child.kill();
        let exit = child.wait()?;
        if state.is_err() {
            log.rewind()?;
            let mut transcription = String::new();
            let _ = log.read_to_string(&mut transcription);
            eprintln!("Publication helper exited with {exit}: {transcription}");
        }
        state?;
        killed?;
        check(exit.signal() == Some(libc::SIGKILL), || {
            format!("Publication helper exited with {exit} during the SIGKILL fixture")
        })
    }
}

pub(super) fn identity() -> io::Result<(u32, u64)> {
    let pid = std::process::id();
    let stat = fs::read_to_string("/proc/self/stat")?;
    let ticks = stat
        .rsplit_once(')')
        .and_then(|(_, fields)| fields.split_whitespace().nth(19))
        .ok_or_else(|| io::Error::other("Missing process start ticks"))?;
    Ok((pid, ticks.parse().map_err(io::Error::other)?))
}

pub(super) fn verify(wrapper: &Path, root: &Path) -> io::Result<()> {
    let fixture = Scenario::prepare(wrapper, root, None)?;
    let prior = json!({ID:sha(&fixture.initial)});
    let wanted = json!({ID:sha(&fixture.replacement)});
    for snapshot in [
        "staged",
        "pointer_written",
        "installed",
        "verified",
        "policy_written",
        "head_written",
    ] {
        let stage = fixture.slots(json!({"operation":"stage","before_size":fixture.original.len(),"after_size":fixture.updated.len()}),
            &[&fixture.original,&fixture.updated,&fixture.replacement])?.value()?;
        let update = &stage["update"];
        fixture.write_marker(update)?;
        if snapshot == "pointer_written" {
            write(
                &fixture.slot.with_file_name("inflight.json"),
                &json!({"update":update}),
            )?;
        }
        if matches!(
            snapshot,
            "installed" | "verified" | "policy_written" | "head_written"
        ) {
            let answer = fixture
                .slots(json!({"operation":"install","update":update}), &[])?
                .value()?;
            check(
                answer == json!({}) && fs::read(&fixture.slot)? == fixture.replacement,
                || format!("Slot install failed at {snapshot}"),
            )?;
        }
        if matches!(snapshot, "verified" | "policy_written" | "head_written") {
            let incorrect = fixture.slots(
                json!({"operation":"verified","update":update,"acknowledged":prior}),
                &[],
            )?;
            let accepted = fixture
                .slots(
                    json!({"operation":"verified","update":update,"acknowledged":wanted}),
                    &[],
                )?
                .value()?;
            check(
                incorrect.header.get("error").is_some() && accepted == json!({}),
                || format!("Slot verification did not distinguish hashes at {snapshot}"),
            )?;
        }
        if matches!(snapshot, "policy_written" | "head_written") {
            fs::write(&fixture.policy, &fixture.updated)?;
        }
        if snapshot == "head_written" {
            let transaction = fixture
                .directory
                .join("catalog-updates")
                .join(update.as_str().unwrap())
                .join("transaction.json");
            write(
                &fixture.slot.with_file_name("head.json"),
                &read(&transaction)?["after"],
            )?;
        }
        fixture
            .recover("rolled_back", &fixture.original, &fixture.initial)
            .map_err(|err| io::Error::other(format!("Recovery at {snapshot}: {err}")))?;
    }
    fixture.crash_during_verification()?;
    fixture.recover("rolled_back", &fixture.original, &fixture.initial)?;
    fixture.publish()?;
    let schedule = read(&fixture.sync.join("schedule.json"))?;
    let receipt = call(
        wrapper,
        "catalog-read",
        &json!({"operation":"receipt","root":fixture.sync,"id":PROPOSAL}),
        &[],
        None,
    )?;
    let revision: Value = serde_json::from_slice(&receipt.body)?;
    use std::os::unix::fs::PermissionsExt;
    check(
        schedule["catalogs"][ID]["phase"] == "accepted"
            && receipt.header == json!({"verified":true})
            && revision["accepted_revision"] == sha(&fixture.updated)
            && fs::metadata(&fixture.slot)?.permissions().mode() & 0o077 == 0,
        || "Committed catalog lacks accepted receipt or private slot".into(),
    )?;
    let result = fixture
        .slots(json!({"operation":"head","verify_files":true}), &[])?
        .value()?;
    fixture.write_marker(&result["head"]["update"])?;
    fixture.recover("applied", &fixture.updated, &fixture.replacement)
}
