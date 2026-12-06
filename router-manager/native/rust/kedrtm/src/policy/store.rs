use super::{MAX_FILE, MAX_REQUEST, decode, edit, load_file, validate};
use crate::catalog::{frame, storage};
use crate::transport::profiles::invalid;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    path: PathBuf,
    revision: String,
    operations: Vec<Value>,
    destination: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Store {
    path: PathBuf,
    lock: PathBuf,
    backup_root: PathBuf,
    lock_fd: Option<i32>,
    revision: Option<String>,
    validated_revision: Option<String>,
    #[serde(default)]
    semantically_equal: bool,
    size: u64,
}

fn revision(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn serve_draft(mut input: impl Read, output: impl Write) -> io::Result<()> {
    let result = (|| {
        let request: Draft = serde_json::from_value(frame::read(&mut input, MAX_REQUEST as usize)?)
            .map_err(|_| invalid("Invalid policy draft"))?;
        request.prepare()
    })();
    frame::reply(output, result)
}

impl Draft {
    fn prepare(self) -> io::Result<Value> {
        if !self.path.is_absolute()
            || !storage::hash(&self.revision)
            || self.operations.len() > 4096
            || self
                .destination
                .as_ref()
                .is_some_and(|path| !path.is_absolute() || path == &self.path)
        {
            return Err(invalid("Invalid policy draft"));
        }
        let (before, original) = load_file(&self.path)?;
        if revision(&before) != self.revision {
            return Err(invalid("Policy changed; reload before editing"));
        }
        let mut candidate = original.clone();
        for operation in &self.operations {
            edit::apply(&mut candidate, operation)?;
        }
        let changed = candidate != original;
        let bytes = if changed {
            let mut bytes = serde_json::to_vec_pretty(&candidate)?;
            bytes.push(b'\n');
            if bytes.len() as u64 > MAX_FILE {
                return Err(invalid("Policy is too large"));
            }
            bytes
        } else {
            before
        };
        if let Some(path) = self.destination {
            let parent = path
                .parent()
                .ok_or_else(|| invalid("Invalid draft destination"))?;
            storage::dir(parent)?;
            let mut file = tempfile::NamedTempFile::new_in(parent)?;
            file.write_all(&bytes)?;
            file.as_file().sync_all()?;
            file.persist_noclobber(&path)?;
            storage::sync_dir(parent)?;
        }
        Ok(json!({
            "base_revision":self.revision,"revision":revision(&bytes),"changed":changed,
            "saved":false,"applied":false,"public":edit::public(&candidate),
            "settings":candidate["network"].get("dns").cloned().unwrap_or_else(|| json!({})),
            "block_quic":candidate["network"]["block_quic"].as_bool().unwrap_or(false),
        }))
    }
}

pub fn serve_store(mut input: impl Read, output: impl Write) -> io::Result<()> {
    let result = (|| {
        let request: Store = serde_json::from_value(frame::read(&mut input, 64 << 10)?)
            .map_err(|_| invalid("Invalid policy save request"))?;
        request.save(&mut input)
    })();
    frame::reply(output, result)
}

pub(crate) fn commit(
    path: &Path,
    lock_path: &Path,
    backup: &Path,
    lock: &File,
    previous: &str,
    content: &[u8],
) -> io::Result<Value> {
    replace(path, lock_path, backup, lock, Some(previous), content)
}

pub(crate) fn initialize(
    path: &Path,
    lock_path: &Path,
    backup: &Path,
    lock: &File,
    content: &[u8],
) -> io::Result<Value> {
    replace(path, lock_path, backup, lock, None, content)
}

fn replace(
    path: &Path,
    lock_path: &Path,
    backup: &Path,
    lock: &File,
    previous: Option<&str>,
    content: &[u8],
) -> io::Result<Value> {
    Store {
        path: path.to_owned(),
        lock: lock_path.to_owned(),
        backup_root: backup.to_owned(),
        lock_fd: Some(lock.as_raw_fd()),
        revision: previous.map(str::to_owned),
        validated_revision: previous.map(str::to_owned),
        semantically_equal: false,
        size: content.len() as u64,
    }
    .save(&mut &*content)
}

impl Store {
    fn save(self, input: &mut impl Read) -> io::Result<Value> {
        if !self.path.is_absolute()
            || !self.lock.is_absolute()
            || !self.backup_root.is_absolute()
            || self.path == self.lock
            || self.size == 0
            || self.size > MAX_FILE
            || [&self.revision, &self.validated_revision]
                .into_iter()
                .any(|value| value.as_deref().is_some_and(|hash| !storage::hash(hash)))
        {
            return Err(invalid("Invalid policy save request"));
        }
        let parent = self
            .path
            .parent()
            .ok_or_else(|| invalid("Invalid policy storage path"))?;
        storage::mkdirs(parent)?;
        let lock = acquire_lock(&self.lock, self.lock_fd)?;
        let before = current_policy(&self.path)?;
        let observed = before.as_ref().map(|(bytes, _)| revision(bytes));
        if self.revision != observed || self.validated_revision != observed {
            return Err(invalid("Policy changed; reload before saving"));
        }
        if let Some(observed) = &observed
            && self.semantically_equal
        {
            return Ok(receipt(false, observed));
        }
        let mut after = vec![0; self.size as usize];
        input.read_exact(&mut after).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                invalid("Incomplete desired policy input")
            } else {
                error
            }
        })?;
        let policy = decode(&after).map_err(invalid)?;
        validate(&policy).map_err(invalid)?;
        if let Some((original, old)) = &before
            && old == &policy
        {
            return Ok(receipt(false, &revision(original)));
        }
        let mut staged = tempfile::Builder::new()
            .prefix(".kedrtm-policy-")
            .tempfile_in(parent)?;
        staged.write_all(&after)?;
        staged.as_file().sync_all()?;
        if let Some((original, _)) = &before {
            let latest = current_policy(&self.path)?.map(|(bytes, _)| revision(&bytes));
            if latest != observed {
                return Err(invalid("Policy changed before backup"));
            }
            backup(&self.backup_root, original)?;
        }
        if current_policy(&self.path)?.map(|(bytes, _)| revision(&bytes)) != observed {
            return Err(invalid("Policy changed before replacement"));
        }
        verify_lock(&lock, &self.lock)?;
        staged.persist(&self.path)?;
        storage::sync_dir(parent)?;
        Ok(receipt(true, &revision(&after)))
    }
}

fn receipt(changed: bool, revision: &str) -> Value {
    json!({"saved":true,"changed":changed,"revision":revision,"runtime_changed":false})
}

fn current_policy(path: &Path) -> io::Result<Option<(Vec<u8>, Value)>> {
    match load_file(path) {
        Ok(current) => Ok(Some(current)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn backup(directory: &Path, bytes: &[u8]) -> io::Result<()> {
    storage::mkdirs(directory)?;
    let mut file = tempfile::Builder::new()
        .prefix("policy-")
        .suffix(".json")
        .tempfile_in(directory)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.keep().map_err(|error| error.error)?;
    storage::sync_dir(directory)
}

pub(crate) fn acquire_lock(path: &Path, inherited: Option<i32>) -> io::Result<File> {
    let file = open_lock(path, inherited)?;
    try_lock(&file)?;
    Ok(file)
}

pub(crate) fn wait_for_lock(path: &Path) -> io::Result<File> {
    let file = open_lock(path, None)?;
    file.lock()?;
    verify_lock(&file, path)?;
    Ok(file)
}

pub(crate) fn acquire_lock_with_interval(
    path: &Path,
    timeout: std::time::Duration,
    interval: std::time::Duration,
) -> io::Result<File> {
    use std::time::Instant;

    let file = open_lock(path, None)?;
    let deadline = Instant::now() + timeout;
    loop {
        match try_lock(&file) {
            Ok(()) => {
                verify_lock(&file, path)?;
                return Ok(file);
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(
                    interval.min(deadline.saturating_duration_since(Instant::now())),
                );
            }
            Err(error) => return Err(error),
        }
    }
}

fn open_lock(path: &Path, inherited: Option<i32>) -> io::Result<File> {
    let file = if let Some(descriptor) = inherited {
        if descriptor < 3 {
            return Err(invalid("Invalid policy lock descriptor"));
        }
        // SAFETY: fcntl returns a fresh descriptor owned by this File or an error.
        let descriptor = unsafe { libc::fcntl(descriptor, libc::F_DUPFD_CLOEXEC, 3) };
        if descriptor < 0 {
            return Err(invalid("Invalid policy lock descriptor"));
        }
        unsafe { File::from_raw_fd(descriptor) }
    } else {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600)
            .open(path)?
    };
    verify_lock(&file, path)?;
    Ok(file)
}

fn try_lock(file: &File) -> io::Result<()> {
    file.try_lock().map_err(|error| {
        let error = io::Error::from(error);
        if error.kind() == io::ErrorKind::WouldBlock {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "Another KedrTM policy edit is running",
            )
        } else {
            error
        }
    })
}

fn verify_lock(file: &File, path: &Path) -> io::Result<()> {
    let named = fs::symlink_metadata(path)?;
    let held = file.metadata()?;
    if !named.is_file() || (held.dev(), held.ino()) != (named.dev(), named.ino()) {
        return Err(invalid("Policy lock belongs to another resource"));
    }
    Ok(())
}
