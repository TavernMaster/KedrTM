use super::{SOURCE_LIMIT, digest, index};
use crate::{policy, transport::profiles::invalid};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

#[derive(Debug)]
pub(super) struct Recovery(pub &'static str);

impl std::fmt::Display for Recovery {
    fn fmt(&self, format: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        format.write_str(self.0)
    }
}

impl std::error::Error for Recovery {}

pub(super) fn recovery(message: &'static str) -> io::Error {
    io::Error::other(Recovery(message))
}

pub(super) fn catalog_id(value: &str) -> bool {
    value.len() <= 101 && index::identifier(value)
}

pub(crate) fn hash(value: &str) -> bool {
    hex_digits(value, 64)
}

pub(crate) fn version(value: &str) -> bool {
    hex_digits(value, 32)
}

fn hex_digits(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn uuid() -> io::Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| io::Error::other("Could not make a catalog publication identifier"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(hex::encode(bytes))
}

pub(crate) fn dir(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

pub(crate) fn mkdirs(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    dir(path).map(drop)
}

pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
    dir(path)?.sync_all()
}

pub(crate) fn space<'a>(allocations: impl IntoIterator<Item = (&'a Path, u64)>) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let mut devices = BTreeMap::new();
    for (path, additional) in allocations {
        let mut existing = path;
        let metadata = loop {
            match fs::metadata(existing) {
                Ok(metadata) => break metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    existing = parent(existing)?
                }
                Err(error) => return Err(error),
            }
        };
        let name = std::ffi::CString::new(existing.as_os_str().as_bytes())?;
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: The path is NUL-terminated. statvfs writes the full result on success.
        if unsafe { libc::statvfs(name.as_ptr(), stat.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let stat = unsafe { stat.assume_init() };
        let free = stat.f_bavail.saturating_mul(stat.f_frsize);
        let (available, required) = devices.entry(metadata.dev()).or_insert((free, 4_u64 << 20));
        *available = (*available).min(free);
        *required = required.saturating_add(additional);
    }
    if devices.values().any(|(free, needed)| free < needed) {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    Ok(())
}

pub(super) fn parent(path: &Path) -> io::Result<&Path> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| invalid("Invalid catalog storage path"))
}

pub(crate) fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_with(path, bytes, true)
}

fn stage_file(path: &Path, bytes: &[u8], mode: u32) -> io::Result<File> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    file.write_all(bytes)?;
    Ok(file)
}

// These files are private until their directory or manifest is published.
#[derive(Default)]
pub(crate) struct StagedFiles(Vec<File>);

impl StagedFiles {
    const GROUP_SIZE: usize = 4;
    const MAX_PENDING: usize = 32;

    pub fn write(&mut self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.enqueue(stage_file(path, bytes, 0o600)?)
    }

    pub(super) fn write_snapshot(&mut self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.enqueue(stage_file(path, bytes, 0o400)?)
    }

    fn enqueue(&mut self, file: File) -> io::Result<()> {
        self.0.push(file);
        if self.0.len() == Self::MAX_PENDING {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        let sync = |files: &[File]| files.iter().try_for_each(File::sync_all);
        let mut groups = self.0.chunks(Self::GROUP_SIZE);
        if let Some(first) = groups.next() {
            std::thread::scope(|scope| {
                let mut workers = Vec::new();
                for group in groups {
                    match std::thread::Builder::new().spawn_scoped(scope, move || sync(group)) {
                        Ok(worker) => workers.push(worker),
                        Err(_) => sync(group)?,
                    }
                }
                let mut result = sync(first);
                for worker in workers {
                    let joined = worker
                        .join()
                        .map_err(|_| io::Error::other("Could not sync staged catalogs"));
                    result = result.and(joined.and_then(|sync| sync));
                }
                result
            })?;
        }
        self.0.clear();
        Ok(())
    }
}

pub(super) fn write_staged(path: &Path, bytes: &[u8]) -> io::Result<()> {
    stage_file(path, bytes, 0o600)?.sync_all()
}

pub(crate) fn create_json(path: &Path, data: &impl Serialize) -> io::Result<()> {
    write_with(path, &serde_json::to_vec(data)?, false)
}

fn write_with(path: &Path, bytes: &[u8], replace: bool) -> io::Result<()> {
    let base = parent(path)?;
    dir(base)?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".kedr-")
        .tempfile_in(base)?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    if replace {
        temporary.persist(path)?;
    } else {
        temporary.persist_noclobber(path)?;
    }
    sync_dir(base)
}

pub(crate) fn write_json(path: &Path, data: &impl Serialize) -> io::Result<()> {
    write(path, &serde_json::to_vec(data)?)
}

pub(super) fn encoded(data: &Value, limit: usize) -> io::Result<Vec<u8>> {
    let style = digest::Style::default();
    let (_, size) = digest::measure(data, None, style, limit - 1)?;
    let mut content = Vec::with_capacity(size + 1);
    digest::encode(&mut content, data, None, style)?;
    content.push(b'\n');
    Ok(content)
}

pub(super) fn bytes(path: &Path) -> io::Result<Vec<u8>> {
    policy::read_regular(path, SOURCE_LIMIT)
}

pub(crate) fn read<T: DeserializeOwned>(path: &Path) -> io::Result<T> {
    serde_json::from_slice(&bytes(path)?).map_err(|_| invalid("Invalid catalog state JSON"))
}

pub(super) fn checked(path: &Path, expected: &str, error: &'static str) -> io::Result<Vec<u8>> {
    let bytes = bytes(path)?;
    if digest::sha256(&bytes) != expected {
        return Err(invalid(error));
    }
    Ok(bytes)
}

pub(super) fn publish_dir(temporary: tempfile::TempDir, destination: &Path) -> io::Result<()> {
    let base = parent(destination)?;
    sync_dir(temporary.path())?;
    use std::os::unix::ffi::OsStrExt;
    let from = std::ffi::CString::new(temporary.path().as_os_str().as_bytes())?;
    let to = std::ffi::CString::new(destination.as_os_str().as_bytes())?;
    // SAFETY: Both paths are NUL-terminated and remain alive until renameat2 returns.
    let status = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if status < 0 {
        return Err(io::Error::last_os_error());
    }
    let _ = temporary.keep();
    sync_dir(base)
}

pub(super) fn remove_file(path: &Path) -> io::Result<()> {
    fs::remove_file(path)?;
    sync_dir(parent(path)?)
}
