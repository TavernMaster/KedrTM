use crate::{
    free_space, invalid,
    inventory::{self, Contents, Inventory, Record},
    qa_name,
};
use filetime::{FileTime, set_symlink_file_times};
use flate2::read::MultiGzDecoder;
use lzma_rust2::{XzOptions, XzReader, XzWriter};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{OpenOptionsExt, PermissionsExt, lchown, symlink},
    },
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const MANIFEST: &str = "manifest.json";
const MANIFEST_LIMIT: u64 = 1 << 20;
const ARCHIVE: &str = "fixtures.tar.xz";

#[derive(Deserialize, Serialize)]
struct Manifest {
    #[serde(default)]
    version: u32,
    files: Inventory,
}

fn create(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

pub fn archive(
    directories: &[PathBuf],
    base: &Path,
    limit: u64,
    mut referenced: impl FnMut(&[PathBuf]) -> io::Result<BTreeSet<PathBuf>>,
) -> io::Result<Value> {
    if directories.is_empty() {
        return Err(invalid("No historical QA files selected"));
    }
    for path in directories {
        if path.parent() != Some(base)
            || !path.file_name().is_some_and(|name| qa_name(name, None))
            || !path.symlink_metadata()?.is_dir()
        {
            return Err(invalid(
                "Refusing a path outside the exact QA directory namespace",
            ));
        }
    }
    if !referenced(directories)?.is_empty() {
        return Err(invalid("A QA directory is still referenced"));
    }
    let manifest = Manifest {
        version: 1,
        files: inventory::walk(base, directories)?,
    };
    roots(&manifest.files)?;
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    if manifest_bytes.len() as u64 > MANIFEST_LIMIT {
        return Err(invalid("QA archive manifest exceeds its reserved budget"));
    }
    if (manifest_bytes.len() as u64).saturating_add(limit) > free_space(base)? / 2 {
        return Err(invalid("Insufficient archive reserve"));
    }
    let prefix = archive_prefix()?;
    let pending = tempfile::Builder::new()
        .prefix(&prefix)
        .rand_bytes(6)
        .tempdir_in(base)?;
    fs::set_permissions(pending.path(), fs::Permissions::from_mode(0o700))?;
    let archive = pending.path().join(ARCHIVE);
    let mut file = create(&pending.path().join(MANIFEST))?;
    file.write_all(&manifest_bytes)?;
    file.sync_all()?;
    pack(&archive, base, &manifest.files, limit)?;
    verify(&archive, &manifest.files, None)?;
    if !referenced(directories)?.is_empty() || inventory::walk(base, directories)? != manifest.files
    {
        return Err(invalid(
            "QA files changed or became referenced during compression",
        ));
    }
    let (sha256, archive_bytes) = inventory::hash(inventory::open_file(&archive)?, io::sink())?;
    File::open(pending.path())?.sync_all()?;
    File::open(base)?.sync_all()?;
    let target = pending.keep();

    // The archive is independently restorable before any original is unlinked.
    for (name, record) in deepest_first(&manifest.files) {
        let path = base.join(name);
        let info = path.symlink_metadata()?;
        if matches!(record.contents, Contents::Directory) {
            if !record.same_inode(&info) {
                return Err(invalid("QA directory changed after archiving"));
            }
            fs::remove_dir(path)?;
        } else {
            if !record.same_metadata(&info) {
                return Err(invalid("QA file changed after archiving"));
            }
            fs::remove_file(path)?;
        }
    }
    File::open(base)?.sync_all()?;
    let file_bytes_preserved = manifest
        .files
        .values()
        .map(|record| match record.contents {
            Contents::File { size, .. } => size.unwrap_or(0),
            _ => 0,
        })
        .sum::<u64>();
    Ok(
        json!({"archive":target.join(ARCHIVE),"manifest":target.join(MANIFEST),"sha256":sha256,
        "archive_bytes":archive_bytes,"directories":directories.len(),"members":manifest.files.len(),
        "file_bytes_preserved":file_bytes_preserved,"verified":true}),
    )
}

fn archive_prefix() -> io::Result<String> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    let seconds = libc::time_t::try_from(seconds).map_err(io::Error::other)?;
    let mut parts = std::mem::MaybeUninit::<libc::tm>::uninit();
    if unsafe { libc::gmtime_r(&seconds, parts.as_mut_ptr()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    let parts = unsafe { parts.assume_init() };
    Ok(format!(
        "kedrtm-qa-archive-{:04}{:02}{:02}-{:02}{:02}{:02}-",
        1900 + parts.tm_year,
        1 + parts.tm_mon,
        parts.tm_mday,
        parts.tm_hour,
        parts.tm_min,
        parts.tm_sec
    ))
}

struct Budget {
    file: File,
    remaining: u64,
}

impl Write for Budget {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(invalid("Archive exceeds the reserved free-space budget"));
        }
        let written = self.file.write(bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn pack(path: &Path, base: &Path, files: &Inventory, limit: u64) -> io::Result<()> {
    let writer = Budget {
        file: create(path)?,
        remaining: limit,
    };
    let compressed = XzWriter::new(writer, XzOptions::with_preset(1))?;
    let mut tar = tar::Builder::new(compressed);
    let mut by_inode: BTreeMap<_, &str> = BTreeMap::new();
    for (name, record) in files {
        let mut header = tar::Header::new_gnu();
        header.set_mode(record.mode);
        header.set_uid(u64::from(record.uid));
        header.set_gid(u64::from(record.gid));
        header.set_mtime(u64::try_from(record.mtime_ns.div_euclid(1_000_000_000)).unwrap_or(0));
        header.set_size(0);
        match &record.contents {
            Contents::Directory => {
                header.set_entry_type(tar::EntryType::Directory);
                tar.append_data(&mut header, name, io::empty())?;
            }
            Contents::Symlink { target } => {
                header.set_entry_type(tar::EntryType::Symlink);
                append_link(&mut tar, &mut header, name, target)?;
            }
            Contents::File { size, .. } => {
                let key = (record.device, record.inode);
                if let Some(target) = by_inode.get(&key) {
                    header.set_entry_type(tar::EntryType::Link);
                    append_link(&mut tar, &mut header, name, target)?;
                } else {
                    by_inode.insert(key, name.as_str());
                    let file = inventory::open_file(&base.join(name))?;
                    let metadata = file.metadata()?;
                    if !record.same_metadata(&metadata) {
                        return Err(invalid("QA file changed during compression"));
                    }
                    let bytes = size.unwrap_or(metadata.len());
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_size(bytes);
                    tar.append_data(&mut header, name, file.take(bytes))?;
                }
            }
        }
    }
    let writer = tar.into_inner()?.finish()?;
    writer.file.sync_all()
}

fn append_link(
    tar: &mut tar::Builder<impl Write>,
    header: &mut tar::Header,
    name: &str,
    target: &str,
) -> io::Result<()> {
    if target.len() <= 100 {
        header.set_link_name_literal(target)?;
    } else {
        let mut extension = tar::Header::new_gnu();
        let bytes = [target.as_bytes(), b"\0"].concat();
        extension.set_entry_type(tar::EntryType::GNULongLink);
        extension.set_size(bytes.len() as u64);
        extension.set_mode(0o644);
        tar.append_data(&mut extension, "././@LongLink", bytes.as_slice())?;
    }
    tar.append_data(header, name, io::empty())
}

fn deepest_first(files: &Inventory) -> Vec<(&str, &Record)> {
    let mut entries: Vec<_> = files
        .iter()
        .map(|(name, record)| (name.as_str(), record))
        .collect();
    entries.sort_by_key(|(name, _)| std::cmp::Reverse(name.matches('/').count()));
    entries
}

fn valid_name(name: &str) -> bool {
    !name.contains('\0')
        && name.split('/').all(|part| !matches!(part, "" | "." | ".."))
        && qa_name(name.split('/').next().unwrap_or_default().as_ref(), None)
}

fn roots(files: &Inventory) -> io::Result<BTreeSet<&str>> {
    let mut roots = BTreeSet::new();
    for (name, record) in files {
        if !valid_name(name) || record.mode > 0o7777 {
            return Err(invalid(
                "Archive is outside the QA namespace or has invalid metadata",
            ));
        }
        for (position, _) in name.match_indices('/') {
            if !matches!(
                files.get(&name[..position]).map(|record| &record.contents),
                Some(Contents::Directory)
            ) {
                return Err(invalid("Archive parent is not a directory"));
            }
        }
        if !name.contains('/') {
            if !matches!(record.contents, Contents::Directory) {
                return Err(invalid("Archive QA root is not a directory"));
            }
            roots.insert(name.as_str());
        }
    }
    if roots.is_empty() {
        return Err(invalid("No historical QA files selected"));
    }
    Ok(roots)
}

pub fn restore(path: &Path, base: &Path) -> io::Result<Value> {
    let mut data = Vec::new();
    inventory::open_file(&path.with_file_name(MANIFEST))?
        .take(MANIFEST_LIMIT + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > MANIFEST_LIMIT {
        return Err(invalid("QA archive manifest exceeds its reserved budget"));
    }
    let manifest: Manifest = serde_json::from_slice(&data)?;
    let roots = roots(&manifest.files)?;
    for root in &roots {
        match base.join(root).symlink_metadata() {
            Ok(_) => return Err(invalid("QA restore would overwrite existing files")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    }
    let staging = tempfile::Builder::new()
        .prefix(".kedrtm-qa-restore-")
        .tempdir_in(base)?;
    for (name, record) in &manifest.files {
        if matches!(record.contents, Contents::Directory) {
            fs::create_dir(staging.path().join(name))?;
        }
    }
    verify(path, &manifest.files, Some(staging.path()))?;
    for (name, record) in deepest_first(&manifest.files) {
        let target = staging.path().join(name);
        lchown(&target, Some(record.uid), Some(record.gid))?;
        if !matches!(record.contents, Contents::Symlink { .. }) {
            fs::set_permissions(&target, fs::Permissions::from_mode(record.mode))?;
        }
        let seconds = i64::try_from(record.mtime_ns.div_euclid(1_000_000_000))
            .map_err(|_| invalid("Archive modification time is outside the supported range"))?;
        let time =
            FileTime::from_unix_time(seconds, record.mtime_ns.rem_euclid(1_000_000_000) as u32);
        set_symlink_file_times(&target, time, time)?;
    }
    let mut published: Vec<&str> = Vec::new();
    for root in &roots {
        if let Err(error) = publish(&staging.path().join(root), &base.join(root)) {
            for previous in published.iter().rev() {
                if let Err(rollback) = publish(&base.join(previous), &staging.path().join(previous))
                {
                    return Err(io::Error::other(format!(
                        "QA restore failed: {error}. Rollback failed: {rollback}"
                    )));
                }
            }
            return Err(error);
        }
        published.push(root);
    }
    File::open(base)?.sync_all()?;
    Ok(json!({"restored":true,"directories":roots.len()}))
}

fn publish(source: &Path, destination: &Path) -> io::Result<()> {
    let source = CString::new(source.as_os_str().as_bytes())?;
    let destination = CString::new(destination.as_os_str().as_bytes())?;
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn reader(path: &Path) -> io::Result<Box<dyn Read>> {
    let mut file = BufReader::new(inventory::open_file(path)?);
    let magic = file.fill_buf()?;
    if magic.starts_with(b"\xfd7zXZ\0") {
        Ok(Box::new(XzReader::new(file, true)))
    } else if magic.starts_with(b"\x1f\x8b") {
        Ok(Box::new(MultiGzDecoder::new(file)))
    } else {
        Ok(Box::new(file))
    }
}

fn verify(path: &Path, files: &Inventory, staging: Option<&Path>) -> io::Result<()> {
    let mut tar = tar::Archive::new(reader(path)?);
    let mut seen = BTreeSet::new();
    let mut hardlinks = BTreeMap::new();
    for entry in tar.entries()? {
        let mut entry = entry?;
        let kind = entry.header().entry_type();
        let raw_path = entry.path_bytes();
        let raw_path =
            std::str::from_utf8(&raw_path).map_err(|_| invalid("Non-UTF-8 archive member"))?;
        let name = if kind.is_dir() {
            raw_path.trim_end_matches('/')
        } else {
            raw_path
        };
        let record = files
            .get(name)
            .filter(|_| seen.insert(name.to_owned()))
            .ok_or_else(|| invalid("Unexpected or duplicate archive member"))?;
        if (
            entry.header().mode()?,
            entry.header().uid()?,
            entry.header().gid()?,
        ) != (record.mode, u64::from(record.uid), u64::from(record.gid))
        {
            return Err(invalid("Archive ownership or mode differs"));
        }
        let target = staging.map(|directory| directory.join(name));
        match &record.contents {
            Contents::Directory if kind.is_dir() => (),
            Contents::Symlink { target: expected } if kind.is_symlink() => {
                if entry.link_name_bytes().as_deref() != Some(expected.as_bytes()) {
                    return Err(invalid("Archive link differs"));
                }
                if let Some(path) = target {
                    symlink(expected, path)?;
                }
            }
            Contents::File { sha256, size } if kind.is_file() => {
                let entry_size = entry.size();
                if size.is_some_and(|size| entry_size != size) {
                    return Err(invalid("Archive file size differs"));
                }
                let (digest, written) = if let Some(path) = target {
                    let mut file = create(&path)?;
                    let result = inventory::hash(&mut entry, &mut file)?;
                    file.sync_all()?;
                    result
                } else {
                    inventory::hash(&mut entry, io::sink())?
                };
                if &digest != sha256 || written != entry_size {
                    return Err(invalid("Archive file bytes differ"));
                }
            }
            Contents::File { .. } if kind.is_hard_link() => {
                let target = entry
                    .link_name_bytes()
                    .ok_or_else(|| invalid("Missing archive hardlink target"))?;
                let target = std::str::from_utf8(&target)
                    .map_err(|_| invalid("Non-UTF-8 archive hardlink"))?;
                let linked = files
                    .get(target)
                    .ok_or_else(|| invalid("Archive hardlink leaves the verified file set"))?;
                if record.contents != linked.contents
                    || record.mode != linked.mode
                    || record.uid != linked.uid
                    || record.gid != linked.gid
                    || record.mtime_ns != linked.mtime_ns
                {
                    return Err(invalid("Archive hardlink metadata differs"));
                }
                hardlinks.insert(name.to_owned(), target.to_owned());
            }
            _ => return Err(invalid("Archive member type differs")),
        }
    }
    io::copy(&mut tar.into_inner(), &mut io::sink())?;
    if seen.len() != files.len() {
        return Err(invalid("Archive is incomplete"));
    }
    for (name, linked) in &hardlinks {
        let mut target = linked.as_str();
        let mut hops = 0;
        while let Some(next) = hardlinks.get(target) {
            if hops == hardlinks.len() {
                return Err(invalid("Archive hardlinks contain a cycle"));
            }
            target = next;
            hops += 1;
        }
        if let Some(directory) = staging {
            fs::hard_link(directory.join(target), directory.join(name))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
