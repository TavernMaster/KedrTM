use crate::{invalid, qa_name};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

pub type Inventory = BTreeMap<String, Record>;

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Record {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime_ns: i128,
    #[serde(default)]
    pub inode: u64,
    #[serde(skip)]
    pub device: u64,
    #[serde(flatten)]
    pub contents: Contents,
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Contents {
    File {
        sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size: Option<u64>,
    },
    Directory,
    Symlink {
        target: String,
    },
}

impl Record {
    pub fn same_inode(&self, metadata: &Metadata) -> bool {
        let kind = metadata.file_type();
        let same_kind = match self.contents {
            Contents::File { .. } => kind.is_file(),
            Contents::Directory => kind.is_dir(),
            Contents::Symlink { .. } => kind.is_symlink(),
        };
        same_kind && self.inode == metadata.ino() && self.device == metadata.dev()
    }

    pub fn same_metadata(&self, metadata: &Metadata) -> bool {
        self.same_inode(metadata)
            && self.mode == metadata.mode() & 0o7777
            && self.uid == metadata.uid()
            && self.gid == metadata.gid()
            && self.mtime_ns == mtime_ns(metadata)
            && match self.contents {
                Contents::File { size, .. } => size.is_none_or(|size| size == metadata.size()),
                _ => true,
            }
    }
}

fn mtime_ns(metadata: &Metadata) -> i128 {
    i128::from(metadata.mtime()) * 1_000_000_000 + i128::from(metadata.mtime_nsec())
}

pub fn hash(mut input: impl Read, mut output: impl Write) -> io::Result<(String, u64)> {
    let mut digest = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = [0; 64 * 1024];
    loop {
        let size = input.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        output.write_all(&buffer[..size])?;
        digest.update(&buffer[..size]);
        bytes += size as u64;
    }
    Ok((hex::encode(digest.finalize()), bytes))
}

pub fn open_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("Expected a regular QA file"));
    }
    Ok(file)
}

pub fn walk(base: &Path, paths: &[PathBuf]) -> io::Result<Inventory> {
    let mut files = Inventory::new();
    for path in paths {
        visit(base, path, &mut files)?;
    }
    Ok(files)
}

fn visit(base: &Path, path: &Path, files: &mut Inventory) -> io::Result<()> {
    let info = path.symlink_metadata()?;
    let kind = info.file_type();
    let contents = if kind.is_file() {
        let file = open_file(path)?;
        let (sha256, size) = hash(file, io::sink())?;
        if size != info.size() {
            return Err(invalid("QA file changed during inventory"));
        }
        Contents::File {
            sha256,
            size: Some(size),
        }
    } else if kind.is_symlink() {
        let target = fs::read_link(path)?
            .into_os_string()
            .into_string()
            .map_err(|_| invalid("Non-UTF-8 QA symlink target"))?;
        Contents::Symlink { target }
    } else if kind.is_dir() {
        Contents::Directory
    } else {
        return Err(invalid("QA directory contains a special file"));
    };
    let name = path
        .strip_prefix(base)
        .ok()
        .and_then(Path::to_str)
        .ok_or_else(|| invalid("Invalid QA inventory path"))?;
    let record = Record {
        mode: info.mode() & 0o7777,
        uid: info.uid(),
        gid: info.gid(),
        mtime_ns: mtime_ns(&info),
        inode: info.ino(),
        device: info.dev(),
        contents,
    };
    if !record.same_metadata(&path.symlink_metadata()?)
        || files.insert(name.to_owned(), record).is_some()
    {
        return Err(invalid("QA file changed or was selected twice"));
    }
    if kind.is_dir() {
        for child in fs::read_dir(path)? {
            visit(base, &child?.path(), files)?;
        }
    }
    Ok(())
}

pub fn choose(base: &Path, kind: &str, count: usize) -> io::Result<Vec<PathBuf>> {
    let mut candidates = Vec::new();
    for item in fs::read_dir(base)? {
        let item = item?;
        if qa_name(&item.file_name(), Some(kind)) && item.file_type()?.is_dir() {
            candidates.push((item.metadata()?.modified()?, item.path()));
        }
    }
    candidates.sort();
    let mut candidates: Vec<_> = candidates.into_iter().map(|(_, path)| path).collect();
    let referenced = references(&candidates)?;
    let mut chosen = Vec::new();
    for path in candidates
        .drain(..)
        .filter(|path| !referenced.contains(path))
    {
        match walk(base, std::slice::from_ref(&path)) {
            Ok(_) => chosen.push(path),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => continue,
            Err(error) => return Err(error),
        }
        if chosen.len() == count {
            break;
        }
    }
    Ok(chosen)
}

pub fn references(directories: &[PathBuf]) -> io::Result<BTreeSet<PathBuf>> {
    references_from(
        directories,
        Path::new("/proc"),
        &[
            "/etc/kedrtm",
            "/etc/config",
            "/etc/init.d",
            "/etc/hotplug.d",
        ]
        .map(Path::new),
    )
}

pub fn references_from(
    directories: &[PathBuf],
    procfs: &Path,
    persistent: &[&Path],
) -> io::Result<BTreeSet<PathBuf>> {
    let mut found = BTreeSet::new();
    if directories.is_empty() {
        return Ok(found);
    }
    let mut inspect = |data: &[u8]| {
        for directory in directories {
            let name = directory.as_os_str().as_bytes();
            if data.windows(name.len()).any(|slice| slice == name) {
                found.insert(directory.clone());
            }
        }
    };
    for root in persistent {
        ignore_disappeared(scan_config(root, &mut inspect))?;
    }
    for process in fs::read_dir(procfs)? {
        let process = process?;
        if process
            .file_name()
            .as_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            ignore_disappeared(scan_process(&process.path(), &mut inspect))?;
        }
    }
    Ok(found)
}

fn scan_config(path: &Path, inspect: &mut impl FnMut(&[u8])) -> io::Result<()> {
    const LIMIT: u64 = 8 << 20;
    let metadata = path.symlink_metadata()?;
    if metadata.is_symlink() {
        inspect(fs::read_link(path)?.as_os_str().as_bytes());
    } else if metadata.is_dir() {
        for child in fs::read_dir(path)? {
            ignore_disappeared(scan_config(&child?.path(), inspect))?;
        }
    } else if metadata.is_file() && metadata.len() <= LIMIT {
        let data = open_file(path)?;
        let mut bytes = Vec::new();
        data.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 <= LIMIT {
            inspect(&bytes);
        }
    }
    Ok(())
}

fn scan_process(path: &Path, inspect: &mut impl FnMut(&[u8])) -> io::Result<()> {
    for file in ["cmdline", "maps"] {
        inspect(&fs::read(path.join(file))?);
    }
    for file in ["cwd", "exe"] {
        ignore_disappeared(inspect_link(&path.join(file), inspect))?;
    }
    for entry in fs::read_dir(path.join("fd"))? {
        ignore_disappeared(inspect_link(&entry?.path(), inspect))?;
    }
    Ok(())
}

fn inspect_link(path: &Path, inspect: &mut impl FnMut(&[u8])) -> io::Result<()> {
    inspect(fs::read_link(path)?.as_os_str().as_bytes());
    Ok(())
}

fn ignore_disappeared(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(libc::ESRCH) =>
        {
            Ok(())
        }
        result => result,
    }
}
