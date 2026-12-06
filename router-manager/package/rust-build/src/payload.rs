use crate::{EPOCH, Result, digest, invalid};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, BufWriter, Write},
    path::Path,
};

const BLOCK: usize = 512;
pub(crate) const TAR_RECORD_SIZE: usize = 20 * BLOCK;

pub fn safe_member(name: &str) -> Result<String> {
    if name.starts_with('/')
        || name.contains(['\\', '\0', ':'])
        || name.split('/').any(|p| p == "..")
    {
        return Err(invalid(format!("Unsafe archive member: {name}")).into());
    }
    let normalized = name
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect::<Vec<_>>()
        .join("/");
    Ok(normalized)
}

pub fn arm64(data: &[u8]) -> Result<()> {
    if data.len() < 64 || !data.starts_with(b"\x7fELF\x02\x01") || data[18..20] != [0xb7, 0] {
        return Err(invalid("Expected a Linux ARM64 ELF executable").into());
    }
    let offset = usize::try_from(u64::from_le_bytes(data[32..40].try_into()?))?;
    let size = usize::from(u16::from_le_bytes(data[54..56].try_into()?));
    let count = usize::from(u16::from_le_bytes(data[56..58].try_into()?));
    if count > 0 {
        let end = offset
            .checked_add(count * size)
            .filter(|end| *end <= data.len());
        if size < 56 || end.is_none() {
            return Err(invalid("Invalid ELF program headers").into());
        }
        for program in data[offset..end.unwrap()].chunks_exact(size) {
            if program[..4] == [3, 0, 0, 0] {
                return Err(
                    invalid("A bundled executable needs an unpinned dynamic loader").into(),
                );
            }
        }
    }
    Ok(())
}

#[derive(Default)]
pub struct Payload {
    pub files: BTreeMap<String, (Vec<u8>, u32)>,
    pub links: BTreeMap<String, String>,
}

impl Payload {
    pub fn add(&mut self, name: &str, data: Vec<u8>, mode: u32) -> Result<()> {
        let name = safe_member(name)?;
        if name.is_empty() || self.files.contains_key(&name) || self.links.contains_key(&name) {
            return Err(invalid(format!("Duplicate or empty package member: {name}")).into());
        }
        self.files.insert(name, (data, mode));
        Ok(())
    }

    pub fn source(&mut self, source: &Path, destination: &str, mode: u32) -> Result<()> {
        self.add(destination, normalized_text(source)?.into_bytes(), mode)
    }

    pub fn link(&mut self, name: &str, target: &str) -> Result<()> {
        let name = safe_member(name)?;
        let resolved = match name.rsplit_once('/') {
            Some((parent, _)) => format!("{parent}/{target}"),
            None => target.to_owned(),
        };
        if name.is_empty()
            || target.is_empty()
            || safe_member(target)? != target
            || !self.files.contains_key(&resolved)
            || self.files.contains_key(&name)
            || self.links.contains_key(&name)
        {
            return Err(invalid(format!("Invalid package symlink: {name}")).into());
        }
        self.links.insert(name, target.to_owned());
        Ok(())
    }

    pub fn manifest(&self) -> BTreeMap<&str, Value> {
        self.files.iter().map(|(name, (data, mode))| {
            (name.as_str(), json!({"sha256": digest(data), "mode": format!("0o{mode:o}"), "bytes": data.len()}))
        }).chain(self.links.iter().map(|(name, target)| (name.as_str(), json!({"symlink":target})))).collect()
    }

    pub fn write(&self, destination: &Path) -> Result<()> {
        self.write_with_modes(destination, |path| path.starts_with("etc/kedrtm"))
    }

    pub fn write_with_modes(
        &self,
        destination: &Path,
        private: impl Fn(&str) -> bool,
    ) -> Result<()> {
        let mut directories = BTreeSet::new();
        for name in self.files.keys().chain(self.links.keys()) {
            for (separator, _) in name.match_indices('/') {
                directories.insert(&name[..separator]);
            }
        }
        if directories
            .iter()
            .any(|name| self.files.contains_key(*name) || self.links.contains_key(*name))
        {
            return Err(invalid("Package contains a file at a directory path").into());
        }
        let mut output =
            tempfile::NamedTempFile::new_in(destination.parent().unwrap_or(Path::new(".")))?;
        {
            let mut writer = BufWriter::new(output.as_file_mut());
            let mut offset = 0;
            for name in directories {
                let mode = if private(name) { 0o700 } else { 0o755 };
                offset += write_entry(&mut writer, &format!("{name}/"), b'5', mode, &[])?;
            }
            for (name, (data, mode)) in &self.files {
                offset += write_entry(&mut writer, name, b'0', *mode, data)?;
            }
            for (name, target) in &self.links {
                offset += write_header(
                    &mut writer,
                    name.as_bytes(),
                    b'2',
                    0o777,
                    EPOCH,
                    &[],
                    target.as_bytes(),
                )?;
            }
            let end = (offset + 2 * BLOCK).next_multiple_of(TAR_RECORD_SIZE);
            writer.write_all(&[0; TAR_RECORD_SIZE + 2 * BLOCK][..end - offset])?;
            writer.flush()?;
        }
        set_mode(output.path(), 0o644)?;
        output.persist(destination)?;
        Ok(())
    }
}

pub fn normalized_text(path: &Path) -> Result<String> {
    let data = fs::read_to_string(path)?;
    Ok(normalize_text(&data))
}

pub(super) fn normalize_text(data: &str) -> String {
    data.strip_prefix('\u{feff}')
        .unwrap_or(data)
        .replace("\r\n", "\n")
        .replace('\r', "\n")
}

pub fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

// Match the release archive's GNU headers and 10 KiB record padding.
fn write_entry(
    out: &mut impl Write,
    name: &str,
    kind: u8,
    mode: u32,
    data: &[u8],
) -> io::Result<usize> {
    let mut bytes = 0;
    if name.len() > 100 {
        let mut long_name = name.as_bytes().to_vec();
        long_name.push(0);
        bytes += write_header(out, b"././@LongLink", b'L', 0, 0, &long_name, &[])?;
    }
    bytes += write_header(out, name.as_bytes(), kind, mode, EPOCH, data, &[])?;
    Ok(bytes)
}

fn write_header(
    out: &mut impl Write,
    name: &[u8],
    kind: u8,
    mode: u32,
    epoch: u64,
    data: &[u8],
    link: &[u8],
) -> io::Result<usize> {
    if link.len() > 100 || (kind == b'2' && name.len() > 100) {
        return Err(invalid("Package symlink path exceeds the GNU tar header"));
    }
    let mut header = [0; BLOCK];
    let name = &name[..name.len().min(100)];
    header[..name.len()].copy_from_slice(name);
    header[100..107].copy_from_slice(format!("{mode:07o}").as_bytes());
    header[108..115].copy_from_slice(b"0000000");
    header[116..123].copy_from_slice(b"0000000");
    let size = format!("{:011o}", data.len());
    if size.len() > 11 {
        return Err(invalid("Archive member exceeds the GNU octal size field"));
    }
    header[124..135].copy_from_slice(size.as_bytes());
    header[136..147].copy_from_slice(format!("{epoch:011o}").as_bytes());
    header[156] = kind;
    header[157..157 + link.len()].copy_from_slice(link);
    header[257..265].copy_from_slice(b"ustar  \0");
    set_tar_checksum(&mut header);
    out.write_all(&header)?;
    out.write_all(data)?;
    let padded = data.len().next_multiple_of(BLOCK);
    out.write_all(&[0; BLOCK][..padded - data.len()])?;
    Ok(BLOCK + padded)
}

pub(crate) fn set_tar_checksum(header: &mut [u8; BLOCK]) {
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|value| u32::from(*value)).sum();
    header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
}
