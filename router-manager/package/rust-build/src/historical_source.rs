use crate::{Result, invalid, payload::safe_member};
use std::{collections::BTreeMap, env, fs, io::Read, path::Path};

pub(super) fn read(project: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    const MAX_ARCHIVE_BYTES: u64 = 4 << 20;
    let path = env::var_os("KEDRTM_LEGACY_TELEGRAM_ARCHIVE")
        .map(Into::into)
        .unwrap_or_else(|| project.join("coverage/archives/legacy-telegram.tar"));
    let archive = fs::File::open(&path).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!(
                "Cannot open legacy Telegram archive {}: {error}",
                path.display()
            ),
        )
    })?;
    let mut data = Vec::new();
    archive.take(MAX_ARCHIVE_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err(invalid("Legacy Telegram archive exceeds size limit").into());
    }
    let mut tar = tar::Archive::new(data.as_slice());
    let mut files = BTreeMap::new();
    for member in tar.entries()? {
        let mut member = member?;
        let kind = member.header().entry_type();
        if kind.is_dir() || kind.is_pax_global_extensions() {
            continue;
        }
        if !kind.is_file() {
            return Err(invalid("Invalid historical source file type").into());
        }
        let name = member.path()?;
        let name = name
            .to_str()
            .ok_or_else(|| invalid("Invalid historical source file name"))?;
        let name = safe_member(name)?;
        let mut data = Vec::new();
        member.read_to_end(&mut data)?;
        if files.insert(name, data).is_some() {
            return Err(invalid("Duplicate historical source file").into());
        }
    }
    Ok(files)
}

pub(super) fn member<'a>(sources: &'a BTreeMap<String, Vec<u8>>, name: &str) -> Result<&'a [u8]> {
    sources
        .get(name)
        .map(Vec::as_slice)
        .ok_or_else(|| invalid(format!("Missing historical source: {name}")).into())
}
