mod archive;
mod inventory;

use serde_json::{Value, json};
use std::{
    env,
    ffi::{CString, OsStr},
    fs::File,
    io,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::{Path, PathBuf},
    process::ExitCode,
};

const KINDS: &[&str] = &["openwrt-lab", "netns-probe", "recovery-live"];
const ROOT: &str = "/root";
const USAGE: &str = "kedrtm-archive-lab [--apply] [--count 1..40] [--kind openwrt-lab|netns-probe|recovery-live]\n\
                     kedrtm-archive-lab --restore ARCHIVE";

fn main() -> ExitCode {
    match run() {
        Ok(Some(report)) => println!("{report}"),
        Ok(None) => println!("{USAGE}"),
        Err(error) => {
            eprintln!("kedrtm-archive-lab: {error}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

fn run() -> io::Result<Option<Value>> {
    let mut args = env::args_os().skip(1);
    let mut count = 20;
    let mut kind = String::from(KINDS[0]);
    let mut apply = false;
    let mut restore = None;
    while let Some(flag) = args.next() {
        let mut argument = || args.next().ok_or_else(|| invalid(USAGE));
        match flag.to_str() {
            Some("--apply") => apply = true,
            Some("--count") => {
                count = argument()?
                    .to_str()
                    .and_then(|value| value.parse().ok())
                    .filter(|value| (1..=40).contains(value))
                    .ok_or_else(|| invalid("Invalid QA archive count"))?;
            }
            Some("--kind") => {
                kind = argument()?.into_string().map_err(|_| invalid(USAGE))?;
                if !KINDS.contains(&kind.as_str()) {
                    return Err(invalid("Invalid QA archive kind"));
                }
            }
            Some("--restore") => restore = Some(PathBuf::from(argument()?)),
            Some("-h" | "--help") => return Ok(None),
            _ => return Err(invalid(USAGE)),
        }
    }
    let base = Path::new(ROOT).canonicalize()?;
    if let Some(path) = restore {
        let _lock = lock_base(&base)?;
        return archive::restore(&path, &base).map(Some);
    }
    let _lock = if apply { Some(lock_base(&base)?) } else { None };
    let chosen = inventory::choose(&base, &kind, count)?;
    if !apply {
        return Ok(Some(audit(&chosen)));
    }
    let limit = (8 << 20).min(free_space(&base)? / 3);
    if limit < 512 << 10 {
        return Err(invalid("Insufficient reserve to archive QA safely"));
    }
    archive::archive(&chosen, &base, limit, inventory::references).map(Some)
}

fn audit(chosen: &[PathBuf]) -> Value {
    let names: Vec<_> = chosen
        .iter()
        .map(|path| {
            path.file_name()
                .and_then(OsStr::to_str)
                .expect("QA path has a validated name")
        })
        .collect();
    json!({"directories":names,"applied":false})
}

fn lock_base(base: &Path) -> io::Result<File> {
    let file = File::open(base)?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

fn free_space(path: &Path) -> io::Result<u64> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let info = unsafe { info.assume_init() };
    Ok(info.f_bavail.saturating_mul(info.f_frsize))
}

fn qa_name(name: &OsStr, kind: Option<&str>) -> bool {
    let Some(name) = name.to_str().and_then(|name| name.strip_prefix("kedrtm-")) else {
        return false;
    };
    let Some((group, suffix)) = name.rsplit_once('-') else {
        return false;
    };
    kind.is_none_or(|kind| kind == group)
        && KINDS.contains(&group)
        && suffix.len() == 8
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_reports_directory_names_as_strings() {
        let result = audit(&[PathBuf::from("/root/kedrtm-openwrt-lab-1234abcd")]);
        assert_eq!(
            result,
            json!({"directories":["kedrtm-openwrt-lab-1234abcd"],"applied":false})
        );
    }
}
