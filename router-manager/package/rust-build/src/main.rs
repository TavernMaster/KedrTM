mod check;
mod historical_source;
mod inputs;
mod lab;
mod payload;
mod stage;
mod ui;

use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env,
    error::Error,
    fs,
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::Command,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const VERSION: &str = "0.4.1-r12";
// Fixed timestamp for reproducible archives.
const EPOCH: u64 = 946_684_800;
const USAGE: &str = "kedrtm-build fetch [--refresh-lock] [--native-telegram]\n\
kedrtm-build stage --output PATH [--architecture ARCH] [--version VERSION] \
--wrapper PATH --xray PATH --xray-source PATH --compat PATH --compat-source PATH \
--builder IMAGE (--installer PATH | --components-only) [--telegram PATH --telegram-source PATH]\n\
kedrtm-build check (--stage PATH | --tar PATH | --root PATH)\n\
kedrtm-build prepare-lab [--directory PATH]\n\
kedrtm-build lab-console COMMAND\n\
kedrtm-build lab-http-bridge\n\
Run from router-manager/package.";

fn main() {
    if let Err(error) = run() {
        eprintln!("kedrtm-build: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let package = env::current_dir()?.canonicalize()?;
    let mut arguments = env::args().skip(1);
    match arguments.next().as_deref() {
        Some("fetch") => {
            let mut refresh = false;
            let mut native_telegram = false;
            for argument in arguments {
                match argument.as_str() {
                    "--refresh-lock" if !refresh => refresh = true,
                    "--native-telegram" if !native_telegram => native_telegram = true,
                    _ => return Err(invalid(USAGE).into()),
                }
            }
            inputs::fetch(&package, refresh, native_telegram)
        }
        Some("stage") => stage::run(&package, arguments),
        Some("check") => check::run(arguments),
        Some("prepare-lab") => lab::prepare(&package, arguments),
        Some("lab-console") => {
            let command = arguments
                .next()
                .filter(|_| arguments.next().is_none())
                .ok_or_else(|| invalid(USAGE))?;
            lab::console(&command)
        }
        Some("lab-http-bridge") if arguments.next().is_none() => lab::http_bridge(),
        Some("--help" | "-h") if arguments.next().is_none() => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(invalid(USAGE).into()),
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn file_digest(path: &Path) -> Result<String> {
    let mut sha = Sha256::new();
    let mut file = BufReader::new(fs::File::open(path)?);
    loop {
        let data = file.fill_buf()?;
        if data.is_empty() {
            break;
        }
        sha.update(data);
        let amount = data.len();
        file.consume(amount);
    }
    Ok(hex::encode(sha.finalize()))
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = fs::read(path)?;
    serde_json::from_slice(&bytes)
        .map_err(|error| invalid(format!("Invalid JSON in {}: {error}", path.display())).into())
}

fn json_bytes(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut data = serde_json::to_vec_pretty(&serde_json::to_value(value)?)?;
    data.push(b'\n');
    Ok(data)
}

fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(contents)?;
    file.persist(path)?;
    Ok(())
}

fn checked_output(command: &mut Command) -> Result<Vec<u8>> {
    let output = command.output()?;
    if !output.status.success() {
        return Err(invalid(format!(
            "{} failed ({}): {}",
            command.get_program().to_string_lossy(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
        .into());
    }
    Ok(output.stdout)
}

fn file_tree(root: &Path, include: impl Fn(&str) -> bool) -> Result<BTreeMap<String, PathBuf>> {
    fn visit(
        root: &Path,
        dir: &Path,
        include: &impl Fn(&str) -> bool,
        files: &mut BTreeMap<String, PathBuf>,
    ) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let relative = path.strip_prefix(root)?;
            if relative.iter().any(|part| part == ".git") {
                continue;
            }
            let name = relative
                .iter()
                .map(|part| part.to_str().ok_or_else(|| invalid("Non-UTF-8 input path")))
                .collect::<io::Result<Vec<_>>>()?
                .join("/");
            let ty = entry.file_type()?;
            if ty.is_dir() {
                visit(root, &path, include, files)?;
            } else if include(&name) {
                if !ty.is_file() {
                    return Err(invalid(format!(
                        "Expected regular input file: {}",
                        path.display()
                    ))
                    .into());
                }
                files.insert(name, path);
            }
        }
        Ok(())
    }

    let mut files = BTreeMap::new();
    visit(root, root, &include, &mut files)?;
    Ok(files)
}
