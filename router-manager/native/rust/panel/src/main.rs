use kedrtm_panel::rpc;
use std::{
    env,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

const USAGE: &str = "kedrtm-panel rpc list | rpc call query | snapshot PATH | ready | menu-policy [MENU_DIRECTORY BACKUP_ROOT]";

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["--help" | "-h"] => {
            println!("{USAGE}");
            Ok(())
        }
        ["rpc", args @ ..] => rpc(args, io::stdin().lock(), io::stdout().lock()),
        ["menu-policy", args @ ..] => kedrtm_panel::menu::run(args, io::stdout().lock()),
        ["snapshot", path] => snapshot(Path::new(path)),
        ["ready"] => {
            return match kedrtm_panel::sampled() {
                Ok(true) => ExitCode::SUCCESS,
                _ => ExitCode::FAILURE,
            };
        }
        _ => Err(io::Error::other(USAGE)),
    };
    if let Err(error) = result {
        eprintln!("kedrtm-panel: {error}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn snapshot(path: &Path) -> io::Result<()> {
    let Ok(data) = kedrtm_panel::snapshot(5) else {
        return Ok(());
    };
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut candidate = tempfile::NamedTempFile::new_in(parent)?;
    candidate.as_file_mut().write_all(&data)?;
    candidate.as_file().sync_all()?;
    candidate.persist_noclobber(path)?;
    Ok(())
}
