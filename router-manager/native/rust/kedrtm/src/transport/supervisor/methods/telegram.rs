use super::{Launch, MethodPlan, Supervisor, invalid, process};
use crate::{
    capture::{BYPASS_MARK, DIRECT_MARK},
    catalog::bootstrap,
};
use serde::Deserialize;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, chown};
use std::{
    ffi::OsString,
    fs::{self, DirBuilder},
    io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Egress {
    interface: String,
    mark: u32,
    bootstrap: String,
}

pub(super) fn run(runner: &mut Supervisor, plan: &MethodPlan) -> io::Result<()> {
    let egress = plan
        .egress
        .as_ref()
        .filter(|egress| egress.mark == BYPASS_MARK || egress.mark == (BYPASS_MARK | DIRECT_MARK))
        .ok_or_else(|| invalid("Invalid Telegram transport underlay"))?;
    let port = |name| {
        plan.method[name]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port >= 1024)
            .ok_or_else(|| invalid("Invalid Telegram transport port"))
    };
    let socks = port("socks_port")?;
    let core = port("mtproto_port")?;
    if socks == core {
        return Err(invalid("Telegram listeners need distinct ports"));
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?;
    let proxy = runtime.block_on(bootstrap::bound_proxy(
        &egress.interface,
        egress.mark,
        &egress.bootstrap,
    ))?;
    let status = directory(plan)?.join("status.json");
    let native = Path::new(process::TELEGRAM_PROGRAM).is_file();
    let (program, mut args) = if native {
        (
            process::TELEGRAM_PROGRAM,
            vec![
                OsString::from("--host"),
                "127.0.0.1".into(),
                "--port".into(),
                core.to_string().into(),
                "--socks-enabled".into(),
                "--socks-host".into(),
                "127.0.0.1".into(),
                "--socks-port".into(),
                socks.to_string().into(),
                "--kedrtm-status-file".into(),
                status.into_os_string(),
                "--outbound-proxy".into(),
                proxy.url.clone().into(),
                "--default-domains".into(),
                "--max-connections".into(),
                "256".into(),
                "--client-idle-timeout".into(),
                "0".into(),
                "--handshake-timeout".into(),
                "35".into(),
            ],
        )
    } else {
        (
            process::PYTHON_PROGRAM,
            vec![
                OsString::from("--listen-port"),
                socks.to_string().into(),
                "--core-port".into(),
                core.to_string().into(),
                "--status-file".into(),
                status.into_os_string(),
                "--egress-proxy".into(),
                proxy.url.clone().into(),
            ],
        )
    };
    if let Some(rows) = plan.method["dc_ips"]
        .as_object()
        .filter(|rows| !rows.is_empty())
    {
        for (dc, address) in rows {
            let address = address
                .as_str()
                .and_then(|text| text.parse::<Ipv4Addr>().ok())
                .filter(|_| matches!(dc.as_str(), "0" | "1" | "2" | "3" | "4" | "5" | "203"))
                .ok_or_else(|| invalid("Invalid Telegram DC override"))?;
            args.extend(["--dc-ip".into(), format!("{dc}:{address}").into()]);
        }
    } else if native {
        for dc in [2, 4] {
            args.extend(["--dc-ip".into(), format!("{dc}:149.154.167.220").into()]);
        }
    }
    runner.run(&[Launch {
        id: plan.kind.clone(),
        program: PathBuf::from(program),
        args,
        ports: vec![socks, core],
        queue: None,
        tun: None,
    }])
}

fn directory(plan: &MethodPlan) -> io::Result<PathBuf> {
    let root = Path::new("/var/run/kedrtm-telegram");
    let (uid, gid) = process::telegram_identity()?;
    let parent = root.join(&plan.id);
    for path in [root, parent.as_path()] {
        ensure_directory(path, 0o711, 0, 0)?;
    }
    let result = parent.join(&plan.generation);
    ensure_directory(&result, 0o700, uid, gid)?;
    Ok(result)
}

fn ensure_directory(path: &Path, mode: u32, uid: u32, gid: u32) -> io::Result<()> {
    match DirBuilder::new().mode(mode).create(path) {
        Ok(()) => {
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
            chown(path, Some(uid), Some(gid))?;
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    let info = fs::symlink_metadata(path)?;
    if !info.is_dir() || info.mode() & 0o777 != mode || info.uid() != uid || info.gid() != gid {
        return Err(invalid("Invalid Telegram transport directory owner"));
    }
    Ok(())
}
