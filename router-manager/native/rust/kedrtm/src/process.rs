use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static STOPPING: AtomicBool = AtomicBool::new(false);

pub(crate) fn total_memory_kib() -> Option<usize> {
    let info = fs::read_to_string("/proc/meminfo").ok()?;
    let total = info
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    total.split_whitespace().next()?.parse().ok()
}
pub(crate) const TELEGRAM_PROGRAM: &str = "/usr/libexec/kedrtm/kedrtm-telegram";
pub(crate) const TELEGRAM_LEGACY: &str = "/opt/telegram-proxy/flowseal/adapter.py";
pub(crate) const PYTHON_PROGRAM: &str = "/usr/bin/python3";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProcessId {
    pub pid: u32,
    pub start_ticks: u64,
}

impl ProcessId {
    pub fn read(pid: u32) -> io::Result<Self> {
        if pid <= 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid managed PID",
            ));
        }
        let raw = fs::read_to_string(proc_file(pid, "stat"))?;
        let (_, fields) = raw.rsplit_once(')').ok_or_else(invalid_stat)?;
        let mut fields = fields.split_whitespace();
        match fields.next() {
            Some("Z" | "X" | "x") => return Err(io::ErrorKind::NotFound.into()),
            Some(_) => {}
            None => return Err(invalid_stat()),
        }
        let start_ticks = fields
            .nth(18)
            .and_then(|value| value.parse().ok())
            .ok_or_else(invalid_stat)?;
        Ok(Self { pid, start_ticks })
    }

    pub fn current() -> io::Result<Self> {
        Self::read(std::process::id())
    }

    pub fn alive(self) -> bool {
        Self::read(self.pid).is_ok_and(|identity| identity == self)
    }

    pub fn signal(self, signal: libc::c_int) -> io::Result<()> {
        if !self.alive() {
            return Ok(());
        }
        // A pidfd keeps the signal bound to the process that we check below.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, self.pid, 0) };
        if fd < 0 {
            return retired_or_error(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
        if !self.alive() {
            return Ok(());
        }
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if result < 0 {
            retired_or_error(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn file(self, name: &str) -> PathBuf {
        proc_file(self.pid, name)
    }
}

fn invalid_stat() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid kernel process identity",
    )
}

fn proc_file(pid: u32, member: &str) -> PathBuf {
    Path::new("/proc").join(pid.to_string()).join(member)
}

fn retired_or_error(error: io::Error) -> io::Result<()> {
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(error)
    }
}

pub fn wait_for_exit(processes: &[ProcessId], duration: Duration) -> io::Result<()> {
    let deadline = Instant::now() + duration;
    while processes.iter().any(|id| id.alive()) {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Owned process is still stopping",
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

extern "C" fn request_stop(_: libc::c_int) {
    STOPPING.store(true, Ordering::Relaxed);
}

pub fn install_stop_handlers() -> io::Result<()> {
    // The handler only sets a lock-free atomic flag. Work runs in the main loop.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = request_stop as *const () as usize;
    unsafe { libc::sigemptyset(&mut action.sa_mask) };
    for signal in [libc::SIGTERM, libc::SIGINT] {
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn stopping() -> bool {
    STOPPING.load(Ordering::Relaxed)
}

pub fn spawn_guard(program: &Path, args: &[impl AsRef<OsStr>]) -> io::Result<Child> {
    spawn_guard_with(program, args, |_| {})
}

pub fn spawn_guard_with(
    program: &Path,
    args: &[impl AsRef<OsStr>],
    configure: impl FnOnce(&mut Command),
) -> io::Result<Child> {
    let mut command = Command::new(std::env::current_exe()?);
    command.arg("guard-exec").arg(program).args(args);
    configure(&mut command);
    spawn_gated(command)
}

pub(crate) fn spawn_telegram(program: &Path, args: &[impl AsRef<OsStr>]) -> io::Result<Child> {
    let mut command = Command::new(std::env::current_exe()?);
    command.arg("telegram-child").arg(program).args(args);
    spawn_gated(command)
}

fn spawn_gated(mut command: Command) -> io::Result<Child> {
    let parent = std::process::id() as libc::pid_t;
    command.stdin(Stdio::piped());
    // The Linux parent-death signal is attached to this spawning thread.
    // Supervisors spawn on their main thread and keep it alive through cleanup.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
    command.spawn()
}

pub fn admit(child: &mut Child) -> io::Result<()> {
    let mut gate = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("Missing managed process gate"))?;
    gate.write_all(b"1")
}

pub fn guard_exec(program: &Path, args: &[impl AsRef<OsStr>]) -> io::Result<()> {
    await_admission()?;
    Err(Command::new(program).args(args).stdin(Stdio::null()).exec())
}

pub fn telegram_exec(program: &OsStr, args: &[impl AsRef<OsStr>]) -> io::Result<()> {
    let mut command = match program.to_str() {
        Some(TELEGRAM_PROGRAM) => {
            let mut binary = Command::new(TELEGRAM_PROGRAM);
            binary.env_clear();
            binary
        }
        Some(PYTHON_PROGRAM) => {
            let mut python = Command::new(PYTHON_PROGRAM);
            python
                .arg(TELEGRAM_LEGACY)
                .env("PYTHONDONTWRITEBYTECODE", "1");
            python
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid Telegram executable",
            ));
        }
    };
    // SAFETY: getppid has no memory effects and the result scopes the admitted child.
    let parent = unsafe { libc::getppid() };
    await_admission()?;
    let (uid, gid) = telegram_identity()?;
    // SAFETY: This is the single-threaded child, before it executes the transport.
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setgid(gid) != 0
            || libc::setuid(uid) != 0
            || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if libc::getppid() != parent {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
    }
    Err(command.args(args).stdin(Stdio::null()).exec())
}

pub(crate) fn telegram_identity() -> io::Result<(u32, u32)> {
    let data = std::fs::read_to_string("/etc/passwd")?;
    for row in data.lines() {
        let mut fields = row.split(':');
        if fields.next() != Some("tgws") {
            continue;
        }
        fields.next();
        if fields.next() == Some("5570") && fields.next() == Some("5570") {
            return Ok((5570, 5570));
        }
        break;
    }
    Err(io::Error::other("Missing KedrTM Telegram service account"))
}

fn await_admission() -> io::Result<()> {
    let mut byte = [0; 1];
    io::stdin().lock().read_exact(&mut byte)?;
    if byte != [b'1'] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid managed process admission",
        ));
    }
    Ok(())
}
