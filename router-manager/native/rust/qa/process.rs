use std::io::{self, Read, Seek, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) fn run(command: &mut Command, seconds: u64) -> io::Result<Vec<u8>> {
    with_input(command, seconds, &[])
}

pub(crate) fn with_input(command: &mut Command, seconds: u64, bytes: &[u8]) -> io::Result<Vec<u8>> {
    let output = output(command, seconds, bytes)?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{command:?} exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output.stdout)
}

pub(crate) fn output(command: &mut Command, seconds: u64, bytes: &[u8]) -> io::Result<Output> {
    let input = if bytes.is_empty() {
        Stdio::null()
    } else {
        let mut file = tempfile::tempfile()?;
        file.write_all(bytes)?;
        file.rewind()?;
        file.into()
    };
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    let mut child = command
        .stdin(input)
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .process_group(0)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            // The contract can start an upstream child in this process group.
            unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
            child.wait()?;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{command:?} timed out"),
            ));
        }
        thread::sleep(Duration::from_millis(30));
    };
    stderr.rewind()?;
    let mut error = Vec::new();
    stderr.read_to_end(&mut error)?;
    stdout.rewind()?;
    let mut output = Vec::new();
    stdout.read_to_end(&mut output)?;
    Ok(Output {
        status,
        stdout: output,
        stderr: error,
    })
}
