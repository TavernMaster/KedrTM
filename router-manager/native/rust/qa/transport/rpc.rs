use super::{catalog_wire::encode, controller_fixture::Controller, process};
use serde_json::Value;
use std::process::Command;
use std::{
    io, thread,
    time::{Duration, Instant},
};

pub(super) fn call(
    controller: &Controller,
    command: &str,
    args: &[&str],
    request: &Value,
    seconds: u64,
) -> io::Result<Value> {
    from_command(&mut controller.command(command, args), request, seconds)
}

pub(super) fn from_command(
    command: &mut Command,
    request: &Value,
    seconds: u64,
) -> io::Result<Value> {
    Ok(serde_json::from_slice(&process::with_input(
        command,
        seconds,
        &encode(request),
    )?)?)
}

pub(super) fn wait(
    seconds: u64,
    mut read: impl FnMut() -> io::Result<Value>,
    predicate: impl Fn(&Value) -> bool,
) -> io::Result<Value> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        let result = read()?;
        if predicate(&result) {
            return Ok(result);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("RPC state timed out: {result}"),
            ));
        }
        thread::sleep(Duration::from_millis(120));
    }
}
