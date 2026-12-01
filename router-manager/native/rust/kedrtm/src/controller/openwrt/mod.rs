use crate::process::{self, ProcessId};
use crate::transport::profiles::invalid;
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs;
use std::io::{self, Read, Seek};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

pub(super) mod capture;
pub(super) mod dns;

const INSTANCE: &str = "main";
const OUTPUT_MAX: usize = 16 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    service: String,
    pub dnsmasq_section: Option<String>,
}

impl Settings {
    pub fn validate(&self) -> io::Result<()> {
        if !identifier(&self.service)
            || self
                .dnsmasq_section
                .as_deref()
                .is_some_and(|name| !identifier(name) || name.contains('-'))
        {
            return Err(invalid("Invalid OpenWrt service settings"));
        }
        Ok(())
    }
}

pub(super) fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn observed_namespace() -> io::Result<()> {
    if fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")? {
        return Err(invalid(
            "procd must run in its own OpenWrt network namespace",
        ));
    }
    Ok(())
}

pub(super) fn invoke(program: &str, args: &[&str]) -> io::Result<Output> {
    invoke_until(program, args, Instant::now() + Duration::from_secs(15))
}

pub(super) fn invoke_until(program: &str, args: &[&str], deadline: Instant) -> io::Result<Output> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "OpenWrt command deadline reached",
        ));
    }
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    let mut command = Command::new(program)
        .args(args)
        .process_group(0)
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()?;
    let status = loop {
        if let Some(status) = command.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            command.kill()?;
            command.wait()?;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "OpenWrt command timed out",
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let bytes = |file: &mut std::fs::File| -> io::Result<Vec<u8>> {
        if file.metadata()?.len() > OUTPUT_MAX as u64 {
            return Err(invalid("OpenWrt command produced excessive output"));
        }
        file.rewind()?;
        let mut raw = Vec::new();
        file.take(OUTPUT_MAX as u64).read_to_end(&mut raw)?;
        Ok(raw)
    };
    Ok(Output {
        status,
        stdout: bytes(&mut stdout)?,
        stderr: bytes(&mut stderr)?,
    })
}

pub(super) fn command(program: &str, args: &[&str]) -> io::Result<Vec<u8>> {
    command_until(program, args, Instant::now() + Duration::from_secs(15))
}

pub(super) fn command_until(
    program: &str,
    args: &[&str],
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let result = invoke_until(
        program,
        args,
        deadline.min(Instant::now() + Duration::from_secs(15)),
    )?;
    if !result.status.success() {
        return Err(io::Error::other(format!(
            "OpenWrt command failed: {program} {}",
            args.first().unwrap_or(&"")
        )));
    }
    Ok(result.stdout)
}

#[derive(Deserialize)]
pub(super) struct Instance {
    pub command: Vec<String>,
    pub pid: Option<u32>,
    #[serde(default)]
    pub running: bool,
}

pub(super) struct Procd<'a> {
    settings: &'a Settings,
    controller: &'a Path,
}

impl<'a> Procd<'a> {
    pub fn new(settings: &'a Settings, controller: &'a Path) -> io::Result<Self> {
        observed_namespace()?;
        Ok(Self {
            settings,
            controller,
        })
    }

    fn args(&self, id: &str) -> io::Result<Vec<String>> {
        let program = std::env::current_exe()?;
        Ok(vec![
            program
                .to_str()
                .ok_or_else(|| invalid("Invalid procd executable path"))?
                .to_owned(),
            "core-service".to_owned(),
            self.controller
                .to_str()
                .ok_or_else(|| invalid("Invalid procd controller path"))?
                .to_owned(),
            id.to_owned(),
        ])
    }

    pub fn instance(&self) -> io::Result<Option<Instance>> {
        let result = self.rpc("list", json!({}))?;
        let record = &result[&self.settings.service]["instances"][INSTANCE];
        if record.is_null() {
            return Ok(None);
        }
        serde_json::from_value(record.clone())
            .map(Some)
            .map_err(Into::into)
    }

    pub fn matches(&self, instance: &Instance, id: &str) -> io::Result<bool> {
        Ok(instance.command == self.args(id)?)
    }

    pub fn start(&self, id: &str) -> io::Result<()> {
        if let Some(active) = self.instance()? {
            if self.matches(&active, id)? {
                return Ok(());
            }
            return Err(invalid("procd core instance belongs to another owner"));
        }
        self.rpc(
            "add",
            json!({"instances":{(INSTANCE):{
                "command":self.args(id)?,"respawn":[3600,2,5],
                "stdout":true,"stderr":true,"term_timeout":26,
            }}}),
        )?;
        Ok(())
    }

    pub fn stop(&self, id: &str) -> io::Result<()> {
        let Some(active) = self.instance()? else {
            return Ok(());
        };
        if !self.matches(&active, id)? {
            return Err(invalid("procd core instance belongs to another owner"));
        }
        let owner = active.pid.and_then(|pid| ProcessId::read(pid).ok());
        self.rpc("delete", json!({"instance":INSTANCE}))?;
        if let Some(owner) = owner {
            process::wait_for_exit(&[owner], Duration::from_secs(30))?;
        }
        Ok(())
    }

    fn rpc(&self, operation: &str, mut payload: Value) -> io::Result<Value> {
        payload["name"] = json!(self.settings.service);
        let request = serde_json::to_string(&payload)?;
        let output = command(
            "ubus",
            &["-t", "10", "call", "service", operation, &request],
        )?;
        if output.iter().all(|byte| byte.is_ascii_whitespace()) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&output).map_err(Into::into)
    }
}
