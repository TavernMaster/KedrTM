//! Exercise a built controller through its normal CLI and RPC entry points.

#[path = "controller/benchmark.rs"]
mod benchmark;
mod controller_fixture;
mod dns;
#[path = "controller/generation.rs"]
mod generation;
#[path = "http_fixture.rs"]
mod http;
#[path = "controller/jobs.rs"]
mod jobs;
#[path = "controller/openwrt.rs"]
mod openwrt;
mod process;
mod resolver_fixture;
mod tls;
#[path = "controller/transports.rs"]
mod transports;

use controller_fixture::{Controller, resolver_settings, string};
use serde_json::Value;
use std::env;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const USAGE: &str = "Usage: kedrtm-controller-qa generation|jobs WRAPPER XRAY, transports WRAPPER [XRAY], benchmark WRAPPER DIRECTORY CERTIFICATES, or openwrt before|after|cleanup WRAPPER DIRECTORY";

fn ensure(valid: bool, problem: impl FnOnce() -> String) -> io::Result<()> {
    if valid {
        Ok(())
    } else {
        Err(io::Error::other(problem()))
    }
}

fn read_json(path: impl AsRef<Path>) -> io::Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn write_json(path: impl AsRef<Path>, value: &Value) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    serde_json::to_writer(&mut file, value)?;
    Ok(())
}

fn command(arguments: &[&str]) -> io::Result<Vec<u8>> {
    process::run(Command::new(arguments[0]).args(&arguments[1..]), 40)
}

fn require_openwrt() -> io::Result<()> {
    ensure(Path::new("/etc/openwrt_release").is_file(), || {
        "The controller scenario requires an OpenWrt guest".into()
    })
}

fn check_dns(address: SocketAddrV4, name: &str, answer: Ipv4Addr) -> io::Result<()> {
    dns::check(address, false, name, answer)?;
    dns::check(address, true, name, answer)
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [mode, wrapper, xray] if mode == "generation" || mode == "jobs" => {
            let run = if mode == "generation" {
                generation::run
            } else {
                jobs::run
            };
            let resolver = resolver_fixture::Resolver::start(LOCAL).await?;
            let root = tempfile::Builder::new()
                .prefix("controller-qa-")
                .tempdir()?;
            let controller = Controller::new(
                PathBuf::from(wrapper).canonicalize()?,
                root.path().to_owned(),
            );
            let xray = PathBuf::from(xray);
            tokio::task::spawn_blocking(move || {
                let _keep_root = root;
                let (settings, policy, target) = controller.configure(&xray, resolver.address)?;
                run(&controller, settings, policy, target, resolver.address)
            })
            .await?
        }
        [mode, wrapper, extra @ ..] if mode == "transports" && extra.len() <= 1 => {
            require_openwrt()?;
            ensure(
                fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?,
                || "Run transport QA in a separate network namespace".into(),
            )?;
            transports::run(Path::new(wrapper), extra.first().map(PathBuf::from))
        }
        [mode, wrapper, directory, certificates] if mode == "benchmark" => {
            require_openwrt()?;
            ensure(
                fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?,
                || "Run benchmark QA in a separate network namespace".into(),
            )?;
            benchmark::run(
                Path::new(wrapper),
                Path::new(directory),
                Path::new(certificates),
            )
        }
        [mode, action, wrapper, directory] if mode == "openwrt" => openwrt::run(
            action.to_str().unwrap_or_default(),
            Path::new(wrapper),
            Path::new(directory),
        ),
        [mode, action] if mode == "openwrt" && action == "stub" => openwrt::stub().await,
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    }
}
