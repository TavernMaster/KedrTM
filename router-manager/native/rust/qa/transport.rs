//! Run transport and live core contracts against real Linux executables.

#[path = "transport/boundaries.rs"]
mod boundaries;
mod catalog_wire;
#[path = "transport/client.rs"]
mod client;
#[path = "transport/client_fixture.rs"]
mod client_fixture;
#[path = "transport/compat.rs"]
mod compat;
mod controller_fixture;
mod dns;
#[path = "transport/dns_cases.rs"]
mod dns_cases;
#[path = "transport/dns_fixture.rs"]
mod dns_fixture;
#[path = "transport/fakeip.rs"]
mod fakeip;
#[path = "transport/fixtures.rs"]
mod fixtures;
#[path = "http_fixture.rs"]
mod http;
#[path = "transport/journal.rs"]
mod journal;
#[path = "transport/luci.rs"]
mod luci;
#[path = "transport/probe.rs"]
mod probe;
#[path = "transport/probe_active.rs"]
mod probe_active;
#[path = "transport/probe_selection.rs"]
mod probe_selection;
mod process;
#[path = "transport/profiles.rs"]
mod profiles;
#[path = "transport/reload.rs"]
mod reload;
mod resolver_fixture;
#[path = "transport/reverse.rs"]
mod reverse;
#[path = "transport/rpc.rs"]
mod rpc;
#[path = "transport/runtime.rs"]
mod runtime;
#[path = "transport/supervisor.rs"]
mod supervisor;
#[path = "transport/targets.rs"]
mod targets;
mod tls;

use fixtures::Fixture;
use fixtures::write_json;
use std::{env, io, path::Path};

fn ensure(valid: bool, problem: impl FnOnce() -> String) -> io::Result<()> {
    if valid {
        Ok(())
    } else {
        Err(io::Error::other(problem()))
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let fixture = Fixture::new()?;
    let result = match args.as_slice() {
        [mode, wrapper, xray, oracle] if mode == "profiles" => profiles::verify(
            &fixture,
            Path::new(wrapper),
            Path::new(xray),
            Path::new(oracle),
        ),
        [mode, wrapper, xray, adapter, sing] if mode == "compat" => compat::verify(
            &fixture,
            Path::new(wrapper),
            Path::new(xray),
            Path::new(adapter),
            Path::new(sing),
        ),
        [mode, wrapper, xray, adapter, sing] if mode == "supervisor" => supervisor::verify(
            &fixture,
            Path::new(wrapper),
            Path::new(xray),
            Path::new(adapter),
            Path::new(sing),
        ),
        [mode, wrapper, xray]
            if matches!(mode.to_str(), Some("reload" | "targets" | "reverse")) =>
        {
            let wrapper = Path::new(wrapper);
            match runtime::Transport::start(&fixture, wrapper, Path::new(xray)) {
                Ok(transport) if mode == "reload" => {
                    reload::verify(&fixture, wrapper, transport.ports).await
                }
                Ok(transport) if mode == "targets" => {
                    targets::verify(&fixture, wrapper, transport.ports).await
                }
                Ok(transport) => reverse::verify(&fixture, wrapper, transport.ports).await,
                Err(err) => Err(err),
            }
        }
        [mode, wrapper, xray] if mode == "active" => {
            probe_active::verify(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, xray] if mode == "selection" => {
            probe_selection::verify(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, xray] if mode == "client" || mode == "failover" => {
            client::verify(
                &fixture,
                Path::new(wrapper),
                Path::new(xray),
                mode == "failover",
            )
            .await
        }
        [mode, wrapper, xray] if mode == "boundaries" => {
            boundaries::verify(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, xray] if mode == "journal" => {
            journal::verify(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, xray] if mode == "luci" => {
            luci::verify(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, xray, sing] if mode == "dns" => {
            dns_cases::verify(
                &fixture,
                Path::new(wrapper),
                Path::new(xray),
                Path::new(sing),
            )
            .await
        }
        [mode, wrapper, xray, sing] if mode == "fakeip" => {
            fakeip::verify(
                &fixture,
                Path::new(wrapper),
                Path::new(xray),
                Path::new(sing),
            )
            .await
        }
        [mode, stage, wrapper, sing, root] if mode == "fakeip-boot" => {
            fakeip::boot(
                &fixture,
                stage.to_str().unwrap_or_default(),
                Path::new(wrapper),
                Path::new(sing),
                Path::new(root),
            )
            .await
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Usage: kedrtm-transport-qa profiles WRAPPER XRAY ORACLE | compat|supervisor WRAPPER XRAY ADAPTER SING_BOX | dns|fakeip WRAPPER XRAY SING_BOX | fakeip-boot before|after WRAPPER SING_BOX DIRECTORY | reload|targets|active|selection|client|failover|boundaries|reverse|journal|luci WRAPPER XRAY",
        )),
    };
    if result.is_err() {
        fixture.print_logs();
    }
    result
}
