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
        [mode, wrapper, xray] if mode == "active-tls-stall" => {
            probe_selection::active_tls_stall(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, _] if mode == "tls-retry" => {
            client::tls_retry(&fixture, Path::new(wrapper)).await
        }
        [mode, wrapper, xray] if mode == "selection" => {
            probe_selection::verify(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, xray] if mode == "balance" => {
            probe_selection::balance(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, xray] if mode == "balance-member" => {
            probe_selection::balance_member(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, xray] if mode == "udp-failure" || mode == "udp-reserve" => {
            probe_selection::udp_failure(
                &fixture,
                Path::new(wrapper),
                Path::new(xray),
                mode == "udp-reserve",
            )
            .await
        }
        [mode, wrapper, xray] if mode == "udp-recovery" => {
            probe_selection::udp_recovery(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, xray] if mode == "udp-silent-path" => {
            probe_selection::udp_silent_path(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, xray]
            if matches!(
                mode.to_str(),
                Some("udp-reserve-chain" | "udp-reserve-chain-rapid" | "udp-reserve-concurrent")
            ) =>
        {
            probe_selection::udp_reserve_chain(
                &fixture,
                Path::new(wrapper),
                Path::new(xray),
                match mode.to_str() {
                    Some("udp-reserve-chain-rapid") => probe_selection::UdpChainCase::Rapid,
                    Some("udp-reserve-concurrent") => probe_selection::UdpChainCase::Concurrent,
                    _ => probe_selection::UdpChainCase::Spaced,
                },
            )
            .await
        }
        [mode, wrapper, xray]
            if matches!(
                mode.to_str(),
                Some(
                    "udp-only-failover"
                        | "udp-late-reply-check"
                        | "udp-check-cooldown"
                        | "udp-dns-reload"
                        | "udp-recheck"
                        | "udp-balance-reload"
                )
            ) =>
        {
            probe_selection::udp_only_failover(
                &fixture,
                Path::new(wrapper),
                Path::new(xray),
                match mode.to_str() {
                    Some("udp-late-reply-check") => probe_selection::UdpOutageCase::LateReply,
                    Some("udp-check-cooldown") => probe_selection::UdpOutageCase::Cooldown,
                    Some("udp-dns-reload") => probe_selection::UdpOutageCase::ReloadDns,
                    Some("udp-recheck") => probe_selection::UdpOutageCase::Recheck,
                    Some("udp-balance-reload") => probe_selection::UdpOutageCase::ReloadBalance,
                    _ => probe_selection::UdpOutageCase::Ordinary,
                },
            )
            .await
        }
        [mode, wrapper, _] if mode == "udp-outage" || mode == "udp-slow-recovery" => {
            boundaries::udp_outage(&fixture, Path::new(wrapper), mode == "udp-slow-recovery").await
        }
        [mode, wrapper, _]
            if mode == "udp-handoff-lost-active" || mode == "udp-handoff-lost-active-resumed" =>
        {
            boundaries::udp_handoff_lost_active(
                &fixture,
                Path::new(wrapper),
                mode == "udp-handoff-lost-active-resumed",
            )
            .await
        }
        [mode, wrapper, xray] if mode == "tcp-refusal" => {
            probe_selection::tcp_refusal(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, xray] if mode == "tcp-reserve-wait" => {
            probe_selection::tcp_reserve_wait(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, _]
            if mode == "tcp-reserve-reselected" || mode == "tcp-reserve-reselected-stalled" =>
        {
            probe_selection::tcp_reserve_reselected(
                &fixture,
                Path::new(wrapper),
                mode == "tcp-reserve-reselected-stalled",
            )
            .await
        }
        [mode, wrapper, _] if mode == "tcp-reserve-reload" => {
            probe_selection::tcp_reserve_reload(&fixture, Path::new(wrapper)).await
        }
        [mode, wrapper, xray] if mode == "tcp-pending-reserve-batch" => {
            client::pending_reserve_batch(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, xray]
            if matches!(
                mode.to_str(),
                Some("tcp-pending-reserve-promotion" | "tcp-pending-reserve-stalled")
            ) =>
        {
            client::pending_reserve_promotion(
                &fixture,
                Path::new(wrapper),
                Path::new(xray),
                mode == "tcp-pending-reserve-stalled",
            )
            .await
        }
        [mode, wrapper, _]
            if matches!(
                mode.to_str(),
                Some(
                    "tcp-cold-reserve"
                        | "tcp-cold-chain"
                        | "tcp-cold-slow-first"
                        | "tcp-pending-reserve"
                )
            ) =>
        {
            boundaries::tcp_cold_reserve(
                &fixture,
                Path::new(wrapper),
                match mode.to_str() {
                    Some("tcp-cold-chain") => boundaries::TcpColdCase::Chain,
                    Some("tcp-cold-slow-first") => boundaries::TcpColdCase::SlowFirst,
                    Some("tcp-pending-reserve") => boundaries::TcpColdCase::PrimaryRefused,
                    _ => boundaries::TcpColdCase::Single,
                },
            )
            .await
        }
        [mode, wrapper, _] if mode == "tcp-direct-reserve" => {
            boundaries::tcp_direct_reserve(&fixture, Path::new(wrapper)).await
        }
        [mode, wrapper, _] if mode == "tcp-handoff" => {
            boundaries::superseded_tcp(&fixture, Path::new(wrapper)).await
        }
        [mode, wrapper, xray]
            if mode == "fast-reserve"
                || mode == "partial-reserve"
                || mode == "recovered-reserve"
                || mode == "degraded-reserve" =>
        {
            probe_selection::fast_reserve(
                &fixture,
                Path::new(wrapper),
                Path::new(xray),
                match mode.to_str() {
                    Some("partial-reserve") => probe_selection::ReserveCase::SlowIncumbent,
                    Some("recovered-reserve") => probe_selection::ReserveCase::Recovered,
                    Some("degraded-reserve") => probe_selection::ReserveCase::PartlyWorking,
                    _ => probe_selection::ReserveCase::SlowThird,
                },
            )
            .await
        }
        [mode, wrapper, xray] if mode == "passive-parallel" => {
            client::parallel(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, xray] if mode == "probe-capacity" => {
            client::probe_capacity(&fixture, Path::new(wrapper), Path::new(xray)).await
        }
        [mode, wrapper, _] if mode == "passive-recovery-capacity" => {
            client::passive_recovery_capacity(&fixture, Path::new(wrapper)).await
        }
        [mode, wrapper, _] if mode == "passive-timeout-closed" => {
            client::passive_timeout_closed(&fixture, Path::new(wrapper)).await
        }
        [mode, wrapper, _]
            if matches!(
                mode.to_str(),
                Some(
                    "passive-tls-stall"
                        | "passive-tls-late-reply"
                        | "passive-tls-recovered-probe"
                        | "passive-tls-no-reserve"
                )
            ) =>
        {
            client::passive_tls_stall(
                &fixture,
                Path::new(wrapper),
                match mode.to_str() {
                    Some("passive-tls-late-reply") => client::PassiveTlsCase::LateReply,
                    Some("passive-tls-recovered-probe") => client::PassiveTlsCase::RecoveredProbe,
                    Some("passive-tls-no-reserve") => client::PassiveTlsCase::NoReserve,
                    _ => client::PassiveTlsCase::Stall,
                },
            )
            .await
        }
        [mode, wrapper, _] if mode == "passive-concurrent-tls" => {
            client::passive_concurrent_tls(&fixture, Path::new(wrapper)).await
        }
        [mode, wrapper, _] if mode == "passive-released-capacity" => {
            client::passive_released_capacity(&fixture, Path::new(wrapper)).await
        }
        [mode, wrapper, _]
            if mode == "passive-established-reset" || mode == "passive-healthy-reset" =>
        {
            client::passive_established_reset(
                &fixture,
                Path::new(wrapper),
                mode == "passive-healthy-reset",
            )
            .await
        }
        [mode, wrapper, xray]
            if matches!(
                mode.to_str(),
                Some(
                    "active-probe-capacity"
                        | "active-probe-running"
                        | "active-first-response-closed"
                        | "active-established-reset"
                )
            ) =>
        {
            client::active_probe_capacity(
                &fixture,
                Path::new(wrapper),
                Path::new(xray),
                match mode.to_str() {
                    Some("active-probe-capacity") => client::ActiveProbeCase::FullQueue,
                    Some("active-probe-running") => client::ActiveProbeCase::Running,
                    Some("active-established-reset") => client::ActiveProbeCase::ResetAfterResponse,
                    _ => client::ActiveProbeCase::FirstResponseClosed,
                },
            )
            .await
        }
        [mode, wrapper, xray]
            if mode == "passive-partial-loss" || mode == "passive-held-target" =>
        {
            client::partial_loss(
                &fixture,
                Path::new(wrapper),
                Path::new(xray),
                mode == "passive-held-target",
            )
            .await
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
        [mode, wrapper, xray] if mode == "luci-catalog-refresh" => {
            luci::verify_catalog_refresh(&fixture, Path::new(wrapper), Path::new(xray)).await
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
            "Usage: kedrtm-transport-qa profiles WRAPPER XRAY ORACLE | compat|supervisor WRAPPER XRAY ADAPTER SING_BOX | dns|fakeip WRAPPER XRAY SING_BOX | fakeip-boot before|after WRAPPER SING_BOX DIRECTORY | reload|targets|active|selection|balance|balance-member|udp-failure|udp-reserve|udp-recovery|udp-outage|udp-slow-recovery|fast-reserve|partial-reserve|recovered-reserve|degraded-reserve|tcp-refusal|tcp-reserve-wait|tcp-reserve-reload|tcp-cold-reserve|tcp-direct-reserve|tcp-handoff|client|failover|boundaries|reverse|journal|luci|luci-catalog-refresh WRAPPER XRAY",
        )),
    };
    if result.is_err() {
        fixture.print_logs();
    }
    result
}
