mod capture;
mod catalog;
mod controller;
mod journal;
mod policy;
mod process;
mod routing;
mod runtime;
mod transport;

use std::env;
use std::io;
use std::path::Path;
use std::process::ExitCode;

use transport::{carrier, egress, ss192, supervisor, upstream, xray_config};

const USAGE: &str = "Usage:
  kedrtm-rust policy-validate
  kedrtm-rust policy-revision <policy.json>
  kedrtm-rust policy-edit
  kedrtm-rust policy-draft
  kedrtm-rust policy-store
  kedrtm-rust route-match
  kedrtm-rust catalog-read <auto|source|binary> <catalog-file>
  kedrtm-rust catalog-read
  kedrtm-rust catalog-store
  kedrtm-rust catalog-codec
  kedrtm-rust catalog-slots
  kedrtm-rust catalog-publication
  kedrtm-rust catalog-gc
  kedrtm-rust catalog-refresh
  kedrtm-rust catalog-worker <tick|serve-once|serve> [settings.json]
  kedrtm-rust core-run <runtime.json>
  kedrtm-rust core-prepare <controller.json> [policy.json]
  kedrtm-rust core-inspect <controller.json> <generation>
  kedrtm-rust core-service <controller.json> <generation>
  kedrtm-rust core-runtime <controller.json> <status|apply|stop|recover|boot|suspend> [generation]
  kedrtm-rust core-watch <controller.json>
  kedrtm-rust job-rpc <controller.json> <job_submit|job_status|job_lookup|job_recover>
  kedrtm-rust benchmark-rpc <controller.json> <benchmark_preview|benchmark_submit|benchmark_status|benchmark_lookup|benchmark_current|benchmark_cancel>
  kedrtm-rust probe-rpc <controller.json>
  kedrtm-rust journal-run <controller.json>
  kedrtm-rust journal-enabled <controller.json>
  kedrtm-rust panel-run [--root PATH] [--base PATH]
  kedrtm-rust menu-policy [MENU_DIRECTORY BACKUP_ROOT]
  kedrtm-rust journal-rpc <controller.json> <list|call query>
  kedrtm-rust luci-rpc <controller.json> <list|call method>
  kedrtm-rust catalog-download-path
  kedrtm-rust catalog-download
  kedrtm-rust catalog-index <assets-dir> [catalog-id]
  kedrtm-rust catalog-build-assets <assets-dir>
  kedrtm-rust catalog-asset-stats <assets-dir>
  kedrtm-rust catalog-statistics
  kedrtm-rust catalog-signature
  kedrtm-rust edit-catalog
  kedrtm-rust compose-catalog-origins
  kedrtm-rust assemble-catalog-origins
  kedrtm-rust apply-catalog-overlay
  kedrtm-rust append-catalog-overlay
  kedrtm-rust catalog-overlap
  kedrtm-rust catalog-overlap-resolution
  kedrtm-rust catalog-overlap-subtract
  kedrtm-rust catalog-conflicts
  kedrtm-rust capture-plan
  kedrtm-rust capture-probe <127.0.0.1:port>
  kedrtm-rust egress-probe <policy.json> <method> <tcp|udp> <target> <byte>
  kedrtm-rust xray-config <policy.json> <vault> <xray-rust> <output.json>
  kedrtm-rust xray-bundle <policy.json> <vault> <xray-rust> <compat-executable> <output-directory>
  kedrtm-rust run-ss192 <config.json>
  kedrtm-rust run-carrier <config.json>
  kedrtm-rust supervise-proxies <bundle-directory> <xray-rust> <compat-executable>
  kedrtm-rust proxy-status <bundle-directory>
  kedrtm-rust proxy-stop <bundle-directory>
  kedrtm-rust method-runner <method-id> <generation> <runtime-root>
  kedrtm-rust method-status <method-id> <generation> <runtime-root>
  kedrtm-rust method-stop <method-id> <generation> <runtime-root>
  kedrtm-rust check-xray <xray-rust> <config.json>
  kedrtm-rust run-xray <xray-rust> <config.json>";

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.is_empty() || (args.len() == 1 && args[0] == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match args.as_slice() {
        [command] if command == "policy-validate" => {
            return finish(policy::serve_validation(
                io::stdin().lock(),
                io::stdout().lock(),
            ));
        }
        [command, path] if command == "policy-revision" => {
            return finish(policy::revision(Path::new(path), io::stdout().lock()));
        }
        [command] if command == "policy-edit" => {
            return finish(policy::serve_edit(io::stdin().lock(), io::stdout().lock()));
        }
        [command] if command == "policy-draft" => {
            return finish(policy::serve_draft(io::stdin().lock(), io::stdout().lock()));
        }
        [command] if command == "policy-store" => {
            return finish(policy::serve_store(io::stdin().lock(), io::stdout().lock()));
        }
        [command, path] if command == "core-run" => {
            return finish(runtime::run(Path::new(path)));
        }
        [command, path] if command == "core-watch" => {
            return finish(controller::watch(Path::new(path)));
        }
        [command, settings, policy @ ..] if command == "core-prepare" && policy.len() <= 1 => {
            return finish(controller::prepare(
                Path::new(settings),
                policy.first().map(Path::new),
            ));
        }
        [command, settings, id] if command == "core-inspect" => {
            return finish(controller::inspect(
                Path::new(settings),
                id.to_str().unwrap_or_default(),
            ));
        }
        [command, settings, id] if command == "core-service" => {
            return finish(controller::run_generation(
                Path::new(settings),
                id.to_str().unwrap_or_default(),
            ));
        }
        [command, path] if command == "run-ss192" => {
            return finish(ss192::run(Path::new(path)));
        }
        [command, path] if command == "run-carrier" => {
            return finish(carrier::run(Path::new(path)));
        }
        [command, bundle] if command == "proxy-status" => {
            return finish(supervisor::status(Path::new(bundle)));
        }
        [command, bundle] if command == "proxy-stop" => {
            return finish(supervisor::stop(Path::new(bundle)));
        }
        [command, bundle, upstream, compatibility] if command == "supervise-proxies" => {
            return finish(supervisor::run_proxies(
                Path::new(bundle),
                Path::new(upstream),
                Path::new(compatibility),
            ));
        }
        [command, id, generation, run] if command == "method-runner" => {
            return finish(supervisor::run_method(id, generation, Path::new(run)));
        }
        [command, id, generation, run] if command == "method-status" => {
            return finish(supervisor::status_method(id, generation, Path::new(run)));
        }
        [command, id, generation, run] if command == "method-stop" => {
            return finish(supervisor::stop_method(id, generation, Path::new(run)));
        }
        [command, executable, args @ ..] if command == "guard-exec" => {
            return finish(process::guard_exec(Path::new(executable), args));
        }
        [command, program, args @ ..] if command == "telegram-child" => {
            return finish(process::telegram_exec(program, args));
        }
        [command, settings, operation, args @ ..]
            if command == "core-runtime" && args.len() <= 1 =>
        {
            return finish(controller::runtime(
                Path::new(settings),
                operation.to_str().unwrap_or_default(),
                args.first().and_then(|id| id.to_str()),
            ));
        }
        [command, settings, operation] if command == "job-rpc" => {
            return finish(controller::job_rpc(
                Path::new(settings),
                operation.to_str().unwrap_or_default(),
                io::stdin().lock(),
                io::stdout().lock(),
            ));
        }
        [command, settings, operation] if command == "benchmark-rpc" => {
            return finish(controller::benchmark_rpc(
                Path::new(settings),
                operation.to_str().unwrap_or_default(),
                io::stdin().lock(),
                io::stdout().lock(),
            ));
        }
        [command, settings] if command == "probe-rpc" => {
            return finish(controller::probe_rpc(
                Path::new(settings),
                io::stdin().lock(),
                io::stdout().lock(),
            ));
        }
        [command, settings] if command == "journal-run" => {
            return finish(controller::journal_run(Path::new(settings)));
        }
        [command, settings] if command == "journal-enabled" => {
            return match controller::journal_enabled(Path::new(settings)) {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::FAILURE,
                Err(error) => finish(Err(error)),
            };
        }
        [command, settings] if command == "journal-default-off" => {
            return finish(controller::journal_default_off(Path::new(settings)));
        }
        [command, args @ ..] if command == "panel-run" => {
            return finish(journal::standalone(args));
        }
        [command, args @ ..] if command == "menu-policy" => {
            let arguments = args
                .iter()
                .map(|arg| arg.to_str())
                .collect::<Option<Vec<_>>>();
            return finish(
                arguments
                    .ok_or_else(|| io::Error::other("Invalid menu policy paths"))
                    .and_then(|args| kedrtm_panel::menu::run(&args, io::stdout().lock())),
            );
        }
        [command, args @ ..] if command == "rpc" => {
            let arguments = args
                .iter()
                .map(|arg| arg.to_str().unwrap_or_default())
                .collect::<Vec<_>>();
            return finish(kedrtm_panel::rpc(
                &arguments,
                io::stdin().lock(),
                io::stdout().lock(),
            ));
        }
        [command, settings, rpc @ ..] if command == "journal-rpc" || command == "luci-rpc" => {
            let arguments = rpc
                .iter()
                .map(|arg| arg.to_str().unwrap_or_default())
                .collect::<Vec<_>>();
            let handler = if command == "journal-rpc" {
                controller::journal_rpc
            } else {
                controller::luci_rpc
            };
            return finish(handler(
                Path::new(settings),
                &arguments,
                io::stdin().lock(),
                io::stdout().lock(),
            ));
        }
        [command, settings, id, fd] if command == "benchmark-worker" => {
            return finish(controller::benchmark_worker(
                Path::new(settings),
                id.to_str().unwrap_or_default(),
                fd.to_str().and_then(|fd| fd.parse().ok()).unwrap_or(-1),
            ));
        }
        [command, settings, id, fd] if command == "operating-worker" => {
            return finish(controller::operating_worker(
                Path::new(settings),
                id.to_str().unwrap_or_default(),
                fd.to_str().and_then(|fd| fd.parse().ok()).unwrap_or(-1),
            ));
        }
        [command, settings, id, fd] if command == "method-action-worker" => {
            return finish(controller::method_action_worker(
                Path::new(settings),
                id.to_str().unwrap_or_default(),
                fd.to_str().and_then(|fd| fd.parse().ok()).unwrap_or(-1),
            ));
        }
        [command, settings, fd] if command == "update-worker" => {
            return finish(controller::update_worker(
                Path::new(settings),
                fd.to_str()
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(-1),
            ));
        }
        [command, settings, id, fd] if command == "module-worker" => {
            return finish(controller::module_worker(
                Path::new(settings),
                id.to_str().unwrap_or_default(),
                fd.to_str().and_then(|fd| fd.parse().ok()).unwrap_or(-1),
            ));
        }
        [command, id, domains, fd] if command == "sni-worker" => {
            return finish(controller::sni_worker(
                id.to_str().unwrap_or_default(),
                domains.to_str().unwrap_or_default(),
                fd.to_str().and_then(|fd| fd.parse().ok()).unwrap_or(-1),
            ));
        }
        [command, settings, id, operation, fd] if command == "job-worker" => {
            return finish(controller::job_worker(
                Path::new(settings),
                id.to_str().unwrap_or_default(),
                operation.to_str().unwrap_or_default(),
                fd.to_str().and_then(|fd| fd.parse().ok()).unwrap_or(-1),
            ));
        }
        [command] if command == "route-match" => {
            return finish(routing::serve(io::stdin().lock(), io::stdout().lock()));
        }
        [command, format, path] if command == "catalog-read" => {
            return finish(catalog::print(Path::new(path), format, io::stdout().lock()));
        }
        [command] if command == "catalog-read" => {
            return finish(catalog::read_artifact(
                io::stdin().lock(),
                io::stdout().lock(),
            ));
        }
        [command] if command == "catalog-store" => {
            return finish(catalog::store_artifact(
                io::stdin().lock(),
                io::stdout().lock(),
            ));
        }
        [command] if command == "catalog-codec" => {
            return finish(catalog::codec(io::stdin().lock(), io::stdout().lock()));
        }
        [command] if command == "catalog-slots" => {
            return finish(catalog::slots(io::stdin().lock(), io::stdout().lock()));
        }
        [command] if command == "catalog-publication" => {
            return finish(catalog::publication(
                io::stdin().lock(),
                io::stdout().lock(),
            ));
        }
        [command] if command == "catalog-gc" => {
            return finish(catalog::collect(io::stdin().lock(), io::stdout().lock()));
        }
        [command] if command == "catalog-refresh" => {
            return finish(catalog::refresh(io::stdin().lock(), io::stdout().lock()));
        }
        [command, mode, settings @ ..] if command == "catalog-worker" && settings.len() <= 1 => {
            return finish(catalog::worker(mode, settings.first().map(Path::new)));
        }
        [command] if command == "catalog-download-path" => {
            return finish(catalog::download_path(
                io::stdin().lock(),
                io::stdout().lock(),
            ));
        }
        [command] if command == "catalog-download" => {
            return finish(catalog::download(io::stdin().lock(), io::stdout().lock()));
        }
        [command, assets, id @ ..] if command == "catalog-index" && id.len() <= 1 => {
            return finish(catalog::print_index(
                Path::new(assets),
                id.first().map(|id| id.as_os_str()),
                io::stdout().lock(),
            ));
        }
        [command] if command == "catalog-statistics" => {
            return finish(catalog::statistics(io::stdin().lock(), io::stdout().lock()));
        }
        [command, assets] if command == "catalog-asset-stats" => {
            return finish(catalog::build_statistics(
                Path::new(assets),
                io::stdout().lock(),
            ));
        }
        [command, assets] if command == "catalog-build-assets" => {
            return finish(catalog::build_assets(
                Path::new(assets),
                io::stdout().lock(),
            ));
        }
        [command] if command == "catalog-signature" => {
            return finish(catalog::signature(io::stdin().lock(), io::stdout().lock()));
        }
        [command] if command == "edit-catalog" => {
            return finish(catalog::edit(io::stdin().lock(), io::stdout().lock()));
        }
        [command] if command == "compose-catalog-origins" => {
            return finish(catalog::compose(io::stdin().lock(), io::stdout().lock()));
        }
        [command] if command == "assemble-catalog-origins" => {
            return finish(catalog::assemble(io::stdin().lock(), io::stdout().lock()));
        }
        [command] if command == "apply-catalog-overlay" => {
            return finish(catalog::apply_overlay(
                io::stdin().lock(),
                io::stdout().lock(),
            ));
        }
        [command] if command == "append-catalog-overlay" => {
            return finish(catalog::append_overlay(
                io::stdin().lock(),
                io::stdout().lock(),
            ));
        }
        [command] if command == "catalog-overlap" => {
            return finish(catalog::overlap(io::stdin().lock(), io::stdout().lock()));
        }
        [command] if command == "catalog-overlap-resolution" => {
            return finish(catalog::resolution(io::stdin().lock(), io::stdout().lock()));
        }
        [command] if command == "catalog-overlap-subtract" => {
            return finish(catalog::subtract(io::stdin().lock(), io::stdout().lock()));
        }
        [command] if command == "catalog-conflicts" => {
            return finish(catalog::conflicts(io::stdin().lock(), io::stdout().lock()));
        }
        [command] if command == "capture-plan" => {
            return finish(capture::serve_plan(io::stdin().lock(), io::stdout().lock()));
        }
        [command, listen] if command == "capture-probe" => {
            return finish(capture::probe(listen));
        }
        [command, policy, method, protocol, target, marker] if command == "egress-probe" => {
            return finish(egress::probe(
                Path::new(policy),
                method,
                protocol,
                target,
                marker,
            ));
        }
        [command, policy, vault, executable, output] if command == "xray-config" => {
            return finish(xray_config::write(
                Path::new(policy),
                Path::new(vault),
                Path::new(executable),
                Path::new(output),
            ));
        }
        [command, policy, vault, executable, compat, output] if command == "xray-bundle" => {
            return finish(xray_config::write_bundle(
                Path::new(policy),
                Path::new(vault),
                Path::new(executable),
                Path::new(compat),
                Path::new(output),
            ));
        }
        _ => {}
    }
    let [command, executable, config] = args.as_slice() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let executable = Path::new(executable);
    let config = Path::new(config);
    let result = if command == "check-xray" {
        upstream::check_config(executable, config)
            .map(|()| println!("xray-rust configuration valid"))
    } else if command == "run-xray" {
        upstream::run(executable, config)
    } else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };

    finish(result)
}

fn finish(result: io::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("kedrtm-rust: {error}");
            ExitCode::FAILURE
        }
    }
}
