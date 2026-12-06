use super::{Controller, Luci, ensure, probe, rpc};
use crate::fixtures::{read_json, write_json};
use serde_json::{Value, json};
use std::{
    fs, io,
    path::Path,
    time::{Duration, Instant},
};

fn stopped_pid(controller: &Controller, token: &str) -> io::Result<Option<i32>> {
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let bytes = match fs::read(entry.path().join("cmdline")) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let args: Vec<_> = bytes.split(|&byte| byte == 0).take(4).collect();
        let [wrapper, b"operating-worker", config, found] = args.as_slice() else {
            continue;
        };
        if *wrapper != controller.wrapper.as_os_str().as_encoded_bytes()
            || *config != controller.config.as_os_str().as_encoded_bytes()
            || *found != token.as_bytes()
        {
            continue;
        }
        let stat = match fs::read_to_string(entry.path().join("stat")) {
            Ok(stat) => stat,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if stat
            .rsplit_once(')')
            .and_then(|(_, fields)| fields.split_whitespace().next())
            == Some("T")
        {
            return Ok(Some(pid));
        }
    }
    Ok(None)
}

fn crash(controller: &Controller, token: &str) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(pid) = stopped_pid(controller, token)? {
            if unsafe { libc::kill(pid, libc::SIGKILL) } != 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Activation worker did not reach the checkpoint",
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn activation(ui: &Luci<'_>, token: &str, predicate: impl Fn(&Value) -> bool) -> io::Result<Value> {
    rpc::wait(
        14,
        || ui.call("activation_status", json!({"operation":token})),
        predicate,
    )
}

fn submit(ui: &Luci<'_>, proof: &Value, token: &str) -> io::Result<()> {
    let row = ui.call(
        "activation_submit",
        json!({
            "revision":proof["revision"],"fingerprint":proof["fingerprint"],"token":token
        }),
    )?;
    ensure(row["operation"] == token, || {
        format!("Activation receipt disagrees: {row}")
    })?;
    activation(ui, token, |row| row["phase"] == "awaiting_confirmation")?;
    Ok(())
}

fn terminal(ui: &Luci<'_>, token: &str, phase: &str, eligible: bool) -> io::Result<()> {
    let result = activation(ui, token, |row| {
        row["phase"] == phase && row["running"] == false
    })?;
    ensure(result["eligible"] == eligible, || {
        format!("Wrong final activation phase: {result}")
    })
}

pub(super) async fn verify(root: &Path, wrapper: &Path, xray: &Path) -> io::Result<()> {
    let root = root.join("operating");
    fs::create_dir(&root)?;
    let resolver = probe::resolver().await?;
    let controller = Controller::new(wrapper.to_owned(), root);
    let (mut settings, policy, _) = controller.configure(xray, resolver.address)?;
    settings["initial_network"] = policy["network"].clone();
    write_json(&controller.config, &settings)?;
    fs::remove_file(controller.policy())?;
    let mut ui = Luci::new(&controller, 8);
    ui.env.push(("KEDRTM_TEST_CONFIRM_SECONDS", "3".into()));
    ensure(
        ui.call("power_status", json!({}))?["available"] == false
            && ui.call("activation_current", json!({}))?["eligible"] == true,
        || "First activation did not start in an eligible state".into(),
    )?;
    let initialized = ui.call("initialize", json!({}))?;
    ensure(
        initialized["initialized"] == true
            && ui.call("initialize", json!({}))?["changed"] == false
            && read_json(&controller.policy())?["assignments"] == json!([]),
        || format!("Initialization did not produce an empty policy: {initialized}"),
    )?;
    let proof = ui.call("activation_preview", json!({}))?;
    ensure(
        proof["available"] == true
            && proof["revision"] == initialized["revision"]
            && ui
                .raw(
                    "activation_submit",
                    json!({"revision":proof["revision"],"fingerprint":"e".repeat(64),
            "token":"9".repeat(32)}),
                )?
                .get("error")
                .is_some(),
        || format!("Activation accepted an invalid fingerprint: {proof}"),
    )?;
    let outcome = (|| {
        let cancelled = "a".repeat(32);
        submit(&ui, &proof, &cancelled)?;
        ensure(
            ui.call("activation_lookup", json!({"token":cancelled}))?["running"] == true
                && ui.call("power_status", json!({}))?["available"] == false
                && ui
                    .raw(
                        "job_submit",
                        json!({"action":"apply","revision":proof["revision"],"apply":true,
                "arguments":"{}","token":"9".repeat(32)}),
                    )?
                    .get("error")
                    .is_some(),
            || "Activation did not reserve the policy while awaiting confirmation".into(),
        )?;
        ui.call(
            "activation_decide",
            json!({"operation":cancelled,"decision":"cancel"}),
        )?;
        terminal(&ui, &cancelled, "rolled_back", true)?;
        ensure(controller.runtime(&["status"])?["running"] == false, || {
            "Cancellation left an active core".into()
        })?;

        let expired = "b".repeat(32);
        submit(&ui, &proof, &expired)?;
        terminal(&ui, &expired, "rolled_back", true)?;

        let killed = "c".repeat(32);
        ui.env.push((
            "KEDRTM_TEST_JOB_STOP_AT",
            "activation_awaiting_confirmation".into(),
        ));
        let stopped = submit(&ui, &proof, &killed);
        ui.env.pop();
        stopped?;
        crash(&controller, &killed)?;
        activation(&ui, &killed, |row| row["running"] == false)?;
        ensure(controller.runtime(&["boot"])?["phase"] == "stopped", || {
            "Boot recovered an unconfirmed activation as active".into()
        })?;
        terminal(&ui, &killed, "rolled_back", true)?;

        let confirmed = "d".repeat(32);
        submit(&ui, &proof, &confirmed)?;
        ui.call(
            "activation_decide",
            json!({"operation":confirmed,"decision":"confirm"}),
        )?;
        terminal(&ui, &confirmed, "committed", false)?;
        ensure(
            ui.call("power_status", json!({}))?["enabled"] == true,
            || "Confirmation did not enable power control".into(),
        )?;
        for (enabled, phase) in [(false, "disabled"), (true, "enabled")] {
            ui.call("power_set", json!({"enabled":enabled}))?;
            rpc::wait(
                14,
                || ui.call("power_status", json!({})),
                |row| row["phase"] == phase,
            )?;
            if !enabled {
                ensure(controller.runtime(&["boot"])?["phase"] == "stopped", || {
                    "Power-off state did not survive boot".into()
                })?;
            }
        }
        Ok(())
    })();
    let stopped = controller.runtime(&["stop"]).map(drop);
    outcome.and(stopped)?;
    println!(
        "LuCI first activation confirmed, cancelled, expired and recovered after SIGKILL. Power off and on passed."
    );
    Ok(())
}
