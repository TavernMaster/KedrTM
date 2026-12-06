#[path = "luci_catalog.rs"]
mod catalog;
#[path = "luci_lifecycle.rs"]
mod lifecycle;

use super::{
    catalog_wire::sha,
    client_fixture::{Gate, client_config, client_tls, send},
    controller_fixture::{Controller, string},
    ensure,
    fixtures::{Fixture, HOST, read_json},
    probe, rpc, tls,
};
use serde_json::{Value, json};
use std::{ffi::OsString, fs, io, path::Path, sync::Arc};
use tokio_rustls::TlsAcceptor;

struct Luci<'a> {
    controller: &'a Controller,
    seconds: u64,
    env: Vec<(&'static str, OsString)>,
}

impl<'a> Luci<'a> {
    fn new(controller: &'a Controller, seconds: u64) -> Self {
        Self {
            controller,
            seconds,
            env: Vec::new(),
        }
    }

    fn raw(&self, method: &str, mut request: Value) -> io::Result<Value> {
        request["ubus_rpc_session"] = json!("fixture");
        let mut command = self.controller.command("luci-rpc", &["call", method]);
        command.envs(self.env.iter().map(|(key, value)| (*key, value)));
        rpc::from_command(&mut command, &request, self.seconds)
    }

    fn call(&self, method: &str, request: Value) -> io::Result<Value> {
        let reply = self.raw(method, request)?;
        ensure(reply["error"].is_null(), || {
            format!("LuCI {method}: {reply}")
        })?;
        Ok(reply)
    }

    fn submit(
        &self,
        action: &str,
        revision: &Value,
        args: &Value,
        apply: bool,
        token: &str,
    ) -> io::Result<String> {
        let reply = self.call(
            "job_submit",
            json!({"action":action,"revision":revision,"apply":apply,
            "arguments":args.to_string(),"token":token}),
        )?;
        Ok(string(&reply, "job")?.to_owned())
    }

    fn job(&self, id: &str) -> io::Result<Value> {
        self.call("job_status", json!({"job":id}))
    }

    fn wait_job(
        &self,
        id: &str,
        seconds: u64,
        predicate: impl Fn(&Value) -> bool,
    ) -> io::Result<Value> {
        rpc::wait(seconds, || self.job(id), predicate)
    }
}

fn check_methods_snapshot(ui: &Luci<'_>) -> io::Result<Value> {
    let combined = ui.call("methods_read", json!({}))?;
    let policy = ui.call("read", json!({}))?;
    let routing = ui.call("routing_read", json!({}))?;
    ensure(
        combined["routing"] == routing
            && ["revision", "methods", "runtime", "core_proxy_kinds"]
                .iter()
                .all(|&key| combined["policy"][key] == policy[key])
            && combined["policy"]["revision"] == combined["routing"]["revision"],
        || "The proxy panel diverged from the standalone policy or routing view".into(),
    )?;
    Ok(combined)
}

async fn editing(fixture: &Fixture, wrapper: &Path, xray: &Path) -> io::Result<()> {
    let root = fixture.root();
    let resolver = probe::resolver().await?;
    let controller = Controller::new(wrapper.to_owned(), root.to_owned());
    let (settings, policy, _) = controller.configure(xray, resolver.address)?;
    let path = controller.policy();
    let raw = fs::read(&path)?;
    fs::remove_file(&path)?;
    let ui = Luci::new(&controller, 22);
    let contract = controller.run("luci-rpc", &["list"])?;
    ensure(
        contract["routing_preview"] == json!({"operations":"String"})
            && contract["methods_read"] == json!({})
            && contract["job_submit"]["apply"] == "Boolean"
            && ui.call("read", json!({}))?["initialized"] == false
            && ui.call("routing_read", json!({}))?["revision"] == "",
        || format!("Unexpected LuCI RPC contract before initialization: {contract}"),
    )?;
    check_methods_snapshot(&ui)?;
    fs::write(&path, &raw)?;
    let revision = sha(&raw);
    let before = ui.call("routing_read", json!({}))?;
    let category = &before["categories"][0];
    ensure(
        before["backend_mode"] == "own"
            && before["revision"] == revision
            && category["tcp"]["explicit"] == true
            && category["udp"]["explicit"] == true
            && category["address_stats"]["patterns"] == 1,
        || format!("Wrong initial routing state: {before}"),
    )?;
    let dns_settings = policy["network"]["dns"].to_string();
    ensure(
        ui.call("dns_preview", json!({"settings":dns_settings}))?["changed"] == false,
        || "DNS preview changed identical settings".into(),
    )?;
    let changed = ui.call(
        "dns_preview",
        json!({"settings":dns_settings,
        "block_quic":!policy["network"]["block_quic"].as_bool().unwrap_or_default()}),
    )?;
    ensure(
        changed["changed"] == true && changed["saved"] == false && fs::read(&path)? == raw,
        || format!("DNS preview wrote policy: {changed}"),
    )?;

    let accept = TlsAcceptor::from(Arc::new(tls::server(root, &["ui.fixture.test"])?));
    let upstream = Gate::start(b'R', accept)?;
    let secret = "local-fixture-password";
    let mut candidate = json!({"kind":"socks","label":"Fixture SOCKS","autostart":false,"proxy":{
        "server":HOST,"server_port":upstream.address().port(),"password":secret,"username":"fixture"
    }});
    let preview = ui.call(
        "method_preview",
        json!({"id":"","settings":candidate.to_string()}),
    )?;
    ensure(
        preview["saved"] == false
            && preview["base_revision"] == revision
            && !preview.to_string().contains(secret)
            && !Path::new(string(&settings, "vault")?).exists(),
        || format!("Proxy preview allocated a credential or exposed its secret: {preview}"),
    )?;
    let saved = ui.call(
        "method_save",
        json!({"id":"","settings":candidate.to_string(),"revision":revision}),
    )?;
    let method = string(&saved, "id")?;
    ensure(
        saved["saved"] == true
            && saved["activated"] == false
            && ui
                .raw(
                    "method_save",
                    json!({"id":"","settings":candidate.to_string(),"revision":revision}),
                )?
                .get("error")
                .is_some(),
        || format!("Proxy save did not reject a stale revision: {saved}"),
    )?;
    let visible = ui.call("method_profile_read", json!({"id":method}))?;
    let stored = read_json(&path)?;
    let reference = string(&stored["methods"][0], "credential_ref")?;
    ensure(
        visible["saved_secrets"] == json!(["password"]) && !visible.to_string().contains(secret),
        || "Profile read leaked or dropped the password".into(),
    )?;
    candidate["label"] = json!("Renamed proxy");
    candidate["proxy"] = visible["proxy"].clone();
    let renamed = ui.call(
        "method_save",
        json!({"id":method,"settings":candidate.to_string(),"revision":visible["revision"]}),
    )?;
    ensure(
        renamed["saved"] == true && read_json(&path)?["methods"][0]["credential_ref"] == reference,
        || "Renaming the proxy changed its credential reference".into(),
    )?;
    candidate["proxy"] =
        json!({"server":HOST,"server_port":upstream.address().port(),"password":"","username":""});
    ui.call(
        "method_save",
        json!({"id":method,"settings":candidate.to_string(),"revision":renamed["revision"]}),
    )?;
    let read = ui.call("read", json!({}))?;
    let combined = check_methods_snapshot(&ui)?;
    ensure(
        read["runtime"][method]["running"] == false
            && !read.to_string().contains(reference)
            && !read.to_string().contains(secret)
            && !combined.to_string().contains(reference)
            && !combined.to_string().contains(secret),
        || "Status indicated an active proxy or revealed a credential".into(),
    )?;
    let revision = &read["revision"];
    let ops = json!([{"operation":"assign","catalog":"local","network":"tcp","method":method}]);
    let draft = ui.call("routing_preview", json!({"operations":ops.to_string()}))?;
    let picked = &draft["categories"][0];
    ensure(
        draft["base_revision"] == *revision
            && picked["tcp"]["method"] == method
            && picked["udp"]["method"] == "direct"
            && draft["saved"] == false
            && ui.call("routing_read", json!({}))?["categories"][0]["tcp"]["method"] == "direct",
        || format!("Unexpected routing draft: {draft}"),
    )?;
    let generation = controller.prepared()?;
    let outcome = (|| {
        controller.runtime(&["apply", &generation])?;
        let args = json!({"operations":ops});
        let job = ui.submit("assign", revision, &args, true, &"3".repeat(32))?;
        let committed = ui.wait_job(&job, 22, |row| {
            row["running"] == false && row["phase"] == "applied"
        })?;
        let observed = ui.call("routing_read", json!({}))?;
        let active = check_methods_snapshot(&ui)?;
        ensure(committed["revision"] == observed["revision"] && observed["revision"] != *revision
            && observed["categories"][0]["tcp"]["method"] == method
            && ui.call("read",json!({}))?["runtime"][method]["running"] == true
            && active["routing"]["core"]["policy_revision"] == committed["revision"]
            && ui.call("dns_read",json!({}))?["revision"] == committed["revision"]
            && ui.raw("job_submit",json!({"action":"assign","revision":revision,"apply":true,"arguments":args.to_string(),
                "token":"4".repeat(32)}))?.get("error").is_some(), || format!("Routing apply was not committed or accepted stale work: {observed}"))?;
        let client = client_config(&root.join("ca.pem"))?;
        let edge = serde_json::from_value(policy["network"]["probe_port"].clone())?;
        send(
            &mut client_tls(edge, &client, ("ui.fixture.test", 9443))?,
            b"through Rust LuCI",
            b'R',
        )?;
        let mut settings = policy["network"]["dns"].clone();
        settings["fakeip_ttl"] = json!(73);
        let pending = ui.submit(
            "dns",
            &committed["revision"],
            &json!({"settings":settings}),
            false,
            &"34".repeat(16),
        )?;
        let saved = ui.wait_job(&pending, 22, |row| {
            row["phase"] == "saved" && row["running"] == false
        })?;
        let panel = check_methods_snapshot(&ui)?;
        ensure(
            panel["policy"]["revision"] == saved["revision"]
                && panel["routing"]["core"]["policy_revision"] == committed["revision"]
                && panel["routing"]["core"]["desired_policy_matches"] == false
                && panel["policy"]["runtime"][method]["running"] == true,
            || "The combined panel confused the saved policy with the running generation".into(),
        )?;
        let removing = ui.call("method_remove_preview", json!({"id":method}))?;
        ensure(
            removing["cascade"]["rules"] == 1 && removing["cascade"]["blockers"] == json!([]),
            || format!("Unexpected proxy retirement preview: {removing}"),
        )?;
        let job = ui.submit(
            "method_remove",
            &removing["revision"],
            &json!({"id":method}),
            true,
            &"5".repeat(32),
        )?;
        let removed = ui.wait_job(&job, 14, |row| row["method_removed"] == true)?;
        ensure(
            removed["phase"] == "applied"
                && removed["structural_verified"] == true
                && ui.call("read", json!({}))?["methods"] == json!([])
                && ui.call("routing_read", json!({}))?["categories"][0]["tcp"]["method"]
                    == "direct",
            || format!("Proxy retirement did not restore direct route: {removed}"),
        )
    })();
    let stopped = controller.runtime(&["stop"]).map(drop);
    outcome.and(stopped)?;
    catalog::editor(&ui, &path)?;
    println!(
        "LuCI preview, private credentials, apply, stale revision, proxy retirement and catalog editor passed."
    );
    Ok(())
}

pub(super) async fn verify(fixture: &Fixture, wrapper: &Path, xray: &Path) -> io::Result<()> {
    let wrapper = wrapper.canonicalize()?;
    editing(fixture, &wrapper, xray).await?;
    lifecycle::verify(fixture.root(), &wrapper, xray).await?;
    catalog::update(fixture.root(), &wrapper, xray).await
}

pub(super) async fn verify_catalog_refresh(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
) -> io::Result<()> {
    catalog::update(fixture.root(), &wrapper.canonicalize()?, xray).await
}
