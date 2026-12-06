use super::{Controller, Luci, ensure, probe, sha, tls};
use crate::{
    catalog_wire::encode,
    fixtures::{HOST, read_json, write_json},
    http, process,
};
use serde_json::{Value, json};
use std::{
    fs, io,
    path::Path,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio_rustls::TlsAcceptor;

fn read(ui: &Luci<'_>, id: &str) -> io::Result<Value> {
    ui.call("rule_read", json!({"id":id}))
}

fn save(
    ui: &Luci<'_>,
    action: &str,
    revision: &Value,
    data: Value,
    token: &str,
) -> io::Result<Value> {
    let job = ui.submit(action, revision, &data, false, token)?;
    let result = ui.wait_job(&job, 14, |row| row["running"] == false)?;
    if result["phase"] == "interrupted" {
        let logs = ui.controller.root.join("jobs").join(&job);
        return Err(io::Error::other(format!(
            "{action} interrupted: {result}; status={}; queue={}; worker={}",
            fs::read_to_string(logs.join("status.json")).unwrap_or_default(),
            fs::read_to_string(ui.controller.root.join("jobs/queue.json")).unwrap_or_default(),
            fs::read_to_string(logs.join("worker.log")).unwrap_or_default(),
        )));
    }
    Ok(result)
}

pub(super) fn editor(ui: &Luci<'_>, path: &Path) -> io::Result<()> {
    let initial = ui.call("routing_read", json!({}))?;
    let saved = save(
        ui,
        "rule_create",
        &initial["revision"],
        json!({
            "id":"list_fixture","label":"Fixture list","field":"domain_suffix","text":"old.catalog-fixture.test"
        }),
        &"6".repeat(32),
    )?;
    let original = read(ui, "list_fixture")?;
    ensure(
        saved["phase"] == "saved"
            && original["kind"] == "local"
            && original["policy_revision"] == saved["revision"],
        || format!("New catalog was not saved: {saved}"),
    )?;
    let args = json!({"id":"list_fixture","revision":original["revision"],"operation":"add_rule_many",
        "field":"domain_suffix","value":"new.catalog-fixture.test","rule_index":-1});
    let preview = ui.call("rule_preview", args.clone())?;
    ensure(
        preview["ruleset"]
            .to_string()
            .contains("new.catalog-fixture.test")
            && preview["saved"] == false
            && read(ui, "list_fixture")?["ruleset"] == original["ruleset"],
        || "Catalog preview mutated its source".into(),
    )?;
    let edited = save(
        ui,
        "rule_edit",
        &saved["revision"],
        args.clone(),
        &"7".repeat(32),
    )?;
    let current = read(ui, "list_fixture")?;
    ensure(
        edited["phase"] == "saved"
            && current["ruleset"] == preview["ruleset"]
            && current["revision"] != original["revision"]
            && ui.raw("rule_preview", args)?.get("error").is_some(),
        || format!("Catalog edit did not preserve revision checks: {edited}"),
    )?;
    let unrelated = save(
        ui,
        "rule_create",
        &initial["revision"],
        json!({"id":"independent","label":"Independent","field":"domain_suffix","text":"independent.catalog-fixture.test"}),
        &"37".repeat(16),
    )?;
    ensure(unrelated["phase"] == "saved", || {
        format!("Creation failed after an unrelated policy edit: {unrelated}")
    })?;
    ensure(
        save(
            ui,
            "rule_scope",
            &edited["revision"],
            json!({"id":"list_fixture","scope":"category","expected":current["scope_revision"]}),
            &"8".repeat(32),
        )?["saved"]
            == true
            && read(ui, "list_fixture")?["ownership_scope"] == "category",
        || "Catalog scope did not save".into(),
    )?;
    let scope_conflict = save(
        ui,
        "rule_scope",
        &edited["revision"],
        json!({"id":"list_fixture","scope":"service","expected":current["scope_revision"]}),
        &"38".repeat(16),
    )?;
    ensure(
        scope_conflict["reason"] == "policy_changed"
            && read(ui, "list_fixture")?["ownership_scope"] == "category",
        || format!("A stale scope overwrote the same definition: {scope_conflict}"),
    )?;

    let mut revision = ui.call("routing_read", json!({}))?["revision"].clone();
    for (id, token, scope_token, selector) in [
        ("meta", "1", "3", "meta.example"),
        ("catalog_meta", "2", "4", "alt.example"),
    ] {
        let saved = save(
            ui,
            "rule_create",
            &revision,
            json!({"id":id,"label":id,"field":"domain_suffix","text":selector}),
            &token.repeat(32),
        )?;
        ensure(saved["phase"] == "saved", || {
            format!("Cannot create merge input {id}: {saved}")
        })?;
        let scoped = save(
            ui,
            "rule_scope",
            &saved["revision"],
            json!({"id":id,"scope":"service"}),
            &format!("{}a", scope_token.repeat(31)),
        )?;
        ensure(scoped["phase"] == "saved", || {
            format!("Cannot set scope for {id}: {scoped}")
        })?;
        revision = scoped["revision"].clone();
    }
    let routes = |excluded: &[&str]| {
        let operations = ["meta", "catalog_meta"].map(|id| json!({
            "operation":"assign","catalog":id,"network":"tcp","method":"direct","exclude_devices":excluded
        }));
        json!({"operations":operations})
    };
    let routed = save(ui, "assign", &revision, routes(&[]), &"39".repeat(16))?;
    let merge = ui.call("rule_merge_preview", json!({}))?;
    let family = &merge["families"][0];
    ensure(
        routed["phase"] == "saved"
            && merge["families"]
                .as_array()
                .is_some_and(|families| families.len() == 1)
            && family["id"] == "meta"
            && family["members"] == json!(["meta", "catalog_meta"])
            && family["compatible"] == true
            && family["conflicts"] == json!([])
            && family["routed"] == true
            && family["revision"]
                .as_str()
                .is_some_and(|value| value.len() == 64),
        || format!("Wrong merge preview: {merge}"),
    )?;
    let updated = save(
        ui,
        "assign",
        &merge["revision"],
        routes(&["192.168.47.10"]),
        &"3a".repeat(16),
    )?;
    ensure(updated["phase"] == "saved", || {
        format!("Could not update both merge input routes: {updated}")
    })?;
    let stale = save(
        ui,
        "rule_merge",
        &merge["revision"],
        json!({"id":"meta","expected":family["revision"]}),
        &"3b".repeat(16),
    )?;
    let merge = ui.call("rule_merge_preview", json!({}))?;
    let family = &merge["families"][0];
    ensure(
        updated["phase"] == "saved"
            && stale["reason"] == "policy_changed"
            && family["compatible"] == true,
        || format!("Merge used a stale plan: {updated}, {stale}, {merge}"),
    )?;
    let unrelated = read(ui, "independent")?;
    let changed = save(
        ui,
        "rule_scope",
        &unrelated["policy_revision"],
        json!({"id":"independent","scope":"category","expected":unrelated["scope_revision"]}),
        &"3c".repeat(16),
    )?;
    ensure(
        changed["phase"] == "saved" && changed["revision"] != merge["revision"],
        || format!("Independent rule did not move the policy revision: {changed}"),
    )?;
    let saved = save(
        ui,
        "rule_merge",
        &merge["revision"],
        json!({"id":"meta","expected":family["revision"]}),
        &"b".repeat(32),
    )?;
    let merged = read(ui, "meta")?;
    let policy = read_json(path)?;
    let merged_routes = policy["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["catalog"] == "meta" || row["catalog"] == "catalog_meta")
        .collect::<Vec<_>>();
    ensure(
        saved["phase"] == "saved"
            && merged_routes.len() == 1
            && merged_routes[0]["catalog"] == "meta"
            && merged_routes[0]["network"] == "tcp"
            && merged_routes[0]["exclude_devices"] == json!(["192.168.47.10"])
            && merged["ruleset"]["rules"]
                .as_array()
                .is_some_and(|rows| rows.len() == 2),
        || format!("Wrong merged catalog: {merged}"),
    )?;
    let mut change = json!({"id":"meta","revision":merged["revision"],"operation":"replace",
        "field":"domain_suffix","value":"changed.example","rule_path":"[1,0]"});
    let preview = ui.call("rule_path_preview", change.clone())?["ruleset"].clone();
    let joined = preview.to_string();
    ensure(
        joined.contains("changed.example") && joined.contains("meta.example"),
        || format!("Path preview lost a subtree: {preview}"),
    )?;
    change["rule_path"] = json!([1, 0]);
    ensure(
        save(
            ui,
            "rule_edit_path",
            &merged["policy_revision"],
            change,
            &"e".repeat(32),
        )?["saved"]
            == true
            && read(ui, "meta")?["ruleset"] == preview,
        || "Catalog path edit did not save previewed rules".into(),
    )?;
    let current = read(ui, "list_fixture")?;
    let overlap = ui.raw("rule_preview",json!({"id":"list_fixture","revision":current["revision"],
        "operation":"add_rule_many","field":"domain_suffix","value":"meta.example","rule_index":-1}))?;
    ensure(overlap["error"] == "rule_overlap", || {
        format!("Rule editor accepted overlap: {overlap}")
    })?;

    let mut policy = read_json(path)?;
    for (id, scope, rules) in [
        (
            "broad",
            "category",
            json!([{"domain_suffix":["owned.ownership.test","partial.ownership.test","visible.ownership.test"]}]),
        ),
        (
            "specific",
            "service",
            json!([{"domain_suffix":"owned.ownership.test"},{"domain_suffix":"partial.ownership.test","port":443}]),
        ),
    ] {
        let source = path.with_file_name(format!("{id}.json"));
        write_json(&source, &json!({"version":3,"rules":rules}))?;
        policy["catalogs"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":id,"path":source,"format":"source","ownership_scope":scope}));
    }
    write_json(path, &policy)?;
    let broad = read(ui, "broad")?;
    ensure(
        broad["delegation"]["hidden"] == 1
            && broad["delegation"]["conditional_fields"] == 1
            && broad["editor_ruleset"]["rules"][0]["domain_suffix"]
                == json!(["partial.ownership.test", "visible.ownership.test"]),
        || format!("Catalog delegation hid conditional records: {broad}"),
    )?;
    let mut change = json!({"id":"broad","revision":broad["revision"],"operation":"replace","field":"domain_suffix",
        "value":"partial.ownership.test\nchanged.ownership.test","rule_path":"[0]"});
    let preview = ui.call("rule_path_preview", change.clone())?;
    ensure(
        preview["ruleset"]["rules"][0]["domain_suffix"]
            .as_array()
            .is_some_and(|names| names.contains(&json!("owned.ownership.test")))
            && preview["editor_ruleset"]["rules"][0]["domain_suffix"]
                .as_array()
                .is_some_and(|names| !names.contains(&json!("owned.ownership.test"))),
        || {
            format!(
                "Delegation edit removed the owner record or exposed it in the editor: {preview}"
            )
        },
    )?;
    change["rule_path"] = json!([0]);
    ensure(
        save(
            ui,
            "rule_edit_path",
            &broad["policy_revision"],
            change,
            &"a".repeat(32),
        )?["saved"]
            == true,
        || "Delegated catalog edit failed to save".into(),
    )
}

pub(super) async fn update(root: &Path, wrapper: &Path, xray: &Path) -> io::Result<()> {
    let root = root.join("catalog-update");
    fs::create_dir(&root)?;
    let resolver = probe::resolver().await?;
    let ca = root.join("ca.pem");
    let tls = TlsAcceptor::from(Arc::new(tls::server(&root, &["local.test"])?));
    let value = Arc::new(RwLock::new("first.example.test"));
    let rules = Arc::clone(&value);
    let order = Arc::new(Mutex::new(Vec::new()));
    let events = Arc::clone(&order);
    let origin = http::spawn((HOST, 0).into(), move |peer| {
        let tls = tls.clone();
        let rules = Arc::clone(&rules);
        let events = Arc::clone(&events);
        async move {
            let mut stream = tls.accept(peer).await?;
            let request = http::request(&mut stream).await?;
            ensure(
                request.method == "GET"
                    && matches!(request.target.as_str(), "/catalog" | "/second"),
                || "Unexpected worker origin request".into(),
            )?;
            let domain = *rules.read().unwrap();
            events.lock().unwrap().push((request.target.clone(), true));
            tokio::time::sleep(Duration::from_millis(300)).await;
            events.lock().unwrap().push((request.target, false));
            http::Response::ok(encode(&json!({"version":3,"rules":[{"domain":domain}]})))
                .send(&mut stream)
                .await
        }
    })?;
    let controller = Controller::new(wrapper.to_owned(), root.clone());
    let (mut settings, mut policy, _) = controller.configure(xray, resolver.address)?;
    let worker = root.join("worker.json");
    settings["catalog_worker"] = json!(worker);
    write_json(&controller.config, &settings)?;
    for directory in ["locks", "jobs", "assets"] {
        fs::create_dir(root.join(directory))?;
    }
    write_json(
        &worker,
        &json!({"configuration":root,"lock_directory":root.join("locks"),"assets":settings["assets"],
        "controller":controller.config,"allow_shadow":true,"references":[]}),
    )?;
    policy["catalogs"] = json!([{"id":"local","format":"source","fakeip":false,"url":format!("https://{}/catalog",origin.address)}]);
    let path = controller.policy();
    write_json(&path, &policy)?;
    let mut ui = Luci::new(&controller, 10);
    ui.env.push(("SSL_CERT_FILE", ca.clone().into_os_string()));
    ensure(
        ui.call("rule_sync_status", json!({}))?["worker_phase"] == "not_started",
        || "New worker appears active before its first update".into(),
    )?;
    let stale_fetch_revision = sha(&fs::read(&path)?);
    let other = save(
        &ui,
        "rule_create",
        &json!(stale_fetch_revision),
        json!({"id":"unrelated","label":"Unrelated","field":"domain_suffix","text":"unrelated.manual-fixture.test"}),
        &"3d".repeat(16),
    )?;
    ensure(other["phase"] == "saved", || {
        format!("Could not save an independent rule before fetching: {other}")
    })?;
    let fetching = ui.call(
        "rule_fetch",
        json!({"id":"local","revision":stale_fetch_revision,"token":"f".repeat(32)}),
    )?;
    let job = fetching["job"]
        .as_str()
        .ok_or_else(|| io::Error::other("Worker did not publish a fetch job"))?;
    let fetched = ui.wait_job(job, 14, |row| row["running"] == false)?;
    ensure(
        fetched["phase"] == "ready"
            && read(&ui, "local")?["ruleset"]
                .to_string()
                .contains("first.example.test"),
        || format!("Worker did not fetch the initial catalog: {fetched}"),
    )?;
    let generation = controller.prepared()?;
    let result = (|| {
        ensure(
            controller.runtime(&["apply", &generation])?["running"] == true,
            || "Initial catalog generation is inactive".into(),
        )?;
        let receipt = root
            .join("core/services")
            .join(&generation)
            .join("owner.json");
        let owner = fs::read(&receipt)?;
        *value.write().unwrap() = "second.example.test";
        let unchecked_history = root.join("jobs/unchecked-catalog-history.json");
        fs::write(&unchecked_history, b"{invalid")?;
        let bytes = process::run(
            std::process::Command::new(wrapper)
                .args(["catalog-worker", "tick"])
                .arg(&worker)
                .env("SSL_CERT_FILE", &ca),
            38,
        )?;
        let updated: Value = serde_json::from_slice(&bytes)?;
        let status = ui.call("rule_sync_status", json!({}))?;
        let route = ui.call("routing_read", json!({}))?;
        ensure(
            updated["phase"] == "updated"
                && updated["results"][0]["applied"] == true
                && fs::read(&receipt)? == owner
                && updated["core_restarted"] == false
                && route["revision"] == route["core"]["policy_revision"]
                && route["core"]["desired_policy_matches"] == true
                && read(&ui, "local")?["ruleset"]
                    .to_string()
                    .contains("second.example.test")
                && status["worker_phase"] == "updated"
                && status["history_cleanup_deferred"] == true
                && fs::read(&unchecked_history)? == b"{invalid",
            || {
                format!(
                    "Catalog worker did not complete a live update in the same process: {updated}"
                )
            },
        )?;
        fs::remove_file(unchecked_history)?;
        let current = read(&ui, "local")?;
        let unrelated = read(&ui, "unrelated")?;
        let changed = save(
            &ui,
            "rule_scope",
            &unrelated["policy_revision"],
            json!({"id":"unrelated","scope":"category","expected":unrelated["scope_revision"]}),
            &"3e".repeat(16),
        )?;
        ensure(
            changed["phase"] == "saved" && changed["revision"] != current["policy_revision"],
            || format!("Independent scope did not change the policy: {changed}"),
        )?;
        *value.write().unwrap() = "third.example.test";
        let request = json!({"id":"local","revision":current["revision"]});
        let refreshed = save(
            &ui,
            "rule_refresh",
            &current["policy_revision"],
            request.clone(),
            &"3f".repeat(16),
        )?;
        let stale = save(
            &ui,
            "rule_refresh",
            &current["policy_revision"],
            request,
            &"40".repeat(16),
        )?;
        ensure(
            refreshed["phase"] == "saved"
                && stale["reason"] == "policy_changed"
                && read(&ui, "local")?["ruleset"]
                    .to_string()
                    .contains("third.example.test")
                && read(&ui, "unrelated")?["ownership_scope"] == "category",
            || {
                format!(
                    "Manual refresh did not preserve independent changes or reject stale source: {refreshed}, {stale}"
                )
            },
        )?;
        let mut candidate = read_json(&path)?;
        candidate["catalogs"].as_array_mut().unwrap().push(json!({
            "id":"second","format":"source","fakeip":false,"url":format!("https://{}/second",origin.address)
        }));
        write_json(&path, &candidate)?;
        order.lock().unwrap().clear();
        *value.write().unwrap() = "fourth.example.test";
        let batch = save(
            &ui,
            "rule_refresh_all",
            &json!(sha(&fs::read(&path)?)),
            json!({}),
            &"41".repeat(16),
        )?;
        let events = order.lock().unwrap();
        let expected = [
            ("/catalog".to_owned(), true),
            ("/catalog".to_owned(), false),
            ("/second".to_owned(), true),
            ("/second".to_owned(), false),
        ];
        ensure(
            batch["catalog_refresh"]["updated"] == 2 && *events == expected,
            || {
                format!(
                    "Bulk catalog refresh should finish each source before starting the next: {events:?}; {batch}"
                )
            },
        )
    })();
    let stopped = controller.runtime(&["stop"]).map(drop);
    result.and(stopped)?;
    println!(
        "LuCI catalog worker installed and updated a source over HTTPS while keeping the dataplane PID."
    );
    Ok(())
}
