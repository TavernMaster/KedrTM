use super::{command, controller_contract, frame, framed_json, sha, unframed};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

fn sample() -> Value {
    let baseline: Value =
        serde_json::from_str(include_str!("../../../qa/fixtures/baseline-r103.json")).unwrap();
    baseline["policy"].clone()
}

fn payload(policy: &Value) -> Vec<u8> {
    serde_json::to_vec(policy).unwrap()
}

fn is_private(path: &Path) -> bool {
    path.metadata().unwrap().permissions().mode() & 0o777 == 0o600
}

fn write_controller(root: &Path, policy_file: &Path) -> PathBuf {
    let settings = root.join("controller.json");
    let mut config = json!({"policy":policy_file});
    for path in [
        "core_root",
        "jobs_root",
        "policy_lock",
        "core_lock",
        "job_lock",
        "backup_root",
        "assets",
        "vault",
        "xray",
        "compatibility",
        "fakeip_cache",
    ] {
        config[path] = json!(root.join(path));
    }
    fs::write(&settings, payload(&config)).unwrap();
    settings
}

#[test]
fn system_exceptions_roundtrip_without_rewriting_catalog_routes() {
    let original = sample();
    let edit = |policy: &Value, devices: Value| {
        let request = json!({"policy":policy,"operation":{
            "operation":"system_exceptions","devices":devices
        }});
        framed_json(&mut command("policy-edit"), &request, &[])
    };
    let proxy = json!({"method":"second","ignore_rules":true});
    let devices =
        json!({"192.168.47.2":proxy,"192.168.47.5":{"method":"first","ignore_rules":false}});
    let saved = edit(&original, devices.clone());
    assert_eq!(saved["policy"]["system_exceptions"], devices);
    assert_eq!(saved["policy"]["assignments"], original["assignments"]);
    assert_eq!(edit(&saved["policy"], json!({}))["policy"], original);
    for invalid in [
        json!({"192.168.48.2":proxy}),
        json!({"192.168.47.255":proxy}),
        json!({"192.168.47.2":{"method":"missing","ignore_rules":true}}),
        json!({"192.168.47.2":{"method":"direct","ignore_rules":true}}),
        json!({"192.168.47.2":{"method":"third","ignore_rules":true}}),
        json!({"192.168.47.2":{"method":"first","ignore_rules":"true"}}),
        json!({"192.168.47.2":{"method":"first","ignore_rules":true,"extra":false}}),
    ] {
        assert!(edit(&original, invalid).get("error").is_some());
    }
}

#[test]
fn quic_modes_roundtrip_without_changing_the_other_transport() {
    let original = sample();
    let edit = |policy: &Value, mode: Value| {
        let request = json!({"policy":policy,"operation":{
            "operation":"assign","catalog":"service","network":"udp","method":"second",
            "quic_mode":mode
        }});
        framed_json(&mut command("policy-edit"), &request, &[])
    };
    let off = edit(&original, json!("off"));
    assert_eq!(off["policy"]["assignments"][2]["force_tcp"], true);
    let on = edit(&off["policy"], json!("on"));
    let mut expected = original.clone();
    expected["assignments"][2]["quic_mode"] = json!("on");
    assert_eq!(on["policy"], expected);
    assert_eq!(edit(&expected, json!("auto"))["policy"], original);

    let mut shared = original.clone();
    shared["assignments"].as_array_mut().unwrap().remove(1);
    shared["assignments"][1]
        .as_object_mut()
        .unwrap()
        .remove("network");
    shared["assignments"][1]["quic_mode"] = json!("on");
    let split = edit(&shared, json!("auto"));
    assert_eq!(split["policy"]["assignments"][1]["network"], "tcp");
    assert!(split["policy"]["assignments"][1].get("quic_mode").is_none());
    assert_eq!(
        split["policy"]["assignments"][2],
        original["assignments"][2]
    );

    for mode in [json!("invalid"), json!(true), Value::Null] {
        assert!(edit(&original, mode)["error"].is_string());
    }
}

#[test]
fn distribution_is_opt_in_and_reset_restores_the_original_assignment() {
    let original = sample();
    let edit = |policy: &Value, mode: Value| {
        let request = json!({"policy":policy,"operation":{
            "operation":"assign","catalog":"service","network":"tcp","method":"first",
            "balance_mode":mode
        }});
        framed_json(&mut command("policy-edit"), &request, &[])
    };
    let edited = edit(&original, json!("distribution"));
    let mut expected = original.clone();
    expected["assignments"][1]["balance_mode"] = json!("distribution");
    assert_eq!(edited["policy"], expected);
    assert_eq!(edit(&expected, Value::Null)["policy"], original);
    for mode in ["latency", "stability", "round_robin", "invalid"] {
        assert!(edit(&original, json!(mode))["error"].is_string());
    }
}

#[test]
fn stored_proxy_modes_are_converted_without_invalidating_the_original_revision() {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("policy.json");
    for mode in [
        "latency",
        "stability",
        "round_robin",
        "priority",
        "distribution",
    ] {
        let mut policy = sample();
        policy["assignments"][1]["balance_mode"] = json!(mode);
        let before = payload(&policy);
        fs::write(&path, &before).unwrap();
        let draft = work.path().join(format!("{mode}.json"));
        let request = json!({"path":path, "revision":sha(&before), "destination":draft,
            "operations":[{"operation":"unassign_rule","catalog":"local"}]});
        let preview = framed_json(&mut command("policy-draft"), &request, &[]);
        assert_eq!(preview["base_revision"], sha(&before));
        let next: Value = serde_json::from_slice(&fs::read(&draft).unwrap()).unwrap();
        assert_eq!(next["assignments"], preview["public"]["assignments"]);
        let row = &next["assignments"][0];
        assert_eq!(row["catalog"], "service");
        match mode {
            "latency" | "stability" => assert!(row.get("balance_mode").is_none()),
            "priority" => assert_eq!(row["balance_mode"], "priority"),
            _ => assert_eq!(row["balance_mode"], "distribution"),
        }
        assert_eq!(fs::read(&path).unwrap(), before);
    }
}

#[test]
fn journal_edits_and_pins_preserve_sources_and_reject_stale_previews() {
    let work = tempfile::tempdir().unwrap();
    let file = work.path().join("policy.json");
    let settings = write_controller(work.path(), &file);
    let mut policy = sample();
    policy["catalogs"] = json!([]);
    policy["assignments"] = json!([]);
    fs::write(&file, payload(&policy)).unwrap();
    let rpc = |method: &str, request: Value| {
        unframed(
            command("luci-rpc").arg(&settings).args(["call", method]),
            &[request],
        )
    };
    let save = |action: &str, args: &Value, revision: &Value, token: &str| {
        let job = rpc(
            "job_submit",
            json!({"action":action,"revision":revision,
            "arguments":args.to_string(),"apply":false,"token":token.repeat(32)}),
        );
        assert!(job["job"].is_string(), "{job}");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let status = rpc("job_status", json!({"job":job["job"]}));
            if status["running"] == false {
                assert_eq!(status["phase"], "saved", "{status}");
                break;
            }
            assert!(Instant::now() < deadline, "{status}");
            thread::sleep(Duration::from_millis(20));
        }
    };
    let id = "list_journal";
    save(
        "rule_create",
        &json!({"id":id,"label":"Journal","field":"mixed",
        "text":"keep.example\n192.0.2.0/24"}),
        &json!(sha(&payload(&policy))),
        "a",
    );
    let read = || rpc("rule_read", json!({"id":id}));
    let detail = read();
    let edit = json!({"id":id, "revision":detail["revision"], "operation":"user_addresses",
        "field":"mixed", "value":"keep.example\n192.0.2.0/24\n=www.example", "rule_index":-1});
    let preview = rpc("rule_preview", edit.clone());
    assert_eq!(
        preview["policy_revision"], detail["policy_revision"],
        "{preview}"
    );
    save("rule_edit", &edit, &preview["policy_revision"], "b");
    assert_eq!(
        read()["user_rules"],
        json!([
            {"domain":["www.example"]},{"domain_suffix":["keep.example"]},{"ip_cidr":["192.0.2.0/24"]}
        ])
    );
    assert!(rpc("rule_preview", edit)["error"].is_string());
    let current: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(current["assignments"], policy["assignments"]);

    let other = "list_other";
    save(
        "rule_create",
        &json!({"id":other,"label":"Other","field":"mixed","text":"other.example"}),
        &read()["policy_revision"],
        "c",
    );
    let before = fs::read(&file).unwrap();
    let original = read()["user_rules"].clone();
    let address = "192.0.2.7";
    let pin = |owner: &str, clear: bool, token: &str| {
        save(
            "rule_pin",
            &json!({"id":owner,"address":address,"clear":clear}),
            &read()["policy_revision"],
            token,
        );
        assert_eq!(read()["user_rules"], original);
    };
    pin(other, false, "d");
    let other_rule = || rpc("rule_read", json!({"id":other}));
    assert_eq!(other_rule()["journal_addresses"], json!([address]));
    let inventory = rpc("routing_read", json!({}));
    assert!(
        inventory["categories"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| { row["id"] == other && row["journal_addresses"] == json!([address]) })
    );
    pin(id, false, "e");
    assert_eq!(read()["journal_addresses"], json!([address]));
    assert!(other_rule().get("journal_addresses").is_none());
    pin(id, true, "f");
    assert_eq!(fs::read(&file).unwrap(), before);

    let stale = read()["revision"].clone();
    pin(id, false, "1");
    let edit_list = |revision: Value, value: &str| {
        json!({"id":id, "revision":revision,
        "operation":"user_addresses", "field":"mixed_with_journal", "value":value, "rule_index":-1})
    };
    let manual = "keep.example\n192.0.2.0/24\n=www.example\nnew.example";
    assert!(rpc("rule_preview", edit_list(stale, manual))["error"].is_string());
    let edit = edit_list(read()["revision"].clone(), &format!("{manual}\n{address}"));
    let preview = rpc("rule_preview", edit.clone());
    save("rule_edit", &edit, &preview["policy_revision"], "2");
    let pinned = read();
    assert_eq!(pinned["journal_addresses"], json!([address]));
    assert_eq!(
        pinned["user_rules"],
        json!([{"domain":["www.example"]},
        {"domain_suffix":["keep.example","new.example"]},{"ip_cidr":["192.0.2.0/24"]}])
    );
    let remove = edit_list(pinned["revision"].clone(), manual);
    let preview = rpc("rule_preview", remove.clone());
    assert_eq!(read(), pinned);
    save("rule_edit", &remove, &preview["policy_revision"], "3");
    let updated = read();
    assert!(updated.get("journal_addresses").is_none());
    assert_eq!(updated["user_rules"], pinned["user_rules"]);
}

#[test]
fn adds_replaces_and_resets_icons_independently_of_routing() {
    const ICON: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAACklEQVR4nGMAAQAABQABDQottAAAAABJRU5ErkJggg==";
    const REPLACEMENT: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4L6/3HwAFuQJMzAlEBQAAAABJRU5ErkJggg==";
    let work = tempfile::tempdir().unwrap();
    let root = work.path();
    let mut policy = sample();
    policy["catalogs"] = json!([]);
    policy["assignments"] = json!([]);
    policy["methods"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"list_icon","kind":"warp","interface":"icon_warp"}));
    let original = payload(&policy);
    let policy_file = root.join("policy.json");
    fs::write(&policy_file, &original).unwrap();
    let settings = write_controller(root, &policy_file);
    let rpc = |method: &str, request: Value| {
        unframed(
            command("luci-rpc").arg(&settings).args(["call", method]),
            &[request],
        )
    };
    let mut rule = json!({"id":"list_icon","label":"Rule with icon","field":"domain_suffix",
        "text":"icon.example","icon":"data:image/svg+xml,<svg/>"});
    let submit = |args: &Value| {
        rpc(
            "job_submit",
            json!({"action":"rule_create","revision":sha(&original),
            "arguments":args.to_string(),"apply":false,"token":"a".repeat(32)}),
        )
    };
    assert_eq!(submit(&rule), json!({"error":"Invalid rule icon"}));
    assert_eq!(fs::read(&policy_file).unwrap(), original);

    rule["icon"] = json!(ICON);
    let submitted = submit(&rule);
    let job = submitted["job"]
        .as_str()
        .unwrap_or_else(|| panic!("{submitted}"));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let status = rpc("job_status", json!({"job":job}));
        if status["running"] == false {
            assert_eq!(status["phase"], "saved", "{status}");
            break;
        }
        assert!(Instant::now() < deadline, "{status}");
        thread::sleep(Duration::from_millis(20));
    }
    let saved: Value = serde_json::from_slice(&fs::read(&policy_file).unwrap()).unwrap();
    assert_eq!(saved["catalogs"][0]["icon"], ICON);
    let routing = rpc("routing_read", json!({}));
    let descriptor = &routing["categories"][0];
    assert_eq!(descriptor["id"], "list_icon", "{routing}");
    assert_eq!(descriptor["icon_sha256"], sha(ICON.as_bytes()));
    assert!(descriptor.get("icon").is_none());
    assert_eq!(
        rpc("rule_icon", json!({"id":"list_icon"})),
        json!({"data":ICON,"sha256":descriptor["icon_sha256"]})
    );

    let original_hash = sha(ICON.as_bytes());
    let replacement_hash = sha(REPLACEMENT.as_bytes());
    let unchanged = fs::read(&policy_file).unwrap();
    let save_icon = |target: &str, hash: &str, data: &str| {
        rpc(
            "icon_save",
            json!({"target":target,"id":"list_icon","sha256":hash,"data":data}),
        )
    };
    assert_eq!(
        save_icon("rule", &original_hash, "data:image/svg+xml,<svg/>"),
        json!({"error":"Invalid rule icon"})
    );
    assert!(!root.join("icons.json").exists());
    assert_eq!(
        save_icon("rule", &original_hash, REPLACEMENT),
        json!({"saved":true,"sha256":replacement_hash})
    );
    assert_eq!(
        save_icon("rule", &original_hash, ""),
        json!({"error":"Icon changed; reload before saving"})
    );
    assert_eq!(
        save_icon("proxy", "", ICON),
        json!({"saved":true,"sha256":original_hash})
    );
    let routed = rpc("routing_read", json!({}));
    assert_eq!(routed["categories"][0]["icon_sha256"], replacement_hash);
    let proxy = routed["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "list_icon")
        .unwrap();
    assert_eq!(proxy["icon_sha256"], original_hash);
    assert!(proxy.get("icon").is_none());
    assert_eq!(
        rpc("proxy_icon", json!({"id":"list_icon"})),
        json!({"data":ICON,"sha256":original_hash})
    );
    assert_eq!(
        rpc("rule_icon", json!({"id":"list_icon"})),
        json!({"data":REPLACEMENT,"sha256":replacement_hash})
    );
    assert_eq!(
        save_icon("rule", &replacement_hash, ""),
        json!({"saved":true,"sha256":null})
    );
    assert_eq!(
        save_icon("proxy", &original_hash, ""),
        json!({"saved":true,"sha256":null})
    );
    assert!(
        rpc("routing_read", json!({}))["categories"][0]
            .get("icon_sha256")
            .is_none()
    );
    assert_eq!(
        rpc("rule_icon", json!({"id":"list_icon"})),
        json!({"error":"Rule icon not found"})
    );
    assert_eq!(
        rpc("proxy_icon", json!({"id":"list_icon"})),
        json!({"error":"Proxy icon not found"})
    );
    assert_eq!(
        save_icon("rule", "", ICON),
        json!({"saved":true,"sha256":original_hash})
    );
    assert!(is_private(&root.join("icons.json")));
    assert_eq!(fs::read(&policy_file).unwrap(), unchanged);
}

#[test]
fn edits_user_rule_details_together_without_touching_routes() {
    const ICON: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAACklEQVR4nGMAAQAABQABDQottAAAAABJRU5ErkJggg==";
    let work = tempfile::tempdir().unwrap();
    let file = work.path().join("policy.json");
    let settings = write_controller(work.path(), &file);
    let mut policy = sample();
    policy["catalogs"][0]["label"] = json!("Protected");
    policy["catalogs"][1]["user_created"] = json!(true);
    policy["catalogs"][1]["label"] = json!("Original");
    policy["catalogs"][1]["collection"] = json!("Custom");
    let original = payload(&policy);
    fs::write(&file, &original).unwrap();
    let rpc = |method: &str, request: Value| {
        unframed(
            command("luci-rpc").arg(&settings).args(["call", method]),
            &[request],
        )
    };
    let read = || {
        rpc("routing_read", json!({}))["categories"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "service")
            .unwrap()
            .clone()
    };
    let before = read();
    let save = |changes: Value| {
        let mut args = json!({"id":"service","revision":before["details_revision"],
            "label":"  Новое имя  ","collection":"  Видео  ","icon":ICON});
        args.as_object_mut()
            .unwrap()
            .extend(changes.as_object().unwrap().clone());
        rpc("rule_details_save", args)
    };
    for bad in [
        json!({"id":"local"}),
        json!({"label":" "}),
        json!({"label":"a".repeat(120)}),
        json!({"collection":"a".repeat(65)}),
        json!({"collection":" "}),
        json!({"icon":"not-png"}),
        json!({"path":"/tmp/ignored"}),
    ] {
        assert!(save(bad)["error"].is_string());
    }
    assert_eq!(
        save(json!({"label":"PROTECTED"}))["error"],
        "duplicate_rule_name"
    );
    assert_eq!(read(), before);
    let saved = save(json!({}));
    assert_eq!(saved["saved"], true, "{saved}");
    let after = read();
    assert_eq!(after["label"], "Новое имя");
    assert_eq!(after["collection"], "Видео");
    assert_eq!(after["icon_sha256"], sha(ICON.as_bytes()));
    assert_eq!(after["details_revision"], saved["rule"]["details_revision"]);
    assert!(after.get("icon").is_none());
    for key in [
        "tcp",
        "udp",
        "id",
        "routing_revision",
        "ownership_scope",
        "fakeip",
    ] {
        assert_eq!(before[key], after[key]);
    }
    assert_eq!(
        rpc("read", json!({}))["catalogs"][1]["label"],
        after["label"]
    );
    assert_eq!(save(json!({"icon":""}))["error"], "policy_changed");
    let moved = rpc(
        "rule_details_save",
        json!({"id":"service","revision":after["details_revision"],
        "label":after["label"],"collection":"Streaming"}),
    );
    assert_eq!(moved["rule"]["icon_sha256"], after["icon_sha256"]);
    assert_eq!(read()["collection"], "Streaming");
    let reset = save(json!({"revision":moved["rule"]["details_revision"], "icon":""}));
    assert_eq!(reset["saved"], true);
    assert!(read().get("icon_sha256").is_none());
    assert!(is_private(&work.path().join("rule-details.json")));
    assert_eq!(fs::read(&file).unwrap(), original);
}

#[test]
fn saves_catalog_fakeip_without_changing_assignments_and_rejects_stale_toggles() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path();
    let policy_file = root.join("policy.json");
    let mut original = sample();
    original["catalogs"][1]
        .as_object_mut()
        .unwrap()
        .remove("fakeip");
    let before = payload(&original);
    fs::write(&policy_file, &before).unwrap();
    let settings = write_controller(root, &policy_file);
    let rpc = |method: &str, request: Value| {
        unframed(
            command("luci-rpc").arg(&settings).args(["call", method]),
            &[request],
        )
    };
    fn service(view: &Value) -> &Value {
        view["categories"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "service")
            .unwrap()
    }
    let operation =
        |enabled| json!({"operation":"set_catalog_fakeip","catalog":"service","enabled":enabled});
    let view = rpc("routing_read", json!({}));
    assert!(service(&view).get("fakeip").is_none());
    let draft = rpc(
        "routing_preview",
        json!({"operations":json!([operation(false)]).to_string()}),
    );
    assert_eq!(draft["changed"], true);
    assert_eq!(service(&draft)["fakeip"], false);
    assert_eq!(service(&draft)["tcp"], service(&view)["tcp"]);
    assert_eq!(service(&draft)["udp"], service(&view)["udp"]);
    assert_ne!(
        service(&draft)["routing_revision"],
        service(&view)["routing_revision"]
    );
    assert_eq!(fs::read(&policy_file).unwrap(), before);

    let save = |view: &Value, enabled, token: &str| {
        let args = json!({"operations":[operation(enabled)],
            "expected":{"service":service(view)["routing_revision"]}});
        let submitted = rpc(
            "job_submit",
            json!({"action":"assign","revision":view["revision"],
                "arguments":args.to_string(),"apply":false,"token":token.repeat(32)}),
        );
        if submitted.get("error").is_some() {
            return submitted;
        }
        let job = submitted["job"]
            .as_str()
            .unwrap_or_else(|| panic!("{submitted}"));
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let status = rpc("job_status", json!({"job":job}));
            if status["running"] == false {
                return status;
            }
            assert!(Instant::now() < deadline, "{status}");
            thread::sleep(Duration::from_millis(20));
        }
    };
    let saved_policy =
        || serde_json::from_slice::<Value>(&fs::read(&policy_file).unwrap()).unwrap();
    assert_eq!(save(&view, false, "a")["phase"], "saved");
    original["catalogs"][1]["fakeip"] = json!(false);
    assert_eq!(saved_policy(), original);
    assert_eq!(save(&view, true, "b"), json!({"error":"policy_changed"}));
    let updated = rpc("routing_read", json!({}));
    assert_eq!(save(&updated, true, "c")["phase"], "saved");
    original["catalogs"][1]["fakeip"] = json!(true);
    assert_eq!(saved_policy(), original);
}

#[test]
fn preserves_archived_policy_edits() {
    let mut policy = sample();
    let edits = controller_contract()["policy_edits"].as_array().unwrap();
    assert_eq!(edits.len(), 8);
    for case in edits {
        let operation = &case["operation"];
        let request = json!({"policy":policy,"operation":operation});
        let edited = framed_json(&mut command("policy-edit"), &request, &[]);
        assert_eq!(edited, case["expected"], "{operation}");
        if operation["operation"] == "public" {
            let last = edited["methods"].as_array().unwrap().last().unwrap();
            assert!(last.get("credential_ref").is_none());
            assert_eq!(last["credential_configured"], true);
        } else {
            policy = edited["policy"].clone();
        }
    }
    let local = policy["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["catalog"] == "local")
        .collect::<Vec<_>>();
    assert_eq!(
        local,
        [&json!({"catalog":"local","network":"udp","method":"direct"})]
    );
    assert_eq!(
        policy["network"]["dns"]["upstream"]["server"],
        "xn--bcher-kva.example"
    );
    let removal = json!({"policy":policy,"operation":{"operation":"remove_method","id":"first"}});
    assert!(
        framed_json(&mut command("policy-edit"), &removal, &[])
            .get("error")
            .is_some()
    );
}

#[test]
fn previews_and_writes_a_private_draft_without_modifying_the_policy() {
    let work = tempfile::tempdir().unwrap();
    let policy = work.path().join("policy.json");
    let original = sample();
    let before = payload(&original);
    fs::write(&policy, &before).unwrap();
    let mut request = json!({"path":policy,"revision":sha(&before),
        "operations":[{"operation":"unassign_rule","catalog":"local"}]});
    let preview = framed_json(&mut command("policy-draft"), &request, &[]);
    assert_eq!(preview["base_revision"], sha(&before));
    assert_eq!(preview["changed"], true);
    assert_eq!(preview["saved"], false);
    assert_eq!(preview["applied"], false);
    assert!(preview["public"]["catalogs"][0].get("path").is_none());
    assert_eq!(
        preview["public"]["catalogs"][0]["distribution_hidden"],
        true
    );
    assert!(
        preview["public"]["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["catalog"] != "local")
    );
    assert_eq!(fs::read(&policy).unwrap(), before);

    let draft = work.path().join("candidate.json");
    request["destination"] = json!(draft);
    assert_eq!(
        framed_json(&mut command("policy-draft"), &request, &[]),
        preview
    );
    let written = fs::read(&draft).unwrap();
    assert_eq!(preview["revision"], sha(&written));
    assert!(is_private(&draft));
    let draft_policy: Value = serde_json::from_slice(&written).unwrap();
    assert_eq!(
        draft_policy["catalogs"][0]["path"],
        original["catalogs"][0]["path"]
    );
    assert!(
        framed_json(&mut command("policy-draft"), &request, &[])
            .get("errno")
            .is_some()
    );
    request.as_object_mut().unwrap().remove("destination");
    request["revision"] = json!("c".repeat(64));
    assert!(
        framed_json(&mut command("policy-draft"), &request, &[])
            .get("error")
            .is_some()
    );
    assert_eq!(fs::read(&policy).unwrap(), before);
}

struct Store {
    path: PathBuf,
    lock: PathBuf,
    backups: PathBuf,
}

impl Store {
    fn request(&self, data: &[u8], revision: Option<&str>) -> Value {
        json!({"path":self.path,"lock":self.lock,"backup_root":self.backups,
            "revision":revision,"validated_revision":revision,"size":data.len()})
    }

    fn save(&self, data: &[u8], revision: Option<&str>) -> Value {
        framed_json(
            &mut command("policy-store"),
            &self.request(data, revision),
            data,
        )
    }

    fn lock_held(&self) -> bool {
        let file = match File::open(&self.lock) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return false,
            Err(error) => panic!("{}: {error}", self.lock.display()),
        };
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            // Release this probe even if another test has forked with its descriptor.
            file.unlock().unwrap();
            return false;
        }
        assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
        true
    }

    fn kill_incomplete_writer(&self, data: &[u8], revision: &str) {
        let mut child = command("policy-store").spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let partial = frame(&self.request(data, Some(revision)), &data[..data.len() - 2]);
        stdin.write_all(&partial).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !self.lock_held() {
            thread::sleep(Duration::from_millis(10));
        }
        let acquired = self.lock_held();
        let killed = child.kill();
        let status = child.wait().unwrap();
        drop(stdin);
        assert!(acquired, "writer did not acquire the policy lock");
        killed.unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        assert!(!self.lock_held());
    }
}

fn variant(label: &str) -> Vec<u8> {
    let mut policy = sample();
    policy["methods"][0]["label"] = json!(label);
    payload(&policy)
}

#[test]
fn preserves_policy_bytes_on_abort_and_commits_only_one_competing_writer() {
    let work = tempfile::tempdir().unwrap();
    let store = Store {
        path: work.path().join("config/policy.json"),
        lock: work.path().join("policy.lock"),
        backups: work.path().join("backups"),
    };
    let mut original = serde_json::to_vec_pretty(&sample()).unwrap();
    original.push(b'\n');
    let revision = sha(&original);
    assert_eq!(
        store.save(&original, None),
        json!({"saved":true,"changed":true,
        "revision":revision,"runtime_changed":false})
    );
    assert_eq!(fs::read(&store.path).unwrap(), original);
    assert!(is_private(&store.path));
    let unchanged = store.save(&payload(&sample()), Some(&revision));
    assert_eq!(unchanged["changed"], false);
    assert_eq!(unchanged["revision"], revision);
    assert!(!store.backups.exists());

    let first = variant("Вариант 1");
    store.kill_incomplete_writer(&first, &revision);
    assert_eq!(fs::read(&store.path).unwrap(), original);
    assert!(!store.backups.exists());
    assert!(
        fs::read_dir(store.path.parent().unwrap())
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".kedrtm-policy-"))
    );

    let held = File::options()
        .read(true)
        .write(true)
        .open(&store.lock)
        .unwrap();
    let fd = held.as_raw_fd();
    assert_eq!(unsafe { libc::flock(fd, libc::LOCK_EX) }, 0);
    assert!(store.save(&first, Some(&revision)).get("error").is_some());
    let mut request = store.request(&first, Some(&revision));
    request["lock_fd"] = json!(fd);
    let mut writer = command("policy-store");
    // Only this child inherits the descriptor. The parent retains ownership of the lock.
    unsafe {
        writer.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    assert_eq!(framed_json(&mut writer, &request, &first)["changed"], true);
    assert_eq!(fs::read(&store.path).unwrap(), first);
    assert!(store.lock_held());
    drop(held);
    // Other contract tests may be between fork and exec with the CLOEXEC descriptor.
    let deadline = Instant::now() + Duration::from_secs(1);
    while store.lock_held() {
        assert!(
            Instant::now() < deadline,
            "the inherited policy lock stayed held"
        );
        thread::sleep(Duration::from_millis(10));
    }

    let choices = [variant("Вариант 2"), variant("Вариант 3")];
    let race_revision = sha(&first);
    let barrier = Barrier::new(2);
    let results = thread::scope(|scope| {
        let writers = choices.each_ref().map(|choice| {
            scope.spawn(|| {
                barrier.wait();
                store.save(choice, Some(&race_revision))
            })
        });
        writers.map(|writer| writer.join().unwrap())
    });
    let committed = results
        .iter()
        .filter(|result| result["saved"] == true)
        .collect::<Vec<_>>();
    assert_eq!(committed.len(), 1, "{results:?}");
    assert_eq!(committed[0]["changed"], true);
    let current = fs::read(&store.path).unwrap();
    assert_eq!(committed[0]["revision"], sha(&current));
    assert!(choices.contains(&current));
    let mut saved = fs::read_dir(&store.backups)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            assert!(is_private(&path));
            fs::read(path).unwrap()
        })
        .collect::<Vec<_>>();
    let mut expected = [original.clone(), first];
    saved.sort();
    expected.sort();
    assert_eq!(saved, expected);
    assert!(
        store
            .save(&original, Some(&revision))
            .get("error")
            .is_some()
    );
}
