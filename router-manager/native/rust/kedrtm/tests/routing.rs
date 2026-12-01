use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};

fn baseline() -> Value {
    let mut fixture: Value =
        serde_json::from_str(include_str!("../../qa/fixtures/baseline-r103.json")).unwrap();
    fixture.as_object_mut().unwrap().remove("expected");
    fixture
}

fn evaluate(mut fixture: Value, flows: Value) -> Value {
    fixture["flows"] = flows;
    let mut child = Command::new(env!("CARGO_BIN_EXE_kedrtm-rust"))
        .arg("route-match")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&fixture).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn keeps_catalog_order_and_independent_protocol_chains() {
    let mut fixture = baseline();
    fixture["policy"]["catalogs"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"catalog_category_other", "path":"/tmp/category.json", "format":"source"
        }));
    fixture["policy"]["assignments"]
        .as_array_mut()
        .unwrap()
        .insert(
            0,
            json!({
                "catalog":"catalog_category_other", "method":"third"
            }),
        );
    fixture["sources"]["catalog_category_other"] =
        json!({"version":2,"rules":[{"domain_suffix":"test"}]});
    let result = evaluate(
        fixture,
        json!([
            {"network":"tcp","domain":"status.example.test"},
            {"network":"tcp","domain":"Game.Example.Test"},
            {"network":"udp","domain":"game.example.test","destination_port":3074},
            {"network":"tcp","domain":"other.test"},
            {"network":"icmp","domain":"game.example.test"},
            {"network":"udp","domain":"game.example.test","destination_port":443,"protocol":"dns"},
            {"network":"udp","domain":"game.example.test","destination_port":443},
            {"network":"udp","domain":"game.example.test","destination_port":8445,"protocol":"quic"}
        ]),
    );
    assert_eq!(
        result["result"],
        json!([
            {"action":"direct","catalog":"local"},
            {"action":"chain","catalog":"service","group":"kedrtm-chain-tcp-service","candidates":["first","second","third"],"kill_switch":true,"passive_tcp":true},
            {"action":"chain","catalog":"service","group":"kedrtm-chain-udp-service","candidates":["second","first"],"kill_switch":false,"passive_tcp":false},
            {"action":"proxy","catalog":"catalog_category_other","method":"third"},
            {"action":"direct"}, {"action":"dns"}, {"action":"reject"}, {"action":"reject"}
        ])
    );
}

#[test]
fn combines_addresses_ports_and_logical_conditions() {
    let mut fixture = baseline();
    fixture["policy"]["network"]["block_quic"] = json!(false);
    fixture["policy"]["assignments"][1]["exclude_devices"] = json!(["192.168.47.2"]);
    fixture["sources"]["service"]["rules"].as_array_mut().unwrap().push(json!({
        "type":"logical","mode":"and","rules":[
            {"domain_regex":"^v6\\.example$", "ip_cidr":["2001:db8:7::/64","192.0.2.11/32"]},
            {"source_ip_cidr":"192.168.47.0/24","source_port":1000,"source_port_range":"2000:2003","port_range":":3000"},
            {"type":"logical","mode":"or","invert":true,"rules":[{"port":22},{"port":23}]}
        ]
    }));
    let flows = json!([
        {"network":"tcp","destination":"192.0.2.9","destination_port":8443},
        {"network":"tcp","destination":"192.0.2.9","destination_port":8446},
        {"network":"udp","destination":"192.0.2.9","destination_port":8443},
        {"network":"tcp","destination":"2001:db8:7::1","source":"192.168.47.3","source_port":2001,"destination_port":3000},
        {"network":"tcp","domain":"v6.example","source":"192.168.47.3","source_port":1000,"destination_port":22},
        {"network":"tcp","domain":"v6.example","source":"192.168.47.3","source_port":1000,"destination_port":21},
        {"network":"tcp","domain":"example.test","source":"192.168.47.2","destination_port":21},
        {"network":"tcp","resolved_destinations":["203.0.113.14","2001:db8:7::1"],"source":"192.168.47.3","source_port":1000,"destination_port":3000}
    ]);
    let result = evaluate(fixture, flows);
    let actions = result["result"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["action"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        actions,
        [
            "chain", "direct", "direct", "chain", "direct", "chain", "direct", "chain"
        ]
    );
    assert_eq!(result["result"][6]["catalog"], "service");
    assert!(result["result"][2].get("catalog").is_none());
}

#[test]
fn splits_tcp_only_candidates_and_keeps_force_tcp_rejection() {
    let mut fixture = baseline();
    fixture["policy"]["network"]["block_quic"] = json!(false);
    fixture["policy"]["methods"].as_array_mut().unwrap().push(json!({
        "id":"http_proxy","kind":"http","managed":true,"credential_ref":"c_00000000000000000000000000000000"
    }));
    let assignments = fixture["policy"]["assignments"].as_array_mut().unwrap();
    assignments.pop();
    assignments[1] = json!({"catalog":"service","method":"http_proxy","failover":["http_proxy","first"],"kill_switch":true,"force_tcp":true});
    let result = evaluate(
        fixture,
        json!([
            {"network":"tcp","domain":"example.test","destination_port":443},
            {"network":"udp","domain":"example.test","destination_port":443},
            {"network":"udp","domain":"example.test","destination_port":53}
        ]),
    );
    let routes = result["result"].as_array().unwrap();
    assert_eq!(routes[0]["candidates"], json!(["http_proxy", "first"]));
    assert_eq!(routes[0]["passive_tcp"], true);
    assert_eq!(routes[1]["action"], "reject");
    assert_eq!(routes[2]["candidates"], json!(["first"]));
    assert_eq!(routes[2]["passive_tcp"], false);
}

#[test]
fn rule_switch_filters_only_one_protocol_and_uses_direct_when_empty() {
    let mut fixture = baseline();
    let flows = json!([
        {"network":"tcp","domain":"game.example.test"},
        {"network":"udp","domain":"game.example.test","destination_port":3074}
    ]);
    fixture["policy"]["assignments"][1]["disabled_methods"] = json!(["first"]);
    let result = evaluate(fixture.clone(), flows.clone());
    assert_eq!(
        result["result"][0]["candidates"],
        json!(["second", "third"])
    );
    assert_eq!(result["result"][0]["kill_switch"], true);
    assert_eq!(
        result["result"][1]["candidates"],
        json!(["second", "first"])
    );

    fixture["policy"]["assignments"][1]["disabled_methods"] = json!(["first", "second", "third"]);
    let result = evaluate(fixture.clone(), flows.clone());
    assert_eq!(
        result["result"][0],
        json!({"action":"direct","catalog":"service"})
    );
    assert_eq!(
        result["result"][1]["candidates"],
        json!(["second", "first"])
    );

    fixture["policy"]["assignments"][1]["disabled_methods"] = json!(["first", "first"]);
    assert!(evaluate(fixture.clone(), flows.clone())["error"].is_string());
    fixture["policy"]["assignments"][1]["disabled_methods"] = json!(["direct"]);
    assert!(evaluate(fixture.clone(), flows.clone())["error"].is_string());

    fixture["policy"]["assignments"][1] =
        json!({"catalog":"service","method":"first","network":"tcp","disabled_methods":["first"]});
    assert_eq!(
        evaluate(fixture, flows)["result"][0],
        json!({"action":"direct","catalog":"service"})
    );
}
