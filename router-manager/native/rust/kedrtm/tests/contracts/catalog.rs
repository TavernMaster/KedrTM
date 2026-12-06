use super::{command, controller_contract, exchange, framed, framed_json, sha, unframed};
use flate2::{Compression, write::ZlibEncoder};
use serde_json::{Map, Value, json};
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

fn assets() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../assets/catalogs")
        .canonicalize()
        .unwrap()
}

fn read_catalog(path: &Path, format: &str) -> Value {
    unframed(command("catalog-read").arg(format).arg(path), &[])
}

fn normalize(document: &Value) -> Value {
    fn rule(row: &Value) -> Value {
        let mut result = Map::new();
        for (field, value) in row.as_object().unwrap() {
            match field.as_str() {
                "rules" => {
                    result.insert(
                        field.clone(),
                        Value::Array(children(value).map(rule).collect()),
                    );
                }
                "type" | "mode" | "invert" => {
                    if *value != false && *value != "default" && *value != "" {
                        result.insert(field.clone(), value.clone());
                    }
                }
                field => {
                    let mut values = value
                        .as_array()
                        .cloned()
                        .unwrap_or_else(|| vec![value.clone()]);
                    if field == "query_type" {
                        for value in &mut values {
                            match value.as_str() {
                                Some("A") => *value = json!(1),
                                Some("AAAA") => *value = json!(28),
                                _ => (),
                            }
                        }
                    }
                    values.sort_by(|left, right| match (left.as_u64(), right.as_u64()) {
                        (Some(left), Some(right)) => left.cmp(&right),
                        _ => left.as_str().unwrap().cmp(right.as_str().unwrap()),
                    });
                    result.insert(field.to_owned(), values.into());
                }
            }
        }
        result.into()
    }

    json!([
        document["version"],
        children(&document["rules"]).map(rule).collect::<Vec<_>>()
    ])
}

fn children(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().unwrap().iter()
}

fn route(path: &Path, format: &str, flows: &[Value]) -> Value {
    unframed(
        &mut command("route-match"),
        &[json!({
            "policy":{
                "version":1,"network":{"wan":"wan0","lan_ipv4":["192.168.47.0/24"]},
                "methods":[{"id":"egress","kind":"warp","interface":"warp0"}],
                "catalogs":[{"id":"fixture","path":path,"format":format}],
                "assignments":[{"catalog":"fixture","method":"egress"}],
            },
            "flows": flows,
        })],
    )
}

fn samples(document: &Value) -> Vec<Value> {
    let mut found = vec![json!({
        "network":"tcp","domain":"does-not-exist.example.test","destination_port":442
    })];
    for rule in children(&document["rules"]).take(10) {
        for field in ["domain", "domain_suffix", "ip_cidr"] {
            if let Some(member) = rule.get(field) {
                let values = member
                    .as_array()
                    .map_or(std::slice::from_ref(member), Vec::as_slice);
                for value in values.iter().take(3).map(|value| value.as_str().unwrap()) {
                    if field == "ip_cidr" {
                        let address = value.split('/').next().unwrap().parse::<IpAddr>().unwrap();
                        found.push(json!({"network":"tcp","destination":address}));
                    } else {
                        let name = if value.starts_with('.') {
                            format!("example{value}")
                        } else {
                            value.to_owned()
                        };
                        found.push(json!({"network":"tcp","domain":name}));
                    }
                }
            }
        }
    }
    found
}

#[test]
fn checks_binary_inventory_and_legacy_matcher_parity() {
    let assets = assets();
    let reference: Value =
        serde_json::from_str(include_str!("../../../qa/fixtures/srs-r103-contract.json")).unwrap();
    let inventory = fs::read(assets.join("index.json")).unwrap();
    let manifest: Value = serde_json::from_slice(&inventory).unwrap();
    let defaults = manifest["catalogs"].as_array().unwrap();
    assert_eq!(
        unframed(command("catalog-index").arg(&assets), &[]),
        json!({
            "index_sha256":sha(&inventory),"editor_catalogs":defaults.len(),"inventory_catalogs":defaults.len(),
        })
    );
    let work = tempfile::tempdir().unwrap();
    let exported = work.path().join("editor.json");
    let expected_statistics = &controller_contract()["catalog_statistics"];
    for row in defaults
        .iter()
        .chain(manifest["legacy_catalogs"].as_array().unwrap())
    {
        let id = row["id"].as_str().unwrap();
        let relative = format!("seeds/{id}.srs");
        let path = assets.join(&relative);
        assert_eq!(row["format"], "binary");
        let hash = row.get("seed_sha256").unwrap_or(&row["sha256"]);
        assert_eq!(
            sha(&fs::read(&path).unwrap()),
            hash.as_str().unwrap(),
            "{id}"
        );
        let compiled = read_catalog(&path, "binary");
        if let Some(expected) = reference["catalogs"].get(&relative) {
            assert_eq!(
                json!(sha(&serde_json::to_vec(&normalize(&compiled)).unwrap())),
                *expected,
                "{id}"
            );
        }
        if let Some(expected) = expected_statistics.get(id) {
            assert_eq!(
                unframed(&mut command("catalog-statistics"), &[compiled.clone()])["result"],
                expected["result"],
                "{id}"
            );
        }
        fs::write(&exported, serde_json::to_vec(&compiled).unwrap()).unwrap();
        let flows = samples(&compiled);
        let routed = route(&path, "binary", &flows);
        assert!(routed["result"].is_array(), "{relative}: {routed}");
        assert_eq!(routed, route(&exported, "source", &flows), "{relative}");
    }
    let lookup = unframed(command("catalog-index").arg(&assets).arg("porn"), &[]);
    assert_eq!(
        lookup["source"],
        read_catalog(&assets.join("seeds/porn.srs"), "binary")
    );
    assert!(lookup["source"]["rules"].is_array());
    assert!(
        defaults
            .iter()
            .all(|row| row["id"] != "catalog_vpn_websites")
    );
}

#[test]
fn duplicate_domains_follow_the_persisted_card_order() {
    let sources = json!({
        "first":{"version":3,"rules":[{"domain_suffix":["example.test"]}]},
        "second":{"version":3,"rules":[{"domain":["www.example.test"]}]},
    });
    let mut policy = json!({
        "version":1,"network":{"wan":"wan0","lan_ipv4":["192.168.47.0/24"]},
        "methods":[{"id":"a","kind":"warp","interface":"warp0"},{"id":"b","kind":"warp","interface":"warp1"}],
        "catalogs":[{"id":"first","path":"/tmp/first.srs"},{"id":"second","path":"/tmp/second.srs"}],
        "assignments":[{"catalog":"first","method":"a"},{"catalog":"second","method":"b"}],
    });
    for method in ["a", "b"] {
        let response = unframed(
            &mut command("route-match"),
            &[json!({"policy":policy,"sources":sources,"flows":[
                {"domain":"www.example.test","network":"tcp"},
                {"domain":"www.example.test","network":"udp"},
            ]})],
        );
        for result in response["result"].as_array().unwrap() {
            assert_eq!(result["method"], method, "{result}");
        }
        policy["catalogs"].as_array_mut().unwrap().reverse();
    }
}

#[test]
fn geoip_blocks_before_service_rules_and_routes_unmatched_destinations() {
    let sources = json!({
        "service":{"version":3,"rules":[{"domain_suffix":["example.test"]}]},
        "geoip_us":{"version":3,"rules":[{"ip_cidr":["192.0.2.0/24","2001:db8:1::/48"]}]},
        "geoip_de":{"version":3,"rules":[{"ip_cidr":["198.51.100.0/24","2001:db8:2::/48"]}]},
    });
    let policy = json!({
        "version":1,"network":{"wan":"wan0","lan_ipv4":["192.168.47.0/24"]},
        "methods":[{"id":"a","kind":"warp","interface":"warp0"},{"id":"b","kind":"warp","interface":"warp1"}],
        "catalogs":[{"id":"geoip_de","path":"/tmp/de.srs","fakeip":false},
            {"id":"service","path":"/tmp/service.srs"},
            {"id":"geoip_us","path":"/tmp/us.srs","fakeip":false}],
        "assignments":[{"catalog":"geoip_de","method":"b"},{"catalog":"service","method":"a"},
            {"catalog":"geoip_us","method":"direct","failover":[],"kill_switch":true}],
    });
    for network in ["tcp", "udp"] {
        let response = unframed(
            &mut command("route-match"),
            &[json!({"policy":policy,"sources":sources,"flows":[
                {"network":network,"domain":"www.example.test","destination":"192.0.2.12"},
                {"network":network,"destination":"2001:db8:1::1"},
                {"network":network,"domain":"www.example.test","destination":"198.51.100.12"},
                {"network":network,"domain":"elsewhere.test","destination":"198.51.100.12"},
                {"network":network,"destination":"2001:db8:2::1"},
                {"network":network,"destination":"203.0.113.12"},
            ]})],
        );
        assert_eq!(
            response["result"],
            json!([
                {"catalog":"geoip_us","action":"reject"},{"catalog":"geoip_us","action":"reject"},
                {"catalog":"service","action":"proxy","method":"a"},
                {"catalog":"geoip_de","action":"proxy","method":"b"},
                {"catalog":"geoip_de","action":"proxy","method":"b"},{"action":"direct"},
            ])
        );
    }
}

#[test]
fn preserves_catalog_editor_and_overlap_contracts() {
    let cases = &controller_contract()["catalog_commands"];
    for (index, case) in children(cases).enumerate() {
        let operation = case["command"].as_str().unwrap();
        let results = case["requests"].as_array().unwrap();
        let actual = if case["framed"] == true {
            assert_eq!(results.len(), 1);
            framed_json(&mut command(operation), &results[0], &[])
        } else {
            unframed(&mut command(operation), results)
        };
        assert_eq!(actual, case["expected"], "case {index}, {operation}");
    }
    for (field, input, expected) in [
        ("ip_cidr", "192.0.2.15/255.255.255.0", "192.0.2.0/24"),
        ("ip_cidr", "192.0.2.15/0.0.0.255", "192.0.2.0/24"),
        ("ip_cidr", "::ffff:192.0.2.3", "::ffff:c000:203/128"),
        ("domain", "Straße.Пример.", "strasse.xn--e1afmkfd"),
    ] {
        let result = unframed(
            &mut command("edit-catalog"),
            &[json!({
                "ruleset":{"version":3,"rules":[{"domain":"keep.test"}]},
                "operation":"add_rule","field":field,"value":input,
            })],
        );
        assert_eq!(
            result["result"]["rules"][1],
            json!({(field):[expected]}),
            "{input}"
        );
    }
}

pub(super) fn compile(document: &Value) -> Vec<u8> {
    let (reply, content) = framed(
        &mut command("catalog-codec"),
        &json!({"operation":"compile"}),
        &serde_json::to_vec(document).unwrap(),
    );
    assert_eq!(reply, json!({"ok":true}));
    content
}

#[test]
fn preserves_nested_version_four_rules_and_rejects_corrupt_srs() {
    let source = json!({
        "version":4,"rules":[
            {"type":"logical","mode":"and","rules":[
                {"network":"tcp","query_type":"A"},
                {"domain_suffix":["example.test",".only.test","пример.test"],
                 "ip_cidr":["192.0.2.1","192.0.2.2/31","2001:db8:7::/64"]},
                {"source_ip_cidr":"192.168.47.0/24","source_port":3022,
                 "source_port_range":"3010:3012","port_range":"80:443"},
                {"type":"logical","mode":"or","invert":true,"rules":[{"port":81},{"port":82}]},
            ]},
            {"ip_cidr":["198.51.100.2/31","198.51.100.4/30","::/0"],"port":9922},
        ],
    });
    let legacy = json!({"version":1,"rules":[
        {"domain_suffix":["base.example",".children.example"],"domain":["exact.example"]},
    ]});
    let expected: Value =
        serde_json::from_str(include_str!("../../../qa/fixtures/srs-r103-contract.json")).unwrap();
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("source.json");
    let binary = work.path().join("binary.srs");
    let text = serde_json::to_string(&source).unwrap();
    fs::write(&path, &text).unwrap();
    fs::write(&binary, compile(&source)).unwrap();
    let compiled = read_catalog(&binary, "binary");
    assert_eq!(compiled["version"], 4);
    // The archived compiler used the earliest version able to encode these rules.
    assert_eq!(
        normalize(&compiled)[1],
        normalize(&expected["synthetic"]["2"])[1]
    );

    let common = json!({"network":"tcp","source":"192.168.47.41","query_type":1,
        "source_port":3011,"destination_port":90});
    let requests = json!([
        {"domain":"example.test"}, {"domain":"only.test"}, {"domain":"sub.only.test"},
        {"destination":"2001:db8:7::face"}, {"destination":"192.0.2.3"},
        {"domain":"example.test","destination_port":82}, {"domain":"example.test","source_port":3013},
        {"domain":"example.test","query_type":28}, {"domain":"example.test","source_port":3022},
        {"destination":"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff","destination_port":9922},
    ]);
    let flows = children(&requests)
        .map(|overrides| {
            let mut flow = common.as_object().unwrap().clone();
            flow.extend(overrides.as_object().unwrap().clone());
            Value::Object(flow)
        })
        .collect::<Vec<_>>();
    let matched = route(&path, "source", &flows);
    assert_eq!(matched, route(&binary, "binary", &flows));
    assert_eq!(
        children(&matched["result"])
            .map(|row| row["action"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "proxy", "direct", "proxy", "proxy", "proxy", "direct", "direct", "direct", "proxy",
            "proxy"
        ],
    );
    for encoding in [
        "utf-8-sig",
        "utf-16",
        "utf-16-le",
        "utf-16-be",
        "utf-32",
        "utf-32-le",
        "utf-32-be",
    ] {
        fs::write(&path, encode(&text, encoding)).unwrap();
        assert_eq!(read_catalog(&path, "auto"), source, "{encoding}");
    }

    let data = compile(&legacy);
    fs::write(&binary, &data).unwrap();
    assert_eq!(
        normalize(&read_catalog(&binary, "binary")),
        normalize(&expected["synthetic"]["1"])
    );
    let mut corrupt = data.clone();
    *corrupt.last_mut().unwrap() ^= 0xff;
    let invalid = [
        data[..data.len() - 3].to_vec(),
        corrupt,
        [&data[..], b"trailer"].concat(),
        [b"SRS\x05", &data[4..]].concat(),
        invalid_srs(&[0xff; 10]),
        invalid_srs(b"\x01\x00\xff\x01ignored"),
    ];
    for (index, bytes) in invalid.into_iter().enumerate() {
        fs::write(&binary, bytes).unwrap();
        assert!(
            !exchange(command("catalog-read").arg("binary").arg(&binary), &[])
                .status
                .success(),
            "invalid SRS {index}"
        );
    }
    let link = work.path().join("symlink.srs");
    symlink(&binary, &link).unwrap();
    assert!(
        !exchange(command("catalog-read").arg("binary").arg(&link), &[])
            .status
            .success()
    );
}

fn encode(text: &str, encoding: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    match encoding {
        "utf-8-sig" => {
            bytes.extend_from_slice(b"\xef\xbb\xbf");
            bytes.extend_from_slice(text.as_bytes());
        }
        "utf-16" | "utf-16-le" | "utf-16-be" => {
            if encoding == "utf-16" {
                bytes.extend_from_slice(&[0xff, 0xfe]);
            }
            for word in text.encode_utf16() {
                bytes.extend(if encoding.ends_with("-be") {
                    word.to_be_bytes()
                } else {
                    word.to_le_bytes()
                });
            }
        }
        "utf-32" | "utf-32-le" | "utf-32-be" => {
            if encoding == "utf-32" {
                bytes.extend_from_slice(&[0xff, 0xfe, 0, 0]);
            }
            for word in text.chars().map(u32::from) {
                bytes.extend(if encoding.ends_with("-be") {
                    word.to_be_bytes()
                } else {
                    word.to_le_bytes()
                });
            }
        }
        _ => unreachable!(),
    }
    bytes
}

fn invalid_srs(payload: &[u8]) -> Vec<u8> {
    let mut stream = ZlibEncoder::new(b"SRS\x04".to_vec(), Compression::default());
    stream.write_all(payload).unwrap();
    stream.finish().unwrap()
}
