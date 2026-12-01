use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const KEDRTM: &str = env!("CARGO_BIN_EXE_kedrtm-rust");

fn baseline() -> Value {
    let mut fixture: Value =
        serde_json::from_str(include_str!("../../qa/fixtures/baseline-r103.json")).unwrap();
    fixture["policy"].take()
}

fn validate(policy: &[u8]) -> Value {
    let mut child = Command::new(KEDRTM)
        .arg("policy-validate")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(policy).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn accepts_r103_policy_and_legacy_address_types() {
    let mut policy = baseline();
    assert_eq!(
        validate(&serde_json::to_vec(&policy).unwrap()),
        json!({"result": {"valid": true}})
    );
    policy["network"]["lan_ipv4"] = json!(["192.168.47.0/0.0.0.255", "192.168.48.0/024", true]);
    policy["network"]["api_address"] = json!(2130706433);
    policy["network"]["probe_port"] = Value::Null;
    assert_eq!(
        validate(&serde_json::to_vec(&policy).unwrap()),
        json!({"result": {"valid": true}})
    );
}

#[test]
fn reports_schema_and_private_profile_errors() {
    let mut policy = baseline();
    policy["version"] = json!(2);
    assert_eq!(
        validate(&serde_json::to_vec(&policy).unwrap()),
        json!({"error":"Invalid KedrTM policy"})
    );
    assert_eq!(validate(b"{} {}"), json!({"error":"Invalid KedrTM policy"}));

    let mut policy = baseline();
    policy["catalogs"][0]["path"] = json!("relative/path.json");
    assert_eq!(
        validate(&serde_json::to_vec(&policy).unwrap()),
        json!({"error":"Invalid catalog path"})
    );

    let mut policy = baseline();
    let methods = policy["methods"].as_array_mut().unwrap();
    methods.push(json!({"id":"proxy", "kind":"vless", "managed":true,
        "credential_ref":"c_00000000000000000000000000000000", "socks_port":30122}));
    assert_eq!(
        validate(&serde_json::to_vec(&policy).unwrap()),
        json!({"result":{"valid":true}})
    );
    policy["methods"][3]["credential_ref"] = json!("../../example.json");
    assert_eq!(
        validate(&serde_json::to_vec(&policy).unwrap()),
        json!({"error":"A proxy requires an owned private profile"})
    );

    policy["methods"][3]["password"] = json!("example-fixture-only");
    assert_eq!(
        validate(&serde_json::to_vec(&policy).unwrap()),
        json!({"error":"Invalid method fields; use a private profile for credentials"})
    );
}

struct Directory(PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("policy.json"));
        let _ = fs::remove_file(self.0.join("link"));
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn hashes_original_policy_bytes_and_refuses_symlinks() {
    let root = std::env::temp_dir().join(format!("kedrtm-policy-test-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let root = Directory(root);
    let path = root.0.join("policy.json");
    let mut raw = serde_json::to_vec_pretty(&baseline()).unwrap();
    raw.extend_from_slice(b"\r\n");
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)
        .unwrap()
        .write_all(&raw)
        .unwrap();

    let output = Command::new(KEDRTM)
        .arg("policy-revision")
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        output.stdout,
        format!("{}\n", hex::encode(Sha256::digest(&raw))).as_bytes()
    );

    let link = root.0.join("link");
    symlink(&path, &link).unwrap();
    let output = Command::new(KEDRTM)
        .arg("policy-revision")
        .arg(link)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}
