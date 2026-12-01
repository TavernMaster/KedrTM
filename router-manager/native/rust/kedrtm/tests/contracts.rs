#[path = "contracts/catalog.rs"]
mod catalog;
#[path = "contracts/legacy_journal.rs"]
mod legacy_journal;
#[path = "contracts/policy_write.rs"]
mod policy_write;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

fn controller_contract() -> &'static Value {
    static FIXTURE: OnceLock<Value> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        serde_json::from_str(include_str!(
            "../../qa/fixtures/controller-r103-contract.json"
        ))
        .unwrap()
    })
}

fn command(operation: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kedrtm-rust"));
    command
        .arg(operation)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn exchange(command: &mut Command, input: &[u8]) -> Output {
    let mut child = command.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || stdin.write_all(input));
        let result = child.wait_with_output().unwrap();
        let sent = writer.join().unwrap();
        if result.status.success() {
            sent.unwrap_or_else(|error| assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe));
        }
        result
    })
}

fn stdout(command: &mut Command, input: &[u8]) -> Vec<u8> {
    let output = exchange(command, input);
    assert!(
        output.status.success(),
        "{command:?}: {}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn unframed(command: &mut Command, requests: &[Value]) -> Value {
    let mut input = Vec::new();
    for request in requests {
        serde_json::to_writer(&mut input, request).unwrap();
        input.push(b'\n');
    }
    let bytes = stdout(command, &input);
    let mut responses: Vec<Value> = serde_json::Deserializer::from_slice(&bytes)
        .into_iter()
        .map(|row| row.unwrap_or_else(|error| panic!("{command:?}: {error}")))
        .collect();
    if responses.len() == 1 {
        responses.pop().unwrap()
    } else {
        Value::Array(responses)
    }
}

fn frame(request: &Value, payload: &[u8]) -> Vec<u8> {
    let header = serde_json::to_vec(request).unwrap();
    let mut input = (header.len() as u32).to_be_bytes().to_vec();
    input.extend_from_slice(&header);
    input.extend_from_slice(payload);
    input
}

fn framed(command: &mut Command, request: &Value, payload: &[u8]) -> (Value, Vec<u8>) {
    let wire = stdout(command, &frame(request, payload));
    let length = u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
    let header = serde_json::from_slice(&wire[4..4 + length]).unwrap();
    (header, wire[4 + length..].to_vec())
}

fn framed_json(command: &mut Command, request: &Value, payload: &[u8]) -> Value {
    let (header, body) = framed(command, request, payload);
    if header == json!({"ok":true}) {
        serde_json::from_slice(&body).unwrap()
    } else {
        assert!(body.is_empty(), "{command:?}: unexpected error body");
        header
    }
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
