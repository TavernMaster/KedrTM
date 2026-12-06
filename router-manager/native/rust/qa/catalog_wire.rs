use super::process;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{io, path::Path, process::Command};

pub(crate) fn encode(value: &Value) -> Vec<u8> {
    let mut bytes = value.to_string().into_bytes();
    bytes.push(b'\n');
    bytes
}

pub(crate) fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn frame(request: &Value, parts: &[&[u8]]) -> Vec<u8> {
    let json = encode(request);
    let mut input = (json.len() as u32).to_be_bytes().to_vec();
    input.extend(json);
    for part in parts {
        input.extend_from_slice(part);
    }
    input
}

pub(crate) struct Reply {
    pub(crate) header: Value,
    pub(crate) body: Vec<u8>,
}

pub(crate) fn parse(output: &[u8]) -> io::Result<Reply> {
    let length = output
        .get(..4)
        .ok_or_else(|| io::Error::other("Missing frame size"))?;
    let end = 4 + u32::from_be_bytes(length.try_into().unwrap()) as usize;
    let contents = output
        .get(4..end)
        .ok_or_else(|| io::Error::other("Short frame"))?;
    Ok(Reply {
        header: serde_json::from_slice(contents)?,
        body: output[end..].to_vec(),
    })
}

pub(crate) fn compile(wrapper: &Path, source: &Value) -> io::Result<Vec<u8>> {
    let request = frame(&json!({"operation":"compile"}), &[&encode(source)]);
    let output = process::with_input(Command::new(wrapper).arg("catalog-codec"), 30, &request)?;
    let reply = parse(&output)?;
    if reply.header != json!({"ok":true}) {
        return Err(io::Error::other(format!(
            "SRS compilation failed: {}",
            reply.header
        )));
    }
    Ok(reply.body)
}
