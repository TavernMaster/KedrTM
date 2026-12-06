use crate::transport::profiles::invalid;
use serde_json::{Value, json};
use std::io::{self, Read, Write};

pub(super) const LIMIT: usize = 20 << 20;

pub(crate) fn read(input: &mut impl Read, limit: usize) -> io::Result<Value> {
    let mut length = [0; 4];
    input.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > limit {
        return Err(invalid("Invalid catalog frame length"));
    }
    let mut bytes = vec![0; length];
    input.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(Into::into)
}

pub(super) fn write(output: &mut impl Write, metadata: &Value, content: &[u8]) -> io::Result<()> {
    let header = serde_json::to_vec(metadata)?;
    let length = u32::try_from(header.len()).map_err(|_| invalid("Catalog frame is too large"))?;
    output.write_all(&length.to_be_bytes())?;
    output.write_all(&header)?;
    output.write_all(content)
}

pub(crate) fn reply(mut output: impl Write, result: io::Result<Value>) -> io::Result<()> {
    match result {
        Ok(value) => write(
            &mut output,
            &json!({"ok":true}),
            &serde_json::to_vec(&value)?,
        ),
        Err(error) => {
            let status = if let Some(recovery) = error
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<super::storage::Recovery>())
            {
                json!({"recovery":recovery.0})
            } else if let Some(errno) = error.raw_os_error() {
                json!({"errno":errno})
            } else {
                json!({"error":error.to_string()})
            };
            write(&mut output, &status, &[])
        }
    }
}
