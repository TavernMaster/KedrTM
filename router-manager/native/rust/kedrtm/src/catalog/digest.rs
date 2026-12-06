use crate::transport::profiles::invalid;
use serde_json::{Number, Value};
use sha2::{Digest, Sha256};
use std::io::{self, Write};

#[derive(Clone, Copy, Default)]
pub struct Style {
    pub ascii: bool,
    pub spaces: bool,
}

pub fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn measure(
    value: &Value,
    omit: Option<&str>,
    style: Style,
    limit: usize,
) -> io::Result<(String, usize)> {
    let mut writer = HashWriter {
        hash: Sha256::new(),
        size: 0,
        limit,
    };
    encode(&mut writer, value, omit, style)?;
    Ok((hex::encode(writer.hash.finalize()), writer.size))
}

struct HashWriter {
    hash: Sha256,
    size: usize,
    limit: usize,
}

impl Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let size = self
            .size
            .checked_add(bytes.len())
            .ok_or_else(|| invalid("Catalog JSON is too large"))?;
        if self.limit != 0 && size > self.limit {
            return Err(invalid("Origin union exceeds its source budget"));
        }
        self.size = size;
        self.hash.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn encode(
    mut output: impl Write,
    value: &Value,
    omit: Option<&str>,
    style: Style,
) -> io::Result<()> {
    write_value(&mut output, value, omit, style)
}

fn write_value(
    output: &mut dyn Write,
    value: &Value,
    omit: Option<&str>,
    style: Style,
) -> io::Result<()> {
    let separator = if style.spaces { b", ".as_slice() } else { b"," };
    let colon = if style.spaces { b": ".as_slice() } else { b":" };
    match value {
        Value::Object(map) => {
            output.write_all(b"{")?;
            for (index, (key, value)) in map
                .iter()
                .filter(|(key, _)| omit != Some(key.as_str()))
                .enumerate()
            {
                if index != 0 {
                    output.write_all(separator)?;
                }
                quote(output, key, style.ascii)?;
                output.write_all(colon)?;
                write_value(output, value, None, style)?;
            }
            output.write_all(b"}")
        }
        Value::Array(items) => {
            output.write_all(b"[")?;
            for (index, value) in items.iter().enumerate() {
                if index != 0 {
                    output.write_all(separator)?;
                }
                write_value(output, value, None, style)?;
            }
            output.write_all(b"]")
        }
        Value::String(value) => quote(output, value, style.ascii),
        Value::Number(value) => output.write_all(number(value)?.as_bytes()),
        Value::Bool(true) => output.write_all(b"true"),
        Value::Bool(false) => output.write_all(b"false"),
        Value::Null => output.write_all(b"null"),
    }
}

fn quote(output: &mut dyn Write, text: &str, ascii: bool) -> io::Result<()> {
    let encoded = serde_json::to_string(text)?;
    if !ascii {
        return output.write_all(encoded.as_bytes());
    }
    let mut written = 0;
    for (index, character) in encoded.char_indices() {
        if character < '\u{7f}' {
            continue;
        }
        output.write_all(&encoded.as_bytes()[written..index])?;
        for code in character.encode_utf16(&mut [0; 2]) {
            write!(output, "\\u{code:04x}")?;
        }
        written = index + character.len_utf8();
    }
    output.write_all(&encoded.as_bytes()[written..])
}

fn number(value: &Number) -> io::Result<String> {
    let raw = value.to_string();
    if !raw.contains(['.', 'e', 'E']) {
        return Ok(if raw == "-0" { "0".to_owned() } else { raw });
    }
    let value = value
        .as_f64()
        .filter(|value| value.is_finite())
        .ok_or_else(|| invalid("Invalid rule number"))?;
    let scientific = format!("{value:e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap();
    let exponent: i32 = exponent
        .parse()
        .map_err(|_| invalid("Invalid rule exponent"))?;
    if !(-4..16).contains(&exponent) {
        let sign = if exponent < 0 { '-' } else { '+' };
        return Ok(format!("{mantissa}e{sign}{:02}", exponent.unsigned_abs()));
    }
    let mut decimal = value.to_string();
    if !decimal.contains('.') {
        decimal.push_str(".0");
    }
    Ok(decimal)
}
