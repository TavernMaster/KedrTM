//! Loopback client for the collector installed by legacy KedrTM releases.

pub mod menu;

use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const SNAPSHOT_LIMIT: u64 = 24 << 20;
const REQUEST_LIMIT: u64 = 128 << 10;
const RESPONSE_LIMIT: u64 = 32 << 20;
const HEADER_LIMIT: usize = 16 << 10;
const PARAMETERS: &[&str] = &[
    "q",
    "device",
    "route",
    "protocol",
    "scope",
    "since",
    "limit",
    "offset",
    "sort",
    "order",
    "export",
    "collection",
    "connection_state",
    "method_tag",
    "rule_tag",
    "catalog_tag",
];

pub fn valid_parameter(name: &str, value: &str) -> bool {
    PARAMETERS.contains(&name) && value.chars().count() <= 512
}

pub fn snapshot(seconds: u64) -> io::Result<Vec<u8>> {
    let connections = rows(
        Tab::Connections,
        &[("scope", "all"), ("export", "json"), ("limit", "6000")],
        6000,
        seconds,
    )?;
    let dns = rows(
        Tab::Dns,
        &[
            ("export", "json"),
            ("limit", "4000"),
            ("sort", "time"),
            ("order", "asc"),
        ],
        4000,
        seconds,
    )?;
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs_f64();
    let snapshot = serde_json::to_vec(&json!({"created":created,"rows":connections,"dns":dns}))?;
    if snapshot.len() as u64 > SNAPSHOT_LIMIT {
        return Err(invalid("Previous KedrTM journal is too large"));
    }
    Ok(snapshot)
}

fn rows(tab: Tab, params: &[(&str, &str)], limit: usize, seconds: u64) -> io::Result<Vec<Value>> {
    let raw = fetch(tab, params, seconds, SNAPSHOT_LIMIT)?;
    let mut value: Value = serde_json::from_slice(&raw)?;
    let rows = value["rows"]
        .as_array_mut()
        .filter(|rows| rows.len() <= limit)
        .ok_or_else(|| invalid("Invalid previous KedrTM journal rows"))?;
    Ok(std::mem::take(rows))
}

pub fn sampled() -> io::Result<bool> {
    let data = fetch(Tab::Connections, &[("limit", "1")], 1, RESPONSE_LIMIT)?;
    let value: Value = serde_json::from_slice(&data)?;
    Ok(has_sample(&value["health"]["sampled"]))
}

fn has_sample(value: &Value) -> bool {
    *value == true || value.as_f64().is_some_and(|timestamp| timestamp > 0.0)
}

enum Tab {
    Connections,
    Dns,
}

fn fetch(tab: Tab, params: &[(&str, &str)], seconds: u64, limit: u64) -> io::Result<Vec<u8>> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 9091));
    let path = match tab {
        Tab::Connections => "/api/connections",
        Tab::Dns => "/api/dns",
    };
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    get(
        address,
        &format!("{path}?{query}"),
        "",
        Duration::from_secs(seconds),
        limit,
    )
}

pub fn clash_connections(
    address: SocketAddr,
    secret: &str,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    if address.port() == 0
        || !(address.ip().is_loopback() || address.ip() == Ipv4Addr::new(192, 168, 1, 1))
    {
        return Err(invalid("Telemetry API must have a local address"));
    }
    if secret.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(invalid("Invalid telemetry authorization"));
    }
    get(address, "/connections", secret, timeout, SNAPSHOT_LIMIT)
}

fn get(
    address: SocketAddr,
    resource: &str,
    secret: &str,
    timeout: Duration,
    limit: u64,
) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut connection = TcpStream::connect_timeout(&address, timeout)
        .map_err(|_| invalid("Collector did not respond"))?;
    connection.set_write_timeout(Some(timeout))?;
    let mut request =
        format!("GET {resource} HTTP/1.0\r\nHost: {address}\r\nConnection: close\r\n");
    if !secret.is_empty() {
        request.push_str("Authorization: Bearer ");
        request.push_str(secret);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    connection
        .write_all(request.as_bytes())
        .map_err(|_| invalid("Collector did not respond"))?;
    read_response(
        DeadlineReader {
            connection,
            deadline,
        },
        limit,
    )
}

struct DeadlineReader {
    connection: TcpStream,
    deadline: Instant,
}

impl Read for DeadlineReader {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.connection.set_read_timeout(Some(remaining))?;
        self.connection.read(data)
    }
}

fn read_response(mut input: impl Read, limit: u64) -> io::Result<Vec<u8>> {
    let broken = || invalid("Invalid collector response");
    let mut raw = Vec::new();
    let mut buffer = [0; 4096];
    let (start, length) = loop {
        let count = input.read(&mut buffer).map_err(|_| broken())?;
        if count == 0 {
            return Err(broken());
        }
        raw.extend_from_slice(&buffer[..count]);
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut response = httparse::Response::new(&mut headers);
        match response.parse(&raw).map_err(|_| broken())? {
            httparse::Status::Complete(start) if start <= HEADER_LIMIT => {
                if response.code != Some(200) {
                    return Err(invalid("Collector rejected the query"));
                }
                let mut length = None;
                for header in response.headers {
                    if header.name.eq_ignore_ascii_case("content-length") {
                        let bytes: u64 = std::str::from_utf8(header.value)
                            .map_err(|_| broken())?
                            .trim()
                            .parse()
                            .map_err(|_| broken())?;
                        if bytes > limit || length.is_some_and(|length| length != bytes) {
                            return Err(broken());
                        }
                        length = Some(bytes);
                    }
                    if header.name.eq_ignore_ascii_case("transfer-encoding") {
                        // The local collector sends close-delimited or sized HTTP/1.0 replies.
                        return Err(broken());
                    }
                }
                break (start, length);
            }
            httparse::Status::Partial if raw.len() < HEADER_LIMIT => (),
            _ => return Err(broken()),
        }
    };
    let mut body = raw.split_off(start);
    match length {
        Some(length) => {
            if body.len() as u64 > length {
                return Err(broken());
            }
            let missing = length - body.len() as u64;
            if input
                .take(missing)
                .read_to_end(&mut body)
                .map_err(|_| broken())? as u64
                != missing
            {
                return Err(broken());
            }
        }
        None => {
            let space = (limit + 1).saturating_sub(body.len() as u64);
            input
                .take(space)
                .read_to_end(&mut body)
                .map_err(|_| broken())?;
            if body.len() as u64 > limit {
                return Err(broken());
            }
        }
    }
    Ok(body)
}

pub fn rpc(args: &[&str], input: impl Read, mut output: impl Write) -> io::Result<()> {
    let result = match args {
        ["list"] => json!({"query":{"tab":"String","params":"String"}}),
        ["call", "query"] => query(input).unwrap_or_else(
            |error| json!({"error":format!("Monitoring data unavailable: {error}")}),
        ),
        _ => json!({"error":"Unknown method"}),
    };
    serde_json::to_writer(&mut output, &result)?;
    output.write_all(b"\n")
}

fn query(input: impl Read) -> io::Result<Value> {
    let mut raw = Vec::new();
    input.take(REQUEST_LIMIT + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > REQUEST_LIMIT {
        return Err(invalid("Invalid query"));
    }
    let request: Option<BTreeMap<String, Value>> =
        serde_json::from_slice(&raw).map_err(|_| invalid("Invalid query"))?;
    let mut tab = "connections";
    let mut params = "{}";
    if let Some(request) = &request {
        for (key, value) in request {
            if value.is_null() {
                continue;
            }
            if key.eq_ignore_ascii_case("tab") {
                tab = value.as_str().ok_or_else(|| invalid("Invalid query"))?;
            } else if key.eq_ignore_ascii_case("params") {
                params = value.as_str().ok_or_else(|| invalid("Invalid query"))?;
            }
        }
    }
    let tab = match tab {
        "connections" => Tab::Connections,
        "dns" => Tab::Dns,
        _ => return Err(invalid("Invalid query")),
    };
    let options: BTreeMap<String, Value> =
        serde_json::from_str(params).map_err(|_| invalid("Invalid query"))?;
    let mut query = Vec::with_capacity(options.len());
    for (name, value) in &options {
        let text = value
            .as_str()
            .filter(|text| valid_parameter(name, text))
            .ok_or_else(|| invalid("Invalid query parameters"))?;
        query.push((name.as_str(), text));
    }
    let raw = fetch(tab, &query, 8, RESPONSE_LIMIT)?;
    if options.get("export").and_then(Value::as_str) == Some("csv") {
        return Ok(json!({"csv":String::from_utf8_lossy(&raw)}));
    }
    serde_json::from_slice(&raw).map_err(|_| invalid("Invalid collector response"))
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_sized_and_close_delimited_replies_with_exact_body_limit() {
        let length = &b"HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\ntest"[..];
        let eof = &b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\ntest"[..];
        for response in [length, eof] {
            assert_eq!(read_response(response, 4).unwrap(), b"test");
            assert_eq!(
                read_response(response, 3).unwrap_err().to_string(),
                "Invalid collector response"
            );
        }
    }

    #[test]
    fn refuses_truncated_bodies_and_redirects() {
        let truncated = &b"HTTP/1.0 200 OK\r\nContent-Length: 10\r\n\r\nshort"[..];
        assert_eq!(
            read_response(truncated, 32).unwrap_err().to_string(),
            "Invalid collector response"
        );
        let redirect = &b"HTTP/1.0 302 Found\r\nLocation: http://127.0.0.1:8080/\r\n\r\n"[..];
        assert_eq!(
            read_response(redirect, 32).unwrap_err().to_string(),
            "Collector rejected the query"
        );
    }

    #[test]
    fn refuses_unrecognized_parameters_before_contacting_the_collector() {
        let mut output = Vec::new();
        rpc(
            &["call", "query"],
            &br#"{"tab":"dns","params":"{\"url\":\"invalid\"}"}"#[..],
            &mut output,
        )
        .unwrap();
        let result: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(
            result["error"],
            "Monitoring data unavailable: Invalid query parameters"
        );
    }

    #[test]
    fn old_collectors_report_sample_readiness_as_a_timestamp() {
        assert!(has_sample(&json!(946684800.5)));
        assert!(!has_sample(&json!(0)));
        assert!(!has_sample(&Value::Null));
    }
}
