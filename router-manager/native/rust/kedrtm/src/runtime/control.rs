use super::{
    dns::Check,
    snapshot::{Config, Hashes, RuntimePlan},
};
use crate::{
    journal::{JOURNAL_ENDPOINT, JournalCursor},
    transport::profiles::invalid,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const HEADER_LIMIT: usize = 16 << 10;
const BODY_LIMIT: usize = 1 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reload {
    generation: String,
    hashes: Hashes,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyPolicy {
    from: String,
    config: Config,
}

struct Request {
    method: String,
    path: String,
    bearer: Option<String>,
    body: Vec<u8>,
}

pub(super) async fn serve(
    mut stream: TcpStream,
    state: &RuntimePlan,
    dns_check: Option<Check>,
) -> io::Result<()> {
    let request = tokio::time::timeout(Duration::from_secs(4), read_http(&mut stream)).await;
    let (code, body) = match request {
        Ok(Ok(request)) => dispatch(request, state, dns_check).await?,
        _ => json_reply(400, json!({"error":"Invalid core API request"}))?,
    };
    let status = match code {
        200 => "200 OK",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        409 => "409 Conflict",
        _ => "400 Bad Request",
    };
    let headers = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(headers.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.shutdown().await
}

fn json_reply(code: u16, body: Value) -> io::Result<(u16, Vec<u8>)> {
    Ok((code, serde_json::to_vec(&body)?))
}

async fn dispatch(
    request: Request,
    state: &RuntimePlan,
    dns_check: Option<Check>,
) -> io::Result<(u16, Vec<u8>)> {
    let active = state.current();
    let current_token = active.config.control_token.as_deref();
    let admin_token = state
        .config
        .control_admin_token
        .as_deref()
        .or(state.config.control_token.as_deref());
    let authenticated = |token: Option<&str>| {
        token
            .zip(request.bearer.as_deref())
            .is_some_and(|(token, bearer)| equal(token, bearer))
    };
    if current_token.is_some() && !(authenticated(current_token) || authenticated(admin_token))
        || request.path == "/kedrtm/policy/apply" && !authenticated(admin_token)
    {
        return json_reply(403, json!({"error":"Core API authorization required"}));
    }
    if request.method == "GET" {
        let after = match request.path.as_str() {
            JOURNAL_ENDPOINT => Some(None),
            path => path
                .strip_prefix("/kedrtm/journal/")
                .map(|raw| JournalCursor::parse(raw)),
        };
        if let Some(after) = after {
            if request.path != JOURNAL_ENDPOINT && after.is_none() {
                return json_reply(400, json!({"error":"Invalid native journal cursor"}));
            }
            return match state.journal.as_ref() {
                Some(journal) => Ok((
                    200,
                    serde_json::to_vec(
                        &journal
                            .sample(after.is_none())?
                            .snapshot(&active.config.generation, after.as_ref()),
                    )?,
                )),
                None => json_reply(404, json!({"error":"KedrTM journal source is disabled"})),
            };
        }
    }
    let (code, body) = dispatch_control(request, state, dns_check).await;
    json_reply(code, body)
}

async fn dispatch_control(
    request: Request,
    state: &RuntimePlan,
    dns_check: Option<Check>,
) -> (u16, Value) {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/kedrtm/udp/stats") => (200, state.udp_limits.stats()),
        ("GET", "/kedrtm/health") => {
            let snapshot = state.current();
            (
                200,
                json!({
                    "generation": snapshot.config.generation,
                    "catalogs": snapshot.hashes,
                    "policy_apply": true,
                    "dns_policy_apply": true,
                }),
            )
        }
        ("GET", path @ ("/kedrtm/readiness" | "/kedrtm/readiness/local")) => {
            let result = match dns_check {
                Some(mut check) => {
                    if path == "/kedrtm/readiness/local" {
                        check.lan = None;
                    }
                    check.verify(state).await
                }
                None => Ok(0),
            };
            match result {
                Ok(count) => (
                    200,
                    json!({"generation":state.current().config.generation,"dns_checks":count}),
                ),
                Err(_) => (409, json!({"error":"DNS readiness check failed"})),
            }
        }
        ("GET", "/kedrtm/probes/targets") => {
            let snapshot = state.current();
            let groups = snapshot
                .probes
                .iter()
                .map(|(group, targets)| (group, targets.status()))
                .collect::<std::collections::BTreeMap<_, _>>();
            (
                200,
                json!({"generation":snapshot.config.generation,"groups":groups}),
            )
        }
        ("GET", path) if path == "/kedrtm/probes" || path.starts_with("/kedrtm/probes/") => {
            let catalog = path.strip_prefix("/kedrtm/probes/");
            if catalog.is_some_and(|id| !crate::policy::valid_id(id)) {
                return (400, json!({"error":"Invalid catalog probe request"}));
            }
            let snapshot = state.current();
            let groups = snapshot
                .probes
                .iter()
                .filter(|(_, targets)| catalog.is_none_or(|id| id == targets.catalog))
                .map(|(group, targets)| (group, targets.measurement_status()))
                .collect::<std::collections::BTreeMap<_, _>>();
            (
                200,
                json!({"generation":snapshot.config.generation,"groups":groups}),
            )
        }
        ("POST", "/kedrtm/catalogs/reload") => {
            let Ok(request) = serde_json::from_slice::<Reload>(&request.body) else {
                return (400, json!({"error":"Invalid core catalog reload request"}));
            };
            match state
                .reload(&request.generation, request.hashes, dns_check)
                .await
            {
                Ok(value) => (200, value),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
                    ) =>
                {
                    (409, json!({"error":error.to_string()}))
                }
                Err(_) => (
                    409,
                    json!({"error":"Core could not prepare the catalog snapshot"}),
                ),
            }
        }
        ("POST", "/kedrtm/policy/apply") => {
            let Ok(request) = serde_json::from_slice::<ApplyPolicy>(&request.body) else {
                return (400, json!({"error":"Invalid core policy request"}));
            };
            let result = match request.config.validate() {
                Ok(config) if config.control_token.is_some() => {
                    state.apply_policy(&request.from, config).await
                }
                _ => Err(invalid("Invalid core policy configuration")),
            };
            match result {
                Ok(()) => (200, json!({"generation":state.current().config.generation})),
                Err(error) => (409, json!({"error":error.to_string()})),
            }
        }
        _ => (404, json!({"error":"Unknown core API endpoint"})),
    }
}

fn equal(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0, |different, (x, y)| different | (x ^ y))
        == 0
}

async fn read_http(stream: &mut TcpStream) -> io::Result<Request> {
    let bad = || invalid("Invalid core API request");
    let mut input = BufReader::new(stream);
    let mut header = Vec::new();
    loop {
        let available = input.fill_buf().await?;
        if available.is_empty() {
            return Err(bad());
        }
        let count = available
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(available.len(), |offset| offset + 1);
        if count > HEADER_LIMIT - header.len() {
            return Err(bad());
        }
        header.extend_from_slice(&available[..count]);
        input.consume(count);
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header = std::str::from_utf8(&header).map_err(|_| bad())?;
    let mut rows = header.split("\r\n");
    let mut request_line = rows.next().ok_or_else(bad)?.split_ascii_whitespace();
    let method = request_line.next().ok_or_else(bad)?.to_owned();
    let path = request_line.next().ok_or_else(bad)?.to_owned();
    if !matches!(request_line.next(), Some("HTTP/1.1" | "HTTP/1.0"))
        || request_line.next().is_some()
    {
        return Err(bad());
    }
    let mut length = None;
    let mut bearer = None;
    for row in rows.take_while(|row| !row.is_empty()) {
        let (field, value) = row.split_once(':').ok_or_else(bad)?;
        if field.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(bad());
            }
            length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .ok()
                    .filter(|&size| size <= BODY_LIMIT)
                    .ok_or_else(bad)?,
            );
        } else if field.eq_ignore_ascii_case("transfer-encoding") {
            return Err(bad());
        } else if field.eq_ignore_ascii_case("authorization") {
            if bearer.is_some() {
                return Err(bad());
            }
            bearer = Some(
                value
                    .trim()
                    .strip_prefix("Bearer ")
                    .ok_or_else(bad)?
                    .to_owned(),
            );
        }
    }
    if method == "POST" && length.is_none() {
        return Err(bad());
    }
    let mut body = vec![0; length.unwrap_or(0)];
    input.read_exact(&mut body).await?;
    Ok(Request {
        method,
        path,
        bearer,
        body,
    })
}
