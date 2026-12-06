use super::{SOURCE_LIMIT, editor, reply};
use crate::capture::{BYPASS_MARK, zapret_mark};
use crate::{policy, transport::profiles::invalid};
use reqwest::{Proxy, Url, redirect};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(15);
const DEADLINE: Duration = Duration::from_secs(100);

pub fn download_path(input: impl Read, output: impl Write) -> io::Result<()> {
    reply(
        input,
        output,
        |request| path(&request["entry"], &request["policy"]),
        "Invalid catalog download policy",
    )
}

pub(super) fn path(entry: &Value, policy: &Value) -> io::Result<Value> {
    let mut target = entry
        .get("download_method")
        .map_or("direct", |method| method.as_str().unwrap_or(""));
    let find = |target: &str| {
        policy["methods"]
            .as_array()
            .and_then(|methods| methods.iter().rev().find(|method| method["id"] == target))
            .filter(|method| method.get("enabled").is_none_or(editor::truthy))
    };
    let mut method = find(target);
    if target != "direct" {
        let settings = method.ok_or_else(|| invalid("Catalog download method is unavailable"))?;
        if settings["kind"] == "telegram_ws" {
            target = settings["fallback"].as_str().unwrap_or_default();
            method = find(target);
            if target != "direct" && method.is_none() {
                return Err(invalid("Catalog download fallback is unavailable"));
            }
        }
    }
    let mut interface = policy["network"]["wan"].as_str().unwrap_or_default();
    let mut mark = BYPASS_MARK;
    if target != "direct" {
        let method = method.unwrap();
        match method["kind"].as_str() {
            Some("amnezia" | "warp") => {
                interface = method["interface"].as_str().unwrap_or_default()
            }
            Some("zapret") => {
                let queue = method["queue_num"]
                    .as_u64()
                    .filter(|queue| (210..=241).contains(queue))
                    .ok_or_else(|| invalid("Invalid catalog download queue"))?;
                mark |= zapret_mark(queue as u16);
            }
            _ => return Err(invalid("Catalog download method cannot carry HTTPS")),
        }
    }
    if interface.is_empty() {
        return Err(invalid("Catalog download interface is unavailable"));
    }
    Ok(json!({"interface":interface,"mark":mark}))
}

pub fn download(input: impl Read, mut output: impl Write) -> io::Result<()> {
    let request: Value = serde_json::from_slice(&policy::read_bounded(input, 128 << 10)?)
        .map_err(|_| invalid("Invalid catalog download request"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let bytes = runtime.block_on(fetch(
        request["url"].as_str().unwrap_or_default(),
        request["proxy"].as_str().unwrap_or_default(),
    ))?;
    output.write_all(&bytes)
}

fn https(url: &Url) -> bool {
    url.scheme() == "https"
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
}

fn loopback(address: &str) -> io::Result<Proxy> {
    let target = address
        .strip_prefix("http://")
        .ok_or_else(|| invalid("Invalid catalog loopback proxy"))?;
    let (host, port) = target
        .split_once(':')
        .ok_or_else(|| invalid("Invalid catalog loopback proxy port"))?;
    if host != "127.0.0.1" {
        return Err(invalid("Invalid catalog loopback proxy"));
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|&port| port != 0)
        .ok_or_else(|| invalid("Invalid catalog loopback proxy port"))?;
    Proxy::https(format!("http://127.0.0.1:{port}"))
        .map_err(|_| invalid("Invalid catalog loopback proxy"))
}

pub(super) async fn fetch(address: &str, proxy: &str) -> io::Result<Vec<u8>> {
    let proxy = loopback(proxy)?;
    let url = Url::parse(address)
        .ok()
        .filter(|url| https(url) && url.fragment().is_none())
        .ok_or_else(|| invalid("Invalid catalog URL"))?;
    let redirects = redirect::Policy::custom(|attempt| {
        if !https(attempt.url())
            || attempt.url().fragment().is_some()
            || attempt.previous().len() > 10
        {
            attempt.error("Invalid catalog download redirect")
        } else if attempt
            .previous()
            .iter()
            .filter(|previous| *previous == attempt.url())
            .count()
            >= 4
        {
            attempt.error("Catalog download redirect loop")
        } else {
            attempt.follow()
        }
    });
    let request_failure = || io::Error::other("Catalog HTTPS request failed");
    let client = reqwest::Client::builder()
        .no_proxy()
        .proxy(proxy)
        .referer(false)
        .redirect(redirects)
        .connect_timeout(TIMEOUT)
        .read_timeout(TIMEOUT)
        .timeout(DEADLINE)
        .pool_max_idle_per_host(0)
        .build()
        .map_err(|_| request_failure())?;
    let mut response = client
        .get(url)
        .header("User-Agent", "KedrTM/1")
        .header("Accept-Encoding", "identity")
        .header("Connection", "close")
        .send()
        .await
        .map_err(|_| request_failure())?;
    if !response.status().is_success()
        || response
            .content_length()
            .is_some_and(|size| size > SOURCE_LIMIT)
    {
        return Err(invalid("Invalid catalog HTTPS response"));
    }
    let incomplete = || invalid("Catalog snapshot is empty, incomplete or too large");
    let expected = response.content_length();
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| incomplete())? {
        if chunk.len() as u64 > SOURCE_LIMIT - bytes.len() as u64 {
            return Err(incomplete());
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() || expected.is_some_and(|expected| expected != bytes.len() as u64) {
        return Err(incomplete());
    }
    Ok(bytes)
}
