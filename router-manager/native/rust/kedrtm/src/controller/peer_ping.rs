use super::{Settings, transports};
use crate::{
    catalog, policy,
    profiles::{SavedProfile, invalid},
};
use serde_json::{Map, Value, json};
use std::{io, net::IpAddr, process::Command, time::Duration};
use tokio::task::JoinSet;

fn endpoint(settings: &Settings, method: &Value) -> Option<String> {
    let kind = method["kind"].as_str()?;
    if matches!(kind, "amnezia" | "warp") {
        return transports::tunnel_endpoint(settings, method);
    }
    let reference = method["credential_ref"].as_str()?;
    let profile = SavedProfile::open(&settings.vault, reference, kind).ok()?;
    Some(profile.text("server").to_owned())
}

pub(super) fn read(settings: &Settings, document: &Value, ids: Vec<String>) -> io::Result<Value> {
    if ids.len() > 8 || ids.iter().any(|id| !policy::valid_id(id)) {
        return Err(invalid("Invalid proxy ping request"));
    }
    let wan = document["network"]["wan"].as_str().unwrap_or_default();
    let bootstrap = catalog::bootstrap_for(settings.catalog_worker.as_deref()).ok();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut result = Map::new();
        let mut jobs = JoinSet::new();
        for method in document["methods"].as_array().into_iter().flatten() {
            let id = method["id"].as_str().unwrap_or_default();
            if method["enabled"] == false || !ids.iter().any(|value| value == id) {
                continue;
            }
            let Some(host) = endpoint(settings, method) else {
                continue;
            };
            let (id, wan, bootstrap) = (id.to_owned(), wan.to_owned(), bootstrap.clone());
            jobs.spawn(async move {
                let address = match host.parse::<IpAddr>() {
                    Ok(address) => Some(address),
                    Err(_) => match bootstrap {
                        Some(server) => tokio::time::timeout(
                            Duration::from_millis(1600),
                            catalog::bootstrap::resolve_ipv4(&wan, &server, &host),
                        )
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .map(IpAddr::V4),
                        None => None,
                    },
                };
                let row = match address {
                    Some(address) if !address.is_loopback() && !address.is_unspecified() => {
                        let rtt = tokio::task::spawn_blocking(move || ping(address))
                            .await
                            .ok()
                            .flatten();
                        json!({"rtt_ms":rtt})
                    }
                    _ => Value::Null,
                };
                (id, row)
            });
        }
        while let Some(reply) = jobs.join_next().await {
            if let Ok((id, row)) = reply
                && !row.is_null()
            {
                result.insert(id, row);
            }
        }
        Ok(json!({"proxies":result}))
    })
}

fn ping(address: IpAddr) -> Option<f64> {
    let family = if address.is_ipv6() { "-6" } else { "-4" };
    let output = Command::new("/bin/busybox")
        .args([
            "ping",
            family,
            "-n",
            "-c",
            "1",
            "-w",
            "1",
            &address.to_string(),
        ])
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| reply_time(&output.stdout))
        .flatten()
}

fn reply_time(output: &[u8]) -> Option<f64> {
    let text = std::str::from_utf8(output).ok()?;
    let value: f64 = text.lines().find_map(|line| {
        line.split_once(" time=")
            .and_then(|(_, value)| value.strip_suffix(" ms"))?
            .parse()
            .ok()
    })?;
    (value.is_finite() && value >= 0.0).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::reply_time;

    #[test]
    fn reads_the_echo_reply_without_using_summary_average() {
        assert_eq!(reply_time(b"64 bytes from 198.51.100.3: seq=0 ttl=55 time=19.471 ms\nround-trip min/avg/max = 19.471/31.000/90.000 ms"), Some(19.471));
        assert_eq!(
            reply_time(b"1 packets transmitted, 0 packets received"),
            None
        );
    }
}
