use super::{Settings, transports};
use crate::{
    catalog, policy,
    transport::profiles::{
        SavedProfile, invalid,
        subscription::{self, Subscription},
    },
};
use serde_json::{Map, Value, json};
use std::{collections::BTreeMap, io, net::IpAddr, process::Command, time::Duration};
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

fn ping_target(id: &str) -> io::Result<(&str, Option<&str>)> {
    let (proxy, server) = id
        .split_once("--")
        .map_or((id, None), |(proxy, server)| (proxy, Some(server)));
    if !policy::valid_id(proxy)
        || server
            .is_some_and(|id| id.len() != 24 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err(invalid("Invalid proxy ping request"));
    }
    Ok((proxy, server))
}

fn endpoints(
    settings: &Settings,
    document: &Value,
    ids: &[String],
) -> io::Result<BTreeMap<String, String>> {
    let mut subscriptions = BTreeMap::new();
    let mut hosts = BTreeMap::new();
    let methods = document["methods"].as_array().unwrap();
    for id in ids {
        let (proxy, server) = ping_target(id)?;
        let Some(method) = methods.iter().find(|method| method["id"] == proxy) else {
            continue;
        };
        let host = match server {
            Some(node) if method["kind"] == subscription::KIND => subscriptions
                .entry(proxy)
                .or_insert_with(|| Subscription::open(&settings.vault, method).ok())
                .as_ref()
                .and_then(|profile| profile.servers.iter().find(|server| server.id == node))
                .map(|server| server.host().to_owned()),
            None if method["enabled"] != false && method["kind"] != subscription::KIND => {
                endpoint(settings, method)
            }
            _ => None,
        };
        if let Some(host) = host {
            hosts.insert(id.clone(), host);
        }
    }
    Ok(hosts)
}

pub(super) fn read(settings: &Settings, document: &Value, ids: Vec<String>) -> io::Result<Value> {
    if ids.len() > 8 {
        return Err(invalid("Invalid proxy ping request"));
    }
    let hosts = endpoints(settings, document, &ids)?;
    let wan = document["network"]["wan"].as_str().unwrap_or_default();
    let bootstrap = catalog::bootstrap_for(settings.catalog_worker.as_deref()).ok();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut result = Map::new();
        let mut jobs = JoinSet::new();
        for (id, host) in hosts {
            let (wan, bootstrap) = (wan.to_owned(), bootstrap.clone());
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
    use super::{ping_target, reply_time};

    #[test]
    fn accepts_saved_proxy_and_subscription_server_ids() {
        assert_eq!(ping_target("m_plain").unwrap(), ("m_plain", None));
        assert_eq!(
            ping_target("m_sub--00112233445566778899aabb").unwrap(),
            ("m_sub", Some("00112233445566778899aabb"))
        );
        assert!(ping_target("m_sub--example.org").is_err());
        assert!(ping_target("m_sub--00112233445566778899aabb--extra").is_err());
    }

    #[test]
    fn reads_the_echo_reply_without_using_summary_average() {
        assert_eq!(reply_time(b"64 bytes from 198.51.100.3: seq=0 ttl=55 time=19.471 ms\nround-trip min/avg/max = 19.471/31.000/90.000 ms"), Some(19.471));
        assert_eq!(
            reply_time(b"1 packets transmitted, 0 packets received"),
            None
        );
    }
}
