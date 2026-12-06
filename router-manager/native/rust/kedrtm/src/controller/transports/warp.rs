use super::{Settings, credential, invalid, storage};
use crate::{
    capture::{BYPASS_MARK, DIRECT_MARK},
    catalog::{self, bootstrap},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::os::unix::{fs::PermissionsExt, process::CommandExt};
use std::time::{Duration, Instant};
use std::{
    fs, io,
    net::Ipv4Addr,
    path::Path,
    process::{Command, Stdio},
};

const ENDPOINT: &str = "https://api.cloudflareclient.com/v0a4471/reg";

pub(super) fn ensure(
    settings: &Settings,
    document: &Value,
    method: &Value,
    directory: &Path,
) -> io::Result<()> {
    let profile = credential(&settings.vault, method)?;
    let license = profile["license"].as_str().unwrap_or("");
    if !license.is_empty()
        && (license.split('-').count() != 3
            || license
                .split('-')
                .any(|part| part.len() != 8 || !part.bytes().all(|b| b.is_ascii_alphanumeric())))
    {
        return Err(invalid("warp_license_invalid_format"));
    }
    let path = directory.join("warp.json");
    let marker = directory.join("registration-pending.json");
    let stamp = directory.join("license-applied.json");
    let mut provider = provider_at(&path)?;
    if provider.is_none() {
        match fs::symlink_metadata(&marker) {
            Ok(_) => return Err(invalid("warp_registration_outcome_unknown")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    }
    let prior = super::jobs::optional::<Value>(&stamp)?;
    if prior
        .as_ref()
        .is_some_and(|row| !row["sha256"].as_str().is_some_and(storage::hash))
    {
        return Err(invalid("Invalid WARP license receipt"));
    }
    let checksum = super::generation::hash(license.as_bytes());
    let license_changed = prior
        .as_ref()
        .map_or(!license.is_empty(), |row| row["sha256"] != checksum);
    if provider.is_some() {
        clear_marker(directory, &path, &marker)?;
        if !license_changed {
            return Ok(());
        }
    }
    let (interface, mark) = binding(method, document)?;
    let resolver = catalog::bootstrap_for(settings.catalog_worker.as_deref())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let proxy = bootstrap::bound_proxy(interface, mark, &resolver).await?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .proxy(reqwest::Proxy::https(&proxy.url).map_err(io::Error::other)?)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(8))
            .default_headers({
                let mut headers = reqwest::header::HeaderMap::new();
                headers.insert(
                    reqwest::header::USER_AGENT,
                    reqwest::header::HeaderValue::from_static("WARP for Android"),
                );
                headers.insert(
                    "cf-client-version",
                    reqwest::header::HeaderValue::from_static("a-6.35-4471"),
                );
                headers
            })
            .build()
            .map_err(io::Error::other)?;
        if provider.is_none() {
            let status = client
                .head(ENDPOINT)
                .timeout(Duration::from_secs(8))
                .send()
                .await
                .map_err(|_| invalid("warp_registration_preflight_unreachable"))?
                .status()
                .as_u16();
            if status >= 400 && !matches!(status, 404 | 405) {
                return Err(invalid("warp_registration_preflight_denied"));
            }
            storage::create_json(&marker, &json!({"pending":true}))?;
            register(&path, &proxy.url).await?;
            provider = provider_at(&path)?;
            clear_marker(directory, &path, &marker)?;
        }
        let provider = provider
            .as_ref()
            .ok_or_else(|| invalid("warp_provider_invalid"))?;
        if license_changed {
            let mut url = reqwest::Url::parse(ENDPOINT).unwrap();
            url.path_segments_mut()
                .unwrap()
                .push(provider["id"].as_str().unwrap())
                .push("account");
            let request = if license.is_empty() {
                client.delete(url)
            } else {
                client
                    .put(url)
                    .body(serde_json::to_vec(&json!({"license":license}))?)
            };
            let status = request
                .bearer_auth(provider["access_token"].as_str().unwrap())
                .header(
                    reqwest::header::CONTENT_TYPE,
                    "application/json; charset=UTF-8",
                )
                .timeout(Duration::from_secs(20))
                .send()
                .await
                .map_err(|_| invalid("warp_license_unreachable"))?
                .status()
                .as_u16();
            match status {
                200 => (),
                401 | 403 => return Err(invalid("warp_license_denied")),
                429 => return Err(invalid("warp_license_rate_limited")),
                _ => return Err(invalid("warp_license_failed")),
            }
        }
        storage::write_json(&stamp, &json!({"sha256":checksum}))
    })
}

pub(super) fn endpoint(path: &Path) -> Option<String> {
    Some(
        provider_at(path).ok().flatten()?["endpoint_v4"]
            .as_str()?
            .to_owned(),
    )
}

fn provider_at(path: &Path) -> io::Result<Option<Value>> {
    let Some(provider) = super::jobs::optional::<Value>(path)? else {
        return Ok(None);
    };
    if ["id", "access_token", "private_key", "endpoint_v4", "ipv4"]
        .iter()
        .any(|key| {
            provider[*key]
                .as_str()
                .is_none_or(|text| text.is_empty() || text.chars().any(char::is_control))
        })
        || !provider["endpoint_pub_key"]
            .as_str()
            .is_some_and(valid_endpoint_key)
        || ["ipv4", "endpoint_v4"].iter().any(|key| {
            provider[*key]
                .as_str()
                .unwrap()
                .parse::<Ipv4Addr>()
                .is_err()
        })
    {
        return Err(invalid("warp_provider_invalid"));
    }
    Ok(Some(provider))
}

fn valid_endpoint_key(key: &str) -> bool {
    if key.is_empty() {
        return false;
    }
    if !key.chars().any(char::is_control) {
        return true;
    }
    let mut lines = key.lines();
    if lines.next() != Some("-----BEGIN PUBLIC KEY-----")
        || lines.next_back() != Some("-----END PUBLIC KEY-----")
    {
        return false;
    }
    let mut body = String::new();
    for line in lines {
        if line.is_empty() || line.chars().any(char::is_control) {
            return false;
        }
        body.push_str(line);
    }
    STANDARD.decode(body).is_ok_and(|bytes| !bytes.is_empty())
}

fn clear_marker(directory: &Path, path: &Path, marker: &Path) -> io::Result<()> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("warp_provider_invalid"));
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.sync_all()?;
    match fs::remove_file(marker) {
        Ok(()) => storage::sync_dir(directory),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn binding<'a>(method: &Value, document: &'a Value) -> io::Result<(&'a str, u32)> {
    underlay(
        document,
        method["bootstrap_method"].as_str().unwrap_or("direct"),
    )
}

pub(super) fn underlay<'a>(document: &'a Value, id: &str) -> io::Result<(&'a str, u32)> {
    let wan = || {
        document["network"]["wan"]
            .as_str()
            .ok_or_else(|| invalid("Missing WAN device"))
    };
    if id == "direct" {
        return Ok((wan()?, BYPASS_MARK | DIRECT_MARK));
    }
    let peer = document["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["id"] == id
                && row["enabled"] != false
                && matches!(row["kind"].as_str(), Some("warp" | "amnezia"))
        })
        .ok_or_else(|| invalid("Connect the selected WARP registration method first"))?;
    let device = peer["interface"]
        .as_str()
        .ok_or_else(|| invalid("Missing WARP registration interface"))?;
    let flags = fs::read_to_string(Path::new("/sys/class/net").join(device).join("flags"))
        .unwrap_or_default();
    let up =
        u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).is_ok_and(|n| n & 1 != 0);
    if !up {
        return Err(invalid("WARP registration method is not connected"));
    }
    Ok((device, BYPASS_MARK))
}

use std::os::unix::fs::OpenOptionsExt;

async fn register(path: &Path, proxy: &str) -> io::Result<()> {
    let mut command = Command::new("/usr/bin/usque");
    command
        .arg("-c")
        .arg(path)
        .args(["register", "--accept-tos"])
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .envs(
            [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
            ]
            .map(|key| (key, proxy)),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: the pre-exec hook calls only libc operations and returns an error if the parent changed.
    let parent = std::process::id();
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1
                || libc::getppid() as u32 != parent
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .map_err(|_| invalid("warp_registration_failed"))?;
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(invalid("warp_registration_failed"))
            };
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err(invalid("warp_registration_timeout"));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_warp_registration_accepts_multiline_pem_without_rewriting_it() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("warp.json");
        let pem = "-----BEGIN PUBLIC KEY-----\nAQID\nBAUG\n-----END PUBLIC KEY-----\n";
        let provider = json!({
            "id":"saved-registration", "access_token":"test-token", "private_key":"test-key",
            "endpoint_pub_key":pem, "endpoint_v4":"192.0.2.1", "ipv4":"192.0.2.2"
        });
        storage::write_json(&path, &provider).unwrap();
        assert_eq!(provider_at(&path).unwrap(), Some(provider.clone()));
        assert_eq!(storage::read::<Value>(&path).unwrap(), provider);
        assert!(valid_endpoint_key(&pem.replace('\n', "\r\n")));
        assert!(valid_endpoint_key("single-line"));
        assert!(!valid_endpoint_key(&pem.replace("AQID", "AQ\tID")));
        assert!(!valid_endpoint_key(
            &pem.replace("END PUBLIC KEY", "END PRIVATE KEY")
        ));
        assert!(!valid_endpoint_key("plain\nkey"));
    }
}
