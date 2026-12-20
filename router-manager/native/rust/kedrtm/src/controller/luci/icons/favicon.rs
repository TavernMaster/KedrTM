use crate::{catalog, controller::Settings, policy, transport::profiles::invalid};
use base64::{Engine, engine::general_purpose::STANDARD};
use regex::Regex;
use reqwest::{Client, Url, header::LOCATION, redirect::Policy};
use serde_json::{Value, json};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::LazyLock,
    time::Duration,
};

const LIMIT: usize = 128 * 1024;
const MAX_ICONS_PER_PAGE: usize = 3;
const BAD_SITE: &str = "Укажите адрес общедоступного сайта HTTP или HTTPS.";
const UNAVAILABLE: &str = "Не удалось получить иконку сайта. Проверьте адрес или выберите файл.";

pub(in crate::controller::luci) fn read(settings: &Settings, input: &str) -> io::Result<Value> {
    let input = input.trim();
    if input.is_empty() || input.len() > 2048 {
        return Err(invalid(BAD_SITE));
    }
    let mut site = if input.contains("://") {
        Url::parse(input)
    } else {
        Url::parse(&format!("https://{input}"))
    }
    .map_err(|_| invalid(BAD_SITE))?;
    site.set_query(None);
    site.set_fragment(None);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(8),
            discover(site, |url| fetch(settings, url)),
        )
        .await
        .map_err(|_| invalid(UNAVAILABLE))?
    });
    runtime.shutdown_background();
    result
}

fn fake_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if matches!(v4.octets(), [198, 18 | 19, ..]))
}

fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            a != 0
                && a < 224
                && !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !fake_ip(IpAddr::V4(ip))
                && !matches!((a, b, c), (100, 64..=127, _) | (192, 0, 0) | (192, 88, 99))
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&a)
                && !matches!(
                    (a, b),
                    (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
                )
        }
    }
}

async fn bootstrap(settings: &Settings, domain: &str) -> io::Result<Vec<Ipv4Addr>> {
    let (_, document) = policy::load_file(&settings.policy)?;
    let wan = document["network"]["wan"]
        .as_str()
        .ok_or_else(|| invalid(UNAVAILABLE))?;
    let server = catalog::bootstrap_for(settings.catalog_worker.as_deref())?;
    catalog::bootstrap::resolve_ipv4_addresses(wan, &server, domain).await
}

async fn destinations(
    addresses: impl Iterator<Item = SocketAddr>,
    port: u16,
    resolve: impl Future<Output = io::Result<Vec<Ipv4Addr>>>,
) -> io::Result<Vec<SocketAddr>> {
    let mut candidates: Vec<_> = addresses.collect();
    // KedrTM DNS can return a routing token instead of a server address.
    // Never connect to the token or retry a private DNS answer via public DNS.
    if !candidates.is_empty() && candidates.iter().all(|addr| fake_ip(addr.ip())) {
        let ips = resolve.await.map_err(|_| invalid(UNAVAILABLE))?;
        candidates = ips
            .into_iter()
            .map(|ip| SocketAddr::from((ip, port)))
            .collect();
    }
    candidates.retain(|addr| public(addr.ip()));
    if candidates.is_empty() {
        return Err(invalid(BAD_SITE));
    }
    Ok(candidates)
}

async fn client(settings: &Settings, url: &Url) -> io::Result<Client> {
    let host = url.host_str().ok_or_else(|| invalid(BAD_SITE))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.as_str().len() > 4096
    {
        return Err(invalid(BAD_SITE));
    }
    let mut builder = Client::builder()
        .no_proxy()
        .user_agent("KedrTM")
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(3));
    if let Some(domain) = url.domain() {
        let name = domain.trim_end_matches('.');
        if !name.contains('.')
            || [".local", ".lan", ".localhost", ".internal", ".home.arpa"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
        {
            return Err(invalid(BAD_SITE));
        }
        // Pin only checked addresses for this hop, including CDN links and redirects.
        let port = url.port_or_known_default().unwrap();
        let answers = tokio::net::lookup_host((domain, port))
            .await
            .map_err(|_| invalid(UNAVAILABLE))?;
        let addresses = destinations(answers, port, bootstrap(settings, domain)).await?;
        builder = builder.resolve_to_addrs(domain, &addresses);
    } else if !host.trim_matches(['[', ']']).parse().is_ok_and(public) {
        return Err(invalid(BAD_SITE));
    }
    builder.build().map_err(|_| invalid(UNAVAILABLE))
}

async fn fetch(settings: &Settings, mut url: Url) -> io::Result<(Url, Vec<u8>)> {
    for _ in 0..4 {
        let mut reply = client(settings, &url)
            .await?
            .get(url.clone())
            .send()
            .await
            .map_err(|_| invalid(UNAVAILABLE))?;
        if reply.status().is_redirection() {
            url = reply
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| url.join(s).ok())
                .ok_or_else(|| invalid(UNAVAILABLE))?;
            continue;
        }
        let mut data = Vec::new();
        if reply.status().is_success() {
            while let Some(chunk) = reply.chunk().await.map_err(|_| invalid(UNAVAILABLE))? {
                if data.len() + chunk.len() > LIMIT {
                    // The start of a large HTML page is enough for its head. Never return a partial image.
                    data.extend_from_slice(&chunk[..LIMIT - data.len()]);
                    if image(&data).is_some() {
                        return Err(invalid(UNAVAILABLE));
                    }
                    break;
                }
                data.extend_from_slice(&chunk);
            }
        }
        return Ok((url, data));
    }
    Err(invalid(UNAVAILABLE))
}

fn image(bytes: &[u8]) -> Option<&'static str> {
    match bytes {
        [0x89, b'P', b'N', b'G', 13, 10, 26, 10, ..] => Some("image/png"),
        [0, 0, 1, 0, ..] => Some("image/x-icon"),
        [0xff, 0xd8, 0xff, ..] => Some("image/jpeg"),
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => Some("image/gif"),
        [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'W',
            b'E',
            b'B',
            b'P',
            ..,
        ] => Some("image/webp"),
        _ => {
            let text = std::str::from_utf8(bytes)
                .ok()?
                .trim_start_matches('\u{feff}')
                .trim_start();
            let mut text = if text.starts_with("<?xml") {
                text.split_once("?>")?.1.trim_start()
            } else {
                text
            };
            while text.starts_with("<!--") {
                text = text.split_once("-->")?.1.trim_start();
            }
            text.starts_with("<svg").then_some("image/svg+xml")
        }
    }
}

fn links(page: &[u8], document: &Url) -> Vec<Url> {
    static TAGS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)<(link|base)\s(?:[^>"']|"[^"]*"|'[^']*')*>"#).unwrap());
    static ATTRS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"\s([^\s"'<>/=]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).unwrap()
    });
    let mut base = None;
    let mut icons = Vec::new();
    let mut touch = Vec::new();
    for tag in TAGS.captures_iter(&String::from_utf8_lossy(page)) {
        let (mut rel, mut href) = ("", None);
        for attr in ATTRS.captures_iter(&tag[0]) {
            let value = attr.iter().skip(2).flatten().next().unwrap().as_str();
            if attr[1].eq_ignore_ascii_case("rel") {
                rel = value;
            } else if attr[1].eq_ignore_ascii_case("href") && !value.trim().is_empty() {
                href = Some(value.trim());
            }
        }
        let Some(href) = href else { continue };
        let href = href.replace("&amp;", "&");
        if tag[1].eq_ignore_ascii_case("base") {
            if base.is_none() {
                base = document
                    .join(&href)
                    .ok()
                    .filter(|url| matches!(url.scheme(), "http" | "https"));
            }
            continue;
        }
        let has = |name| {
            rel.split_ascii_whitespace()
                .any(|s| s.eq_ignore_ascii_case(name))
        };
        let candidates = if has("icon") {
            &mut icons
        } else if has("apple-touch-icon") {
            &mut touch
        } else {
            continue;
        };
        if candidates.len() < MAX_ICONS_PER_PAGE
            && let Ok(mut url) = base.as_ref().unwrap_or(document).join(&href)
            && matches!(url.scheme(), "http" | "https")
        {
            url.set_fragment(None);
            if !candidates.contains(&url) {
                candidates.push(url);
            }
        }
        if icons.len() == MAX_ICONS_PER_PAGE {
            break;
        }
    }
    // A site may list several Apple touch sizes before its browser favicon.
    touch.retain(|url| !icons.contains(url));
    icons.extend(touch.into_iter().take(MAX_ICONS_PER_PAGE - icons.len()));
    icons
}

fn response(bytes: &[u8]) -> Option<Value> {
    image(bytes).map(|mime| json!({"mime":mime,"data":STANDARD.encode(bytes)}))
}

async fn discover(
    site: Url,
    mut get: impl AsyncFnMut(Url) -> io::Result<(Url, Vec<u8>)>,
) -> io::Result<Value> {
    let (mut page, mut data) = get(site.clone()).await?;
    let mut home = Some(page.join("/").unwrap());
    let fallback = page.join("/favicon.ico").unwrap();
    let mut tried = vec![site];
    loop {
        if let Some(icon) = response(&data) {
            return Ok(icon);
        }
        tried.push(page.clone());
        for url in links(&data, &page) {
            if tried.contains(&url) {
                continue;
            }
            tried.push(url.clone());
            if let Ok((_, bytes)) = get(url).await
                && let Some(icon) = response(&bytes)
            {
                return Ok(icon);
            }
        }
        // A deep link or a missing /favicon.ico may have no HTML head.
        // Check the final site's home page once before guessing a filename.
        let Some(root) = home.take().filter(|url| !tried.contains(url)) else {
            break;
        };
        let Ok(reply) = get(root).await else { break };
        (page, data) = reply;
    }
    if !tried.contains(&fallback)
        && let Ok((_, bytes)) = get(fallback).await
        && let Some(icon) = response(&bytes)
    {
        return Ok(icon);
    }
    Err(invalid(UNAVAILABLE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_each_destination_before_connecting() {
        let settings =
            Settings::read(std::path::Path::new("../openwrt/defaults/controller.json")).unwrap();
        for site in [
            "file:///tmp/icon",
            "http://admin:pw@example.org",
            "localhost",
            "http://127.1",
            "http://[::ffff:127.0.0.1]",
            "http://[fe80::1]",
            "http://10.1.2.3",
            "http://169.254.169.254",
            "http://100.64.0.1",
            "http://198.18.1.2",
            "https://example.org:8443",
        ] {
            assert_eq!(
                read(&settings, site).unwrap_err().to_string(),
                BAD_SITE,
                "{site}"
            );
        }
    }

    #[tokio::test]
    async fn fakeip_requires_a_checked_bootstrap_answer() {
        let fake = SocketAddr::from(([198, 18, 24, 14], 443));
        let other = SocketAddr::from(([198, 19, 0, 7], 443));
        let private = SocketAddr::from(([192, 168, 1, 1], 443));
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let blocked = [
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(198, 18, 0, 1),
        ];
        let result = destinations([fake, other].into_iter(), 443, async {
            Ok(Vec::from([blocked[0], server, blocked[2]]))
        })
        .await
        .unwrap();
        assert_eq!(result, [SocketAddr::from((server, 443))]);
        let denied = destinations([fake].into_iter(), 443, async { Ok(blocked.to_vec()) }).await;
        assert_eq!(denied.unwrap_err().to_string(), BAD_SITE);
        let failed = destinations([fake].into_iter(), 443, async {
            Err(io::Error::other("DNS"))
        })
        .await;
        assert_eq!(failed.unwrap_err().to_string(), UNAVAILABLE);
        for answers in [vec![], vec![private], vec![fake, private]] {
            assert!(
                destinations(answers.into_iter(), 443, async {
                    panic!("unexpected lookup")
                })
                .await
                .is_err()
            );
        }
        let real = SocketAddr::from((server, 443));
        assert_eq!(
            destinations([fake, real].into_iter(), 443, async {
                panic!("unexpected lookup")
            })
            .await
            .unwrap(),
            [real]
        );
    }

    #[test]
    fn resolves_icons_relative_to_final_page_and_rejects_html() {
        let base = Url::parse("https://example.org/app/index.html").unwrap();
        let page = br#"<link rel="stylesheet" href="style"><LINK href='i.svg' REL="shortcut ICON">
            <link rel=icon href=//cdn.example.org/x.png><link rel="icon" href="/extra">"#;
        assert_eq!(
            links(page, &base)
                .iter()
                .map(Url::as_str)
                .collect::<Vec<_>>(),
            [
                "https://example.org/app/i.svg",
                "https://cdn.example.org/x.png",
                "https://example.org/extra"
            ]
        );
        assert!(response(page).is_none());
        assert_eq!(image(b"\x00\x00\x01\x00\x01\x00"), Some("image/x-icon"));
        assert_eq!(
            image(b"<?xml version='1.0'?>\n<svg/>"),
            Some("image/svg+xml")
        );
    }

    #[test]
    fn browser_icon_takes_priority_over_touch_icons_and_uses_the_document_base() {
        let page = br#"<base href="../static/">
            <link rel="apple-touch-icon" href="touch-128.png">
            <link rel="apple-touch-icon" href="touch-256.png">
            <link type="image/svg+xml" href='brand/mark.svg?v=2&amp;dark=1' rel="ICON">
            <link rel="icon" href="brand/mark.svg?v=2&amp;dark=1#same">"#;
        let base = Url::parse("https://example.org/app/page").unwrap();
        assert_eq!(
            links(page, &base)
                .iter()
                .map(Url::as_str)
                .collect::<Vec<_>>(),
            [
                "https://example.org/static/brand/mark.svg?v=2&dark=1",
                "https://example.org/static/touch-128.png",
                "https://example.org/static/touch-256.png"
            ]
        );
    }

    #[tokio::test]
    async fn uses_the_declared_svg_from_the_site_or_a_direct_link() {
        let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"/>"#;
        for path in ["/", "/login", "/favicon.ico", "/sidevisual-favicon.svg"] {
            let site = Url::parse(&format!("https://sidevisual.com{path}")).unwrap();
            let mut requests = Vec::new();
            let result = discover(site, async |url| {
                requests.push(url.path().to_owned());
                let bytes = match url.path() {
                    "/" => {
                        br#"<link rel="icon" href="/sidevisual-favicon.svg" type="image/svg+xml">"#
                            .to_vec()
                    }
                    "/sidevisual-favicon.svg" => svg.to_vec(),
                    _ => Vec::new(),
                };
                Ok((url, bytes))
            })
            .await
            .unwrap();
            assert_eq!(
                result,
                json!({"mime":"image/svg+xml", "data":STANDARD.encode(svg)})
            );
            let mut expected = vec![path];
            if matches!(path, "/login" | "/favicon.ico") {
                expected.push("/");
            }
            if path != "/sidevisual-favicon.svg" {
                expected.push("/sidevisual-favicon.svg");
            }
            assert_eq!(requests, expected);
        }
    }

    #[tokio::test]
    async fn tries_distinct_candidates_then_falls_back_once() {
        let site = Url::parse("https://example.org/").unwrap();
        let mut requests = Vec::new();
        let result = discover(site, async |url| {
            requests.push(url.path().to_owned());
            let bytes = match url.path() {
                "/" => br#"<link rel=icon href=/a><link rel=icon href=/b>
                    <link rel=icon href=/a><link rel=icon href=/c>"#
                    .to_vec(),
                "/favicon.ico" => b"\x00\x00\x01\x00\x01\x00".to_vec(),
                _ => b"<html>not an icon</html>".to_vec(),
            };
            Ok((url, bytes))
        })
        .await
        .unwrap();
        assert_eq!(result["mime"], "image/x-icon");
        assert_eq!(requests, ["/", "/a", "/b", "/c", "/favicon.ico"]);
    }
}
