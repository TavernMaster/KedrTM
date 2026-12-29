use crate::policy;
use crate::transport::profiles::invalid;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::Path;

mod artifacts;
mod assets;
pub(crate) mod bootstrap;
pub(crate) mod digest;
mod download;
mod editor;
pub(crate) mod frame;
mod garbage;
pub(crate) mod geoip;
mod index;
pub(crate) mod merge;
mod origins;
mod overlap;
mod overlay;
mod publication;
mod refresh;
mod schedule;
mod slots;
mod srs;
pub(crate) mod storage;
mod worker;

pub use artifacts::{read_artifact, store_artifact};
pub use assets::build as build_assets;
pub use download::{download, download_path};
pub(crate) use editor::statistics as source_statistics;
pub use garbage::collect;
pub use index::build_statistics;
pub use index::print as print_index;
pub(crate) use index::{Seeds, seed as seed_catalog};
pub use overlap::{conflicts, overlap, resolution, subtract};
pub use publication::publication;
pub(crate) use refresh::Loaded as PolicySource;
pub use refresh::refresh;
pub use slots::slots;
pub(crate) use slots::{SlotSnapshot, initialize_generation, read_generation_slots};
pub use worker::worker;
pub(crate) use worker::{bootstrap_for, recover_worker, resolve_choice, sync_status};

const SOURCE_LIMIT: u64 = 8 << 20;
const BINARY_LIMIT: u64 = 4 << 20;

pub(crate) fn remote_binary(root: &Path, item: &Value) -> io::Result<Option<Vec<u8>>> {
    let id = item["id"]
        .as_str()
        .ok_or_else(|| invalid("Invalid policy catalog"))?;
    Ok(artifacts::remote(root, id, item)?.map(|bundle| bundle.binary))
}

pub(crate) fn uses_download_method(root: &Path, item: &Value, method: &str) -> io::Result<bool> {
    if let Some(configured) = item["download_method"].as_str() {
        return Ok(configured == method);
    }
    let Some(path) = item["path"].as_str() else {
        return Ok(false);
    };
    let catalog = item["id"]
        .as_str()
        .ok_or_else(|| invalid("Invalid catalog ID"))?;
    let Some(bundle) = artifacts::bundle(
        root,
        catalog,
        Path::new(path),
        artifacts::ReadMode::Document,
    )?
    else {
        return Ok(false);
    };
    let source = &bundle.document["upstream"];
    Ok(source["download_method"] == method
        || source["origins"].as_array().is_some_and(|origins| {
            origins
                .iter()
                .any(|row| row["upstream"]["download_method"] == method)
        }))
}

pub(crate) fn policy_source(
    root: &Path,
    assets: &Path,
    document: &Value,
    item: &Value,
) -> io::Result<PolicySource> {
    let id = item["id"]
        .as_str()
        .ok_or_else(|| invalid("Invalid policy catalog"))?;
    let loader = refresh::Refresh {
        item,
        policy: document,
        id,
        root,
        catalog_root: root,
        revision: "",
        bootstrap: "",
        now: 0.0,
    };
    let mut source = loader.load()?;
    if source.binary.is_empty() {
        let bytes = seed_catalog(assets, item)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Working catalog snapshot is unavailable",
            )
        })?;
        source.base = decode(&bytes, Format::Auto)?;
        source.effective = source.base.clone();
        source.binary = bytes;
    }
    Ok(source)
}

pub(crate) fn refresh_catalog(
    configuration: &Path,
    worker: Option<&Path>,
    document: &Value,
    item: &Value,
    revision: &str,
    seed_cache: bool,
) -> io::Result<Option<Value>> {
    let (bootstrap, _lock) = worker::manual_refresh(worker)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(refresh_one(
        configuration,
        &bootstrap,
        document,
        item,
        revision,
        seed_cache,
    ))
}

pub(crate) fn refresh_all(
    configuration: &Path,
    worker: Option<&Path>,
    document: &Value,
    revision: &str,
) -> io::Result<(Vec<(String, Value)>, Vec<String>)> {
    let (bootstrap, _lock) = worker::manual_refresh(worker)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let entries = document["catalogs"].as_array().unwrap();
    Ok(runtime.block_on(async {
        let mut updated = Vec::new();
        let mut failed = Vec::new();
        for item in entries {
            let id = item["id"].as_str().unwrap();
            match refresh_one(configuration, &bootstrap, document, item, revision, false).await {
                Ok(Some(artifact)) => updated.push((id.to_owned(), artifact)),
                Ok(None) => (),
                Err(_) => failed.push(id.to_owned()),
            }
        }
        failed.sort_unstable();
        (updated, failed)
    }))
}

async fn refresh_one(
    configuration: &Path,
    bootstrap: &str,
    document: &Value,
    item: &Value,
    revision: &str,
    seed_cache: bool,
) -> io::Result<Option<Value>> {
    let root = configuration.join("catalog-sync");
    let catalog_root = configuration.join("catalogs");
    storage::mkdirs(&root)?;
    storage::mkdirs(&catalog_root)?;
    let id = item["id"]
        .as_str()
        .ok_or_else(|| invalid("Invalid catalog"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs_f64();
    let refresh = refresh::Refresh {
        item,
        policy: document,
        id,
        root: &root,
        catalog_root: &catalog_root,
        revision,
        bootstrap,
        now,
    };
    let prepared =
        tokio::time::timeout(std::time::Duration::from_secs(45), refresh.prepare()).await??;
    match prepared["phase"].as_str() {
        Some("unchanged") => Ok(None),
        Some("prepared") => {
            let proposal = prepared["proposal"].as_str().unwrap();
            let (bundle, receipt, _) =
                artifacts::proposal(&root, proposal, artifacts::ReadMode::Bundle)?;
            if receipt["id"] != id
                || receipt["base_revision"] != revision
                || receipt["source_identity"] != refresh.load()?.identity(item)?
            {
                return Err(invalid("Catalog source changed during download"));
            }
            let prepared = refresh::Loaded::from_bundle(bundle)?;
            let stored = artifacts::store(
                &json!({"id":id,"root":catalog_root,
                "base_ruleset":prepared.base,"overlay":prepared.overlay,"upstream":prepared.upstream,
                "remote_item":seed_cache.then_some(item)}),
                &prepared.binary,
            )?;
            Ok(Some(stored))
        }
        Some("local") if !seed_cache => Ok(None),
        Some("local") => Err(invalid("Catalog has no upstream")),
        _ => Err(invalid("Catalog could not be refreshed")),
    }
}

pub(crate) fn edited_source(
    source: &PolicySource,
    mut edit: Value,
    pins: &mut Vec<Value>,
) -> io::Result<Value> {
    if edit["operation"] == "user_addresses" {
        let (_, _, _, candidate) = replace_addresses(source, &edit["value"], pins)?;
        return Ok(candidate);
    }
    if source.upstream["kind"] == "origin_union" {
        let (_, candidate) = origins::edit(&source.upstream, edit)?;
        let candidate = overlay::apply(candidate, &source.overlay)?;
        crate::routing::validate_source(&candidate).map_err(invalid)?;
        return Ok(candidate);
    }
    edit["ruleset"] = source.effective.clone();
    let candidate = editor::edit(edit)?;
    crate::routing::validate_source(&candidate).map_err(invalid)?;
    Ok(candidate)
}

pub(crate) fn create_local(root: &Path, id: &str, rules: &Value) -> io::Result<Value> {
    let binary = srs::encode(rules)?;
    artifacts::store(
        &json!({"id":id,"root":root,"base_ruleset":rules,
        "overlay":{"version":2,"operations":[]}}),
        &binary,
    )
}

pub(crate) fn encode_rules(rules: &Value) -> io::Result<Vec<u8>> {
    srs::encode(rules)
}

pub(crate) fn new_local_source(field: &str, text: &str) -> io::Result<Value> {
    if field == "mixed" {
        let rules = editor::addresses(text)?;
        if rules.is_empty() {
            return Err(invalid("Enter at least one address"));
        }
        let rules = json!({"version":3,"rules":rules});
        crate::routing::validate_source(&rules).map_err(invalid)?;
        return Ok(rules);
    }
    let rules = editor::edit(
        json!({"operation":"add_rule_many","field":field,"value":text,
        "ruleset":{"version":3,"rules":[]}}),
    )?;
    crate::routing::validate_source(&rules).map_err(invalid)?;
    Ok(rules)
}

fn take_simple_rules(source: &mut Value) -> Vec<Value> {
    let rows = source["rules"].as_array_mut().expect("decoded rule list");
    let (addresses, other) = std::mem::take(rows)
        .into_iter()
        .partition(editor::simple_addresses);
    *rows = other;
    addresses
}

struct AddressLists {
    base: Value,
    overlay: Value,
    upstream: Value,
    additions: Vec<Value>,
}

impl AddressLists {
    fn new(source: &PolicySource) -> io::Result<Self> {
        let mut base = source.base.clone();
        let mut upstream = source.upstream.clone();
        let mut patch = source.overlay.clone();
        let mut additions = Vec::new();
        if upstream.is_null() {
            base = source.effective.clone();
            additions = take_simple_rules(&mut base);
            patch = origins::empty_overlay();
        } else if upstream["kind"] == "origin_union" {
            if let Some(local) = upstream["origins"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|row| row["id"] == origins::LOCAL_ADDITIONS)
            {
                let mut rules = overlay::apply(local["base_ruleset"].clone(), &local["overlay"])?;
                additions = take_simple_rules(&mut rules);
                local["base_ruleset"] = rules;
                local["overlay"] = origins::empty_overlay();
                base = origins::assemble(upstream.clone())?["ruleset"].take();
            }
        }
        let operations = patch["operations"].as_array_mut().unwrap();
        let mut layers = Vec::new();
        while let Some(last) = operations.last() {
            let rules = match last["operation"].as_str() {
                Some("add_rule_values") => {
                    vec![json!({(last["field"].as_str().unwrap()):last["values"]})]
                }
                Some("add_rule") => {
                    vec![json!({(last["field"].as_str().unwrap()):[last["value"]]})]
                }
                _ => break,
            };
            operations.pop();
            layers.push(rules);
        }
        additions.extend(layers.into_iter().rev().flatten());
        Ok(Self {
            base,
            overlay: patch,
            upstream,
            additions,
        })
    }

    fn replace(&mut self, rules: Vec<Value>) -> io::Result<()> {
        if rules.is_empty() {
            return Ok(());
        }
        if self.upstream.is_null() {
            self.base["rules"].as_array_mut().unwrap().extend(rules);
        } else if self.upstream["kind"] == "origin_union" {
            let origins = self.upstream["origins"].as_array_mut().unwrap();
            if let Some(local) = origins
                .iter_mut()
                .find(|row| row["id"] == origins::LOCAL_ADDITIONS)
            {
                local["base_ruleset"]["rules"]
                    .as_array_mut()
                    .unwrap()
                    .extend(rules);
            } else {
                origins.push(json!({"id":origins::LOCAL_ADDITIONS,"upstream":null,
                    "base_ruleset":{"version":3,"rules":rules},"overlay":origins::empty_overlay()}));
            }
            self.base = origins::assemble(self.upstream.clone())?["ruleset"].take();
        } else {
            self.overlay["version"] = json!(3);
            let ops = self.overlay["operations"].as_array_mut().unwrap();
            for rule in rules {
                let (field, values) = rule.as_object().unwrap().iter().next().unwrap();
                ops.push(json!({"operation":"add_rule_values","field":field,"values":values}));
            }
        }
        Ok(())
    }
}

pub(crate) fn address_lists(source: &PolicySource) -> io::Result<(Value, Vec<Value>)> {
    let lists = AddressLists::new(source)?;
    Ok((lists.base, lists.additions))
}

pub(crate) fn rebase_catalog(
    root: &Path,
    id: &str,
    old: &PolicySource,
    new: &PolicySource,
) -> io::Result<Value> {
    let old_lists = AddressLists::new(old)?;
    let mut lists = AddressLists::new(new)?;
    lists.replace(old_lists.additions)?;
    let effective = overlay::apply(lists.base.clone(), &lists.overlay)?;
    crate::routing::validate_source(&effective).map_err(invalid)?;
    let binary = srs::encode(&effective)?;
    artifacts::store(
        &json!({"id":id,"root":root,"base_ruleset":lists.base,
        "overlay":lists.overlay,"upstream":lists.upstream}),
        &binary,
    )
}

// Journal-only rows live in the policy. Keep them out of the source overlay so that
// moving or resetting a pin cannot leave a second, ordinary match behind.
fn split_journal_rows(manual: &[Value], incoming: &mut Vec<Value>, pins: &mut Vec<Value>) {
    if pins.is_empty() {
        return;
    }
    let mut keys = std::collections::HashMap::new();
    for (index, pin) in pins.iter().enumerate() {
        let address = pin.as_str().unwrap();
        let (field, key) = if let Some(host) = address.strip_prefix('=') {
            ("domain", host.to_owned())
        } else if let Ok(ip) = address.parse::<std::net::IpAddr>() {
            let width = if ip.is_ipv4() { 32 } else { 128 };
            ("ip_cidr", format!("{}/{width}", editor::ip_display(ip)))
        } else {
            ("domain_suffix", address.to_owned())
        };
        keys.entry(field)
            .or_insert_with(std::collections::HashMap::new)
            .insert(key, index);
    }
    let mut saved = vec![false; pins.len()];
    let mut retained = vec![false; pins.len()];
    for rule in manual {
        for (field, values) in rule.as_object().unwrap() {
            let Some(entries) = keys.get(field.as_str()) else {
                continue;
            };
            for value in editor::selector_values(values).unwrap() {
                if let Some(&index) = entries.get(value) {
                    saved[index] = true;
                }
            }
        }
    }
    incoming.retain_mut(|rule| {
        let (field, values) = rule.as_object_mut().unwrap().iter_mut().next().unwrap();
        let Some(entries) = keys.get(field.as_str()) else {
            return true;
        };
        let values = values.as_array_mut().unwrap();
        values.retain(|value| {
            if let Some(&index) = entries.get(value.as_str().unwrap()) {
                retained[index] = true;
                return saved[index];
            }
            true
        });
        !values.is_empty()
    });
    let mut keep = retained.into_iter();
    pins.retain(|_| keep.next().unwrap());
}

fn replace_addresses(
    source: &PolicySource,
    input: &Value,
    pins: &mut Vec<Value>,
) -> io::Result<(Value, Value, Value, Value)> {
    let mut lists = AddressLists::new(source)?;
    let mut incoming =
        editor::addresses(input.as_str().ok_or_else(|| invalid("Invalid addresses"))?)?;
    split_journal_rows(&lists.additions, &mut incoming, pins);
    lists.replace(incoming)?;
    let effective = overlay::apply(lists.base.clone(), &lists.overlay)?;
    crate::routing::validate_source(&effective).map_err(invalid)?;
    Ok((lists.base, lists.overlay, lists.upstream, effective))
}

#[cfg(test)]
mod address_list_tests {
    use super::*;

    #[test]
    fn domain_patterns_route_the_host_after_binary_roundtrip() {
        let rules = new_local_source(
            "mixed",
            "*SpeedTest*\nkeyword:speedtest\n*.cdn-*.test\napi**.example",
        )
        .unwrap();
        assert_eq!(rules["rules"][0], json!({"domain_keyword":["speedtest"]}));
        let source = srs::decode(&srs::encode(&rules).unwrap()).unwrap();
        let policy = json!({
            "version":1,"network":{"wan":"wan0","lan_ipv4":["192.168.47.0/24"]},
            "methods":[{"id":"a","kind":"warp","interface":"warp0"}],
            "catalogs":[{"id":"sites","path":"/tmp/sites.srs"}],
            "assignments":[{"catalog":"sites","method":"a"}]
        });
        let plan = crate::routing::Plan::compile(
            &policy,
            &std::collections::HashMap::from([("sites".into(), source)]),
        )
        .unwrap();
        for (domain, expected) in [
            ("speedtestnet.relaix.net.prod.hosts.ooklaserver.net", true),
            ("foo.speedtest.org", true),
            ("a.b.cdn-2.test", true),
            ("api.example", true),
            ("api01.example", true),
            ("hosts.ooklaserver.net", false),
            ("cdn-2.test", false),
            ("a.cdn-2.test.org", false),
            ("notapi01.example", false),
            ("api01xexample", false),
            ("", false),
        ] {
            let flow = serde_json::from_value(json!({
                "network":"tcp","domain":domain,"destination_port":8080,"source":"192.168.47.2"
            }))
            .unwrap();
            assert_eq!(
                plan.decide(&flow).catalog,
                expected.then_some("sites"),
                "{domain}"
            );
        }
    }

    #[test]
    fn mixed_addresses_reject_invalid_masks_and_keep_explicit_patterns() {
        for mask in [
            "*",
            "**.**",
            "*speed test*",
            "a..*.org",
            "*.test:8080",
            "https://*.test/download",
            "=*.test",
            "a[0-9]*",
        ] {
            let err = editor::addresses(&format!("example.org\n{mask}")).unwrap_err();
            assert!(err.to_string().starts_with("Line 2:"), "{mask}");
        }
        assert_eq!(
            editor::addresses("keyword:a*b\nregex:^a.*b$").unwrap(),
            vec![
                json!({"domain_keyword":["a*b"]}),
                json!({"domain_regex":["^a.*b$"]})
            ]
        );
    }

    #[test]
    fn journal_rows_keep_manual_matches_and_track_exact_and_suffix_separately() {
        let manual = editor::addresses("keep.test\n192.0.2.1\n192.0.2.0/24").unwrap();
        let mut pins = vec![
            json!("keep.test"),
            json!("=keep.test"),
            json!("remove.test"),
            json!("192.0.2.1"),
            json!("192.0.2.2"),
            json!("2001:db8::1"),
        ];
        let mut lines = editor::addresses(
            "KEEP.TEST.\nnew.test\n192.0.2.1/32\n192.0.2.2\n192.0.2.0/24\n2001:db8:0::1/128",
        )
        .unwrap();
        split_journal_rows(&manual, &mut lines, &mut pins);
        assert_eq!(
            json!(pins),
            json!(["keep.test", "192.0.2.1", "192.0.2.2", "2001:db8::1"])
        );
        assert_eq!(
            lines,
            editor::addresses("keep.test\nnew.test\n192.0.2.1\n192.0.2.0/24").unwrap()
        );
    }

    #[test]
    fn refresh_replays_one_mixed_address_list_over_the_new_source() {
        let mut source = PolicySource::empty(json!({"url":"https://catalog.example.test/list"}));
        source.base = json!({"version":3,"rules":[{"domain_suffix":["before.example.test"]}]});
        source.effective = source.base.clone();
        let (_, overlay, _, _) = replace_addresses(
            &source,
            &json!("example.test\n=exact.example.test\n192.0.2.3/24\n2001:db8::1\nexample.test"),
            &mut Vec::new(),
        )
        .unwrap();
        let base = json!({"version":3,"rules":[{"domain":["after.example.test"]}]});
        let updated = overlay::apply(base.clone(), &overlay).unwrap();
        assert_eq!(
            updated["rules"],
            json!([
                {"domain":["after.example.test"]},
                {"domain":["exact.example.test"]},
                {"domain_suffix":["example.test"]},
                {"ip_cidr":["192.0.2.0/24","2001:db8::1/128"]},
            ])
        );
        assert!(srs::encode(&updated).unwrap().starts_with(b"SRS"));
        source.base = base.clone();
        source.overlay = overlay;
        source.effective = updated;
        assert_eq!(address_lists(&source).unwrap().1.len(), 3);
        let (_, _, _, cleared) = replace_addresses(&source, &json!(""), &mut Vec::new()).unwrap();
        assert_eq!(cleared, base);
    }
}

pub(crate) fn edit_and_store(
    root: &Path,
    id: &str,
    source: &PolicySource,
    mut edit: Value,
    pins: &mut Vec<Value>,
) -> io::Result<Value> {
    if edit["operation"] == "user_addresses" {
        let (base, patch, upstream, candidate) = replace_addresses(source, &edit["value"], pins)?;
        let binary = srs::encode(&candidate)?;
        return artifacts::store(
            &json!({"id":id,"root":root,"base_ruleset":base,
            "overlay":patch,"upstream":upstream}),
            &binary,
        );
    }
    if source.upstream["kind"] == "origin_union" {
        let (upstream, base) = origins::edit(&source.upstream, edit)?;
        let candidate = overlay::apply(base.clone(), &source.overlay)?;
        crate::routing::validate_source(&candidate).map_err(invalid)?;
        let binary = srs::encode(&candidate)?;
        return artifacts::store(
            &json!({"id":id,"root":root,"base_ruleset":base,
            "overlay":source.overlay,"upstream":upstream}),
            &binary,
        );
    }
    let next = edited_source(source, edit.clone(), pins)?;
    let binary = srs::encode(&next)?;
    let (base, patch) = if source.upstream.is_null() {
        (next, json!({"version":2,"operations":[]}))
    } else {
        edit["ruleset"] = source.effective.clone();
        edit["overlay"] = source.overlay.clone();
        let patch = overlay::append_request(edit)?;
        if overlay::apply(source.base.clone(), &patch)? != next {
            return Err(invalid("Catalog edit cannot be replayed"));
        }
        (source.base.clone(), patch)
    };
    artifacts::store(
        &json!({"id":id,"root":root,"base_ruleset":base,
        "overlay":patch,"upstream":source.upstream}),
        &binary,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Auto,
    Source,
    Binary,
}

impl Format {
    pub fn parse(value: &OsStr) -> io::Result<Self> {
        match value.to_str() {
            Some("auto") => Ok(Self::Auto),
            Some("source") => Ok(Self::Source),
            Some("binary") => Ok(Self::Binary),
            _ => Err(invalid("Unknown catalog format")),
        }
    }
}

pub fn load(path: &Path, format: Format) -> io::Result<Value> {
    let limit = if matches!(format, Format::Binary) {
        BINARY_LIMIT
    } else {
        SOURCE_LIMIT
    };
    let input = policy::read_regular(path, limit)?;
    decode(&input, format)
}

pub fn print(path: &Path, format: &OsStr, mut output: impl Write) -> io::Result<()> {
    let document = load(path, Format::parse(format)?)?;
    serde_json::to_writer(&mut output, &document)?;
    output.write_all(b"\n")
}

pub fn codec(mut input: impl io::Read, mut output: impl Write) -> io::Result<()> {
    let result = (|| {
        let request = frame::read(&mut input, 64 << 10)
            .map_err(|_| invalid("Invalid catalog codec request"))?;
        let operation = request["operation"].as_str().unwrap_or_default();
        let limit = match operation {
            "source" => SOURCE_LIMIT,
            "compile" => frame::LIMIT as u64,
            "decode" | "check" => BINARY_LIMIT,
            _ => return Err(invalid("Invalid catalog codec operation")),
        };
        let bytes = policy::read_bounded(input, limit)?;
        match operation {
            "source" => {
                let text = json_text(&bytes)?;
                let value: Value =
                    serde_json::from_str(&text).map_err(|_| invalid("Invalid source catalog"))?;
                if !value["rules"].is_array() {
                    return Err(invalid("Invalid source catalog"));
                }
                Ok(bytes)
            }
            "compile" => {
                let source = decode_source(&bytes)?;
                crate::routing::validate_source(&source).map_err(invalid)?;
                let binary = srs::encode(&source)?;
                let decoded = decode_binary(&binary)?;
                crate::routing::validate_source(&decoded).map_err(invalid)?;
                Ok(binary)
            }
            "check" => {
                let source = decode_binary(&bytes)?;
                crate::routing::validate_source(&source).map_err(invalid)?;
                Ok(Vec::new())
            }
            "decode" => {
                let source = decode_binary(&bytes)?;
                let result = serde_json::to_vec(&source)?;
                if result.len() as u64 > BINARY_LIMIT {
                    return Err(invalid("Decoded catalog is too large to display"));
                }
                Ok(result)
            }
            _ => unreachable!(),
        }
    })();
    match result {
        Ok(content) => frame::write(&mut output, &serde_json::json!({"ok":true}), &content),
        Err(error) => frame::write(
            &mut output,
            &serde_json::json!({"error":error.to_string()}),
            &[],
        ),
    }
}

pub fn edit(input: impl io::Read, output: impl Write) -> io::Result<()> {
    reply(input, output, editor::edit, "Invalid catalog edit request")
}

pub fn statistics(input: impl io::Read, output: impl Write) -> io::Result<()> {
    reply(
        input,
        output,
        editor::statistics,
        "Invalid catalog statistics source",
    )
}

pub fn signature(input: impl io::Read, output: impl Write) -> io::Result<()> {
    reply(
        input,
        output,
        |request| {
            let value = request
                .get("value")
                .ok_or_else(|| invalid("Missing catalog signature value"))?;
            let omit = request["omit"].as_str();
            let style = digest::Style {
                ascii: request["ascii"] == true,
                spaces: request["spaces"] == true,
            };
            let (sha256, bytes) = digest::measure(value, omit, style, 20 << 20)?;
            Ok(serde_json::json!({"sha256":sha256,"bytes":bytes}))
        },
        "Invalid catalog signature request",
    )
}

pub fn compose(input: impl io::Read, output: impl Write) -> io::Result<()> {
    reply(
        input,
        output,
        origins::compose_request,
        "Invalid catalog origin request",
    )
}

pub fn assemble(input: impl io::Read, output: impl Write) -> io::Result<()> {
    reply(
        input,
        output,
        origins::assemble,
        "Invalid catalog origins request",
    )
}

pub fn apply_overlay(input: impl io::Read, output: impl Write) -> io::Result<()> {
    reply(
        input,
        output,
        overlay::apply_request,
        "Invalid catalog overlay request",
    )
}

pub fn append_overlay(input: impl io::Read, output: impl Write) -> io::Result<()> {
    reply(
        input,
        output,
        overlay::append_request,
        "Invalid catalog overlay request",
    )
}

fn reply(
    input: impl io::Read,
    output: impl Write,
    operation: impl FnOnce(Value) -> io::Result<Value>,
    invalid_message: &'static str,
) -> io::Result<()> {
    let raw = policy::read_bounded(input, 20 << 20)?;
    let evaluated = serde_json::from_slice(&raw)
        .map_err(|_| invalid(invalid_message))
        .and_then(operation);
    write_reply(output, evaluated)
}

fn write_reply(mut output: impl Write, evaluated: io::Result<Value>) -> io::Result<()> {
    let envelope = match evaluated {
        Ok(result) => serde_json::json!({"result":result}),
        Err(error) => serde_json::json!({"error":error.to_string()}),
    };
    serde_json::to_writer(&mut output, &envelope)?;
    output.write_all(b"\n")
}

fn decode_binary(raw: &[u8]) -> io::Result<Value> {
    if raw.len() as u64 > BINARY_LIMIT {
        return Err(invalid("Binary catalog is too large"));
    }
    srs::decode(raw)
}

pub(super) fn decode(raw: &[u8], format: Format) -> io::Result<Value> {
    match format {
        Format::Auto if raw.starts_with(b"SRS") => decode_binary(raw),
        Format::Auto | Format::Source => decode_source(raw),
        Format::Binary => decode_binary(raw),
    }
}

fn decode_source(raw: &[u8]) -> io::Result<Value> {
    let text = json_text(raw)?;
    let value: Value =
        serde_json::from_str(&text).map_err(|_| invalid("Invalid source catalog JSON"))?;
    if !value["version"]
        .as_u64()
        .is_some_and(|version| (1..=4).contains(&version))
        || !value["rules"].is_array()
    {
        return Err(invalid("Invalid source catalog version or rules"));
    }
    Ok(value)
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

fn json_text(raw: &[u8]) -> io::Result<Cow<'_, str>> {
    use Endian::{Big, Little};
    let (bytes, unit, endian) = match raw {
        [0xff, 0xfe, 0, 0, rest @ ..] => (rest, 4, Little),
        [0, 0, 0xfe, 0xff, rest @ ..] => (rest, 4, Big),
        [0xff, 0xfe, rest @ ..] => (rest, 2, Little),
        [0xfe, 0xff, rest @ ..] => (rest, 2, Big),
        [0xef, 0xbb, 0xbf, rest @ ..] => (rest, 1, Big),
        [0, 0, _, _, ..] => (raw, 4, Big),
        [0, _, ..] => (raw, 2, Big),
        [_, 0, 0, 0, ..] => (raw, 4, Little),
        [_, 0, ..] => (raw, 2, Little),
        _ => (raw, 1, Big),
    };
    if unit == 1 {
        return std::str::from_utf8(bytes)
            .map(Cow::Borrowed)
            .map_err(|_| invalid("Invalid source catalog encoding"));
    }
    if !bytes.len().is_multiple_of(unit) {
        return Err(invalid("Incomplete source catalog encoding"));
    }
    if unit == 2 {
        let words = bytes.chunks_exact(2).map(|word| {
            let word = word.try_into().unwrap();
            match endian {
                Little => u16::from_le_bytes(word),
                Big => u16::from_be_bytes(word),
            }
        });
        let text = char::decode_utf16(words)
            .map(|result| result.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        return Ok(Cow::Owned(text));
    }
    let mut text = String::new();
    for word in bytes.chunks_exact(4) {
        let word = word.try_into().unwrap();
        let value = match endian {
            Little => u32::from_le_bytes(word),
            Big => u32::from_be_bytes(word),
        };
        if value > char::MAX as u32 {
            return Err(invalid("Invalid UTF-32 catalog character"));
        }
        text.push(char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    Ok(Cow::Owned(text))
}
