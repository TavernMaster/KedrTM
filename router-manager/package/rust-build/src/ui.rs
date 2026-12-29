use crate::{
    Result, invalid,
    payload::{Payload, normalized_text},
};
use regex::bytes::Regex;
use std::path::Path;

const RESOURCE: &str = "www/luci-static/resources/";
const HUB: &str = "routermanager/hub";

const UI_MODULES: &[(&str, &[u32])] = &[
    ("dns/dns_editor.js", &[1, 2]),
    ("dns/dns_settings.js", &[16]),
    ("icons/rule_icons.js", &[13]),
    ("icons/service_logos.js", &[3, 4]),
    ("proxies/benchmark.js", &[21]),
    ("proxies/core_proxy_fields.js", &[1, 3, 5]),
    ("proxies/method_editor.js", &[35]),
    ("proxies/methods.js", &[147]),
    ("proxies/proxy_card.js", &[24]),
    ("rules/catalog_display.js", &[1, 6, 7]),
    ("rules/geoip.js", &[2]),
    ("rules/own_catalog.js", &[56]),
    ("rules/own_distribution.js", &[119]),
    ("rules/system_exceptions.js", &[1]),
    ("shell/activation.js", &[12]),
    ("shell/jobs.js", &[16]),
    ("shell/operation.js", &[4]),
    ("shell/vpn.js", &[22]),
];

// Keep the order used by the installed stylesheet's cascade.
const STYLES: &[&str] = &[
    "base.css",
    "rules.css",
    "distribution.css",
    "proxies.css",
    "modules.css",
    "vpn.css",
];

fn hub_script(source: &Path, modules: bool) -> Result<String> {
    let mut data = normalized_text(source)?;
    if modules {
        data = data
            .replace(
                "/* @kedrtm-module-import */",
                "'require routermanager.modules_v17 as modules';",
            )
            .replace(
                "/* @kedrtm-module-tab */",
                "{ id: 'modules', label: _('Модули'), page: modules },",
            );
    }
    Ok(data)
}

pub fn add(payload: &mut Payload, manager: &Path, modular: bool) -> Result<()> {
    let luci = manager.join("luci");
    let openwrt = manager.join("native/rust/openwrt");
    // LuCI appends the package database timestamp to the URL. Keep the menu
    // path stable and serve the current imports to pages rendered before upgrade.
    let hub = hub_script(&luci.join("shell/hub.js"), modular)?;
    for path in [HUB, "routermanager/hub_v238", "routermanager/hub_v239"] {
        payload.add(
            &format!("{RESOURCE}view/{path}.js"),
            hub.as_bytes().to_vec(),
            0o644,
        )?;
    }
    let mut stylesheet = String::new();
    for source in STYLES {
        stylesheet.push_str(&normalized_text(&luci.join("styles").join(source))?);
    }
    payload.add(
        &format!("{RESOURCE}routermanager/kedrtm_v102.css"),
        stylesheet.into_bytes(),
        0o644,
    )?;
    if modular {
        payload.source(
            &luci.join("shell/modules.js"),
            &format!("{RESOURCE}routermanager/modules_v17.js"),
            0o644,
        )?;
    }
    payload.source(
        &luci.join("assets/vless.svg"),
        &format!("{RESOURCE}routermanager/assets/vless_v2.svg"),
        0o644,
    )?;
    for (source, versions) in UI_MODULES {
        let name = source.rsplit('/').next().unwrap().trim_end_matches(".js");
        let data = normalized_text(&luci.join(source))?.into_bytes();
        for version in *versions {
            payload.add(
                &format!("{RESOURCE}routermanager/{name}_v{version}.js"),
                data.clone(),
                0o644,
            )?;
        }
    }
    add_journal(payload, manager)?;
    payload.source(
        &luci.join("rpc/acl-kedrtm.json"),
        "usr/share/rpcd/acl.d/luci-app-kedrtm.json",
        0o644,
    )?;
    let menu = format!(
        "{{\"admin/services/KedrTM\": {{\"title\": \"KedrTM\", \"order\": 43, \"action\": {{\"type\": \"view\", \"path\": \"{HUB}\"}}, \"depends\": {{\"acl\": [\"luci-app-kedrtm\"]}}}}}}\n"
    );
    payload.add(
        "usr/share/luci/menu.d/luci-app-kedrtm.json",
        menu.into_bytes(),
        0o644,
    )?;
    for (from, dest) in [
        ("init/kedrtm-core-boot", "etc/init.d/kedrtm-core"),
        ("init/kedrtm-journal", "etc/init.d/kedrtm-journal"),
        ("init/kedrtm-catalog-sync", "etc/init.d/kedrtm-catalog-sync"),
        (
            "hotplug/kedrtm-core-hotplug",
            "etc/hotplug.d/iface/97-kedrtm-core",
        ),
    ] {
        payload.source(&openwrt.join(from), dest, 0o755)?;
    }
    for name in ["controller.json", "catalog-worker.json"] {
        payload.source(
            &openwrt.join("defaults").join(name),
            &format!("usr/share/kedrtm/defaults/{name}"),
            0o644,
        )?;
    }
    payload.source(
        &openwrt.join("rpc/luci.kedrtm"),
        "usr/libexec/rpcd/luci.kedrtm",
        0o755,
    )?;
    Ok(())
}

#[test]
fn cached_and_current_luci_menus_load_the_same_view() {
    let manager = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for modular in [false, true] {
        let mut payload = Payload::default();
        add(&mut payload, &manager, modular).unwrap();
        let menu: serde_json::Value =
            serde_json::from_slice(&payload.files["usr/share/luci/menu.d/luci-app-kedrtm.json"].0)
                .unwrap();
        let action = &menu["admin/services/KedrTM"]["action"];
        assert_eq!(action["type"], "view");
        assert_eq!(action["path"], "routermanager/hub");
        let current = &payload.files[&format!("{RESOURCE}view/routermanager/hub.js")];
        for version in [238, 239] {
            let path = format!("{RESOURCE}view/routermanager/hub_v{version}.js");
            assert_eq!(&payload.files[&path], current);
        }
        check(&payload, &["!podkop", "!luci-app-podkop"]).unwrap();
    }
}

fn add_journal(payload: &mut Payload, manager: &Path) -> Result<()> {
    let journal = manager.join("../modules/journal");
    let panel = manager.join("../router-panel/luci/generated");
    let dest = format!("{RESOURCE}routermanager/journal");
    for (source, name) in [
        ("app_v3.js", "app_v3.js"),
        ("dashboard_v2.html", "dashboard_v1.html"),
    ] {
        payload.source(&panel.join(source), &format!("{dest}/{name}"), 0o644)?;
    }
    payload.source(
        &journal.join("luci/connections.js"),
        &format!("{dest}/connections_v3.js"),
        0o644,
    )?;
    let mut css = normalized_text(&panel.join("style_v2.css"))?;
    css.push_str(&normalized_text(&journal.join("luci/journal.css"))?);
    payload.add(&format!("{dest}/style_v2.css"), css.into_bytes(), 0o644)?;
    for (source, path, mode) in [
        (
            "init/kedrtm-journal",
            "usr/libexec/kedrtm/kedrtm-journal.init",
            0o644,
        ),
        (
            "rpc/luci.kedrtm-journal",
            "usr/libexec/rpcd/luci.kedrtm-journal",
            0o755,
        ),
        (
            "rpc/acl.json",
            "usr/share/rpcd/acl.d/luci-app-kedrtm-journal.json",
            0o644,
        ),
    ] {
        payload.source(&journal.join(source), path, mode)?;
    }
    Ok(())
}

pub fn check(payload: &Payload, dependencies: &[&str]) -> Result<()> {
    let legacy = Regex::new(r"(?i-u:\b(?:podkop|reverse_handover|luci\.router-manager)(?:\b|_))")?;
    let imports = Regex::new(r"'require ((?:routermanager|routerpanel)\.[A-Za-z0-9_.]+)")?;
    for (name, (data, _)) in &payload.files {
        let basename = name.rsplit('/').next().unwrap();
        if name.starts_with("opt/router-manager/")
            || legacy.is_match(name.as_bytes())
            || matches!(
                basename,
                "sing-box" | "kedrtm-controller-go" | "kedrtm-guard"
            )
            || basename.starts_with("kedrtm-recovery")
            || basename.starts_with("zz-kedrtm-recovery")
        {
            return Err(invalid(format!(
                "The Rust package contains a legacy ownership entry point: {name}"
            ))
            .into());
        }
        if [RESOURCE, "etc/init.d/", "etc/hotplug.d/"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
            && legacy.is_match(data)
        {
            return Err(invalid(format!(
                "A frontend or startup file refers to a legacy entry point: {name}"
            ))
            .into());
        }
        if name.starts_with(RESOURCE) && name.ends_with(".js") {
            for module in imports.captures_iter(data) {
                let path = format!(
                    "{RESOURCE}{}.js",
                    std::str::from_utf8(&module[1])?.replace('.', "/")
                );
                if !payload.files.contains_key(&path) {
                    return Err(invalid(format!("Missing LuCI module: {path}")).into());
                }
            }
        }
    }
    for conflict in ["podkop", "luci-app-podkop"] {
        if !dependencies.contains(&format!("!{conflict}").as_str())
            || dependencies
                .iter()
                .any(|name| name.split(['<', '>', '=', '~']).next() == Some(conflict))
        {
            return Err(invalid(format!("Missing standalone package conflict: {conflict}")).into());
        }
    }
    Ok(())
}
