use crate::{
    Result, invalid,
    payload::{Payload, normalized_text},
};
use regex::bytes::Regex;
use std::path::Path;

const RESOURCE: &str = "www/luci-static/resources/";

const UI_MODULES: &[(&str, &[u32])] = &[
    ("dns/dns_editor.js", &[1, 2]),
    ("dns/dns_settings.js", &[13]),
    ("icons/rule_icons.js", &[9]),
    ("icons/service_logos.js", &[3]),
    ("proxies/benchmark.js", &[7]),
    ("proxies/core_proxy_fields.js", &[1, 3]),
    ("proxies/method_editor.js", &[23]),
    ("proxies/methods.js", &[97]),
    ("proxies/proxy_card.js", &[18]),
    ("rules/catalog_display.js", &[1, 4]),
    ("rules/own_catalog.js", &[33]),
    ("rules/own_distribution.js", &[75]),
    ("shell/activation.js", &[10]),
    ("shell/jobs.js", &[13]),
    ("shell/operation.js", &[2]),
    ("shell/vpn.js", &[7]),
];

// Keep the order used by the installed stylesheet's cascade.
const STYLES: &[&str] = &[
    "base.css",
    "rules.css",
    "distribution.css",
    "proxies.css",
    "journal.css",
    "modules.css",
    "vpn.css",
];

fn hub_script(source: &Path, modules: bool) -> Result<String> {
    let mut data = normalized_text(source)?;
    if modules {
        data = data
            .replace(
                "/* @kedrtm-module-import */",
                "'require routermanager.modules_v8 as modules';",
            )
            .replace(
                "/* @kedrtm-module-tab */",
                "{ id: 'modules', label: _('Модули'), page: modules },",
            )
            .replace("kedrtm_v70.css", "kedrtm_v69.css");
    }
    Ok(data)
}

pub fn add(payload: &mut Payload, manager: &Path, modular: bool) -> Result<()> {
    let luci = manager.join("luci");
    let panel = manager.join("../router-panel/luci");
    let openwrt = manager.join("native/rust/openwrt");
    let (hub, css) = if modular {
        ("routermanager/hub_v159", "kedrtm_v69.css")
    } else {
        ("routermanager/hub_v159", "kedrtm_v70.css")
    };
    payload.add(
        &format!("{RESOURCE}view/{hub}.js"),
        hub_script(&luci.join("shell/hub.js"), modular)?.into_bytes(),
        0o644,
    )?;
    let mut stylesheet = String::new();
    for source in STYLES {
        stylesheet.push_str(&normalized_text(&luci.join("styles").join(source))?);
    }
    payload.add(
        &format!("{RESOURCE}routermanager/{css}"),
        stylesheet.into_bytes(),
        0o644,
    )?;
    if modular {
        payload.source(
            &luci.join("shell/modules.js"),
            &format!("{RESOURCE}routermanager/modules_v8.js"),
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
    let journal = normalized_text(&luci.join("generated/connections_v5.js"))?
        .replace(
            "'require routerpanel.app_v3 as panel';",
            "'require routerpanel.app_v5 as panel';",
        )
        .replace(
            "routerpanel/dashboard_v2.html",
            "routerpanel/dashboard_v3.html",
        )
        .replace("routerpanel/style_v2.css", "routerpanel/style_v3.css");
    payload.add(
        &format!("{RESOURCE}routermanager/components/connections_v8.js"),
        journal.into_bytes(),
        0o644,
    )?;
    for (from, to) in [
        ("app_v3.js", "app_v5.js"),
        ("dashboard_v2.html", "dashboard_v3.html"),
        ("style_v2.css", "style_v3.css"),
    ] {
        payload.source(
            &panel.join("generated").join(from),
            &format!("{RESOURCE}routerpanel/{to}"),
            0o644,
        )?;
    }
    for (source, name) in [
        (luci.join("rpc/acl-kedrtm.json"), "kedrtm"),
        (panel.join("adapter/acl.json"), "router-panel"),
    ] {
        payload.source(
            &source,
            &format!("usr/share/rpcd/acl.d/luci-app-{name}.json"),
            0o644,
        )?;
    }
    let menu = format!(
        "{{\"admin/services/KedrTM\": {{\"title\": \"KedrTM\", \"order\": 43, \"action\": {{\"type\": \"view\", \"path\": \"{hub}\"}}, \"depends\": {{\"acl\": [\"luci-app-kedrtm\", \"luci-app-router-panel\"]}}}}}}\n"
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
    for name in ["luci.kedrtm", "luci.router-panel"] {
        payload.source(
            &openwrt.join("rpc").join(name),
            &format!("usr/libexec/rpcd/{name}"),
            0o755,
        )?;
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
