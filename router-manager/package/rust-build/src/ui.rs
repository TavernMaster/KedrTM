use crate::{
    Result, invalid,
    payload::{Payload, normalized_text},
};
use regex::bytes::Regex;
use std::path::Path;

const RESOURCE: &str = "www/luci-static/resources/";

const UI_MODULES: &[(&str, u32)] = &[
    ("methods", 83),
    ("method_editor", 19),
    ("core_proxy_fields", 1),
    ("core_proxy_fields", 2),
    ("dns_editor", 1),
    ("dns_editor", 2),
    ("dns_settings", 7),
    ("jobs", 7),
    ("service_logos", 3),
    ("rule_icons", 7),
    ("proxy_card", 13),
    ("own_distribution", 62),
    ("own_catalog", 22),
    ("catalog_display", 1),
    ("catalog_display", 4),
    ("benchmark", 7),
    ("activation", 4),
];

const IMPORTS: &[(&str, &str)] = &[
    ("routermanager.methods_v77", "routermanager.methods_v83"),
    (
        "routermanager.own_distribution_v58",
        "routermanager.own_distribution_v62",
    ),
    (
        "routermanager.method_editor_v18",
        "routermanager.method_editor_v19",
    ),
    ("routermanager.benchmark_v6", "routermanager.benchmark_v7"),
    (
        "routermanager.dns_settings_v5",
        "routermanager.dns_settings_v7",
    ),
    (
        "routermanager.components.connections_v6",
        "routermanager.components.connections_v8",
    ),
    ("routerpanel.app_v3", "routerpanel.app_v5"),
];

fn script(payload: &mut Payload, source: &Path, dest: &str, modules: bool) -> Result<()> {
    let mut data = normalized_text(source)?
        .replace(
            "routerpanel/dashboard_v2.html",
            "routerpanel/dashboard_v3.html",
        )
        .replace("routerpanel/style_v2.css", "routerpanel/style_v3.css");
    for (from, to) in IMPORTS {
        let pattern = format!("'require {from}");
        if data.contains(&pattern) {
            // The module name in a LuCI require directive must end before its alias or quote.
            let mut updated = String::with_capacity(data.len());
            for line in data.split_inclusive('\n') {
                if let Some(rest) = line.strip_prefix(&pattern)
                    && rest.starts_with(|c: char| c.is_whitespace() || c == '\'')
                {
                    updated.push_str("'require ");
                    updated.push_str(to);
                    updated.push_str(rest);
                } else {
                    updated.push_str(line);
                }
            }
            data = updated;
        }
    }
    if modules {
        data = data
            .replace(
                "/* @kedrtm-module-import */",
                "'require routermanager.modules_v5 as modules';",
            )
            .replace(
                "/* @kedrtm-module-tab */",
                "{ id: 'modules', label: _('Модули'), page: modules },",
            )
            .replace("kedrtm_v50.css", "kedrtm_v49.css");
    }
    payload.add(&format!("{RESOURCE}{dest}"), data.into_bytes(), 0o644)
}

pub fn add(payload: &mut Payload, manager: &Path, modular: bool) -> Result<()> {
    let luci = manager.join("luci");
    let panel = manager.join("../router-panel/luci");
    let workspace = manager.join("native/rust");
    let (hub, css) = if modular {
        ("routermanager/hub_v125", "kedrtm_v49.css")
    } else {
        ("routermanager/hub_v126", "kedrtm_v50.css")
    };
    script(
        payload,
        &luci.join("hub.js"),
        &format!("view/{hub}.js"),
        modular,
    )?;
    payload.source(
        &luci.join("kedrtm.css"),
        &format!("{RESOURCE}routermanager/{css}"),
        0o644,
    )?;
    if modular {
        script(
            payload,
            &luci.join("modules.js"),
            "routermanager/modules_v5.js",
            false,
        )?;
    }
    payload.source(
        &luci.join("assets/vless.svg"),
        &format!("{RESOURCE}routermanager/assets/vless_v2.svg"),
        0o644,
    )?;
    for (name, version) in UI_MODULES {
        script(
            payload,
            &luci.join(format!("{name}.js")),
            &format!("routermanager/{name}_v{version}.js"),
            false,
        )?;
    }
    script(
        payload,
        &luci.join("generated/connections_v5.js"),
        "routermanager/components/connections_v8.js",
        false,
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
        (luci.join("acl-kedrtm.json"), "kedrtm"),
        (panel.join("acl.json"), "router-panel"),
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
        ("kedrtm-core-boot", "etc/init.d/kedrtm-core"),
        ("kedrtm-journal", "etc/init.d/kedrtm-journal"),
        ("kedrtm-catalog-sync", "etc/init.d/kedrtm-catalog-sync"),
        ("kedrtm-core-hotplug", "etc/hotplug.d/iface/97-kedrtm-core"),
    ] {
        payload.source(&workspace.join("init").join(from), dest, 0o755)?;
    }
    for name in ["controller.json", "catalog-worker.json"] {
        payload.source(
            &workspace.join("init").join(name),
            &format!("usr/share/kedrtm/defaults/{name}"),
            0o644,
        )?;
    }
    for name in ["luci.kedrtm", "luci.router-panel"] {
        payload.source(
            &workspace.join("rpc").join(name),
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
