use super::{command, invoke};
use crate::{policy, transport::profiles::invalid};
use serde_json::Value;
use std::io::{self, Write};
use std::path::Path;

const TABLE: &str = "kedrtm";
const MARKER: &str = "KedrTM capture v1";
const ROUTE: &[&str] = &["local", "default", "dev", "lo", "table", "206"];
const RULE: &[&str] = &[
    "priority",
    "103",
    "fwmark",
    "0x80000/0x80000",
    "lookup",
    "206",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::controller) struct Capture {
    table: bool,
    route: bool,
    rule: bool,
}

impl Capture {
    pub fn observe(check_foreign: bool) -> io::Result<Self> {
        let rules: Value = serde_json::from_slice(&command("nft", &["-j", "list", "ruleset"])?)?;
        let entries = rules["nftables"]
            .as_array()
            .ok_or_else(|| invalid("Invalid firewall ruleset report"))?;
        let mut table = false;
        for entry in entries {
            let current = &entry["table"];
            if current["family"] == "inet" && current["name"] == TABLE {
                if table || current["comment"] != MARKER {
                    return Err(invalid("KedrTM firewall table belongs to another owner"));
                }
                table = true;
            }
        }
        if check_foreign {
            for entry in entries {
                let rule = &entry["rule"];
                if table && rule["family"] == "inet" && rule["table"] == TABLE {
                    continue;
                }
                if rule["expr"].as_array().is_some_and(|items| {
                    items
                        .iter()
                        .any(|item| item.get("tproxy").is_some() || item.get("queue").is_some())
                }) {
                    return Err(invalid("Another capture or DPI owner is active"));
                }
            }
        }
        let policy_rules: Vec<Value> =
            serde_json::from_slice(&command("ip", &["-4", "-j", "rule", "show"])?)?;
        let mut rule = false;
        for current in policy_rules.iter().filter(|entry| entry["priority"] == 103) {
            let row = current.as_object().unwrap();
            if rule
                || !(current["table"] == "206" || current["table"] == 206)
                || current["fwmark"] != "0x80000"
                || current["fwmask"] != "0x80000"
                || current.get("src").is_some_and(|src| src != "all")
                || row.keys().any(|key| {
                    !matches!(
                        key.as_str(),
                        "priority" | "src" | "fwmark" | "fwmask" | "table" | "protocol"
                    )
                })
            {
                return Err(invalid("KedrTM policy rule belongs to another owner"));
            }
            rule = true;
        }
        let result = invoke("ip", &["-4", "-j", "route", "show", "table", "206"])?;
        let route = if result.status.success() {
            let routes: Vec<Value> = serde_json::from_slice(&result.stdout)?;
            match routes.as_slice() {
                [] => false,
                [route]
                    if route["type"] == "local"
                        && route["dst"] == "default"
                        && route["dev"] == "lo"
                        && route.as_object().unwrap().keys().all(|key| {
                            matches!(
                                key.as_str(),
                                "type" | "dst" | "dev" | "table" | "protocol" | "scope" | "flags"
                            )
                        }) =>
                {
                    true
                }
                _ => return Err(invalid("KedrTM route table belongs to another owner")),
            }
        } else if String::from_utf8_lossy(&result.stderr).contains("FIB table does not exist") {
            false
        } else {
            return Err(invalid("Could not inspect the KedrTM route table"));
        };
        Ok(Self { table, route, rule })
    }

    pub fn any(self) -> bool {
        self.table || self.route || self.rule
    }

    pub fn complete(self) -> bool {
        self.table && self.route && self.rule
    }

    pub fn install(self, firewall: &Path) -> io::Result<()> {
        let raw = policy::read_regular(firewall, 1 << 20)?;
        if raw.is_empty() {
            return Err(invalid("KedrTM generation has no capture rules"));
        }
        let mut batch = tempfile::NamedTempFile::new()?;
        if self.table {
            writeln!(batch, "delete table inet {TABLE}")?;
        }
        batch.write_all(&raw)?;
        batch.flush()?;
        let path = batch
            .path()
            .to_str()
            .ok_or_else(|| invalid("Invalid nftables staging path"))?;
        command("nft", &["-c", "-f", path])?;
        if Self::observe(true)? != self {
            return Err(invalid("Capture resources changed during preparation"));
        }
        if !self.route {
            ip("route", "add", ROUTE)?;
        }
        if !self.rule {
            ip("rule", "add", RULE)?;
        }
        command("nft", &["-f", path])?;
        if !Self::observe(true)?.complete() {
            return Err(invalid("KedrTM capture could not be verified"));
        }
        Ok(())
    }

    pub fn remove(self) -> io::Result<()> {
        if self.table {
            command("nft", &["delete", "table", "inet", TABLE])?;
        }
        if self.rule {
            ip("rule", "del", RULE)?;
        }
        if self.route {
            ip("route", "del", ROUTE)?;
        }
        Ok(())
    }
}

fn ip(kind: &str, action: &str, args: &[&str]) -> io::Result<()> {
    let args = ["-4", kind, action]
        .into_iter()
        .chain(args.iter().copied())
        .collect::<Vec<_>>();
    command("ip", &args).map(drop)
}
