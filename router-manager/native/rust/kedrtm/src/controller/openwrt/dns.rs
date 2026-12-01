use super::{command, identifier};
use crate::transport::profiles::invalid;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io;
use std::net::SocketAddrV4;

const FIELDS: [&str; 3] = ["server", "resolvfile", "noresolv"];

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Options {
    server: Option<Value>,
    resolvfile: Option<Value>,
    noresolv: Option<Value>,
}

impl Options {
    fn valid(&self) -> bool {
        self.resolvfile.as_ref().is_none_or(Value::is_string)
            && self.noresolv.as_ref().is_none_or(Value::is_string)
            && self.server.as_ref().is_none_or(|value| {
                value.is_string()
                    || value
                        .as_array()
                        .is_some_and(|rows| !rows.is_empty() && rows.iter().all(Value::is_string))
            })
    }

    fn value(&self, option: &str) -> Option<&Value> {
        match option {
            "server" => self.server.as_ref(),
            "resolvfile" => self.resolvfile.as_ref(),
            "noresolv" => self.noresolv.as_ref(),
            _ => unreachable!(),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::controller) struct Ownership {
    section: String,
    baseline: Options,
    active: Options,
}

pub(in crate::controller) fn initial_ownership(
    configured: Option<&str>,
    target: SocketAddrV4,
) -> io::Result<Ownership> {
    let ownership = Ownership::prepare(configured, target, None).map_err(|error| {
        match error.to_string().as_str() {
            "Missing dnsmasq instance" | "Choose a single dnsmasq instance" => {
                invalid("first_start_dnsmasq_ambiguous")
            }
            _ => invalid("first_start_dns_options_unsupported"),
        }
    })?;
    if ownership.baseline.server.as_ref().is_some_and(|server| {
        server
            .as_array()
            .map_or(std::slice::from_ref(server), Vec::as_slice)
            .iter()
            .filter_map(Value::as_str)
            .any(|server| {
                let address = server.split(['#', '@']).next().unwrap_or_default();
                address == target.ip().to_string()
                    || matches!(address, "127.0.0.42" | "127.0.0.43" | "127.0.0.45")
            })
    }) {
        return Err(invalid("first_start_source_uses_proxy_dns"));
    }
    Ok(ownership)
}

impl Ownership {
    pub fn prepare(
        configured: Option<&str>,
        target: SocketAddrV4,
        previous: Option<&Self>,
    ) -> io::Result<Self> {
        if !target.ip().is_loopback() || target.port() == 0 {
            return Err(invalid("Invalid KedrTM dnsmasq upstream"));
        }
        let response = sections()?;
        let sections = response.as_object().unwrap();
        let (section, current) = if let Some(name) = configured {
            if previous.is_some_and(|previous| previous.section != name) {
                return Err(invalid("Configured dnsmasq instance changed"));
            }
            (
                name,
                sections
                    .get(name)
                    .ok_or_else(|| invalid("Missing dnsmasq section"))?,
            )
        } else if let Some(previous) = previous {
            previous.verify()?;
            (
                previous.section.as_str(),
                sections
                    .get(&previous.section)
                    .ok_or_else(|| invalid("Missing dnsmasq section"))?,
            )
        } else {
            let mut matches = sections
                .iter()
                .filter(|(_, section)| section[".type"] == "dnsmasq");
            let (name, selected) = matches
                .next()
                .ok_or_else(|| invalid("Missing dnsmasq instance"))?;
            if matches.next().is_some() {
                return Err(invalid("Choose a single dnsmasq instance"));
            }
            (name.as_str(), selected)
        };
        let observed = options(current)?;
        let baseline = if let Some(previous) = previous {
            if previous.active != observed {
                return Err(invalid("Owned dnsmasq options changed"));
            }
            previous.baseline.clone()
        } else {
            observed
        };
        let mut servers: Vec<Value> = baseline
            .server
            .as_ref()
            .map_or(&[][..], |value| {
                value
                    .as_array()
                    .map_or(std::slice::from_ref(value), Vec::as_slice)
            })
            .iter()
            .filter(|value| value.as_str().is_some_and(|server| server.starts_with('/')))
            .cloned()
            .collect();
        let forward = if target.port() == 53 {
            target.ip().to_string()
        } else {
            format!("{}#{}", target.ip(), target.port())
        };
        servers.push(json!(forward));
        let result = Self {
            section: section.to_owned(),
            baseline,
            active: Options {
                server: Some(json!(servers)),
                resolvfile: None,
                noresolv: Some(json!("1")),
            },
        };
        result.verify()?;
        Ok(result)
    }

    pub fn verified(&self) -> io::Result<bool> {
        self.verify()?;
        Ok(self.read()? == self.active)
    }

    pub fn install(&self, previous: Option<&Self>) -> io::Result<()> {
        self.scope(previous)?;
        self.apply(
            previous.map_or(&self.baseline, |old| &old.active),
            &self.active,
        )
    }

    pub fn restore(&self, previous: Option<&Self>) -> io::Result<()> {
        self.scope(previous)?;
        self.apply(
            &self.active,
            previous.map_or(&self.baseline, |old| &old.active),
        )
    }

    fn scope(&self, previous: Option<&Self>) -> io::Result<()> {
        self.verify()?;
        if let Some(old) = previous {
            old.verify()?;
            if old.section != self.section || old.baseline != self.baseline {
                return Err(invalid("KedrTM DNS ownership changed"));
            }
        }
        Ok(())
    }

    fn verify(&self) -> io::Result<()> {
        if !identifier(&self.section)
            || self.section.contains('-')
            || !self.active.valid()
            || !self.baseline.valid()
        {
            return Err(invalid("Invalid scoped dnsmasq state"));
        }
        Ok(())
    }

    fn read(&self) -> io::Result<Options> {
        options(&sections()?[&self.section])
    }

    fn apply(&self, before: &Options, after: &Options) -> io::Result<()> {
        let observed = self.read()?;
        if observed == *after {
            return Ok(());
        }
        if observed != *before {
            return Err(invalid("dnsmasq changed outside this operation"));
        }
        let stage = tempfile::tempdir()?;
        let dir = stage
            .path()
            .to_str()
            .ok_or_else(|| invalid("Invalid UCI staging path"))?;
        for option in FIELDS {
            let key = format!("dhcp.{}.{option}", self.section);
            let old = observed.value(option);
            let new = after.value(option);
            if old == new {
                continue;
            }
            if old.is_some() {
                command("uci", &["-t", dir, "delete", &key])?;
            }
            if let Some(value) = new {
                if let Some(scalar) = value.as_str() {
                    command("uci", &["-t", dir, "set", &format!("{key}={scalar}")])?;
                } else {
                    for value in value.as_array().unwrap() {
                        let value = value.as_str().unwrap();
                        command("uci", &["-t", dir, "add_list", &format!("{key}={value}")])?;
                    }
                }
            }
        }
        if self.read()? != *before {
            return Err(invalid("dnsmasq changed before committing"));
        }
        command("uci", &["-t", dir, "commit", "dhcp"])?;
        if self.read()? != *after {
            return Err(invalid("KedrTM dnsmasq options could not be verified"));
        }
        command("/etc/init.d/dnsmasq", &["reload", &self.section])?;
        Ok(())
    }
}

fn options(section: &Value) -> io::Result<Options> {
    if section[".type"] != "dnsmasq" {
        return Err(invalid("UCI section is no longer dnsmasq"));
    }
    let servers = section.get("server").cloned();
    let result = Options {
        server: servers,
        resolvfile: section.get("resolvfile").cloned(),
        noresolv: section.get("noresolv").cloned(),
    };
    if !result.valid() {
        return Err(invalid("Invalid existing dnsmasq options"));
    }
    Ok(result)
}

fn sections() -> io::Result<Value> {
    let output = command(
        "ubus",
        &["-t", "10", "call", "uci", "get", r#"{"config":"dhcp"}"#],
    )?;
    let response: Value = serde_json::from_slice(&output)?;
    response
        .get("values")
        .filter(|values| values.is_object())
        .cloned()
        .ok_or_else(|| invalid("Invalid UCI DHCP report"))
}
