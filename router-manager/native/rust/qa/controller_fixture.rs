use super::{process, write_json};
use serde_json::{Value, json};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    process::Command,
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

pub(crate) fn string<'a>(value: &'a Value, field: &str) -> io::Result<&'a str> {
    value[field]
        .as_str()
        .ok_or_else(|| io::Error::other(format!("Missing {field}")))
}

pub(crate) struct Controller {
    pub(crate) wrapper: PathBuf,
    pub(crate) config: PathBuf,
    pub(crate) root: PathBuf,
}

impl Controller {
    pub(crate) fn new(wrapper: PathBuf, root: PathBuf) -> Self {
        Self {
            wrapper,
            config: root.join("controller.json"),
            root,
        }
    }

    pub(crate) fn configure(
        &self,
        xray: &Path,
        upstream: SocketAddrV4,
    ) -> io::Result<(Value, Value, SocketAddrV4)> {
        let source = self.root.join("rules.json");
        let mut policy = read_baseline()?;
        let network = &mut policy["network"];
        let mut reservations = Vec::new();
        for key in ["dns_port", "api_port", "probe_port", "tproxy_port"] {
            let listener = std::net::TcpListener::bind((LOCAL, 0))?;
            network[key] = json!(listener.local_addr()?.port());
            reservations.push(listener);
        }
        let dns = SocketAddrV4::new(LOCAL, reservations[0].local_addr()?.port());
        network["wan"] = json!("lo");
        network["dns_address"] = json!("127.0.0.1");
        network["api_address"] = json!("192.0.2.1");
        network["dns"] = json!({"upstream":resolver_settings(upstream)});
        policy["methods"] = json!([]);
        policy["catalogs"] = json!([{"id":"local","format":"source","path":source,"fakeip":false}]);
        policy["assignments"] = json!([{"catalog":"local","method":"direct"}]);
        write_json(
            source,
            &json!({"version":3,"rules":[{"domain_suffix":"fixture.test"}]}),
        )?;
        write_json(self.policy(), &policy)?;
        let xray = xray.canonicalize().or_else(|_| std::path::absolute(xray))?;
        let mut settings = json!({"xray":xray,"dns_check_name":"canary.fixture.test"});
        for (key, name) in [
            ("policy", "policy.json"),
            ("core_root", "core"),
            ("jobs_root", "jobs"),
            ("policy_lock", "policy.lock"),
            ("job_lock", "job.lock"),
            ("core_lock", "core.lock"),
            ("backup_root", "backups"),
            ("assets", "assets"),
            ("vault", "vault"),
            ("compatibility", "compatibility"),
            ("fakeip_cache", "core/cache.db"),
        ] {
            settings[key] = json!(self.root.join(name));
        }
        write_json(&self.config, &settings)?;
        Ok((settings, policy, dns))
    }

    pub(crate) fn policy(&self) -> PathBuf {
        self.root.join("policy.json")
    }

    pub(crate) fn command(&self, operation: &str, args: &[&str]) -> Command {
        let mut command = Command::new(&self.wrapper);
        command.arg(operation).arg(&self.config).args(args);
        command
    }

    pub(crate) fn run(&self, operation: &str, args: &[&str]) -> io::Result<Value> {
        let output = process::run(&mut self.command(operation, args), 45)?;
        Ok(serde_json::from_slice(&output)?)
    }

    pub(crate) fn runtime(&self, args: &[&str]) -> io::Result<Value> {
        self.run("core-runtime", args)
    }

    pub(crate) fn prepared(&self) -> io::Result<String> {
        Ok(string(&self.run("core-prepare", &[])?, "generation")?.to_owned())
    }
}

fn read_baseline() -> io::Result<Value> {
    let value: Value = serde_json::from_str(include_str!("fixtures/baseline-r103.json"))?;
    Ok(value["policy"].clone())
}

pub(crate) fn resolver_settings(upstream: SocketAddrV4) -> Value {
    json!({"type":"udp","server":upstream.ip(),"server_port":upstream.port()})
}
