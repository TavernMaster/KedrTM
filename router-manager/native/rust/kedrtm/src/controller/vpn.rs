mod certificate;
mod limits;
mod scanner;
pub(crate) use scanner::worker as sni_worker;

use super::{Settings, openwrt};
use crate::{
    catalog::storage,
    policy,
    process::{self, ProcessId},
    transport::{profiles::invalid, supervisor::owns_tcp_listeners},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    os::fd::AsRawFd,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const ENGINE: &str = "/usr/libexec/kedrtm/xray-lite";
const SERVICE: &str = "/etc/init.d/kedrtm-vpn";
const MAX_USERS: usize = 128;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Network {
    host: String,
    port: u16,
    cover: String,
    subscription_host: String,
    subscription_port: u16,
}

impl Default for Network {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 8443,
            cover: "www.cloudflare.com".into(),
            subscription_host: String::new(),
            subscription_port: 8444,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
struct Keys {
    private: String,
    public: String,
}

#[derive(Clone, Deserialize, Serialize)]
struct User {
    handle: String,
    id: String,
    name: String,
    token: Option<String>,
    link: String,
    #[serde(default)]
    use_kedrtm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    system_proxy: Option<policy::SystemProxy>,
    #[serde(default)]
    allow_lan: bool,
    #[serde(default, skip_serializing_if = "limits::Limits::empty")]
    limits: limits::Limits,
}

#[derive(Clone, Deserialize, Serialize)]
struct State {
    network: Network,
    keys: Keys,
    short_id: String,
    path: String,
    users: Vec<User>,
}

impl State {
    fn new(network: Network) -> io::Result<Self> {
        let raw = command(ENGINE, &["--keypair"], "Generate REALITY keys")?;
        Ok(Self {
            network,
            keys: serde_json::from_slice(&raw)?,
            short_id: random::<8>()?,
            path: format!("/{}", random::<8>()?),
            users: Vec::new(),
        })
    }

    fn engine(&self) -> Value {
        json!({
            "inbounds": [{
                "listen":"[::]", "port":self.network.port, "protocol":"vless",
                "settings":{"clients":[],"decryption":"none"},
                "streamSettings":{
                    "network":"xhttp", "security":"reality",
                    "realitySettings":{
                        "dest":format!("{}:443", self.network.cover),
                        "serverNames":[self.network.cover],
                        "privateKey":self.keys.private,"publicKey":self.keys.public,
                        "shortIds":[self.short_id],"fingerprint":"chrome"
                    },
                    "xhttpSettings":{"path":self.path,"mode":"auto"},
                    "sockopt":{"tcpFastOpen":false,"tcpNoDelay":true}
                }
            }],
            "outbounds":[{"protocol":"freedom","tag":"direct"}]
        })
    }

    fn refresh_links(&mut self) {
        let Self {
            network,
            keys,
            path,
            short_id,
            users,
        } = self;
        for user in users {
            let mut query = form_urlencoded::Serializer::new(String::new());
            query.extend_pairs([
                ("encryption", "none"),
                ("security", "reality"),
                ("type", "xhttp"),
                ("mode", "stream-one"),
                ("sni", network.cover.as_str()),
                ("fp", "chrome"),
                ("pbk", keys.public.as_str()),
                ("sid", short_id.as_str()),
                ("path", path.as_str()),
                ("extra", r#"{"noGRPCHeader":true}"#),
            ]);
            let name: String = form_urlencoded::byte_serialize(user.name.as_bytes()).collect();
            user.link = format!(
                "vless://{}@{}:{}?{}#{}",
                user.id,
                network.host,
                network.port,
                query.finish(),
                name
            );
        }
    }

    fn view(&self, running: bool, certificate_installed: bool) -> Value {
        json!({
            "installed":true, "configured":self.configured(), "running":running, "network":self.network,
            "certificate_installed":certificate_installed,
            "users":self.users.iter().map(|user| json!({
                "id":user.handle,"name":user.name,"subscription":user.token.is_some(),
                "use_kedrtm":user.use_kedrtm,"allow_lan":user.allow_lan,"system_proxy":user.system_proxy,
            })).collect::<Vec<_>>()
        })
    }

    fn configured(&self) -> bool {
        !self.network.host.is_empty()
    }
}

fn supports_system_proxy() -> bool {
    supports("system_proxy")
}

fn supports(feature: &str) -> bool {
    let pin = Path::new("/usr/share/kedrtm/sources/vpn-upstream.lock.json");
    storage::read::<Value>(pin).is_ok_and(|module| module[feature] == true)
}

pub(super) fn uses_proxy(settings: &Settings, id: &str) -> io::Result<bool> {
    Ok(settings.openwrt.is_some()
        && open(&base())?.is_some_and(|state| {
            state.users.iter().any(|user| {
                user.system_proxy
                    .as_ref()
                    .is_some_and(|proxy| proxy.method == id)
            })
        }))
}

pub(super) fn routing_users(settings: &Settings) -> io::Result<Value> {
    if settings.openwrt.is_none()
        || !supports_system_proxy()
        || super::modules::disabled(settings, "vpn")?
    {
        return Ok(json!([]));
    }
    let users = open(&base())?
        .filter(State::configured)
        .map(|state| state.users)
        .unwrap_or_default();
    Ok(Value::Array(
        users
            .iter()
            .map(|user| json!({"id":user.handle,"name":user.name,"system_proxy":user.system_proxy}))
            .collect(),
    ))
}

fn proxy_choices(settings: &Settings) -> io::Result<Vec<Value>> {
    let (_, document) = policy::load_file(&settings.policy)?;
    let blocked = super::modules::disabled_methods(settings, &document)?;
    Ok(document["methods"].as_array().unwrap().iter()
        .filter(|method| policy::system_proxy_kind(method["kind"].as_str().unwrap()))
        .map(|method| json!({"id":method["id"], "label":method["label"],
            "enabled":method["enabled"] != false && !blocked.contains(method["id"].as_str().unwrap())}))
        .collect())
}

fn view(settings: &Settings, root: &Path, state: Option<&State>, running: bool) -> Value {
    let certificate_installed = certificate::installed(root);
    let mut result = match state {
        Some(state) => state.view(running, certificate_installed),
        None => json!({"installed":true,"configured":false,"running":false,
            "certificate_installed":certificate_installed,"network":Network::default(),"users":[]}),
    };
    result["limits_supported"] = json!(supports("user_limits"));
    if let Some(state) = state {
        limits::describe(root, state, &mut result);
    }
    result["scanner"] = scanner::status();
    result["system_proxy_supported"] = json!(supports_system_proxy());
    result["proxies"] = json!(proxy_choices(settings).unwrap_or_default());
    result
}

fn command(program: &str, args: &[&str], context: &str) -> io::Result<Vec<u8>> {
    let output = openwrt::invoke_until(program, args, Instant::now() + Duration::from_secs(20))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail
            .lines()
            .find(|line| !line.is_empty())
            .unwrap_or("command failed");
        Err(io::Error::other(format!(
            "{context}: {}",
            detail.chars().take(240).collect::<String>()
        )))
    }
}

fn service_pid() -> io::Result<Option<ProcessId>> {
    let raw = command(
        "/bin/ubus",
        &["call", "service", "list", r#"{"name":"kedrtm-vpn"}"#],
        "Read VPN status",
    )?;
    let value: Value = serde_json::from_slice(&raw)?;
    let instance = &value["kedrtm-vpn"]["instances"]["server"];
    if instance["running"] != true {
        return Ok(None);
    }
    let Some(pid) = instance["pid"]
        .as_u64()
        .and_then(|pid| u32::try_from(pid).ok())
    else {
        return Ok(None);
    };
    match ProcessId::read(pid) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        result => result.map(Some),
    }
}

pub(super) fn running() -> io::Result<bool> {
    service_pid().map(|process| process.is_some())
}

pub(super) fn pause_for_update() -> io::Result<()> {
    let Some(process) = service_pid()? else {
        return Ok(());
    };
    command(SERVICE, &["stop"], "Stop VPN for the package update")?;
    process::wait_for_exit(&[process], Duration::from_secs(8))
}

pub(super) fn resume_after_update() -> io::Result<()> {
    if running()? {
        return Ok(());
    }
    let state = open(&base())?.ok_or_else(|| invalid("Missing saved VPN configuration"))?;
    start(&state)
}

pub(super) fn boot_enabled() -> bool {
    Path::new("/etc/rc.d/S96kedrtm-vpn").is_symlink()
}

pub(super) fn set_boot_enabled(enabled: bool) -> io::Result<()> {
    command(SERVICE, &[if enabled { "enable" } else { "disable" }], "Set VPN autostart")
        .map(|_| ())
}

fn base() -> PathBuf {
    PathBuf::from("/etc/kedrtm-vpn")
}

fn random<const N: usize>() -> io::Result<String> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    Ok(hex::encode(bytes))
}

fn subscription_urls(network: &Network, token: &str, module: &Value) -> (String, Option<String>) {
    let origin = format!(
        "https://{}:{}",
        network.subscription_host, network.subscription_port
    );
    let legacy = format!("{origin}/sub/{token}");
    let json = (module["json_subscription"] == true).then(|| format!("{legacy}.json"));
    // The independently installed VPN module derives the same 96-bit alias
    // from the existing credential, including after rotation or rollback.
    let url = if module["short_subscription"] == true {
        let short = URL_SAFE_NO_PAD.encode(&Sha256::digest(token.as_bytes())[..12]);
        format!("{origin}/api/sub/{short}")
    } else {
        legacy
    };
    (url, json)
}

fn uuid() -> io::Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    Ok(format!(
        "{}-{}-{}-{}-{}",
        hex::encode(&bytes[..4]),
        hex::encode(&bytes[4..6]),
        hex::encode(&bytes[6..8]),
        hex::encode(&bytes[8..10]),
        hex::encode(&bytes[10..])
    ))
}

fn host(input: &str, domain_only: bool) -> io::Result<String> {
    if input.is_empty()
        || input.len() > 253
        || input
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '/' | '\\' | '@' | '?' | '#' | '%'))
    {
        return Err(invalid("Enter a valid host name or IP address"));
    }
    if let Ok(ip) = input
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
    {
        if domain_only {
            return Err(invalid("Enter a DNS name for this host"));
        }
        return Ok(if ip.is_ipv6() {
            format!("[{ip}]")
        } else {
            ip.to_string()
        });
    }
    if !input.contains('.')
        || input.split('.').any(|part| {
            part.is_empty()
                || part.len() > 63
                || part.starts_with('-')
                || part.ends_with('-')
                || !part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(invalid("Enter a valid DNS name"));
    }
    Ok(input.to_ascii_lowercase())
}

fn network(value: Value) -> io::Result<Network> {
    let mut network: Network =
        serde_json::from_value(value).map_err(|_| invalid("Invalid VPN settings"))?;
    network.host = network.host.trim().to_owned();
    if !network.host.is_empty() {
        network.host = host(&network.host, false)?;
    }
    network.cover = host(network.cover.trim(), true)?;
    network.subscription_host = network.subscription_host.trim().to_owned();
    if !network.subscription_host.is_empty() {
        network.subscription_host = host(network.subscription_host.trim(), true)?;
    }
    if network.port == 0
        || !network.subscription_host.is_empty()
            && (network.subscription_port < 1024 || network.subscription_port == network.port)
    {
        return Err(invalid("Choose distinct VPN and HTTPS ports; HTTPS requires port 1024 or higher"));
    }
    Ok(network)
}

fn open(root: &Path) -> io::Result<Option<State>> {
    match fs::File::open(root.join("state.json")) {
        Ok(file) => Ok(Some(serde_json::from_slice(&policy::read_bounded(
            file,
            128 << 10,
        )?)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn account(root: &Path) -> io::Result<u32> {
    command(SERVICE, &["account"], "Prepare VPN service account")?;
    let group = command(
        "/usr/bin/id",
        &["-g", "kedrtm-vpn"],
        "Read VPN service group",
    )?;
    let gid = String::from_utf8_lossy(&group)
        .trim()
        .parse()
        .map_err(|_| invalid("Invalid VPN service group"))?;
    storage::mkdirs(root)?;
    owner(fs::File::open(root)?.as_raw_fd(), gid)?;
    fs::set_permissions(root, fs::Permissions::from_mode(0o750))?;
    Ok(gid)
}

fn owner(fd: i32, gid: u32) -> io::Result<()> {
    // File paths and their parent directory are owned by the privileged controller.
    if unsafe { libc::fchown(fd, 0, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn publish(root: &Path, name: &str, document: &impl Serialize, gid: u32) -> io::Result<()> {
    let data = serde_json::to_vec(document)?;
    if data.len() >= 128 << 10 {
        return Err(invalid("VPN configuration is too large"));
    }
    let mut file = tempfile::NamedTempFile::new_in(root)?;
    owner(file.as_file().as_raw_fd(), gid)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o640))?;
    file.write_all(&data)?;
    file.write_all(b"\n")?;
    file.as_file().sync_all()?;
    file.persist(root.join(name)).map_err(|error| error.error)?;
    fs::File::open(root)?.sync_all()
}

fn save(root: &Path, state: &State, gid: u32) -> io::Result<()> {
    publish(root, "state.json", state, gid)
}

fn initialize_network(root: &Path, state: &State, gid: u32) -> io::Result<()> {
    if state.configured() {
        publish(root, "engine.json", &state.engine(), gid)?;
    } else {
        remove(root, "engine.json")?;
    }
    save(root, state, gid)
}

fn remove(root: &Path, name: &str) -> io::Result<()> {
    match fs::remove_file(root.join(name)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn start(state: &State) -> io::Result<()> {
    command(SERVICE, &["start"], "Start VPN server")?;
    let port = command(SERVICE, &["listener_port"], "Read VPN listener port")
        .ok().and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|value| value.trim().parse::<u16>().ok())
        .unwrap_or(state.network.port);
    let mut ports = vec![port];
    if !state.network.subscription_host.is_empty() {
        ports.push(state.network.subscription_port);
    }
    for _ in 0..30 {
        if let Some(process) = service_pid()?
            && owns_tcp_listeners(process, &ports)?
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(invalid("VPN service did not start"))
}

fn argument<'a>(arguments: &'a Map<String, Value>, field: &str) -> io::Result<&'a str> {
    arguments
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Missing VPN argument"))
}

pub(super) fn rpc(
    settings: &Settings,
    method: &str,
    arguments: &Map<String, Value>,
) -> io::Result<Value> {
    let installed =
        settings.openwrt.is_some() && Path::new(ENGINE).is_file() && Path::new(SERVICE).is_file();
    if !installed {
        return if method == "vpn_read" {
            Ok(json!({"installed":false}))
        } else {
            Err(invalid("Install the VPN server module first"))
        };
    }
    let disabled = super::modules::disabled(settings, "vpn")?;
    let root = base();
    if method == "vpn_read" {
        let state = open(&root)?;
        let running = state.is_some() && running().unwrap_or(false);
        let mut result = view(settings, &root, state.as_ref(), running);
        result["module_disabled"] = json!(disabled);
        return Ok(result);
    }
    if disabled {
        return Err(invalid("The VPN server module is switched off"));
    }
    if method == "vpn_action" {
        match argument(arguments, "action")? {
            "sni_start" => return scanner::start(argument(arguments, "value")?),
            "sni_status" => return scanner::progress(argument(arguments, "value")?),
            _ => {}
        }
    }
    let _guard = policy::acquire_lock(&settings.jobs_root.join("vpn.lock"), None)?;
    if super::modules::disabled(settings, "vpn")? {
        return Err(invalid("The VPN server module is switched off"));
    }
    let mut state = open(&root)?;
    if method == "vpn_share" {
        let state = state
            .as_ref()
            .filter(|state| state.configured())
            .ok_or_else(|| invalid("Save the VPN server address first"))?;
        let handle = argument(arguments, "id")?;
        let user = state
            .users
            .iter()
            .find(|user| user.handle == handle)
            .ok_or_else(|| invalid("Unknown VPN user"))?;
        let (subscription, json_subscription) = user
            .token
            .as_deref()
            .filter(|_| !state.network.subscription_host.is_empty())
            .map(|token| {
                let pin = Path::new("/usr/share/kedrtm/sources/vpn-upstream.lock.json");
                let module = storage::read::<Value>(pin).unwrap_or_default();
                let (url, json) = subscription_urls(&state.network, token, &module);
                (Some(url), json)
            })
            .unwrap_or_default();
        return Ok(json!({"link":user.link,"subscription":subscription,"json_subscription":json_subscription}));
    }
    let action = argument(arguments, "action")?;
    let gid = account(&root)?;
    if action == "certificate_save" {
        let raw = argument(arguments, "value")?;
        if raw.len() > 64 << 10 {
            return Err(invalid("HTTPS certificate and key exceed 32 KiB"));
        }
        let input: certificate::Upload = serde_json::from_str(raw)
            .map_err(|_| invalid("Enter a certificate and private key"))?;
        let domain = host(input.domain.trim(), true)?;
        let network = state.as_ref().map(|state| state.network.clone()).unwrap_or_default();
        let port = input.port.unwrap_or(network.subscription_port);
        if port < 1024 || port == network.port {
            return Err(invalid("Choose distinct TCP ports between 1024 and 65535"));
        }
        let running = state.is_some() && running()?;
        let address_changed = network.subscription_host != domain || network.subscription_port != port;
        if running && address_changed {
            return Err(invalid("Stop the VPN server before changing the subscription domain or port"));
        }
        let upload = certificate::prepare(&root, gid, input, &domain)?;
        if !address_changed {
            certificate::publish(&root, upload)?;
            return Ok(view(settings, &root, state.as_ref(), running));
        }
        let mut candidate = match &state {
            Some(state) => state.clone(),
            None => State::new(Network::default())?,
        };
        candidate.network.subscription_host = domain;
        candidate.network.subscription_port = port;
        save(&root, &candidate, gid)?;
        if let Err(error) = certificate::publish(&root, upload) {
            if let Some(previous) = &state {
                save(&root, previous, gid)?;
            } else {
                remove(&root, "state.json")?;
                storage::sync_dir(&root)?;
            }
            return Err(error);
        }
        return Ok(view(settings, &root, Some(&candidate), running));
    }
    if action == "settings" {
        let payload = argument(arguments, "value")?;
        let network = network(serde_json::from_str(payload)?)?;
        if network.host.is_empty() && state.as_ref().is_some_and(State::configured) {
            return Err(invalid("Enter the VPN server address"));
        }
        certificate::check_domain(&root, &network.subscription_host)?;
        let previous = state.clone();
        let mut candidate = match state {
            Some(mut state) => {
                state.network = network;
                state
            }
            None => State::new(network)?,
        };
        candidate.refresh_links();
        let was_running = running()?;
        if was_running {
            command(
                SERVICE,
                &["stop"],
                "Stop VPN listener before changing its settings",
            )?;
        }
        let applied = initialize_network(&root, &candidate, gid).and_then(|()| {
            if candidate.configured() {
                command(SERVICE, &["check"], "Validate VPN settings")?;
            }
            if was_running {
                start(&candidate)?;
            }
            Ok(())
        });
        if let Err(error) = applied {
            if let Some(previous) = previous {
                if was_running {
                    command(SERVICE, &["stop"], "Stop failed VPN configuration")?;
                }
                initialize_network(&root, &previous, gid)?;
                if was_running {
                    start(&previous)?;
                }
            } else {
                for name in ["engine.json", "state.json"] {
                    remove(&root, name)?;
                }
                storage::sync_dir(&root)?;
            }
            return Err(error);
        }
        return Ok(view(settings, &root, Some(&candidate), running()?));
    }
    let state = state
        .as_mut()
        .ok_or_else(|| invalid("Save the VPN settings first"))?;
    if action != "stop" && !state.configured() {
        return Err(invalid("Save the VPN server address first"));
    }
    match action {
        "start" => {
            certificate::check_domain(&root, &state.network.subscription_host)?;
            command(SERVICE, &["check"], "Validate VPN settings")?;
            if let Err(error) = start(state) {
                let _ = command(SERVICE, &["stop"], "Clean up failed VPN start");
                return Err(error);
            }
            command(SERVICE, &["enable"], "Enable VPN server at boot")?;
        }
        "stop" => {
            command(SERVICE, &["disable"], "Disable VPN server at boot")?;
            command(SERVICE, &["stop"], "Stop VPN server")?;
        }
        "add" => {
            let name = argument(arguments, "value")?.trim();
            if name.is_empty()
                || name.len() > 128
                || name.chars().any(char::is_control)
                || state.users.len() >= MAX_USERS
            {
                return Err(invalid("Enter a valid user name or remove an unused user"));
            }
            state.users.push(User {
                handle: random::<12>()?,
                id: uuid()?,
                name: name.to_owned(),
                token: Some(random::<32>()?),
                link: String::new(),
                use_kedrtm: false,
                system_proxy: None,
                allow_lan: false,
                limits: Default::default(),
            });
            state.refresh_links();
            save(&root, state, gid)?;
        }
        "user_limits" => {
            if !supports("user_limits") {
                return Err(invalid("Update the VPN module first"));
            }
            limits::edit(state, argument(arguments, "value")?)?;
            save(&root, state, gid)?;
        }
        "user_proxy" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct ProxyEdit {
                id: String,
                system_proxy: Value,
            }
            let input: ProxyEdit = serde_json::from_str(argument(arguments, "value")?)
                .map_err(|_| invalid("Invalid VPN system exception"))?;
            let proxy: Option<policy::SystemProxy> = serde_json::from_value(input.system_proxy)
                .map_err(|_| invalid("Invalid VPN system proxy"))?;
            let _lock = policy::wait_for_lock(&settings.policy_lock)?;
            if let Some(proxy) = &proxy {
                if !supports_system_proxy() {
                    return Err(invalid("Update the VPN module first"));
                }
                if !proxy_choices(settings)?
                    .iter()
                    .any(|choice| choice["id"] == proxy.method && choice["enabled"] == true)
                {
                    return Err(invalid("Enable the selected proxy first"));
                }
            }
            let user = state
                .users
                .iter_mut()
                .find(|user| user.handle == input.id)
                .ok_or_else(|| invalid("Unknown VPN user"))?;
            if user.system_proxy != proxy {
                user.system_proxy = proxy;
                save(&root, state, gid)?;
            }
        }
        "user_egress" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct EgressEdit {
                id: String,
                use_kedrtm: bool,
            }
            let input: EgressEdit = serde_json::from_str(argument(arguments, "value")?)
                .map_err(|_| invalid("Invalid VPN user routing option"))?;
            let user = state.users.iter_mut().find(|user| user.handle == input.id)
                .ok_or_else(|| invalid("Unknown VPN user"))?;
            if user.use_kedrtm != input.use_kedrtm {
                user.use_kedrtm = input.use_kedrtm;
                save(&root, state, gid)?;
            }
        }
        "user_lan" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct LanEdit {
                id: String,
                allow_lan: bool,
            }
            let input: LanEdit = serde_json::from_str(argument(arguments, "value")?)
                .map_err(|_| invalid("Invalid VPN user LAN access option"))?;
            let user = state.users.iter_mut().find(|user| user.handle == input.id)
                .ok_or_else(|| invalid("Unknown VPN user"))?;
            if user.allow_lan != input.allow_lan {
                user.allow_lan = input.allow_lan;
                save(&root, state, gid)?;
            }
        }
        "remove" | "subscription_new" | "subscription_revoke" => {
            let handle = argument(arguments, "value")?;
            let index = state
                .users
                .iter()
                .position(|user| user.handle == handle)
                .ok_or_else(|| invalid("Unknown VPN user"))?;
            match action {
                "remove" => {
                    state.users.remove(index);
                }
                "subscription_new" => state.users[index].token = Some(random::<32>()?),
                _ => state.users[index].token = None,
            }
            // The daemon reloads the allowlist and reads subscription tokens from the same atomic snapshot.
            save(&root, state, gid)?;
        }
        _ => return Err(invalid("Unknown VPN action")),
    }
    Ok(view(settings, &root, Some(state), running()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_url_follows_installed_module_without_changing_user_state() {
        let network = Network {
            subscription_host: "sub.example".into(),
            ..Network::default()
        };
        let token = "a".repeat(64);
        let legacy = format!("https://sub.example:8444/sub/{token}");
        let json = Some(format!("{legacy}.json"));
        let module = json!({"short_subscription":true, "json_subscription":true});
        let (url, previous) = subscription_urls(&network, &token, &module);
        assert_eq!(url, "https://sub.example:8444/api/sub/_-BU_nrgy23GXDr5");
        assert_eq!(previous, json);
        assert_ne!(url, subscription_urls(&network, &"b".repeat(64), &module).0);
        assert_eq!(
            subscription_urls(&network, &token, &json!({"json_subscription":true})),
            (legacy.clone(), json)
        );
        assert_eq!(
            subscription_urls(&network, &token, &Value::Null),
            (legacy, None)
        );
    }
}
