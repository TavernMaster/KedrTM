use super::{
    catalog_wire::{encode, sha},
    dns,
    dns_cases::{self, Method, address, server, setup},
    dns_fixture::{self, Counts, Server},
    ensure,
    fixtures::{Fixture, HOST, Service, read_json, rejected, write_json},
    process,
    runtime::{Runtime, Transport, exchange, replace, socks},
};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{RData, RecordType, rdata::A},
};
use serde_json::json;
use std::{
    ffi::CString,
    fs,
    io::{self, Read, Write},
    mem::MaybeUninit,
    net::{Ipv4Addr, SocketAddrV4},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
};
use tokio::task::JoinSet;

const GENERATION: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OLD: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const NEW: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 3);
const NEXT: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 4);

fn legacy(
    fixture: &Fixture,
    sing: &Path,
    root: &Path,
    port: u16,
    cache: &Path,
    upstream: SocketAddrV4,
) -> io::Result<Service> {
    let rules = json!([{"query_type":"A","domain_suffix":"fake.test","server":"kedr-fakeip","rewrite_ttl":77}]);
    let mut command = dns_cases::legacy(sing, root, upstream, &rules, port)?;
    let path = root.join("legacy.json");
    let mut config = read_json(&path)?;
    config["route"]["default_domain_resolver"] = json!("kedr-upstream");
    config["dns"]["servers"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "type":"fakeip","tag":"kedr-fakeip","inet4_range":"198.18.0.0/15"
        }));
    config["experimental"] =
        json!({"cache_file":{"enabled":true,"path":cache,"store_fakeip":true}});
    write_json(&path, &config)?;
    let mut old = fixture.start("legacy", &mut command)?;
    old.ready([port])?;
    Ok(old)
}

fn catalog(suffix: &str) -> Vec<u8> {
    encode(&json!({"version":3,"rules":[{"domain_suffix":suffix}]}))
}

fn configure(
    root: &Path,
    cache: &Path,
    upstream: SocketAddrV4,
    listener: u16,
) -> io::Result<(PathBuf, PathBuf)> {
    let method = Method {
        profile: json!({"id":"first","kind":"socks","credential_ref":format!("c_{}","1".repeat(32)),"managed":true}),
        listener: Some(listener),
        dns_override: None,
    };
    let (config, slot) = setup(
        root,
        &json!({"upstream":server("udp",upstream),"fakeip_ttl":77}),
        None,
        Some(method),
    )?;
    let mut settings = read_json(&config)?;
    let policy = Path::new(
        settings["policy"]
            .as_str()
            .ok_or_else(|| io::Error::other("Missing policy fixture"))?,
    );
    let mut document = read_json(policy)?;
    document["catalogs"][0]["fakeip"] = json!(true);
    write_json(policy, &document)?;
    let raw = catalog("fake.test");
    fs::write(&slot, &raw)?;
    settings["hashes"]["local"] = json!(sha(&raw));
    settings["fakeip_cache"] = json!(cache);
    write_json(&config, &settings)?;
    Ok((config, slot))
}

fn query(target: SocketAddrV4, name: &str, tcp: bool) -> io::Result<Message> {
    let question = dns_fixture::question(name, RecordType::A, 1337)?;
    let bytes = dns::exchange(target, &question.to_vec().map_err(io::Error::other)?, tcp)?;
    dns_fixture::result(&question, &bytes)
}

fn lease(target: SocketAddrV4, name: &str, tcp: bool, expected: Ipv4Addr) -> io::Result<()> {
    let reply = query(target, name, tcp)?;
    ensure(
        reply.response_code() == ResponseCode::NoError
            && matches!(reply.answers(),[record] if record.ttl() == 77 && record.data() == &RData::A(A(expected))),
        || format!("Wrong FakeIP lease for {name}: {reply:?}"),
    )
}

fn denied(target: SocketAddrV4, name: &str) -> io::Result<()> {
    let reply = query(target, name, false)?;
    ensure(
        reply.response_code() == ResponseCode::ServFail && reply.answers().is_empty(),
        || format!("Read-only cache allocated a new lease: {reply:?}"),
    )
}

fn loopback_reply(reply: &Message) -> bool {
    reply.response_code() == ResponseCode::NoError
        && matches!(reply.answers(),[record] if record.data() == &RData::A(A(HOST)))
}

fn ordinary_tcp(edge: u16, fake: Ipv4Addr, upstream: SocketAddrV4) -> io::Result<()> {
    let mut connection = socks(edge, &fake.to_string(), upstream.port())?;
    let request = dns_fixture::question("real.test", RecordType::A, 1337)?;
    let packet = request.to_vec().map_err(io::Error::other)?;
    connection.write_all(&(packet.len() as u16).to_be_bytes())?;
    connection.write_all(&packet)?;
    let mut len = [0; 2];
    connection.read_exact(&mut len)?;
    let mut reply = vec![0; usize::from(u16::from_be_bytes(len))];
    connection.read_exact(&mut reply)?;
    ensure(
        loopback_reply(&dns_fixture::result(&request, &reply)?),
        || "Persisted lease did not reach the direct DNS route".into(),
    )
}

pub(super) async fn verify(
    fixture: &Fixture,
    wrapper: &Path,
    xray: &Path,
    sing: &Path,
) -> io::Result<()> {
    let root = fixture.root();
    let cache = root.join("cache.db");
    let counts = Counts::default();
    let upstream = Server::start(counts.responder(), None).await?;
    let transport = Transport::start(fixture, wrapper, xray)?;
    let port = fixture.port()?;
    let old = SocketAddrV4::new(HOST, port);
    {
        let _legacy = legacy(fixture, sing, root, port, &cache, upstream.address)?;
        lease(old, "old.fake.test", false, OLD)?;
    }
    let (path, slot) = configure(
        &root.join("core"),
        &cache,
        upstream.address,
        transport.ports[0],
    )?;
    let mut runtime = Runtime::start(fixture, wrapper, &path, "fakeip", None)?;
    let target = address(&runtime)?;
    lease(target, "old.fake.test", true, OLD)?;
    rejected(Command::new(wrapper).arg("core-run").arg(&path), 3)?;
    for batch in 0..2 {
        let mut requests = JoinSet::new();
        for index in 0..8 {
            requests.spawn_blocking(move || {
                lease(target, "new.fake.test", (batch * 8 + index) % 2 == 1, NEW)
            });
        }
        while let Some(reply) = requests.join_next().await {
            reply??;
        }
    }
    for ip in [OLD, NEW] {
        exchange(
            &mut socks(runtime.socks, &ip.to_string(), 443)?,
            b'A',
            b"restored",
        )?;
    }
    ensure(
        socks(runtime.socks, "198.18.0.88", 443)
            .is_err_and(|err| err.kind() == io::ErrorKind::ConnectionRefused),
        || "Core accepted an unassigned FakeIP".into(),
    )?;
    let changed = catalog("other.fake.test");
    replace(&slot, &changed)?;
    ensure(
        runtime.reload(GENERATION, "local", &changed).await?.0 == 200,
        || "FakeIP catalog replacement failed".into(),
    )?;
    ensure(
        loopback_reply(&query(target, "new.fake.test", false)?),
        || "Changed catalog still allocated FakeIP".into(),
    )?;
    ordinary_tcp(runtime.socks, NEW, upstream.address)?;
    let restored = catalog("fake.test");
    replace(&slot, &restored)?;
    ensure(
        runtime.reload(GENERATION, "local", &restored).await?.0 == 200,
        || "Original FakeIP catalog did not restore".into(),
    )?;
    lease(target, "new.fake.test", false, NEW)?;
    runtime.crash()?;
    {
        let runtime = Runtime::start(fixture, wrapper, &path, "restart", None)?;
        lease(address(&runtime)?, "new.fake.test", false, NEW)?;
        lease(address(&runtime)?, "second.fake.test", true, NEXT)?;
    }
    let make_readable =
        |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
    make_readable(root, 0o755)?;
    make_readable(&cache, 0o644)?;
    let core = root.join("core");
    for file in [
        &path,
        &slot,
        &core.join("policy.json"),
        &core.join("listeners.json"),
    ] {
        make_readable(file, 0o644)?;
    }
    let mut readonly = Runtime::launch(
        fixture,
        "readonly",
        Command::new(wrapper)
            .arg("core-run")
            .arg(&path)
            .uid(65534)
            .gid(65534),
    )?;
    lease(address(&readonly)?, "new.fake.test", true, NEW)?;
    denied(address(&readonly)?, "unsaved.fake.test")?;
    readonly.stop(5)?;
    let _legacy = legacy(fixture, sing, root, port, &cache, upstream.address)?;
    for (name, ip, tcp) in [
        ("old.fake.test", OLD, true),
        ("new.fake.test", NEW, false),
        ("second.fake.test", NEXT, false),
        ("third.fake.test", Ipv4Addr::new(198, 18, 0, 5), false),
    ] {
        lease(old, name, tcp, ip)?;
    }
    ensure(
        counts.get("unsaved.fake.test", "udp") == 0 && counts.get("unsaved.fake.test", "tcp") == 0,
        || "Failed FakeIP allocation reached the upstream".into(),
    )?;
    println!(
        "FakeIP interchange, concurrent leases, xray-rust TCP, reload, SIGKILL and read-only access passed."
    );
    Ok(())
}

fn readonly(
    fixture: &Fixture,
    wrapper: &Path,
    root: &Path,
    cache: &Path,
    upstream: SocketAddrV4,
    port: u16,
) -> io::Result<()> {
    let directory = root.join("readonly");
    fs::create_dir(&directory)?;
    let mount = directory.join("cache.db");
    fs::File::create_new(&mount)?;
    process::run(
        Command::new("mount").arg("--bind").args([cache, &mount]),
        15,
    )?;
    let result = (|| {
        process::run(
            Command::new("mount")
                .args(["-o", "remount,bind,ro"])
                .arg(&mount),
            15,
        )?;
        let path = CString::new(mount.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
        let mut metadata = MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(path.as_ptr(), metadata.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let metadata = unsafe { metadata.assume_init() };
        ensure(metadata.f_flag & libc::ST_RDONLY != 0, || {
            "FakeIP bind mount is writable".into()
        })?;
        let (config, _) = configure(&root.join("ro"), &mount, upstream, port)?;
        let runtime = Runtime::start(fixture, wrapper, &config, "read-only-mount", None)?;
        let target = address(&runtime)?;
        lease(target, "guest-new.fake.test", false, NEW)?;
        denied(target, "blocked-write.fake.test")?;
        ensure(
            loopback_reply(&query(target, "normal.real.test", true)?),
            || "Read-only FakeIP cache disrupted ordinary DNS".into(),
        )
    })();
    let removed = process::run(Command::new("umount").arg(&mount), 15).map(drop);
    result.and(removed)
}

pub(super) async fn boot(
    fixture: &Fixture,
    stage: &str,
    wrapper: &Path,
    sing: &Path,
    root: &Path,
) -> io::Result<()> {
    ensure(
        Path::new("/etc/openwrt_release").is_file()
            && [
                "/root/kedrtm-package-lab-only",
                "/root/kedrtm-rust-r103-guest",
            ]
            .iter()
            .any(|path| Path::new(path).is_file())
            && fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?,
        || {
            "Run FakeIP reboot QA inside the marked OpenWrt guest in a separate network namespace"
                .into()
        },
    )?;
    let root = root.canonicalize()?;
    let proof = root.join("boot-proof.json");
    let cache = root.join("cache.db");
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let boot = boot.trim();
    let upstream = Server::start(Counts::default().responder(), None).await?;
    let oracle = fixture.port()?;
    let socks = fixture.port()?;
    let old = SocketAddrV4::new(HOST, oracle);
    match stage {
        "before" => {
            ensure(!proof.exists() && !cache.exists(), || {
                "FakeIP before requires a fresh workspace".into()
            })?;
            let mut legacy = legacy(fixture, sing, &root, oracle, &cache, upstream.address)?;
            let measured = lease(old, "guest-old.fake.test", false, OLD);
            measured.and(legacy.crash())?;
            let (config, _) = configure(&root.join("before"), &cache, upstream.address, socks)?;
            let mut runtime = Runtime::start(fixture, wrapper, &config, "before-boot", None)?;
            let measured = (|| {
                let target = address(&runtime)?;
                lease(target, "guest-old.fake.test", true, OLD)?;
                lease(target, "guest-new.fake.test", false, NEW)
            })();
            measured.and(runtime.crash())?;
            write_json(&proof, &json!({"boot_id":boot,"leases":[OLD,NEW]}))?;
            unsafe { libc::sync() };
            println!("r103 and Rust committed FakeIP before SIGKILL on {boot}");
        }
        "after" => {
            let recorded = read_json(&proof)?;
            ensure(
                recorded["boot_id"]
                    .as_str()
                    .is_some_and(|id| !id.is_empty() && id != boot)
                    && recorded["leases"] == json!([OLD, NEW]),
                || format!("Expected a distinct boot and the original leases: {recorded}"),
            )?;
            let (config, _) = configure(&root.join("after"), &cache, upstream.address, socks)?;
            {
                let runtime = Runtime::start(fixture, wrapper, &config, "after-boot", None)?;
                let target = address(&runtime)?;
                for tcp in [false, true] {
                    lease(target, "guest-old.fake.test", tcp, OLD)?;
                    lease(target, "guest-new.fake.test", tcp, NEW)?;
                }
                lease(target, "guest-next.fake.test", true, NEXT)?;
            }
            {
                let _legacy = legacy(fixture, sing, &root, oracle, &cache, upstream.address)?;
                lease(old, "guest-new.fake.test", false, NEW)?;
                lease(old, "guest-next.fake.test", false, NEXT)?;
            }
            readonly(fixture, wrapper, &root, &cache, upstream.address, socks)?;
            println!("Both DNS transports retained the r103 and Rust leases after boot {boot}.");
            println!(
                "r103 reopened the cache. Read-only mount preserved the committed leases and regular DNS."
            );
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected fakeip-boot before or after",
            ));
        }
    }
    Ok(())
}
