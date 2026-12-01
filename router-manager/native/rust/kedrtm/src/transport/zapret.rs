use std::fmt::Write;
use std::io;
use std::sync::LazyLock;

pub(crate) const PROFILE_MASK: u32 = 0x0007_f000;
pub(crate) const DEFAULT: &str = "hostfakesplit";

pub(crate) struct Preset {
    pub id: String,
    tls: String,
}

// Keep existing IDs stable. Alternative profiles use the primitives shipped
// with the pinned Zapret 2 module.
const LEGACY_PRESETS: [(&str, &str); 20] = [
    (
        DEFAULT,
        "--lua-desync=hostfakesplit:host=google.com:midhost=midsld:badsum",
    ),
    ("multisplit", "--lua-desync=multisplit:pos=1,midsld"),
    ("split-start", "--lua-desync=multisplit:pos=1"),
    ("split-sni", "--lua-desync=multisplit:pos=midsld"),
    ("multidisorder", "--lua-desync=multidisorder:pos=1,midsld"),
    (
        "zapret2-standard",
        concat!(
            "--lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000\n",
            "--lua-desync=multidisorder:pos=1,midsld",
        ),
    ),
    ("split-two", "--lua-desync=multisplit:pos=2"),
    ("split-ext", "--lua-desync=multisplit:pos=sniext+1"),
    ("split-ext-late", "--lua-desync=multisplit:pos=sniext+4"),
    ("split-host", "--lua-desync=multisplit:pos=host+1"),
    ("split-wide", "--lua-desync=multisplit:pos=1,midsld,1220"),
    (
        "split-dense",
        "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1",
    ),
    ("disorder-start", "--lua-desync=multidisorder:pos=1"),
    ("disorder-name", "--lua-desync=multidisorder:pos=midsld"),
    ("disorder-ext", "--lua-desync=multidisorder:pos=sniext+1"),
    ("disorder-host", "--lua-desync=multidisorder:pos=host+1"),
    (
        "disorder-wide",
        "--lua-desync=multidisorder:pos=1,midsld,1220",
    ),
    (
        "disorder-dense",
        "--lua-desync=multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1",
    ),
    ("tcpseg-start", "--lua-desync=tcpseg:pos=0,1"),
    ("tcpseg-name", "--lua-desync=tcpseg:pos=0,midsld"),
];
const FAKE: [(&str, &str); 5] = [
    (
        "md5",
        "fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=4:tls_mod=rnd,dupsid",
    ),
    (
        "checksum",
        "fake:blob=fake_default_tls:badsum:repeats=6:tls_mod=rnd,sni=www.google.com",
    ),
    (
        "sequence",
        "fake:blob=fake_default_tls:tcp_seq=-10000:tcp_ack=-60000:repeats=3:tls_mod=rnd,dupsid",
    ),
    (
        "timestamp",
        "fake:blob=fake_default_tls:tcp_md5:tcp_ts=-600000:repeats=5:tls_mod=rnd,dupsid",
    ),
    (
        "ttl",
        "fake:blob=fake_default_tls:ip_ttl=4:badsum:repeats=2:tls_mod=rnd,sni=www.google.com",
    ),
];

const SEGMENTATION: [(&str, &str); 10] = [
    ("split", "multisplit:pos=1,midsld"),
    ("split-sni", "multisplit:pos=sniext+1,host+1,midsld"),
    (
        "split-overlap",
        "multisplit:pos=1,midsld:seqovl=192:seqovl_pattern=fake_default_tls",
    ),
    ("disorder", "multidisorder:pos=1,midsld"),
    ("disorder-sni", "multidisorder:pos=sniext+1,host+1,midsld"),
    (
        "disorder-overlap",
        "multidisorder:pos=midsld:seqovl=2:seqovl_pattern=fake_default_tls",
    ),
    (
        "fakedsplit",
        "fakedsplit:pos=midsld:pattern=fake_default_tls:badsum",
    ),
    (
        "fakeddisorder",
        "fakeddisorder:pos=midsld:pattern=fake_default_tls:tcp_md5:tcp_seq=-10000",
    ),
    (
        "hostfake",
        "hostfakesplit:host=google.com:midhost=midsld:badsum:repeats=2",
    ),
    (
        "hostfake-disorder",
        "hostfakesplit:host=www.cloudflare.com:midhost=midsld:disorder_after=-1:tcp_md5:tcp_seq=-10000",
    ),
];

pub(crate) static PRESETS: LazyLock<Vec<Preset>> = LazyLock::new(|| {
    let legacy = LEGACY_PRESETS.into_iter().map(|(id, tls)| Preset {
        id: id.into(),
        tls: tls.into(),
    });
    let combined = FAKE.into_iter().flat_map(|(variant, fake)| {
        SEGMENTATION
            .into_iter()
            .map(move |(family, segmentation)| Preset {
                id: format!("fake-{variant}-{family}"),
                tls: format!("--lua-desync={fake}\n--lua-desync={segmentation}"),
            })
    });
    legacy.chain(combined).collect()
});

pub(crate) fn benchmark_order() -> impl Iterator<Item = &'static str> {
    let (legacy, combined) = PRESETS.split_at(LEGACY_PRESETS.len());
    combined
        .iter()
        .chain(legacy)
        .map(|preset| preset.id.as_str())
}

pub(crate) fn tls_actions(id: &str) -> Vec<&'static str> {
    PRESETS
        .iter()
        .find(|preset| preset.id == id)
        .map_or_else(Vec::new, |preset| {
            preset
                .tls
                .lines()
                .filter_map(|line| line.strip_prefix("--lua-desync="))
                .collect()
        })
}

pub(crate) fn mark(id: &str) -> Option<u32> {
    PRESETS
        .iter()
        .position(|preset| preset.id == id)
        .map(mark_at)
}

pub(crate) fn mark_at(index: usize) -> u32 {
    (index as u32 + 1) << PROFILE_MASK.trailing_zeros()
}

pub(crate) fn profile(
    strategy: &str,
    queue: u16,
    benchmark_mark: Option<u32>,
) -> io::Result<String> {
    let selected = PRESETS
        .iter()
        .find(|preset| preset.id == strategy)
        .ok_or_else(|| io::Error::other("Invalid Zapret strategy"))?;
    let mut config = format!(
        concat!(
            "--qnum={}\n--ctrack-disable=0\n",
            "--lua-init=@/opt/zapret-discord/lua/zapret-lib.lua\n",
            "--lua-init=@/opt/zapret-discord/lua/zapret-antidpi.lua\n",
        ),
        queue
    );
    if let Some(mark) = benchmark_mark {
        writeln!(config, "--fwmark={mark:#x}\n--debug=0").unwrap();
        tcp_profile(&mut config, selected);
    } else {
        for (index, preset) in PRESETS.iter().enumerate() {
            if index > 0 {
                config.push_str("--new\n");
            }
            writeln!(
                config,
                "--filter-mark={:#x}/{PROFILE_MASK:#x}",
                mark_at(index)
            )
            .unwrap();
            tcp_profile(&mut config, preset);
        }
        config.push_str("--new\n");
        tcp_profile(&mut config, selected);
        config.push_str(concat!(
            "--blob=quic_google:@/opt/zapret-discord/fake/quic_initial_www_google_com.bin\n",
            "--new\n--filter-udp=19294-19344,50000-65535\n--filter-l7=discord,stun\n",
            "--payload=stun,discord_ip_discovery\n--lua-desync=fake:blob=quic_google:repeats=6\n",
        ));
    }
    Ok(config)
}

fn tcp_profile(config: &mut String, preset: &Preset) {
    writeln!(
        config,
        concat!(
            "--filter-tcp=80,443,8443\n--payload=tls_client_hello\n{}\n",
            "--payload=http_req\n--lua-desync=multisplit:pos=method+2"
        ),
        preset.tls
    )
    .unwrap();
}
