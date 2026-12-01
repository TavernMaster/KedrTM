# Router connection panel

Open **Services → KedrTM** in LuCI. The dashboard is the final **Журнал** tab of the unified manager; switching tabs retains its view and collector history. The dashboard uses the LuCI navigation and login; there is no separate website on port 9091. The collector runs entirely on the router, starts automatically, and observes traffic without changing routing settings.

Standalone installations run the Rust collector at
`/opt/router-panel/router-panel panel-run` with the Rust `kedrtm-panel` RPC
bridge. The collector serves the existing loopback HTTP API for LuCI and
reads previous connection and DNS history during a collector-only upgrade.

The Rust KedrTM journal can also read legacy Clash telemetry. On an
isolated installation, set `journal.clash_root` in `controller.json` to
the absolute root of the old configuration tree. The collector reads the
active owned generation under `etc/kedrtm/core`, or the legacy
`etc/sing-box/config.json` when the old manager has no active ownership.
The Rust journal accepts a loopback endpoint or the old LAN gateway,
checks ownership again after the request, and merges proxy rows with
conntrack. It resolves single rule-set tags and evaluates grouped rules
against the observed host and network tuple. It reads local JSON/SRS and
cached remote rule sets from a bounded snapshot of the sing-box Bolt
file, including a configured `cache_id`. Missing or indeterminate rules
remain candidates. The standalone collector enables Clash telemetry by default.

## Features

The collector follows the active KedrTM generation and its
private Clash API (9093); legacy API9090 is used only in legacy mode. It reads
method/catalog labels from the own policy, keeps raw chains in records, and
marks kernel-only public flows as unknown KedrTM instead of guessing their
route from a running nfqws process. A corrupt active configuration disables
API collection rather than silently reading the retired owner.

- Connection time, English device name, source address/port, destination domain/address, route, protocol, state, bytes, rates, and last observation.
- **Коллекция** after the route column identifies the matching Podkop list(s), e.g. Elite Dangerous, Google AI or Twitch. It supports sorting, search, details and CSV. The API's actual matched rule limits which lists are considered, including Telegram fallback rules whose list belongs to another section. Local JSON/SRS and remote SRS from sing-box's existing Bolt cache are read without network downloads or routing changes. Multiple matches are displayed together; unavailable/unsupported list conditions remain explicit candidates, not invented matches. DIRECT/LAN and kernel-only zapret UDP have no attributed Podkop collection (**—**); captured rows without a known rule show **Не определена**. Related DNS names are never used for attribution. Completed rows retain their recorded collection.
- The collection filter offers **Без фильтра коллекций** (all rows), **Все коллекции** (only rows with at least one determined collection), a specific collection (exact membership, including rows matching several lists), and **Без определённой коллекции**. A separate **Состояние** filter matches the displayed active/completed status or failure category (TCP reset, unanswered handshake, no reply packets, no inbound payload). Selecting a state includes completed history; the history scope can then be narrowed manually. Filters combine on the server before pagination, apply to CSV, persist in the browser and reset together. Collection/state controls are hidden and ignored for DNS queries.

- Live and completed connection history, DNS query history, row details, search, filtering, sorting by every displayed column, pagination, pause/resume, and CSV export.
- **Зафейленные** in the state selector shows observed TCP resets, unanswered handshakes/packets, and sing-box uploads with no received payload. Rows show the reason in red; details and CSV retain the reason. Active unanswered connections get a 15-second grace period and leave this filter if replies arrive. Completed entries retain their final symptoms for the normal six-hour retention.
- Names from DHCP and host hints, plus IPv6 device aliases.
- Connections are sampled every 5 seconds, and the page refreshes every 5 seconds by default. DNS/TLS metadata is captured continuously. UI preferences are saved in the browser. Pausing the page does not stop collection.
- Tables expand to the current page of rows and scroll vertically with the whole LuCI page. Horizontal scrolling remains available on narrow screens; there is no separate table height limit on desktop or mobile. This styling update does not require restarting the collector or clearing its history.

Routes:

| Label | Meaning |
| --- | --- |
| Configured route label | Outbound chain reported by the configured proxy |
| Zapret route | Provider WAN through a configured Zapret profile |
| `zapret_udp` | Direct WAN UDP matching the installed voice-port NFQUEUE rule while nfqws2 is running; actual desync depends on its payload/profile |
| `DIRECT` | Kernel connection outside the known Podkop capture sets, without a selected VPN/zapret route |
| `LAN` | Local/private destination |
| `PODKOP` | Captured destination with no safely identified sing-box chain yet; never silently labelled DIRECT |

## Data and limits

The collector combines the sing-box Clash API and `/proc/net/nf_conntrack`, matching original tuples to avoid duplicate proxy/kernel rows. It reads metadata from unencrypted UDP DNS and TLS ClientHello/SNI using a narrowly filtered tcpdump stream. The stream also observes TCP SYN/FIN/RST in both directions on br-lan, retaining short reset/handshake attempts between snapshots. TCP event metadata is capped at 12,000 tuples and expires after 120 seconds; connection history uses the normal limits. Packet contents are processed in memory; no packet capture is stored. The panel does not decrypt HTTPS, voice, VPN traffic, or encrypted DNS. It cannot show full HTTPS URLs. DNS names sharing an IP are shown as **related names**, separately from an observed host, to avoid presenting a guess as a connection destination.

The failed filter is a diagnostic symptom filter, not an application health verdict. RST may be a normal application close, UDP may intentionally have no response, and encrypted HTTP response bodies/status codes are unknown. Disappearance from a snapshot alone is not failure; loss of a telemetry source does not close rows. Conntrack reply packet counts establish whether network replies exist; sing-box payload counters establish whether inbound payload exists, including after a row transitions back to conntrack. Connections seen only via TCP flags have unknown byte volume (shown as **—**); details identify this source. Short UDP attempts between snapshots, IPv6 extension-header traffic and packets lost by capture/offload can be missed. Previously completed history cannot be reconstructed after service restart.

For sing-box connections, time comes from its recorded start. For kernel-only connections, time is **first observation**, including connections that already existed at panel startup. UDP state means a tracked mapping, not proof that an application is healthy. Kernel byte counts include network overhead; sing-box reports payload bytes. Hardware offload may affect accounting updates. A private FakeIP is explicitly labelled and is not presented as the real public server address.

History is bounded at 6,000 connections and 4,000 DNS queries. The default query window and connection retention are six hours. The Rust collector saves a checkpoint in `/var/run` through a service restart. An upgrade can also transfer history from the archived collector through a one-shot checkpoint. A router reboot clears the runtime directory. Local switched traffic can bypass router visibility. VPN traffic encrypted on a PC can only be seen as outer connections. The monitor excludes its own HTTP connection from its table.

The internal API binds only to `127.0.0.1:9091` and serves no HTML/assets. LuCI reads it through the read-only rpcd method `luci.router-panel.query`, protected by ACL `luci-app-router-panel`. The bridge only accepts the connections/DNS query types and known filter parameters; it cannot fetch arbitrary URLs or execute commands. Authentication and access follow LuCI settings. No firewall access was added. No external hosting, third-party scripts, telemetry, or CDN assets are used.

## Files and maintenance

Collector sources are in the Rust journal. The UI build uses
`web/`, `luci/adapter/` and `scripts/build-luci.cjs`. The build wraps the UI in a LuCI module and
scopes the CSS under `.router-panel`. The service is `/etc/init.d/router-panel`.
The RPC adapter is `/usr/libexec/rpcd/luci.router-panel` and its ACL is
`/usr/share/rpcd/acl.d/luci-app-router-panel.json`. [Rust journal](../router-manager/native/rust/kedrtm/src/journal/mod.rs)

Rule contents refresh with the 30-second configuration discovery; unchanged SRS are not decompiled again. Attribution is cached with a 16,000-tuple bound. The read-only cache parser supports the installed Bolt/rule-set v1 record format; an unreadable cache degrades to explicit unknown candidates. Matching implements domain/IP alternatives, network/port constraints, logical rules and inversion; unsupported fields stay unknown. For grouped rules attribution is reconstructed from visible destination metadata and list contents, rather than reported per-list by sing-box. Historical contents after a list update and missing destination metadata can limit attribution accuracy.

Download and extract the `router-panel-arm64` artifact from
[Build KedrTM](../.github/workflows/build.yml). From a checkout of the same commit,
point the installer at the extracted directory.

```powershell
.\router-panel\deploy\Install-Panel.ps1 -Router root@router.example -BuildDirectory .\router-panel-arm64
```

Use `-CollectorOnly` to update an existing standalone collector. The installer
imports the existing journal and restores the previous service if startup fails.
A fresh installation registers the Rust RPC bridge. The standalone service stores
its history in `/var/run/router-panel-history.json`.

The Rust integration test replays DNS packets and restores 6,000 connection
records and 4,000 DNS records through the standalone service.
[Rust test](../router-manager/native/rust/kedrtm/tests/contracts/legacy_journal.rs)

Set `KEDRTM_QA_URL` and `KEDRTM_QA_SSH` to the test router’s LuCI origin and SSH target. Use `KEDRTM_QA_SSH_KEY` to select an SSH key. `qa/qa-browser.cjs` uses a temporary headless Edge profile and an ephemeral LuCI session created through the existing SSH root connection. The session is destroyed after checking rendering, direct filters, sorting, details, DNS tabs, JavaScript errors, and mobile overflow. No password or session ID is printed. Desktop and mobile screenshots are written to `build/screenshots/`. Also checked: unauthenticated page shows login, unauthenticated RPC is denied, LAN port 9091 is inaccessible, CSV works, and invalid bridge requests are rejected.

The LuCI build changes the standalone `<header>` to `.panel-header` and isolates
the dashboard stacking context. This prevents the theme's sticky `header` rule
(`z-index: 800`) from covering LuCI dropdown menus. The browser test checks this menu and saves a screenshot locally.

To stop and disable the panel:

```sh
/etc/init.d/router-panel stop
/etc/init.d/router-panel disable
```

Stopping it also stops its metadata-capture subprocess and does not change network routing.
