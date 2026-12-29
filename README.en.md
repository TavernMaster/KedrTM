[Русский](README.md)

# KedrTM for OpenWrt

KedrTM manages routing, DNS, and proxies through the OpenWrt web interface.

## Installation

1. Connect to your ARM64 router running OpenWrt 25.12 over SSH and sign in as `root`.
2. Run this command.

   ```sh
   wget -O - https://raw.githubusercontent.com/TavernMaster/KedrTM/main/install.sh | sh
   ```

3. Open your router's web interface and go to **Services → KedrTM**.

The installer detects the firmware architecture and installs the main KedrTM
package. The **Modules** tab shows installed components and available updates.
Use that tab to turn the built-in **Journal** on or off.
The **Rules** tab groups lists by category. Search opens matching categories,
and the **Add** button next to the filter creates a rule.
To update a rule you created, open it and click **Edit** beside its name.
Rename it, pick an existing category or type a new one, and replace or remove
the icon. Click **Save** to see the rule in its category. Its addresses and
route assignments stay intact.
On wide screens, the list and editor scroll separately, with search and filters
pinned above the list.
The URL saves the active tab and the open rule. For example, a link with
`?tab=rules&rule=youtube` opens the YouTube rule.
VALORANT, VALORANT Voice, and Riot Games can be combined in one rule while
keeping their match conditions and the Riot Games source updates.

In **My addresses**, enter one domain or pattern per line. An asterisk
(`*`) matches zero or more characters, including dots. For example,
`*speedtest*` matches `speedtestnet.relaix.net.prod.hosts.ooklaserver.net`,
and `*.example.com` matches subdomains only, excluding `example.com` itself.
Use ASCII letters, digits, hyphens and dots in patterns. Matching is
case-insensitive and requires a hostname known to the router.
Omit the URL scheme, port and path.

Click the icon on a proxy card or in a rule heading to change it. Choose an
SVG, WebP or PNG file, or paste an image or website URL and click **Load**.
The router follows `<link rel="icon">`
on the requested page, then checks the site's home page. It tries
`/favicon.ico` last. Only public HTTP and HTTPS addresses are supported.
Check the preview and click **Save**. The settings store only a 48 × 48 PNG copy.

If the router's DNS returns only FakeIP addresses for a site, KedrTM
automatically looks up its public IPv4 address using the DNS resolver
for catalogs. Use the site's hostname in the URL.

In the **Journal**, click the name in the **Rule** column or **Choose rule**.
Categories start collapsed. Expand one or search by name, then choose a rule
and click **Apply**. To select a different address, open the row
details and click the domain or IP. Temporary FakeIP addresses are excluded.
**Include subdomains** is checked by default. Clear it to match only the
exact domain (`=example.com`).

For new connections a pinned rule with a configured route takes precedence
over matching lists and subnets. The original lists stay intact. Addresses
from the journal appear at the end of **My addresses** without priority labels.
Click **Reset selection** in the journal or remove the line and save the rule
to clear its priority. Resetting in the journal preserves a matching address
you had already entered manually.

**Proxy** shows the
actual route under the current proxy name. A dash means the proxy is unknown
or has been removed. YouTube and Discord each include
their Zapret lists under one rule name.

Added addresses survive source updates. The rule editor hides `/32` and
`/128` for individual IPv4 and IPv6 addresses and shows prefix lengths for
subnets. It keeps a blank line at the bottom as you type or paste.

On the **Proxies** tab, VLESS subscriptions refresh every 24 hours. Use
**Refresh subscription** on the card to check immediately. After a download
failure, KedrTM keeps the current server list and retries in an hour. If saved
routing changes are waiting to be applied, the new list takes effect with them.
Opening the server list starts ping checks in batches of eight. If a server
appears in both a rule and a subscription card, both rows share one result.

After upgrading KedrTM, click **Refresh subscription** to import REALITY
servers previously skipped because they supplied `pqv`. The manual VLESS
editor also accepts an ML-DSA-65 verification key and has an **Advanced
VLESS settings** section.

VLESS links support REALITY `spx` and `pqv`, certificate pins (`pcs`) and names (`vcn`),
gRPC authority, WebSocket heartbeatPeriod, mKCP MTU and TTI, and
[FinalMask settings](modules/xray-rust/README.md). Update **XRay-Client**
as well for a static Base64 ECHConfigList (`ech`) or a colon-separated
cipher suite list (`cs`). Either option uses a native TLS ClientHello without
browser fingerprint emulation. DNS lookup of ECH configurations is unsupported.
Invalid or incompatible entries count as skipped. If no enabled servers
remain, the previous subscription stays in use.

### System exceptions

Open **Proxies → System exceptions** above the routing rules. Select a proxy
and check the LAN devices or VPN users that should use it. Each client can
have one system proxy. To move a client, select another proxy and check the client.

- By default the proxy replaces DIRECT, including a direct fallback. Ordinary
  proxy routes and blocks still apply.
- **Ignore rules** takes precedence over routing rules, including GeoIP blocks
  and per-rule KillSwitch settings.

This applies to internet TCP and UDP connections handled by the core. DNS
capture, global QUIC blocking and LAN permissions stay in effect. If the
system proxy is unavailable or cannot carry UDP, affected traffic stays off
DIRECT. VLESS subscriptions use the first enabled server in the core listener list.

Save or apply LAN changes with the routing rules. Reserve each device's IPv4
address in DHCP. For VPN, update KedrTM and **XRay-Server**. You can edit
the same exception in the VPN user row. VPN changes are saved immediately
for new connections and require the core to be running. Removing the
exception restores the user's previous routing setting.

Before downgrading to a version without this feature, clear all device and
user exceptions for each proxy and apply the changes.

### VPN user expiry and traffic limits

Update KedrTM and **XRay-Server**. Go to **XRay-Server → Пользователи** and
select **Лимиты** for a user. Enter `30` days and `100` GB to grant access
for 30 days with a monthly quota of 100 GB. Both limits are optional.

Renewal adds days to the current expiry or starts now if access has expired.
Traffic includes upload and download across all devices on the account.
One GB is one billion bytes. Usage resets on the first of every month at
00:00 UTC. Increase the total allowance to keep existing usage, select
**Сбросить расход за месяц** to reset it early, or clear the quota field to
remove the limit and reset usage. Expired or exhausted accounts lose active
connections, new connections and subscription downloads until both limits
permit access again. Existing links remain valid after renewal.

### XRay-Server subscription

Update KedrTM and **XRay-Server**. Once HTTPS subscriptions are configured,
open **XRay-Server → Пользователи → Ссылки** and copy the **Подписка**
(Subscription) URL into the subscription section of a desktop or mobile client.
The new URL ends in `/api/sub/<16 characters>`. Add it as a subscription
by URL. The client must support VLESS, REALITY and XHTTP.

In Happ, refresh the subscription and reconnect. The same URL delivers
one full Xray JSON profile with automatic route selection.
If you use a custom User-Agent and see separate entries, append
`?format=json` to the short URL and refresh the subscription.

For v2rc, the server returns three VLESS links. Try **stream-one** first
and switch to **stream-up** or **packet-up** if needed.
The separate **VLESS-ссылка** (VLESS link) uses **stream-one** only.

Previously imported subscriptions will continue to update. If you rotate
the token, add the new URL to your client. Revoking the subscription stops
downloads through all its URLs. To disable previously downloaded profiles,
remove the user.

The old `/sub/<token>.json` URL still serves a full Xray profile.
It uses VLESS, REALITY and a fragmented TLS ClientHello. The client probes
`https://connectivitycheck.gstatic.com/generate_204` through each route,
waiting 20 seconds between rounds. For new connections Xray selects the
fastest available mode among **stream-one**, **stream-up** and **packet-up**.
Applications must reconnect interrupted sessions.

If all three routes fail, Xray tries the backup routes. These include the
router's public WAN IPv4 address when the VPN domain resolves to that address
at subscription refresh. This helps if DNS fails on the phone. Refresh the
subscription after a WAN IP change. A router outage requires a separate
[backup server](modules/vpn/README.md#второй-сервер).

Automatic switching requires a client that preserves `observatory` and
`routing`. Before the first successful probe and when all probes fail, Xray
uses **stream-one** through the VPN. The profile never falls back to a
direct internet connection.

### QUIC and per-destination routing

On **Прокси** (Proxies), open **Настройки правила** (rule settings).
Shared settings appear directly in the dialog. When DNS or device exclusions
differ, expand the relevant protocol or source. QUIC applies to UDP.
**QUIC** defaults to **Авто** (Auto). If a QUIC v1 or v2 Initial on UDP/443
goes unanswered for two seconds, KedrTM tries a separate `HEAD /` request
through a TCP proxy allowed by the same rule. It waits up to four seconds
for a valid TLS certificate, negotiated HTTP/2 and a 2xx or 3xx response.
Only then does it suppress new QUIC handshakes for that destination for up
to 30 minutes. A late UDP reply clears the block. Other UDP traffic continues.

**Выкл** (Off) preserves the old rule-wide UDP/443 block. **Вкл** (On) skips
automatic suppression. The global LAN block and route restrictions still apply.
Existing rules with QUIC disabled retain **Off**. Other rules default to **Auto**.
Before downgrading, change **On** back to **Auto** or restore your policy backup.

**Выбор прокси** (proxy selection) appears beside **KillSwitch** when at least
one protocol has multiple enabled proxies or VLESS subscription servers.
Select a mode and apply or save the change.

| Mode | How KedrTM selects a proxy |
|---|---|
| Auto (Авто) | The default. Active checks favor fewer recent failures, then lower latency. Small fluctuations do not trigger a switch. After a failure, KedrTM remembers the working proxy for that destination. |
| Priority (По приоритету) | Uses the first available proxy in the order shown on the card, including for subscriptions. |
| Least connections (По нагрузке) | Sends new TCP connections and UDP sessions to the healthy proxy with the fewest open flows for this rule. Ties rotate. |

Auto starts in rule order. TCP-only chains without subscriptions use client
traffic to detect failures. A failed proxy moves to the back for that destination.
A working reserve takes priority until it fails or the entry expires. Manual
modes ignore the destination's learned priorities.

On upgrade, saved Latency and Stability settings become Auto. Round robin
becomes Least connections. The core converts these settings on read and
persists them with the next policy change.

The core keeps up to 2,048 entries in RAM, keyed by routing group, domain or
IP address and port. Separate TCP and UDP chains learn independently. Priorities
expire after 30 minutes without updates. Restarting the core clears the table.

While the client waits, KedrTM may retry connection setup, forward a prefix
when the original socket accepted zero bytes, or retry a standalone TLS
ClientHello without early data. If application bytes may have reached the server,
the updated priority applies to the next connection without replaying those bytes.

For **Least connections**, add
multiple proxies or a VLESS subscription with multiple enabled servers to the
rule. Parallel downloads can gain aggregate throughput when the paths have
independent capacity. Each TCP connection stays on one path. Different
connections may use different public IP addresses.

While healthy paths remain, Least connections excludes proxies with failed checks
and readmits them after two consecutive successful rounds. Two consecutive
client failures within four seconds also temporarily exclude a path. If every
path is impaired, the usual fallback and **KillSwitch** settings apply.

An actively probed chain can switch after one failed probe when a reserve
succeeds on every target. If every check on the current proxy fails, a
reserve that passes at least half the checks can take over in the same round.
Applying the first chain rule enables route checks without restarting the
core. Replacing a rule cancels its obsolete active checks so the new chain
can use those probe slots. Checks for other rules continue. Passive checks
use client traffic.
If the primary stalls during TCP setup, KedrTM can finish connecting
through a confirmed reserve. If a tunnel interface disappears, KedrTM tries
the next route allowed by the rule. UDP recovery skips reserve proxies marked
unavailable by health checks. When joining Discord voice, KedrTM waits for the
voice server's UDP IP Discovery reply. If the primary is silent for 400 ms,
KedrTM tries the allowed reserves in the chain and keeps using the association
that returns a valid reply. During a temporary outage, KedrTM can hold unsent
datagrams for up to 15 seconds while retrying the permitted routes in the chain.
After UDP switches, new packets use the
reserve while replies to earlier requests can arrive over the previous proxy
if the rule still allows it. If the reserve temporarily refuses the connection,
the UDP flow keeps using its permitted path and retries as traffic continues.
Existing TCP streams continue over their
original proxy. If that path goes down, the client must reconnect.

Before downgrading to a version that lacks the selected mode, save **Auto** on the
rules you changed or restore the policy backup from that version.

## Updates and repair

Run the same command to update KedrTM to the latest stable release or to restore
damaged files in the installed package. The installer preserves rules, profiles,
and installed modules. You can also use the **Update** button in the KedrTM header
for routine updates.
