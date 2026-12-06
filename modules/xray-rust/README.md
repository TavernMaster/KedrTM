# xray-rust

`kedrtm-module-xray` packages the ARM64 xray-rust binary.
The [source lock](upstream.lock.json) pins the upstream code and the
[SOCKS patch](socks-udp-burst.patch) applied before building.

KedrTM tags its private SOCKS listeners with the `kedrtm-local-` prefix.
On a private loopback listener, xray-rust sets `TCP_NODELAY` on accepted
loopback connections. This lets a second short response fragment reach the
router's TCP relay while the first fragment is awaiting an acknowledgement.
When a loopback association has one VLESS UDP flow, a terminal transport
error closes its SOCKS control connection so KedrTM can select an allowed
reserve. Ordinary SOCKS listeners keep the default behavior.

When a TCP client finishes writing and keeps reading, the generated Xray
configuration allows 300 seconds of inactivity while waiting for the
downstream response (`policy.levels.0.downlinkOnly`). The remote VLESS
server enforces its own timeout. A server that closes the stream after one
second can still truncate a delayed response.

Private loopback associations can queue up to 256 datagrams for one
destination during a burst or while the VLESS connection opens. Other SOCKS
associations can queue 64. Each active flow gets 32 base slots. Additional
queued payloads share a 2 MiB budget across all associations.
