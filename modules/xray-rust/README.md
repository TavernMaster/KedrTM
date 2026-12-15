# xray-rust

`kedrtm-module-xray` packages the ARM64 xray-rust binary.
The [source lock](upstream.lock.json) pins the upstream code and the
[KedrTM patch](socks-udp-burst.patch) applied before building.

## VLESS subscriptions

KedrTM maps REALITY `pqv` to `mldsa65Verify` (1952 bytes in unpadded Base64url)
and `spx` to `spiderX`. For TLS, `pcs` sets `pinnedPeerCertSha256` and `vcn`
sets `verifyPeerCertByName`. The importer checks all parsed outbounds together
with the installed module before saving. An error attached to one outbound
excludes that feed entry. The final bundle is checked again before activation.

The patch supports static Base64 `echConfigList` and `cipherSuites` on VLESS
TLS connections. Both parameters enter the TLS and QUIC cache keys. Either
selects a native rustls ClientHello while preserving certificate verification
and transport ALPN. ECH uses the existing aws-lc-rs HPKE provider and requires
TLS 1.3. No fallback sends the inner SNI in cleartext. The optional legacy
`echQuery` value has no effect on a static list. Resolver URLs are unsupported.
Cipher names use the IANA spelling, separated by colons. Unsupported suites
fail configuration validation.

FinalMask accepts endpoint-local transforms. TCP accepts fragment, header-custom,
sudoku and xmc. UDP accepts noise, header-custom, salamander, sudoku and
mkcp-legacy. QUIC parameters exclude udpHop. The installed module checks
individual settings and their compatibility with the chosen transport.
Masks that specify separate endpoints or load external rules are excluded.

## Private SOCKS listeners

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
