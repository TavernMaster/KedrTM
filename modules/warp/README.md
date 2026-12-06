# WARP

`kedrtm-module-warp` builds usque for ARM64 from the pinned source and
ships the license and build provenance. The module depends on `kmod-tun`.
[Pinned upstream and toolchain](usque-upstream.lock.json)

A single goroutine reads outbound packets from TUN. If the HTTP/3 stream
closes before QUIC accepts a datagram, the reader keeps that packet for
the next session and sends it before reading more traffic. It restores the
original IP header before retrying so a reconnect consumes only one hop.
Pending traffic also wakes an on-demand tunnel. An HTTP/2 write failure
can follow a partial write, so the client reconnects and resumes with the
next packet. Each HTTP/2 CONNECT-IP attempt uses a single-use TCP
connection. It closes when the stream ends or the server rejects CONNECT.
Failed dials and short-lived sessions follow the configured retry interval.
A longer-lived session can reconnect immediately.
[Reconnect patch and regression tests](usque-reconnect.patch)

The KedrTM supervisor keeps the managed TUN when usque crashes and
reattaches a new client to the same interface. Existing routes and sockets
keep their interface index. With the patched usque, the supervisor also
keeps the TUN queue open between clients so queued packets can wait for
the replacement. Older usque binaries still attach to the persistent
interface themselves. Stopping the method removes its TUN.

The QUIC connection can queue 512 incoming datagrams and the HTTP/3 stream
can queue 256. Both receive queues reuse ring buffer storage after being
drained and release references to delivered packets. QUIC copies a payload
only when there is room in the receive queue. A closed QUIC connection
returns its close error to the outbound writer even when the send queue
has room. [QUIC datagram queue patch](quic-go-datagram-queues.patch)
