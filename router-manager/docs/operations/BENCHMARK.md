# Zapret strategy comparison

1. Compile a bounded probe plan for a selected catalog and managed zapret method.
   Preserve the full catalog predicates. Use concrete HTTP/TLS targets, including
   manually supplied targets where domains cannot be inferred. Never choose a
   random host from a broad CIDR, expand shared CDN networks or treat unsupported
   UDP/application protocols as an HTTP success. Report missing/uncertain coverage.
2. Run a dedicated serial worker with a fixed resource/time budget and independent
   DNS on the policy WAN. Baseline DIRECT and the two supported strategies use
   the same pinned destination IPs, SNI, protocol and timeouts. No cookies, account
   tokens, private profiles or application conversation content enter probes.
3. Allocate a separate NFQUEUE and nft table. Queue only explicitly marked probe
   sockets, with bypass on worker death; fake packets must have a different mark.
   Leave all live method processes, core generation, DNS, routes, UCI and existing
   connections alone. A failed preflight must create no packet rules. Reject a
   baseline when foreign packet queues make its claimed path unverifiable.
4. Persist a private journal and sanitized status/results; support cancellation,
   stale-policy rejection and cleanup after interruption. Hold a distinct kernel
   job lock; package/handover admission must account for it. Native guard protects
   child processes from surviving worker death. Result validity requires the
   strategy worker alive and observed probe packets entering its queue.
5. Test the real nfqws2/controller/probes in the disposable OpenWrt VM. The VM's
   user-mode NAT validates execution. Passing
   a syntax check or merely opening a TCP socket is not a successful application
   probe, and HTTP/TLS does not prove Discord/Vivox voice.
6. Add a Methods UI dialog with catalog/target selection, plan preview, start,
   cancellation, progress and results. A tie/inconclusive run has no invented
   winner. Saving a chosen strategy updates only that method's desired settings;
   any required restart stays an explicit scoped operation. Do not auto-apply a
   strategy, route or core restart from a measurement result.

The current implementation tests HTTP/80 and TLS/443,8443, not voice or arbitrary
UDP. Broad CIDRs need explicit service hosts; regex-only membership is reported
unverified and never guessed. Memory preflight requires 64 MiB available; one
worker, three targets, up to two repeats, a 30–180 second deadline and bounded
cleanup. Package/handover admission tracks the inherited benchmark lock.
