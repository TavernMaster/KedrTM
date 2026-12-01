#!/bin/sh
# Exercise core-run from a LAN namespace in the isolated OpenWrt guest.
set -eu
wrapper=$1
flows=$2
xray=${3:-}
udp_route=${UDP_ROUTE:-all}
case "$udp_route" in
    all|off|direct|warp) ;;
    xray) test -n "$xray" || { echo 'Pass the xray-rust path for UDP_ROUTE=xray' >&2; exit 2; } ;;
    *) echo 'Unknown UDP_ROUTE' >&2; exit 2 ;;
esac
root=$(mktemp -d /tmp/kedrtm-rust-runtime.XXXXXX)
label=krun$$
router=$label-router
lan=$label-lan
wan=$label-wan
target=203.0.113.21
trap 'for pid in ${server:-} ${core:-} ${gateway:-}; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
for ns in "$lan" "$wan" "$router"; do ip netns delete "$ns" 2>/dev/null || true; done
rm -f "$root/"*.json "$root/"*.nft "$root/"*.log
rmdir "$root"' EXIT

r() { ip netns exec "$router" "$@"; }
l() { ip netns exec "$lan" "$@"; }
w() { ip netns exec "$wan" "$@"; }
wait_output() {
    for time in 1 2 3 4 5 6; do
        if grep -q "$2" "$1"; then return 0; fi
        sleep 1
    done
    cat "$1"
    return 1
}

stream() {
    case "$udp_route" in
        all|"$1") ;;
        *) return 0 ;;
    esac
    printf '%s\n' "$2"
    : > "$root/server.log"
    ip netns exec "$wan" "$flows" udp-stream-server "$target:9443" "${UDP_ROUNDS:-512}" > "$root/server.log" 2>&1 &
    server=$!
    wait_output "$root/server.log" '^ready$'
    client_status=0
    l "$flows" udp-stream-client "$target:9443" "${UDP_ROUNDS:-512}" || client_status=$?
    server_status=0
    wait "$server" || server_status=$?
    cat "$root/server.log"
    server=''
    if test "$client_status:$server_status" != "0:0"; then
        r awk '/^Udp:/' /proc/net/snmp
        r nft list chain inet kedrtm capture_lan 2>/dev/null || true
        return 1
    fi
    grep -F "from $3:" "$root/server.log" >/dev/null
}

start_core() {
    : > "$root/core.log"
    ip netns exec "$router" "$wrapper" core-run "$root/core.json" > "$root/core.log" 2>&1 &
    core=$!
    wait_output "$root/core.log" '"transparent":"127.0.0.1:23458"'
}

stop_core() {
    kill "$core"
    wait "$core"
    core=''
}

policy_for() {
    cat > "$root/policy.json" <<POLICY
{"version":1,"network":{"wan":"wan0","lan_devices":["lan0"],"lan_ipv4":["192.168.47.0/24"],"tproxy_port":23458},"methods":[$2],"catalogs":[{"id":"game","path":"$root/game.json","format":"source"}],"assignments":[{"catalog":"game","method":"$1","network":"udp"}]}
POLICY
    cat > "$root/core.json" <<CORE
{"generation":"0123456789abcdef0123456789abcdef","policy":"$root/policy.json","slots":{"game":"$root/game.json"},"listeners":"$root/listeners.json","transparent":"127.0.0.1:23458","control":"127.0.0.1:0"}
CORE
}

for ns in "$router" "$lan" "$wan"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
done
ip -n "$router" link add lan0 type veth peer name client netns "$lan"
ip -n "$router" link add wan0 type veth peer name upstream netns "$wan"
ip -n "$router" addr add 192.168.47.1/24 dev lan0
ip -n "$router" addr add 198.51.100.1/24 dev wan0
ip -n "$router" link set lan0 up
ip -n "$router" link set wan0 up
ip -n "$lan" addr add 192.168.47.2/24 dev client
ip -n "$lan" link set client up
ip -n "$lan" route add default via 192.168.47.1
ip -n "$wan" addr add 198.51.100.2/24 dev upstream
ip -n "$wan" link set upstream up
ip -n "$wan" addr add "$target/32" dev lo
ip -n "$router" route add "$target/32" via 198.51.100.2
ip -n "$wan" route add 192.168.47.0/24 via 198.51.100.1
r sysctl -w net.ipv4.ip_forward=1
stream off 'KedrTM capture disabled' 192.168.47.2

cat > "$root/policy.json" <<'POLICY'
{"version":1,"network":{"wan":"wan0","lan_devices":["lan0"],"lan_ipv4":["192.168.47.0/24"],"tproxy_port":23458},"methods":[],"catalogs":[],"assignments":[]}
POLICY
cat > "$root/core.json" <<CORE
{"generation":"0123456789abcdef0123456789abcdef","policy":"$root/policy.json","slots":{},"transparent":"127.0.0.1:23458","control":"127.0.0.1:0"}
CORE
"$wrapper" capture-plan < "$root/policy.json" > "$root/plan.json"
jsonfilter -i "$root/plan.json" -e '@.result.firewall' > "$root/firewall.nft"
r nft -c -f "$root/firewall.nft"
r nft -f "$root/firewall.nft"
r ip -4 route add local default dev lo table 206
r ip -4 rule add priority 103 fwmark 0x80000/0x80000 lookup 206

start_core
for protocol in tcp udp; do
    : > "$root/server.log"
    ip netns exec "$wan" "$flows" "$protocol-server" "$target:9443" K > "$root/server.log" 2>&1 &
    server=$!
    wait_output "$root/server.log" '^ready$'
    l "$flows" "$protocol-client" "$target:9443" K
    wait "$server"
    server=''
    printf '%s\n' "$protocol preserved the original destination and return address"
done
r nft list chain inet kedrtm capture_lan | grep -E 'counter packets [2-9][0-9]* .* tproxy'
stream direct 'KedrTM capture enabled, DIRECT' 198.51.100.1
stop_core

ip -n "$router" link add warp0 type veth peer name warp_peer netns "$wan"
ip -n "$router" addr add 192.0.2.1/30 dev warp0
ip -n "$wan" addr add 192.0.2.2/30 dev warp_peer
ip -n "$router" link set warp0 up
ip -n "$wan" link set warp_peer up
ip -n "$router" route add "$target/32" via 192.0.2.2 dev warp0 metric 20
printf '{"version":3,"rules":[{"ip_cidr":"%s/32","port":9443}]}\n' "$target" > "$root/game.json"
printf '{"listeners":{}}\n' > "$root/listeners.json"
policy_for warp '{"id":"warp","kind":"warp","interface":"warp0"}'
start_core
stream warp 'KedrTM capture enabled, WARP socket bound to warp0' 192.0.2.1
stop_core

if test -n "$xray"; then
    cat > "$root/xray.json" <<'XRAY'
{"log":{"loglevel":"warning"},"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":30101,"settings":{"auth":"noauth","udp":true}}],"outbounds":[{"protocol":"freedom"}]}
XRAY
    ip netns exec "$router" "$xray" run -config "$root/xray.json" > "$root/xray.log" 2>&1 &
    gateway=$!
    printf '{"listeners":{"proxy":30101}}\n' > "$root/listeners.json"
    policy_for proxy '{"id":"proxy","kind":"socks","managed":true,"credential_ref":"c_00000000000000000000000000000001"}'
    start_core
    stream xray 'KedrTM capture enabled, xray-rust SOCKS UDP' 198.51.100.1
    stop_core
fi
