#!/bin/sh
# Run inside the isolated ARM64 OpenWrt guest with veth and nft_tproxy loaded.
set -eu
binary=$1
flows=$2
base=krust$$
root=$(mktemp -d /tmp/kedrtm-rust-capture.XXXXXX)
router=$base-router
lan=$base-lan
wan=$base-wan
names=''
pids=''

cleanup() {
    for pid in $pids; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    for name in $names; do ip netns delete "$name" || true; done
    rm -f "$root/plan.json" "$root/capture.nft" "$root/probe.log" "$root/dns.log" "$root/dnat.log"
    rmdir "$root"
}
trap cleanup EXIT
new_namespace() {
    ip netns add "$1"
    names="$1 $names"
    ip -n "$1" link set lo up
}
r() { ip netns exec "$router" "$@"; }
l() { ip netns exec "$lan" "$@"; }
w() { ip netns exec "$wan" "$@"; }
wait_ready() {
    for attempt in 1 2 3 4 5; do
        if test -f "$1" && grep -q 'ready' "$1"; then return; fi
        sleep 1
    done
    cat "$1"
    return 1
}

new_namespace "$router"
new_namespace "$lan"
new_namespace "$wan"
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
ip -n "$wan" route add default via 198.51.100.1
r sysctl -q -w net.ipv4.ip_forward=1

"$binary" capture-plan > "$root/plan.json" <<'POLICY'
{"version":1,"network":{"wan":"wan0","lan_devices":["lan0"],"lan_ipv4":["192.168.47.0/24"],"tproxy_port":23458},"methods":[],"catalogs":[],"assignments":[]}
POLICY
jsonfilter -i "$root/plan.json" -e '@.result.firewall' > "$root/capture.nft"
r nft -c -f "$root/capture.nft"
r nft -f "$root/capture.nft"
r ip -4 route add local default dev lo table 206
r ip -4 rule add priority 103 fwmark 0x80000/0x80000 lookup 206
r nft -f - <<'NFT'
table ip capture_test_dnat {
 chain ingress { type nat hook prerouting priority dstnat; policy accept;
  iifname "wan0" ip daddr 198.51.100.1 tcp dport 18080 dnat to 192.168.47.2:18081
 }
}
NFT

r "$binary" capture-probe 127.0.0.1:23458 > "$root/probe.log" 2>&1 &
probe=$!
pids=$probe
wait_ready "$root/probe.log"
l "$flows" tcp-client 203.0.113.20:8443 T
l "$flows" udp-client 203.0.113.21:8444 U
wait "$probe"
pids=''
grep -E '^tcp 192\.168\.47\.2:[0-9]+ 203\.0\.113\.20:8443$' "$root/probe.log"
grep -E '^udp 192\.168\.47\.2:[0-9]+ 203\.0\.113\.21:8444$' "$root/probe.log"

w "$flows" udp-server 198.51.100.2:53 D > "$root/dns.log" 2>&1 &
dns=$!
pids=$dns
wait_ready "$root/dns.log"
l "$flows" udp-client 198.51.100.2:53 D
wait "$dns"
pids=''
l ping -c 1 -W 2 198.51.100.2 >/dev/null

l "$flows" tcp-server 192.168.47.2:18081 N > "$root/dnat.log" 2>&1 &
dnat=$!
pids=$dnat
wait_ready "$root/dnat.log"
w "$flows" tcp-client 198.51.100.1:18080 N
wait "$dnat"
pids=''
r nft list chain inet kedrtm capture_lan | grep -E 'ct direction reply ct status dnat counter packets [1-9][0-9]*'
printf '%s\n' 'Passed transparent TCP/UDP, reply source, LAN DNS port, ICMP and DNAT bypass'
