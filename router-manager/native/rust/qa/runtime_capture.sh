#!/bin/sh
# Exercise core-run from a LAN namespace in the isolated OpenWrt guest.
set -eu
wrapper=$1
flows=$2
root=$(mktemp -d /tmp/kedrtm-rust-runtime.XXXXXX)
label=krun$$
router=$label-router
lan=$label-lan
wan=$label-wan
target=203.0.113.21
trap 'for pid in ${server:-} ${core:-}; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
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

ip netns exec "$router" "$wrapper" core-run "$root/core.json" > "$root/core.log" 2>&1 &
core=$!
wait_output "$root/core.log" '"transparent":"127.0.0.1:23458"'
for protocol in tcp udp; do
    ip netns exec "$wan" "$flows" "$protocol-server" "$target:9443" K > "$root/server.log" 2>&1 &
    server=$!
    wait_output "$root/server.log" '^ready$'
    l "$flows" "$protocol-client" "$target:9443" K
    wait "$server"
    server=''
    printf '%s\n' "$protocol preserved the original destination and return address"
done
r nft list chain inet kedrtm capture_lan | grep -E 'counter packets [2-9][0-9]* .* tproxy'
kill "$core"
wait "$core"
core=''
