#!/bin/sh
# Run inside the isolated OpenWrt guest with veth, nft_tproxy and nft_queue loaded.
set -eu
binary=$1
flows=$2
base=kreg$$
root=$(mktemp -d /tmp/kedrtm-rust-egress.XXXXXX)
router=$base-router
names=''
server=''
target=203.0.113.80

cleanup() {
    if test -n "$server"; then
        kill "$server" 2>/dev/null || true
        wait "$server" 2>/dev/null || true
    fi
    for name in $names; do ip netns delete "$name" || true; done
    rm -f "$root/policy.json" "$root/plan.json" "$root/capture.nft" "$root/server.log" "$root/result.json"
    rmdir "$root"
}
trap cleanup EXIT
new_namespace() {
    ip netns add "$1"
    names="$1 $names"
    ip -n "$1" link set lo up
}
r() { ip netns exec "$router" "$@"; }

new_namespace "$router"
link() {
    device=$1
    peer=$base-$device
    new_namespace "$peer"
    ip -n "$router" link add "$device" type veth peer name remote netns "$peer"
    ip -n "$router" addr add "$2/30" dev "$device"
    ip -n "$router" link set "$device" up
    ip -n "$peer" addr add "$3/30" dev remote
    ip -n "$peer" link set remote up
    ip -n "$peer" addr add "$target/32" dev lo
    ip -n "$router" route add "$target/32" via "$3" dev "$device" metric "$4"
}
link wan0 198.51.100.1 198.51.100.2 10
link warp0 192.0.2.1 192.0.2.2 20
link awg0 192.0.2.5 192.0.2.6 30

cat > "$root/policy.json" <<'POLICY'
{"version":1,"network":{"wan":"wan0","lan_devices":["lan0"],"lan_ipv4":["192.168.47.0/24"]},"methods":[{"id":"warp","kind":"warp","interface":"warp0"},{"id":"awg","kind":"amnezia","interface":"awg0"},{"id":"zapret","kind":"zapret","queue_num":216}],"catalogs":[],"assignments":[]}
POLICY
"$binary" capture-plan < "$root/policy.json" > "$root/plan.json"
jsonfilter -i "$root/plan.json" -e '@.result.firewall' > "$root/capture.nft"
r nft -c -f "$root/capture.nft"
r nft -f "$root/capture.nft"

exchange() {
    method=$1
    interface=$2
    local_ip=$3
    mark=$4
    protocol=$5
    port=$6
    : > "$root/server.log"
    ip netns exec "$base-$interface" "$flows" "$protocol-server" "$target:$port" K > "$root/server.log" 2>&1 &
    server=$!
    for attempt in 1 2 3 4 5; do
        if test -f "$root/server.log" && grep -q '^ready$' "$root/server.log"; then break; fi
        sleep 1
    done
    grep -q '^ready$' "$root/server.log"
    r "$binary" egress-probe "$root/policy.json" "$method" "$protocol" "$target:$port" K > "$root/result.json"
    wait "$server"
    server=''
    test "$(jsonfilter -i "$root/result.json" -e '@.interface')" = "$interface"
    test "$(jsonfilter -i "$root/result.json" -e '@.mark')" = "$mark"
    source=$(jsonfilter -i "$root/result.json" -e '@.source')
    test "${source%:*}" = "$local_ip"
    printf '%s %s %s %s\n' "$method" "$protocol" "$interface" "$source"
}

for protocol in tcp udp; do
    port=8443
    if test "$protocol" = udp; then port=19300; fi
    exchange direct wan0 198.51.100.1 "$((0x00a00000))" "$protocol" "$port"
    exchange warp warp0 192.0.2.1 "$((0x00200000))" "$protocol" "$port"
    exchange awg awg0 192.0.2.5 "$((0x00200000))" "$protocol" "$port"
    exchange zapret wan0 198.51.100.1 "$((0x0d200000))" "$protocol" "$port"
done
r nft list chain inet kedrtm dpi_out | grep -E 'tcp dport .* counter packets [1-9][0-9]* .*queue.*216'
r nft list chain inet kedrtm dpi_out | grep -E 'udp dport .* counter packets [1-9][0-9]* .*queue.*216'
r ping -c 1 -W 2 "$target" >/dev/null
printf '%s\n' 'Passed DIRECT, WARP, AWG and Zapret TCP/UDP bindings, NFQUEUE marks and ICMP'
