#!/bin/sh
# Run inside the isolated ARM64 OpenWrt guest with AWG, TUN and NFQUEUE available.
set -eu
umask 077
binary=$1
flows=$2
xray=$3
nfqws=$4
workspace=$(mktemp -d /tmp/kedrtm-rust-methods.XXXXXX)
ns=krtm-methods-$$
generation=9d98f01ab68c4fa9a599a413058a91ab
awg_a=m_100000000001
awg_b=m_100000000002
warp=m_100000000003
zapret=m_100000000004
proxy=m_100000000005
instances="$awg_a $awg_b $warp $zapret $proxy"
pids=''
server=''

r() { ip netns exec "$ns" "$@"; }
status() { r "$binary" method-status "$1" "$generation" "$workspace"; }
method_pid() { status "$1" | jsonfilter -e '@.pid'; }
interface_index() { ip -n "$ns" -j link show dev "$1" | jsonfilter -e '@[0].ifindex'; }
cleanup() {
    result=$?
    if test "$result" != 0; then
        for id in $instances; do
            test ! -f "$workspace/$id/runner.log" || cat "$workspace/$id/runner.log" >&2
        done
    fi
    for id in $instances; do
        r "$binary" method-stop "$id" "$generation" "$workspace" 2>/dev/null || true
    done
    if test -n "$server"; then kill "$server" 2>/dev/null || true; fi
    for pid in $pids; do wait "$pid" 2>/dev/null || true; done
    ip netns delete "$ns" 2>/dev/null || true
    case "$workspace" in /tmp/kedrtm-rust-methods.*) rm -rf "$workspace";; esac
}

ip netns add "$ns"
trap cleanup EXIT
ip -n "$ns" link set lo up
ip -n "$ns" link add kvarside type veth peer name kvarpeer
ip -n "$ns" addr add 192.0.2.129/30 dev kvarside
ip -n "$ns" link set kvarside up
ip -n "$ns" link set kvarpeer up
ip -n "$ns" -4 route show > "$workspace/adjacent-routes"
neighbor_index=$(interface_index kvarside)

plan() {
    id=$1
    kind=$2
    settings=$3
    extra=$4
    dir=$workspace/$id
    mkdir -p "$dir/persistent"
    cat > "$dir/plan-$generation.json" <<EOF
{"id":"$id","generation":"$generation","kind":"$kind","runtime":"$dir","directory":"$dir/persistent","method":{"id":"$id","kind":"$kind","managed":true,$settings}$extra}
EOF
}

plan "$awg_a" amnezia '"interface":"ktawg0"' ',"addresses":["10.91.1.2/32"],"mtu":1280'
plan "$awg_b" amnezia '"interface":"ktawg1"' ',"addresses":["10.91.2.2/32"],"mtu":1360'
for id in "$awg_a" "$awg_b"; do
    key=$(awg genkey)
    cat > "$workspace/$id/awg-$generation.conf" <<EOF
[Interface]
PrivateKey = $key
FwMark = 0x200000
EOF
done
plan "$warp" warp '"interface":"ktwarp0","mtu":1280' ",\"command\":[\"$flows\",\"tun-holder\",\"ktwarp0\"]"
cat > "$workspace/$warp/persistent/warp.json" <<'WARP'
{"id":"fixture","access_token":"fixture","private_key":"fixture","endpoint_pub_key":"fixture","endpoint_v4":"192.0.2.15","ipv4":"10.92.0.2"}
WARP
plan "$zapret" zapret '"queue_num":235' ",\"command\":[\"$nfqws\",\"--qnum=235\"]"
config=$workspace/$proxy/xray-$generation.json
plan "$proxy" vless '"socks_port":30910' ",\"command\":[\"$xray\",\"run\",\"-config\",\"$config\"]"
cat > "$config" <<'XRAY'
{"inbounds":[{"tag":"fixture-socks","listen":"127.0.0.1","port":30910,"protocol":"socks","settings":{"auth":"noauth","udp":true}}],"outbounds":[{"tag":"local","protocol":"freedom"}]}
XRAY

start() {
    id=$1
    ip netns exec "$ns" "$binary" method-runner "$id" "$generation" "$workspace" > "$workspace/$id/runner.log" 2>&1 &
    pids="$pids $!"
    for seconds in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        state=$(status "$id")
        phase=$(printf '%s' "$state" | jsonfilter -e '@.phase')
        case "$phase" in
            ready) test "$(printf '%s' "$state" | jsonfilter -e '@.running')" = true; return ;;
            error) return 1 ;;
        esac
        sleep 1
    done
    return 1
}

for id in $instances; do start "$id"; done
pid_b=$(method_pid "$awg_b")
before_a=$(interface_index ktawg0)
before_b=$(interface_index ktawg1)
test "$(r awg show ktawg0 fwmark)" = 0x200000
test "$(r awg show ktawg1 fwmark)" = 0x200000
ip -n "$ns" -4 addr show dev ktawg0 | grep '10.91.1.2/32' >/dev/null
ip -n "$ns" -4 addr show dev ktawg1 | grep '10.91.2.2/32' >/dev/null
ip -n "$ns" -4 addr show dev ktwarp0 | grep '10.92.0.2/32' >/dev/null
r awk '$1 == 235 { found=1 } END { exit !found }' /proc/net/netfilter/nfnetlink_queue

probe_proxy() {
    ip netns exec "$ns" "$flows" tcp-server 127.0.0.1:30911 P > "$workspace/echo.log" 2>&1 &
    server=$!
    pids="$pids $server"
    for seconds in 1 2 3 4 5; do
        if grep -q '^ready$' "$workspace/echo.log"; then break; fi
        sleep 1
    done
    r "$flows" socks-client 127.0.0.1:30910 127.0.0.1:30911 P
    wait "$server"
    server=''
}
probe_proxy

for id in "$awg_a" "$warp" "$zapret" "$proxy"; do
    prior=$(method_pid "$id")
    kill -KILL "$prior"
    wait "$prior" 2>/dev/null || true
    status "$id" | jsonfilter -e '@.phase' | grep -x interrupted
    start "$id"
    test "$(method_pid "$id")" != "$prior"
    test "$(method_pid "$awg_b")" = "$pid_b"
done
test "$(interface_index ktawg0)" != "$before_a"
test "$(interface_index ktawg1)" = "$before_b"
probe_proxy

for id in $instances; do
    r "$binary" method-stop "$id" "$generation" "$workspace"
    status "$id" | jsonfilter -e '@.phase' | grep -x stopped
done
for device in ktawg0 ktawg1 ktwarp0; do
    if ip -n "$ns" link show dev "$device" >/dev/null 2>&1; then exit 1; fi
done
r awk '$1 == 235 { found=1 } END { exit found }' /proc/net/netfilter/nfnetlink_queue
ip -n "$ns" link add ktawg0 type veth peer name kfakepeer
foreign_index=$(interface_index ktawg0)
if r "$binary" method-runner "$awg_a" "$generation" "$workspace"; then exit 1; fi
test "$(interface_index ktawg0)" = "$foreign_index"
test "$(interface_index kvarside)" = "$neighbor_index"
ip -n "$ns" -4 route show > "$workspace/after-routes"
cmp "$workspace/adjacent-routes" "$workspace/after-routes"
printf 'AWG, WARP TUN, Zapret NFQUEUE and xray-rust recovered after SIGKILL. Neighbor interface and routes preserved.\n'
