#!/bin/sh
# Upgrade an existing collector and keep the installed LuCI integration.
set -eu
upload="$1"
expected="$2"
expected_bridge="$3"
bridge="$upload.bridge"
collector=/opt/router-panel/router-panel
init=/etc/init.d/router-panel
checkpoint=/var/run/router-panel-restore.json

trap 'rm -f "$upload" "$upload.init" "$bridge"' EXIT
test -x "$init"
printf '%s  %s\n' "$expected" "$upload" "$expected_bridge" "$bridge" | sha256sum -c -
sh -n "$upload.init"
chmod 755 "$upload" "$bridge"
"$upload" --help | grep 'panel-run' >/dev/null
"$bridge" --help >/dev/null
backup="$(mktemp -d /root/router-panel-backup.XXXXXXXX)"
cp -p "$init" "$backup/init"
if [ -e "$collector" ]; then
    cp -p "$collector" "$backup/collector"
fi
temporary="$(mktemp -d /var/run/router-panel-upgrade.XXXXXXXX)"
trap 'rm -f "$upload" "$upload.init" "$bridge" "$temporary/history.json"; rmdir "$temporary"' EXIT
"$bridge" snapshot "$temporary/history.json"

publish() {
    cp "$1" "$2.new"
    chmod 755 "$2.new"
    mv -f "$2.new" "$2"
}

restore_history() {
    if [ -f "$temporary/history.json" ]; then
        cp -p "$temporary/history.json" "$checkpoint.new"
        mv -f "$checkpoint.new" "$checkpoint"
    fi
}

finish() {
    result=$?
    trap - EXIT INT TERM
    rm -f "$upload" "$upload.init" "$bridge" "$init.new" "$collector.new" "$checkpoint.new"
    if [ "$result" -ne 0 ]; then
        set +e
        "$init" stop
        if [ -e "$backup/collector" ]; then
            publish "$backup/collector" "$collector"
        else
            rm -f "$collector"
        fi
        publish "$backup/init" "$init"
        restore_history
        "$init" start
        echo "Collector update failed. Backup: $backup" >&2
    fi
    rm -f "$temporary/history.json"
    rmdir "$temporary"
    exit "$result"
}

ready() {
    pid="$(pidof router-panel 2>/dev/null)" || return 1
    [ "$(readlink "/proc/$pid/exe")" = "$collector" ] || return 1
    "$bridge" ready
}

trap finish EXIT
trap 'exit 1' INT TERM
publish "$upload" "$collector"
publish "$upload.init" "$init"
restore_history
"$init" restart
for attempt in 1 2 3 4 5 6 7 8; do
    if ready; then
        echo "Collector ready. Backup: $backup"
        exit 0
    fi
    sleep 1
done
exit 1
