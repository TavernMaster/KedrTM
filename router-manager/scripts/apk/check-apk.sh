#!/bin/sh
# Solver/archive integration only: dependencies below are empty test doubles,
# and package hooks are deliberately disabled. Not a fresh OpenWrt boot test.
set -eu
filename="$1"
architecture="$2"
dependencies="$3"
mkdir -p /tmp/deps /tmp/root/etc/apk /tmp/empty
printf '%s\n' "$architecture" > /tmp/root/etc/apk/arch
for dependency in $dependencies; do
    case "$dependency" in '!'*) continue ;; esac
    apk mkpkg --info "name:$dependency" --info version:0.0.1-r0 \
        --info "arch:$architecture" --info build-time:946684800 \
        --files /tmp/empty --output "/tmp/deps/$dependency.apk"
done
apk --root /tmp/root --arch "$architecture" --no-network --no-scripts \
    --allow-untrusted --initdb add "/input/$filename" /tmp/deps/*.apk > /out/apk-install.log 2>&1
apk adbdump "/input/$filename" > /out/apk-metadata.txt
tar -cf /out/apk-installed-root.tar -C /tmp/root .
printf 'APK solver and extraction passed with scripts disabled and fixture dependencies.\n'
