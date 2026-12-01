#!/bin/sh
# Run only inside the pinned, network-disabled build container.
set -eu
version="$1"
architecture="$2"
epoch="$3"
dependencies="$4"
license="${5:-LicenseRef-KedrTM-Local AND GPL-3.0-or-later AND MIT AND Apache-2.0 AND BSD-3-Clause}"
if [ -n "${KEDRTM_OUTPUT_OWNER:-}" ]; then
    trap 'chown -R "$KEDRTM_OUTPUT_OWNER" /out' EXIT
fi
mkdir -p /tmp/kedrtm-root /out
tar -xf /input/payload.tar -C /tmp/kedrtm-root
set -- apk mkpkg --compat 3.0.0 --compression deflate:9 --xattrs=no \
    --info "name:luci-app-kedrtm" --info "version:$version" \
    --info "arch:$architecture" --info "build-time:$epoch" \
    --info "description:KedrTM traffic management for OpenWrt" \
    --info "license:$license" \
    --info "depends:$dependencies" \
    --files /tmp/kedrtm-root \
    --output "/out/luci-app-kedrtm_${version}_${architecture}.apk"
for action in pre-install pre-upgrade pre-deinstall post-install post-upgrade post-deinstall; do
    if [ -f "/input/$action" ]; then
        set -- "$@" --script "$action:/input/$action"
    fi
done
export SOURCE_DATE_EPOCH="$epoch"
"$@"

if [ -f /input/module-packages ]; then
    mkdir -p /out/modules
    while IFS= read -r package; do
        case "$package" in
            kedrtm-module-xray|kedrtm-module-telegram|kedrtm-module-amnezia|kedrtm-module-zapret|kedrtm-module-warp|kedrtm-module-compat|kedrtm-module-vpn|kedrtm-module-journal) ;;
            *) exit 1 ;;
        esac
        source="/input/modules/$package"
        root="/tmp/$package"
        mkdir "$root"
        tar -xf "$source/payload.tar" -C "$root"
        set --
        for action in pre-deinstall post-install post-upgrade post-deinstall; do
            if [ -f "$source/$action" ]; then
                set -- "$@" --script "$action:$source/$action"
            fi
        done
        apk mkpkg --compat 3.0.0 --compression deflate:9 --xattrs=no "$@" \
            --info "name:$package" --info "version:$version" \
            --info "arch:$architecture" --info "build-time:$epoch" \
            --info "description:KedrTM optional module" --info "license:$(cat "$source/license")" \
            --info "depends:$(cat "$source/dependencies")" --info "replaces:luci-app-kedrtm" \
            --files "$root" --output "/out/modules/$package-$version.apk"
    done < /input/module-packages
fi
