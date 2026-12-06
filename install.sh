#!/bin/sh
set -eu
export LC_ALL=C
umask 077

repo=TavernMaster/KedrTM
package=luci-app-kedrtm
state=/etc/kedrtm
record=$state/package.json
config=$state/controller.json

fail() {
    printf 'KedrTM: %s\n' "$*" >&2
    exit 1
}

valid_version() {
    [ "${#1}" -le 40 ] && printf '%s\n' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+$'
}

[ "$(id -u)" -eq 0 ] || fail 'Run this command as root on the router.'
[ -r /etc/openwrt_release ] && command -v apk >/dev/null ||
    fail 'OpenWrt with the APK package manager is required.'
# OpenWrt writes this file during firmware build.
. /etc/openwrt_release
[ "${DISTRIB_ID:-}" = OpenWrt ] || fail 'This installer requires OpenWrt.'
arch=${DISTRIB_ARCH:-}
case "$arch" in
    aarch64_generic|aarch64_cortex-a53) ;;
    *) fail "Unsupported OpenWrt package architecture: ${arch:-unknown}." ;;
esac

work=$(mktemp -d /tmp/kedrtm-install.XXXXXX)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

fetch_release() {
    wget -q -T 45 -U 'KedrTM-installer' -O "$2" "https://api.github.com/repos/$repo/releases/$1" ||
        fail "Could not read the GitHub release ($1)."
}

fetch_apk() {
    archive_name="${package}_${2}_${arch}.apk"
    [ "$(jsonfilter -i "$1" -e '@.tag_name')" = "v$2" ] &&
        [ "$(jsonfilter -i "$1" -e '@.prerelease')" = false ] &&
        [ "$(jsonfilter -i "$1" -e '@.draft')" = false ] ||
        fail "Invalid release metadata for $2."
    digest=$(jsonfilter -i "$1" -e "@.assets[@.name=\"$archive_name\"].digest")
    case "$digest" in
        sha256:*) digest=${digest#sha256:} ;;
        *) fail "Release $2 has no SHA-256 for $archive_name." ;;
    esac
    [ "${#digest}" -eq 64 ] && printf '%s\n' "$digest" | grep -Eq '^[0-9a-f]{64}$' ||
        fail "Invalid SHA-256 for $archive_name."
    printf 'Downloading %s…\n' "$archive_name" >&2
    wget -q -T 45 -O "$work/$archive_name" "https://github.com/$repo/releases/download/v$2/$archive_name" ||
        fail "Could not download $archive_name."
    printf '%s  %s\n' "$digest" "$work/$archive_name" | sha256sum -c - >&2 ||
        fail "SHA-256 verification failed for $archive_name."
    printf '%s\n' "$work/$archive_name"
}

installed_version() {
    packages=$(apk --no-network query --from installed --fields name,version --format json "$package") ||
        fail 'Could not read the installed packages from APK.'
    [ "$(printf '%s' "$packages" | tr -d ' \t\r\n')" != '[]' ] || return 0
    printf '%s\n' "$packages" | jsonfilter -e "@[@.name=\"$package\"].version"
}

# APK v3 uses the first eight hex digits of its package identity in cache filenames.
# This lets apk fix use a verified local APK even without a configured KedrTM repository.
prepare_repair() {
    identity=$(apk --allow-untrusted adbdump "$1" | awk '/^  hashes: / { print substr($2, 1, 8); exit }')
    printf '%s\n' "$identity" | grep -Eq '^[0-9a-f]{8}$' ||
        fail 'Could not read the APK identity for repair.'
    mkdir -p "$work/cache"
    ln "$1" "$work/cache/$package-$2.$identity.apk"
    # APK may return an error for an already-broken installation, or success
    # while skipping an unavailable archive. Require the exact reinstall plan.
    repair_apk --simulate >"$work/plan" || :
    awk -v package="$package" '
        $1 ~ /^\([0-9]+\/[0-9]+\)$/ {
            if ($2 == "Reinstalling" && $3 == package) count++
            else invalid = 1
        }
        END { exit invalid || count != 1 }
    ' "$work/plan" || fail 'The verified APK does not match the installed package or APK planned other changes.'
}

repair_apk() {
    apk --no-network --allow-untrusted --no-progress --repositories-file /dev/null \
        --cache-dir "$work/cache" "$@" fix --reinstall "$package"
}

add_apk() {
    if [ "$migrate_journal" = true ]; then
        apk --allow-untrusted --no-progress "$@" add "$candidate" '!kedrtm-module-journal'
        return
    fi
    apk --allow-untrusted --no-progress "$@" add "$candidate"
}

check_add_plan() {
    awk -v package="$package" -v action="$action" -v migrate_journal="$migrate_journal" '
        $1 ~ /^\([0-9]+\/[0-9]+\)$/ {
            if ($2 == action && $3 == package) count++
            else if ($2 == "Purging" && $3 == "kedrtm-module-journal" && migrate_journal == "true") journal++
            else if ($2 != "Installing" || $3 == package || $3 ~ /^kedrtm-module-/) invalid = 1
        }
        END { exit invalid || count != 1 || (migrate_journal == "true" && journal != 1) }
    ' "$work/plan" || {
        cat "$work/plan" >&2
        fail 'APK would make unexpected changes to installed packages.'
    }
}

required_dependencies() {
    awk -v package="$package" '
        $1 ~ /^\([0-9]+\/[0-9]+\)$/ && $2 == "Installing" && $3 != package {
            if ($3 !~ /^[[:alnum:]][[:alnum:]_.+-]*$/ || $4 !~ /^\([[:alnum:]_.+~-]+\)$/) exit 1
            print $3 "=" substr($4, 2, length($4) - 2)
        }
    ' "$work/plan"
}

apply_add() {
    migrate_journal=false
    if apk info -e kedrtm-module-journal >/dev/null 2>&1 &&
        apk --allow-untrusted adbdump "$candidate" | grep -Fqx "    - '!kedrtm-module-journal'"; then
        migrate_journal=true
    fi
    if add_apk --no-network --simulate >"$work/plan" 2>/dev/null; then
        check_add_plan
        dependencies=$(required_dependencies) || fail 'Could not read the planned dependencies.'
        if [ -z "$dependencies" ]; then
            add_apk --cache-predownload --no-network
            return
        fi
    fi

    # Fetch system dependencies with normal APK signature checks. Only the
    # already verified KedrTM archive needs the local unsigned-package option.
    mkdir "$work/dependencies"
    apk --cache-dir "$work/dependencies" update || fail 'Could not refresh the OpenWrt package lists.'
    add_apk --cache-dir "$work/dependencies" --simulate >"$work/plan" ||
        fail 'APK could not resolve the required dependencies.'
    check_add_plan
    dependencies=$(required_dependencies) || fail 'Could not read the planned dependencies.'
    if [ -n "$dependencies" ]; then
        set --
        while IFS= read -r dependency; do
            set -- "$@" "$dependency"
        done <<EOF
$dependencies
EOF
        apk --cache-dir "$work/dependencies" cache download --add-dependencies "$@" ||
            fail 'Could not download the OpenWrt dependencies.'
    fi
    add_apk --cache-predownload --no-network --cache-dir "$work/dependencies"
}

packaged_executable_matches() {
    [ -f "$2" ] && [ -x "$2" ] && [ ! -L "$2" ] || return 1
    case "$1" in
        sha256-160:*|sha256:*) expected=${1#*:} ;;
        *) return 1 ;;
    esac
    actual=$(sha256sum "$2") || return 1
    [ "$(printf '%s' "$actual" | cut -c "1-${#expected}")" = "$expected" ]
}

check_hooks() {
    while read -r checksum file; do
        case "$file" in
            usr/libexec/kedrtm/kedrtm-rust|usr/libexec/rpcd/luci.kedrtm|etc/init.d/kedrtm-*|etc/hotplug.d/iface/*-kedrtm-core) ;;
            *) continue ;;
        esac
        path="/$file"
        packaged_executable_matches "$checksum" "$path" && continue
        [ "$1" = restore ] || return 1

        # APK retains locally edited files under /etc and writes the verified
        # replacement next to them. Save the original before restoring it.
        [ -f "$path" ] && [ ! -L "$path" ] &&
            packaged_executable_matches "$checksum" "$path.apk-new" ||
            fail "Could not restore the KedrTM program file $path."
        backup=$(mktemp "$state/${file##*/}.before-repair.XXXXXX") ||
            fail "Could not create a backup for $path."
        cat "$path" >"$backup" || fail "Could not back up $path."
        mv -f "$path.apk-new" "$path" || fail "Could not replace $path."
        printf 'Saved the previous %s as %s.\n' "$path" "$backup"
    done <<EOF
$manifest
EOF
}

restore_record() {
    if [ -e "$record" ]; then
        backup=$(mktemp "$state/package.json.before-repair.XXXXXX")
        cat "$record" >"$backup"
        printf 'Saved the damaged package record as %s.\n' "$backup"
    fi
    replacement=$(mktemp "$state/.package.json.XXXXXX")
    printf '{"owner":"kedrtm-apk","runtime":"rust","version":"%s"}\n' "$installed" >"$replacement"
    mv -f "$replacement" "$record"
}

installed=$(installed_version) || fail 'Could not determine whether KedrTM is installed.'
fetch_release latest "$work/latest.json"
tag=$(jsonfilter -i "$work/latest.json" -e '@.tag_name')
version=${tag#v}
valid_version "$version" || fail 'GitHub did not return a stable KedrTM package version.'
candidate=$(fetch_apk "$work/latest.json" "$version") || exit 1

if [ -z "$installed" ]; then
    printf 'Installing KedrTM %s…\n' "$version"
    action=Installing
    apply_add
else
    valid_version "$installed" || fail "Unrecognised installed package version: $installed."
    [ ! -L "$state" ] && [ ! -L "$record" ] && [ ! -L "$config" ] ||
        fail 'KedrTM configuration locations contain symbolic links.'
    comparison=$(apk version --test "$installed" "$version")
    case "$comparison" in
        '<'|'=') ;;
        *) fail "Installed KedrTM $installed is newer than available release $version." ;;
    esac

    record_version=$(jsonfilter -i "$record" -e '@.version' 2>/dev/null || :)
    owner=$(jsonfilter -i "$record" -e '@.owner' 2>/dev/null || :)
    runtime=$(jsonfilter -i "$record" -e '@.runtime' 2>/dev/null || :)
    manifest=$(apk --no-network manifest "$package" 2>/dev/null) ||
        fail 'Could not read the installed KedrTM file list.'
    if printf '%s\n' "$manifest" | grep -q '  usr/libexec/kedrtm/kedrtm-rust$'; then
        expected_runtime=rust
    else
        expected_runtime=
    fi
    record_valid=false
    if [ "$record_version" = "$installed" ] && [ "$owner" = kedrtm-apk ] &&
        [ "$runtime" = "$expected_runtime" ]; then
        record_valid=true
    fi
    # A normal APK transaction restores the other files. Its hooks need these files first.
    bootstrap=false
    if [ "$record_valid" = false ]; then
        bootstrap=true
    elif [ "$expected_runtime" = rust ] && { [ ! -e "$config" ] || ! check_hooks check; }; then
        bootstrap=true
    fi
    if [ "$bootstrap" = true ]; then
        [ "$expected_runtime" = rust ] || fail 'The legacy KedrTM package record needs manual recovery.'
        repair_candidate=$candidate
        if [ "$comparison" = '<' ]; then
            fetch_release "tags/v$installed" "$work/installed-release.json"
            repair_candidate=$(fetch_apk "$work/installed-release.json" "$installed") || exit 1
        fi
        prepare_repair "$repair_candidate" "$installed"
        printf 'Restoring the files of installed KedrTM %s…\n' "$installed"
        # Restore the identical APK before running hooks that depend on those files.
        repair_apk --no-scripts || fail 'Could not restore the installed package files.'
        mkdir -p "$state"
        check_hooks restore
        if [ "$record_valid" = false ]; then
            restore_record
        fi
        if [ ! -e "$config" ]; then
            temporary=$(mktemp "$state/.controller.json.XXXXXX")
            cat /usr/share/kedrtm/defaults/controller.json >"$temporary"
            mv -f "$temporary" "$config"
        fi
    elif [ "$comparison" = '=' ]; then
        prepare_repair "$candidate" "$installed"
    fi

    if [ "$comparison" = '=' ]; then
        printf 'Reinstalling KedrTM %s…\n' "$version"
        repair_apk
    else
        printf 'Updating KedrTM from %s to %s…\n' "$installed" "$version"
        action=Upgrading
        apply_add
    fi
fi

[ "$(installed_version)" = "$version" ] &&
    [ "$(jsonfilter -i "$record" -e '@.version')" = "$version" ] &&
    [ ! -e "$state/rust-package-transaction.json" ] ||
    fail 'The package transaction did not finish. Check the APK messages above.'
printf 'KedrTM %s is ready. Open LuCI → Services → KedrTM.\n' "$version"
