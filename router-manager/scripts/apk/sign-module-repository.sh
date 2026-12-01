#!/bin/sh
# Run in the pinned APK build image. The private key stays outside the repository.
set -eu
directory=$1
key=$2
set -- "$directory"/kedrtm-module-*.apk
test -f "$1"
tmp=$(mktemp "$directory/.packages.XXXXXX")
trap 'rm -f "$tmp"' EXIT
apk mkndx --allow-untrusted --sign-key "$key" --output "$tmp" --description 'KedrTM modules' "$@"
chmod 644 "$tmp"
mv "$tmp" "$directory/packages.adb"
