#!/bin/sh
set -eu

quic_version=$1
patch=$2
checksum=$3
output=$4
release=$5
commit=$(git rev-parse HEAD)
release_date=$(git show -s --format=%cI HEAD)

go mod verify
module=github.com/quic-go/quic-go
test "$(go list -mod=readonly -m -f '{{.Version}}' "$module")" = "$quic_version"
source=$(go list -mod=readonly -m -f '{{.Dir}}' "$module")
printf '%s  %s\n' "$checksum" "$patch" | sha256sum -c -

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R "$source" "$work/quic-go"
chmod -R u+w "$work/quic-go"
git -C "$work/quic-go" apply "$patch"
cp -R . "$work/usque"
cd "$work/usque"
go mod edit -replace "$module=../quic-go"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build \
    -mod=readonly -trimpath -buildvcs=false \
    -ldflags="-s -w -X github.com/Diniboy1123/usque/cmd.version=$release -X github.com/Diniboy1123/usque/cmd.commit=$commit -X github.com/Diniboy1123/usque/cmd.date=$release_date" \
    -o "$output" .
