#!/usr/bin/env bash
set -euo pipefail

source_file=router-manager/package/rust-build/src/main.rs
pattern='^const VERSION: &str = "([0-9]+\.[0-9]+\.[0-9]+)-r([0-9]+)";$'
source_version=$(grep -E '^const VERSION:' "$source_file")
if [[ ! "$source_version" =~ $pattern ]]; then
  echo "Invalid VERSION in $source_file" >&2
  exit 1
fi

series=${BASH_REMATCH[1]}
source_revision=${BASH_REMATCH[2]}
if [[ ${1:-} == --source ]]; then
  printf '%s-r%s\n' "$series" "$source_revision"
  exit 0
fi

anchor=$(git log -1 --first-parent --diff-merges=first-parent --no-patch --format=%H -G '^const VERSION:' -- "$source_file")
test -n "$anchor"
distance=$(git rev-list --first-parent --count "$anchor..HEAD")
revision=$((10#$source_revision + distance))
head=$(git rev-parse HEAD)
published_revision=

# Release tags are also version floors, including tags left behind by a history rewrite.
tags=$(git tag --list "v$series-r*")
for tag in $tags; do
  tagged_revision=${tag##*-r}
  [[ "$tagged_revision" =~ ^[0-9]+$ ]] || continue
  tagged_revision=$((10#$tagged_revision))
  tagged_commit=$(git rev-parse --verify "$tag^{commit}")
  if [[ "$tagged_commit" == "$head" ]]; then
    if (( tagged_revision > ${published_revision:--1} )); then
      published_revision=$tagged_revision
    fi
    continue
  fi
  if git merge-base --is-ancestor HEAD "$tagged_commit"; then
    continue
  fi
  distance=$(git rev-list --first-parent --count "$tagged_commit..HEAD")
  candidate=$((tagged_revision + distance))
  if (( candidate > revision )); then
    revision=$candidate
  fi
done

printf '%s-r%d\n' "$series" "${published_revision:-$revision}"
