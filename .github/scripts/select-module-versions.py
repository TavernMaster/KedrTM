#!/usr/bin/env python3
"""Select the verified APKs that belong in a KedrTM release."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path


ARCHITECTURES = ("aarch64_cortex-a53", "aarch64_generic")
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+"
ASSET = re.compile(
    rf"(?P<name>kedrtm-module-[a-z][a-z-]*)-(?P<version>{VERSION})"
    rf"_(?P<arch>{'|'.join(ARCHITECTURES)})\.apk"
)
MARKER_DIR = "usr/share/kedrtm/modules"


def version_key(version):
    if not re.fullmatch(VERSION, version):
        raise ValueError(f"Invalid KedrTM version: {version}")
    return tuple(map(int, re.split(r"\.|-r", version)))


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fingerprint(path, name, module, version, arch, image):
    dump = subprocess.check_output(
        [
            "docker", "run", "--rm", "--network", "none",
            "--mount", f"type=bind,source={path.resolve().parent},target=/input,readonly",
            image, "apk", "adbdump", f"/input/{path.name}",
        ],
        text=True,
        encoding="utf-8",
    )
    info = dump.split("\npaths:", 1)[0]
    for key, value in (("name", name), ("version", version), ("arch", arch)):
        if f"  {key}: {value}" not in info.splitlines():
            raise ValueError(f"Unexpected {key} in {path.name}")

    # The marker includes the package version. Verify its actual ABI and digest
    # before ignoring the version-dependent size and hash.
    marker = json.dumps(
        {"abi": 1, "id": module, "version": version}, sort_keys=True, indent=2
    ) + "\n"
    marker_hash = hashlib.sha256(marker.encode()).hexdigest()
    directory = re.search(
        rf"(?ms)^  - name: {MARKER_DIR}\n.*?(?=^  - name: |^[^ ]|\Z)", dump
    )
    if directory is None:
        raise ValueError(f"Missing module marker directory in {path.name}")
    block = directory.group()
    if (
        re.findall(r"(?m)^      - name: (.+)$", block) != [f"{module}.json"]
        or re.findall(r"(?m)^        hash: (.+)$", block) != [marker_hash]
    ):
        raise ValueError(f"Unexpected module marker in {path.name}")

    block = re.sub(r"(?m)^        (?:hash|size): .*\n", "", block)
    dump = dump[:directory.start()] + block + dump[directory.end():]
    dump = re.sub(r"(?m)^# .*?\n", "", dump)
    dump = re.sub(r"(?m)^  (?:version|hashes|build-time|installed-size): .*\n", "", dump)
    dump = re.sub(r"(?m)^        mtime: [0-9]+\n", "", dump)
    return hashlib.sha256(dump.encode()).hexdigest()


def previous_packages(root, release):
    previous = {}
    for asset in release.get("assets", []):
        match = ASSET.fullmatch(asset["name"])
        if match is None:
            continue
        name, version, architecture = match.groups()
        key = (name, architecture)
        path = root / asset["name"]
        if key in previous:
            raise ValueError(f"Previous release has multiple APKs for {key}")
        if path.stat().st_size != asset["size"] or f"sha256:{digest(path)}" != asset.get("digest"):
            raise ValueError(f"Previous release verification failed for {path.name}")
        previous[key] = (version, path)
    return previous


def select(args):
    with args.catalog.open(encoding="utf-8") as file:
        catalog = json.load(file)
    with args.previous_metadata.open(encoding="utf-8") as file:
        release = json.load(file)
    if release and version_key(args.version) <= version_key(release["tag_name"].removeprefix("v")):
        raise ValueError("The new release must be newer than the latest published release")
    previous = previous_packages(args.previous, release)
    picked = {}
    for module in catalog:
        if module.get("built_in"):
            continue
        name, module_id = module["package"], module["id"]
        candidates = {
            arch: args.artifacts / f"kedrtm-{arch.replace('_', '-')}" /
            "modules" / f"{name}-{args.version}.apk"
            for arch in ARCHITECTURES
        }
        old = {arch: previous.get((name, arch)) for arch in ARCHITECTURES}
        reusable = all(item is not None for item in old.values())
        selected_version = args.version
        if reusable:
            old_versions = {item[0] for item in old.values()}
            reusable = len(old_versions) == 1
        for arch, candidate in candidates.items():
            current_hash = fingerprint(candidate, name, module_id, args.version, arch, args.image)
            if reusable:
                old_version, old_path = old[arch]
                if version_key(old_version) > version_key(args.version):
                    raise ValueError(f"New release would downgrade {name}")
                reusable = current_hash == fingerprint(
                    old_path, name, module_id, old_version, arch, args.image
                )
        if reusable:
            selected_version = old[ARCHITECTURES[0]][0]
        print(f"{name} {selected_version} ({'reused' if reusable else 'updated'})")
        picked[name] = selected_version
        for arch, candidate in candidates.items():
            existing = old[arch]
            if existing is not None and not reusable and version_key(args.version) <= version_key(existing[0]):
                raise ValueError(f"Changed module {name} requires a newer version")
            source = existing[1] if reusable else candidate
            shutil.copyfile(source, args.output / f"{name}-{selected_version}_{arch}.apk")
    (args.output / "module-versions.json").write_text(
        json.dumps(picked, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--image", required=True)
    for name in ("catalog", "artifacts", "previous", "previous-metadata", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    version_key(args.version)
    select(args)


if __name__ == "__main__":
    main()
