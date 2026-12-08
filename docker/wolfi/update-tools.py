"""Refresh Linux amd64 tool pins from immutable Chainguard GitHub releases."""

import hashlib
import json
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path


def fetch(url):
    return subprocess.check_output(
        [
            "curl",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--retry",
            "3",
            url,
        ]
    )


def published_by(timestamp, cutoff):
    return bool(timestamp) and datetime.fromisoformat(timestamp.replace("Z", "+00:00")) <= cutoff


def latest(name, pin, cutoff, get=fetch):
    current = tuple(map(int, pin["version"].split(".")))
    releases = json.loads(get(f"https://api.github.com/repos/chainguard-dev/{name}/releases"))
    candidates = {}
    for release in releases:
        match = re.fullmatch(r"v([0-9]+)\.([0-9]+)\.([0-9]+)", release["tag_name"])
        if not match or release["draft"] or release["prerelease"] or not release.get("immutable"):
            continue
        version = tuple(map(int, match.groups()))
        if (
            version[0] == current[0]
            and version > current
            and published_by(release["published_at"], cutoff)
        ):
            candidates[version] = release

    for version in sorted(candidates, reverse=True):
        release = candidates[version]
        tag = release["tag_name"]
        archive = f"{name}_{tag[1:]}_linux_amd64.tar.gz"
        assets = {asset["name"]: asset for asset in release["assets"]}
        if not all(
            published_by(assets[key]["updated_at"], cutoff) for key in (archive, "checksums.txt")
        ):
            continue
        sums = get(
            f"https://github.com/chainguard-dev/{name}/releases/download/{tag}/checksums.txt"
        )
        if assets["checksums.txt"]["digest"] != "sha256:" + hashlib.sha256(sums).hexdigest():
            raise ValueError(f"{name} {tag}: checksums.txt digest mismatch")
        digests = [
            digest
            for digest, filename in map(str.split, sums.decode().splitlines())
            if filename == archive
        ]
        if (
            len(digests) != 1
            or not re.fullmatch(r"[0-9a-f]{64}", digests[0])
            or assets[archive]["digest"] != "sha256:" + digests[0]
        ):
            raise ValueError(
                f"{archive}: checksum missing or inconsistent with GitHub asset digest"
            )
        return {"version": tag[1:], "sha256": digests[0]}
    return pin


def main():
    path = Path(__file__).with_name("tools.json")
    pins = json.loads(path.read_text())
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    updated = {name: latest(name, pin, cutoff) for name, pin in pins.items()}
    if updated != pins:
        path.write_text(json.dumps(updated, indent=2) + "\n")


if __name__ == "__main__":
    main()
