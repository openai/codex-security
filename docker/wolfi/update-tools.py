"""Refresh Linux amd64 tool pins from immutable Chainguard GitHub releases."""

import hashlib
import json
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path


def fetch(url):
    return subprocess.check_output(
        ["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--retry", "3", url]
    )


def published_by(timestamp, cutoff):
    return bool(timestamp) and datetime.fromisoformat(timestamp.replace("Z", "+00:00")) <= cutoff


def latest(name, pin, cutoff, get=fetch):
    current = tuple(map(int, pin["version"].split(".")))
    releases = json.loads(get(f"https://api.github.com/repos/chainguard-dev/{name}/releases"))
    candidates = {}
    for release in releases:
        tag = release["tag_name"]
        if release["draft"] or release["prerelease"] or not release.get("immutable"):
            continue
        if not re.fullmatch(rf"v{current[0]}\.[0-9]+\.[0-9]+", tag):
            continue
        version = tuple(map(int, tag[1:].split(".")))
        if version > current and published_by(release["published_at"], cutoff):
            candidates[version] = release

    for version in sorted(candidates, reverse=True):
        release = candidates[version]
        tag = release["tag_name"]
        archive = f"{name}_{tag[1:]}_linux_amd64.tar.gz"
        assets = {a["name"]: a for a in release["assets"]}
        binary, manifest = assets[archive], assets["checksums.txt"]
        if not all(published_by(a["updated_at"], cutoff) for a in (binary, manifest)):
            continue
        sums = get(
            f"https://github.com/chainguard-dev/{name}/releases/download/{tag}/checksums.txt"
        )
        if manifest["digest"] != "sha256:" + hashlib.sha256(sums).hexdigest():
            raise ValueError(f"{name} {tag}: checksums.txt digest mismatch")
        rows = map(str.split, sums.decode().splitlines())
        hashes = [sha for sha, file in rows if file == archive]
        digest = re.fullmatch(r"sha256:([0-9a-f]{64})", binary["digest"] or "")
        if not digest or hashes != [digest[1]]:
            raise ValueError(f"{archive}: expected one matching GitHub asset digest")
        return {"version": tag[1:], "sha256": digest[1]}
    return pin


if __name__ == "__main__":
    path = Path(__file__).with_name("tools.json")
    pins = json.loads(path.read_text())
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    updated = {name: latest(name, pin, cutoff) for name, pin in pins.items()}
    if updated != pins:
        path.write_text(json.dumps(updated, indent=2) + "\n")
