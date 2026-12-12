"""Propose Wolfi APK revisions or apko and melange tool upgrades."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from datetime import datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.request import Request, urlopen

from lock_identity import KEY, check_key, identity, public_packages, verify

PIN = re.compile(r"^    - ([\w.+-]+)=([\w.+-]+-r\d+)$", re.MULTILINE | re.ASCII)


def pins(text, *, with_scanner=False):
    block = text.split("  packages:\n", 1)[1].split("\narchs:", 1)[0]
    entries = block.splitlines()
    scanner = '    - "@LOCAL_PACKAGE@"'
    if entries.count(scanner) != int(with_scanner):
        raise ValueError("Expected one local scanner in the runtime and none in the builder")
    if with_scanner:
        entries.remove(scanner)
    result = dict(PIN.findall(block))
    if not result or len(result) != len(entries) or PIN.findall(text) != list(result.items()):
        raise ValueError("Expected unique, exact package pins")
    return result


def resolve(work, inputs, versions):
    # The scanner is locally signed and excluded from the public lock identity.
    contents = {
        "repositories": [inputs["repository"]],
        "keyring": ["./" + KEY],
        "packages": [f"{name}={v}" for name, v in versions.items()],
    }
    (work / "public.yaml").write_text(json.dumps({"contents": contents}))
    cmd = [os.environ.get("APKO", "apko"), "lock", "public.yaml", "--arch", "x86_64"]
    subprocess.run(cmd + ["--output", "lock.json", "--cache-dir", "cache"], cwd=work, check=True)
    packages = public_packages(json.loads((work / "lock.json").read_text()), inputs, work)
    if {n: p["version"] for n, p in packages.items()} != versions:
        raise ValueError("Unexpected transitive dependencies. Review manually.")
    return packages


def index(work, names):
    # Read the same signed index apko authenticated when resolving the baseline.
    (path,) = (work / "cache").glob("*/x86_64/APKINDEX/*.tar.gz")
    records = {name: {} for name in names}
    with tarfile.open(path, ignore_zeros=True) as archive:
        for block in archive.extractfile("APKINDEX").read().decode().split("\n\n"):
            row = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
            if row.get("P") in records and row["A"] == "x86_64":
                records[row["P"]][row["V"]] = row
    return records


def uploaded(url):
    # The signed build time can predate publication. Check both.
    with urlopen(Request(url, method="HEAD"), timeout=30) as response:
        if response.url != url or not response.headers.get("Last-Modified"):
            raise ValueError(f"Cannot verify publication age of {url}")
        return parsedate_to_datetime(response.headers["Last-Modified"]).timestamp()


def dependencies(row):
    return {re.split(r"[<>=~]", dep, maxsplit=1)[0] for dep in row.get("D", "").split()}


def select(name, current, records, repo, cutoff, fixes):
    if current not in records:
        raise ValueError(f"Missing {name}={current} from the signed index")
    other = set()
    base, rev = current.rsplit("-r", 1)
    candidates = []
    for version, row in records.items():
        upstream, revision = version.rsplit("-r", 1)
        if upstream == base and int(revision) > int(rev):
            candidates.append((int(revision), version))
        elif upstream != base and int(row["t"]) > int(records[current]["t"]):
            other.add(upstream)
    if other:
        print(f"Review upstream changes for {name}: {', '.join(sorted(other))}")
    for _, version in sorted(candidates, reverse=True):
        if fixes:
            if f"{name}={version}" in fixes:
                return version
            continue
        added = dependencies(records[version]) - dependencies(records[current])
        if added:
            print(f"Review {name}={version}: adds {', '.join(sorted(added))}")
            continue
        url = f"{repo}/x86_64/{name}-{version}.apk"
        if 0 < int(records[version]["t"]) <= cutoff and 0 < uploaded(url) <= cutoff:
            return version
    return current


def package_updates(root, work, cutoff, fixes):
    inputs = json.loads((root / "build-inputs.json").read_text())
    check_key(inputs, root)
    shutil.copy(root / KEY, work)
    files = {path: (root / path).read_text() for path in ("apko.yaml", "builder.yaml")}
    runtime = pins(files["apko.yaml"], with_scanner=True)
    builder = pins(files["builder.yaml"])
    if not builder.items() <= runtime.items():
        raise ValueError("Builder pins must be a subset of runtime pins")
    baseline = resolve(work, inputs, runtime)
    verify(baseline, inputs, "runtime")
    verify({name: baseline[name] for name in builder}, inputs, "builder")

    records = index(work, runtime)
    changes = {}
    for name, current in runtime.items():
        current_row = records[name].get(current)
        if current_row is not None and current_row.get("C") != baseline[name]["checksum"]:
            raise ValueError(f"Unexpected change to {name}={current} in the signed index")
        version = select(name, current, records[name], inputs["repository"], cutoff, fixes)
        if version != current:
            changes[name] = version
            print(f"{name}: {current} -> {version}")
    if fixes and fixes != {f"{name}={v}" for name, v in changes.items()}:
        raise ValueError("Security fixes must be available higher revisions of pinned packages")
    if not changes:
        return {}

    for path, text in files.items():
        files[path] = PIN.sub(lambda m: f"    - {m[1]}={changes.get(m[1], m[2])}", text)

    updated = resolve(work, inputs, pins(files["apko.yaml"], with_scanner=True))
    for name, row in updated.items():
        if row["checksum"] != records[name][row["version"]]["C"] or (
            name not in changes and row != baseline[name]
        ):
            raise ValueError(f"Unexpected change to {name} during resolution")

    # The next run verifies both identities from a single runtime lock.
    if builder.keys() & changes.keys():
        shared = resolve(work, inputs, pins(files["builder.yaml"]))
        if shared != {name: updated[name] for name in builder}:
            raise ValueError("Builder package identities differ from the runtime")
        inputs["snapshots"]["builder"]["lock_identity_sha256"] = identity(shared)

    inputs["snapshots"]["runtime"]["lock_identity_sha256"] = identity(updated)
    inputs["image_revision"] += 1
    files["build-inputs.json"] = json.dumps(inputs, indent=2) + "\n"
    return files


def tool_releases(name, fetch):
    # Backports can push the highest eligible version onto a later page.
    url = f"https://api.github.com/repos/chainguard-dev/{name}/releases"
    page = 1
    while True:
        releases = json.loads(fetch(f"{url}?per_page=100&page={page}"))
        yield from releases
        if len(releases) < 100:
            return
        page += 1


def latest_tool(name, pin, cutoff, fetch):
    def eligible(date):
        return date and datetime.fromisoformat(date.replace("Z", "+00:00")).timestamp() <= cutoff

    latest = tuple(map(int, pin["version"].split(".")))
    selected = None
    for release in tool_releases(name, fetch):
        tag = release["tag_name"]
        if release["draft"] or release["prerelease"] or not release.get("immutable"):
            continue
        if not re.fullmatch(rf"v{latest[0]}\.[0-9]+\.[0-9]+", tag):
            continue
        version = tuple(map(int, tag[1:].split(".")))
        if version <= latest or not eligible(release.get("published_at")):
            continue
        archive = f"{name}_{tag[1:]}_linux_amd64.tar.gz"
        assets = {a["name"]: a for a in release["assets"]}
        binary, manifest = assets.get(archive), assets.get("checksums.txt")
        if not all(a and eligible(a.get("updated_at")) for a in (binary, manifest)):
            continue
        latest = version
        selected = tag, archive, binary, manifest

    if selected is None:
        return pin
    tag, archive, binary, manifest = selected
    sums = fetch(f"https://github.com/chainguard-dev/{name}/releases/download/{tag}/checksums.txt")
    if manifest.get("digest") != "sha256:" + hashlib.sha256(sums).hexdigest():
        raise ValueError(f"{name} {tag}: checksums.txt digest mismatch")
    # GNU sha256sum prefixes binary filenames with an asterisk.
    rows = (line.split(maxsplit=1) for line in sums.decode().splitlines() if line.strip())
    hashes = [sha for sha, file in rows if file.removeprefix("*") == archive]
    match = re.fullmatch(r"sha256:([0-9a-f]{64})", binary.get("digest") or "")
    if not match or hashes != [match[1]]:
        raise ValueError(f"{archive}: expected one matching GitHub asset digest")
    return {"version": tag[1:], "sha256": match[1]}


def tool_updates(root, cutoff):
    def fetch(url):
        return subprocess.check_output(
            ["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--retry", "3", url]
        )

    pins = json.loads((root / "tools.json").read_text())
    updated = {name: latest_tool(name, pin, cutoff, fetch) for name, pin in pins.items()}
    return {"tools.json": json.dumps(updated, indent=2) + "\n"} if updated != pins else {}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=["tools", "packages"])
    parser.add_argument("--security-fix", action="append", default=[], metavar="NAME=VERSION")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    cutoff = time.time() - 7 * 86400
    if args.kind == "packages":
        with tempfile.TemporaryDirectory() as tmp:
            proposal = package_updates(root, Path(tmp), cutoff, set(args.security_fix))
    elif args.security_fix:
        parser.error("--security-fix is only for APK revisions")
    else:
        proposal = tool_updates(root, cutoff)

    if not proposal:
        print("No eligible updates.")
    elif "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print(f"{args.kind}={json.dumps(proposal)}", file=output)
    else:
        for name, text in proposal.items():
            (root / name).write_text(text)
