"""Propose Wolfi revision updates from the signed index used by apko."""

import argparse
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.request import Request, urlopen

from lock_identity import KEY, check_key, identity, public_packages, verify

ROOT = Path(__file__).resolve().parent
MANIFESTS = {"builder": "builder.yaml", "runtime": "apko.yaml"}
PIN = re.compile(r"^    - ([\w.+-]+)=([\w.+-]+-r[0-9]+)$", re.MULTILINE | re.ASCII)


def read_pins(text):
    # Preserve the templates verbatim, including comments and scanner placeholders.
    block = text.split("  packages:\n", 1)[1].split("\narchs:", 1)[0]
    pins = dict(PIN.findall(block))
    lines = [line for line in block.splitlines() if line != '    - "@LOCAL_PACKAGE@"']
    if not pins or len(pins) != len(lines) or PIN.findall(text) != list(pins.items()):
        raise ValueError("Expected a list of unique, exact Wolfi package pins")
    return pins


def resolve(work, inputs, pins):
    # The real image also contains a locally signed scanner. Its identity is
    # checked separately by build.sh and never enters the public package hash.
    config = {
        "contents": {
            "repositories": [inputs["repository"]],
            "keyring": ["./" + KEY],
            "packages": [f"{name}={version}" for name, version in pins.items()],
        },
    }
    (work / "public.yaml").write_text(json.dumps(config))
    command = [os.environ.get("APKO", "apko"), "lock", "public.yaml", "--arch", "x86_64"]
    subprocess.run(
        command + ["--output", "lock.json", "--cache-dir", "cache"], cwd=work, check=True
    )
    lock = json.loads((work / "lock.json").read_text())
    packages = public_packages(lock, inputs, work)
    if {name: row["version"] for name, row in packages.items()} != pins:
        raise ValueError("Resolved package set changed. Review transitive dependencies manually.")
    return packages


def read_index(work, names):
    # Only this run's apko writes to the cache, after authenticating the index.
    (index,) = (work / "cache").glob("*/x86_64/APKINDEX/*.tar.gz")
    records = {name: {} for name in names}
    with tarfile.open(index, ignore_zeros=True) as archive:
        for block in archive.extractfile("APKINDEX").read().decode().split("\n\n"):
            fields = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
            name = fields.get("P")
            if name in records and fields["A"] == "x86_64":
                records[name][fields["V"]] = fields
    return records


def uploaded(url):
    # APK build times may be backdated. Also check when this APK was last written.
    with urlopen(Request(url, method="HEAD"), timeout=30) as response:
        if response.url != url or not response.headers.get("Last-Modified"):
            raise ValueError(f"Cannot determine publication age of {url}")
        return parsedate_to_datetime(response.headers["Last-Modified"]).timestamp()


def dependencies(record):
    # Siblings such as glibc and ld-linux require matching -rN revisions.
    return {dep.split("=", 1)[0] for dep in record.get("D", "").split()}


def revisions(name, current, versions):
    if current not in versions:
        raise ValueError(f"{name}={current} missing from the index. Review manually.")
    base, revision = current.rsplit("-r", 1)
    newer = []
    other = set()
    for version, record in versions.items():
        upstream, rev = version.rsplit("-r", 1)
        if upstream == base and int(rev) > int(revision):
            newer.append((int(rev), version))
        elif upstream != base and int(record["t"]) > int(versions[current]["t"]):
            other.add(upstream)
    if other:
        print(f"Review upstream versions built since {name}={current}: {', '.join(sorted(other))}")
    return [version for _, version in sorted(newer, reverse=True)]


def choose(pins, records, repository, cutoff, security):
    changes = {}
    for name, current in pins.items():
        versions = records[name]
        for target in revisions(name, current, versions):
            if security:
                if f"{name}={target}" not in security:
                    continue
            else:
                added = dependencies(versions[target]) - dependencies(versions[current])
                if added:
                    print(f"Review {name}={target} manually. Adds {', '.join(sorted(added))}")
                    continue
                if not 0 < int(versions[target]["t"]) <= cutoff:
                    continue
                if not 0 < uploaded(f"{repository}/x86_64/{name}-{target}.apk") <= cutoff:
                    continue
            changes[name] = target
            break
    if security and security != {f"{n}={v}" for n, v in changes.items()}:
        raise ValueError("Security fixes must name available, higher revisions of pinned packages")
    return changes


def update(root, work, security):
    inputs_path = root / "build-inputs.json"
    inputs = json.loads(inputs_path.read_text())
    check_key(inputs, root)
    shutil.copy(root / KEY, work)
    files = {k: (root / path).read_text() for k, path in MANIFESTS.items()}
    pins = {k: read_pins(text) for k, text in files.items()}
    # All builder pins are also runtime pins. Check both hashes against one
    # signed snapshot, then resolve each changed recipe independently.
    runtime = pins["runtime"]
    if not pins["builder"].items() <= runtime.items():
        raise ValueError("Expected the builder pins to be a subset of the runtime pins")
    baseline = resolve(work, inputs, runtime)
    for kind, current in pins.items():
        verify({name: baseline[name] for name in current}, inputs, kind)

    records = read_index(work, runtime)
    changes = choose(runtime, records, inputs["repository"], time.time() - 7 * 86400, security)
    if not changes:
        print("No eligible Wolfi revision updates.")
        return

    for kind, text in files.items():
        proposed = PIN.sub(lambda m: f"    - {m[1]}={changes.get(m[1], m[2])}", text)
        if proposed == text:
            continue
        packages = resolve(work, inputs, read_pins(proposed))
        for name, row in packages.items():
            if row["checksum"] != records[name][row["version"]]["C"] or (
                name not in changes and row != baseline[name]
            ):
                raise ValueError(f"Unexpected change to {name} during resolution")
        inputs["snapshots"][kind]["lock_identity_sha256"] = identity(packages)
        files[kind] = proposed

    # Write only after both package sets resolve. Publication still needs approval.
    for name, version in changes.items():
        print(f"{name}: {runtime[name]} -> {version}")
    for k, text in files.items():
        (root / MANIFESTS[k]).write_text(text)
    inputs["image_revision"] += 1
    inputs_path.write_text(json.dumps(inputs, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--security-fix",
        action="append",
        default=[],
        metavar="NAME=VERSION",
        help="Update only the specified security fixes, without a cooldown (repeatable)",
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        update(ROOT, Path(directory), set(args.security_fix))
