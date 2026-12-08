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
        "archs": ["x86_64"],
    }
    (work / "public.yaml").write_text(json.dumps(config))
    subprocess.run(
        [
            os.environ.get("APKO", "apko"),
            "lock",
            "public.yaml",
            "--arch",
            "x86_64",
            "--output",
            "lock.json",
            "--cache-dir",
            "cache",
        ],
        cwd=work,
        check=True,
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


def choose(pins, records, repository, cutoff, security):
    changes = {}
    for name, current in pins.items():
        versions = records[name]
        if current not in versions:
            raise ValueError(f"{name}={current} missing from the index. Review manually.")
        base, revision = current.rsplit("-r", 1)
        candidates = []
        other = set()
        for version, fields in versions.items():
            upstream, rev = version.rsplit("-r", 1)
            if upstream != base:
                if int(fields["t"]) > int(versions[current]["t"]):
                    other.add(upstream)
            elif re.fullmatch("[0-9]+", rev) and int(rev) > int(revision):
                candidates.append((int(rev), version))
        if other:
            print(
                f"Review other upstream versions built since {name}={current}: {', '.join(sorted(other))}"
            )
        for _, target in sorted(candidates, reverse=True):
            added = dependencies(versions[target]) - dependencies(versions[current])
            if added and not security:
                print(f"Review {name}={target} manually. Adds {', '.join(sorted(added))}")
                continue
            if security:
                if f"{name}={target}" not in security:
                    continue
            elif not (
                0 < int(versions[target]["t"]) <= cutoff
                and 0 < uploaded(f"{repository}/x86_64/{name}-{target}.apk") <= cutoff
            ):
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
    all_pins = {**pins["builder"], **pins["runtime"]}
    if any(all_pins[n] != v for n, v in pins["builder"].items()):
        raise ValueError("Builder and runtime pins disagree")

    baseline = {}
    for k, current in pins.items():
        baseline[k] = resolve(work, inputs, current)
        verify(baseline[k], inputs, k)
        if k == "builder":
            # Later requests may cache a newer index. Select from one snapshot.
            records = read_index(work, all_pins)

    changes = choose(all_pins, records, inputs["repository"], time.time() - 7 * 86400, security)
    if not changes:
        print("No eligible Wolfi revision updates.")
        return

    for k, text in files.items():
        target = {n: changes.get(n, v) for n, v in pins[k].items()}
        if target == pins[k]:
            continue
        packages = resolve(work, inputs, target)
        for n, row in packages.items():
            if row["checksum"] != records[n][target[n]]["C"] or (
                n not in changes and row != baseline[k][n]
            ):
                raise ValueError(f"Unexpected change to {n} during resolution")
        files[k] = PIN.sub(lambda m: f"    - {m[1]}={changes.get(m[1], m[2])}", text)
        inputs["snapshots"][k]["lock_identity_sha256"] = identity(packages)

    # Write only after both package sets resolve. Publication still needs approval.
    for name, version in changes.items():
        print(f"{name}: {all_pins[name]} -> {version}")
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
