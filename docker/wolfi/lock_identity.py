"""Validate apko locks and identify the public packages independently of the local APK."""

import hashlib
import json
import sys
from pathlib import Path

KEY = "wolfi-signing.rsa.pub"


def check_key(inputs, directory):
    if hashlib.sha256((directory / KEY).read_bytes()).hexdigest() != inputs["wolfi_key_sha256"]:
        raise ValueError("Unexpected Wolfi signing key")


def public_packages(lock, inputs, directory, *, with_scanner=False):
    contents = lock["contents"]
    names = [KEY, "melange.rsa.pub"] if with_scanner else [KEY]
    keys = {(Path(k["name"]).name, k["content"]) for k in contents["keyring"]}
    if keys != {(name, (directory / name).read_text()) for name in names}:
        raise ValueError("Unrecognized or missing APK signing keys")

    packages = {}
    local = []
    for pkg in contents["packages"]:
        name, version = pkg["name"], pkg["version"]
        path = f"/x86_64/{name}-{version}.apk"
        if pkg["architecture"] != "x86_64":
            raise ValueError(f"Unexpected architecture: {name}")
        if pkg["url"] == "./packages" + path:
            local.append(f"{name}={version}")
            continue
        if pkg["url"] != inputs["repository"] + path or name in packages:
            raise ValueError(f"Unexpected or duplicate package: {name}")
        packages[name] = {k: v for k, v in pkg.items() if k != "url"}
    if local != ([inputs["local_package"]] if with_scanner else []):
        raise ValueError("Unexpected local scanner package")
    return packages


def identity(packages):
    rows = [packages[name] for name in sorted(packages)]
    return hashlib.sha256(
        json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def verify(packages, inputs, which):
    if identity(packages) != inputs["snapshots"][which]["lock_identity_sha256"]:
        raise ValueError(f"{which}: package identities differ from the public snapshot")


if __name__ == "__main__":
    inputs = json.loads(Path("build-inputs.json").read_text())
    if sys.argv[1] == "key":
        check_key(inputs, Path.cwd())
    else:
        which, path = sys.argv[1:]
        lock = json.loads(Path(path).read_text())
        verify(
            public_packages(lock, inputs, Path.cwd(), with_scanner=which == "runtime"),
            inputs,
            which,
        )
