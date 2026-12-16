#!/usr/bin/env python3
"""Stage the open-source scanner payload for offline Linux/amd64 melange builds.

Usage: python3 payload/stage.py PATH_TO_MELANGE_SOURCE_DIR
Requires Python 3.9+, Node and npm 11 on a POSIX host. No target code is run.
"""

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
DOCKER = HERE.parent.parent
REPO = DOCKER.parent
INSTALL = Path("usr/lib/codex-security")
SDK = "node_modules/@openai/codex-security"
VENDOR = "node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl"
TARGET = {"os": "linux", "cpu": "x64", "libc": "glibc"}
LICENSE_DIR = Path("usr/share/licenses/codex-security")
REVIEWED_NPM_LICENSES = {"Apache-2.0", "BSD-3-Clause", "ISC", "MIT", "(MIT OR CC0-1.0)"}
LEGACY_PLUGIN_ADDON = SDK + "/_bundled_plugin/mcp/native/linux-x64-gnu/unix.node"
OFF_TARGET_PLUGIN_TARGETS = {
    "darwin-arm64", "darwin-x64", "linux-arm64-gnu", "linux-arm64-musl",
    "linux-x64-musl", "win32-arm64", "win32-x64",
}
RIPGREP_15_SOURCE = "e89fff89ac9af12e8d4ce9d5fd07beb408ca730f"
RIPGREP_16_SOURCE = "669cb4c755db20b26c3af3d923c042ae224c7496"
# Codex's native npm archive includes ripgrep. Record the reviewed ripgrep
# source for each reviewed Codex archive without executing target binaries.
CODEX_RIPGREP_SOURCES = {
    **dict.fromkeys((
        "0.164.0-linux-x64", "0.165.0-linux-x64", "0.166.0-linux-x64",
        "0.167.0-linux-x64", "0.167.1-linux-x64", "0.167.2-linux-x64",
        "0.170.0-linux-x64", "0.171.0-linux-x64", "0.172.0-linux-x64",
    ), RIPGREP_15_SOURCE),
    "0.174.0-linux-x64": RIPGREP_16_SOURCE,
    "0.175.0-linux-x64": RIPGREP_16_SOURCE,
    "0.177.4-linux-x64": RIPGREP_16_SOURCE,
    "0.178.0-linux-x64": RIPGREP_16_SOURCE,
}

# Reuse this repository's Docker scripts at their released hashes. The root
# LICENSE is byte-identical to the LICENSE in the pinned native Codex release.
EXTRAS = {
    DOCKER / "entrypoint.sh": ("usr/local/bin/codex-security-entrypoint", "4b0e50c9ef9932351cb6618b52df446643c80fe797e1e8bbecd1c01a9038ec83"),
    DOCKER / "git-credential.sh": ("usr/local/bin/codex-security-git-credential", "0b792c2304abcd60366aed3040287ecee4d8e336c121516d8112f577fc2af360"),
    REPO / "LICENSE": ("usr/share/licenses/codex-security/CODEX-LICENSE", "d17f227e4df5da1600391338865ce0f3055211760a36688f816941d58232d8dc"),
    HERE / "CODEX-NOTICE": ("usr/share/licenses/codex-security/CODEX-NOTICE", "9d71575ecfd9a843fc1677b0efb08053c6ba9fd686a0de1a6f5382fd3c220915"),
}


def read_json(path):
    return json.loads(path.read_text())


def matches_target(package):
    """Return whether the npm package permits the target OS, CPU, and libc."""
    for key, target in TARGET.items():
        values = package.get(key, [])
        allowed = [v for v in values if not v.startswith("!")]
        if "!" + target in values or (allowed and target not in allowed):
            return False
    return True


def source_url(pkg):
    """Return the canonical HTTPS GitHub repository URL, raising ValueError on unfamiliar metadata."""
    repo = pkg.get("repository")
    raw = repo.get("url") if isinstance(repo, dict) else repo
    # npm accepts both GitHub shorthand and conventional git URLs. Do not
    # silently accept missing metadata, new repository hosts or unknown terms.
    match = re.fullmatch(r"(?:(?:git\+https://|https://|git://|git@)github\.com[:/]|github:)?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", raw or "")
    if not match:
        raise ValueError(f"Review repository for {pkg['name']}: {raw}")
    return "https://github.com/" + match[1].removesuffix(".git")


def select_scanner_payload(app):
    """Prune voice assets and check the remaining Codex files."""
    shutil.rmtree(app / VENDOR / "codex-resources/voice")
    # Reproducing the pinned 0.7.0 recipe and backfilling older releases
    # requires retaining their original Linux addon and notices.
    native = app / SDK / "_bundled_plugin/mcp/native"
    if native.exists():
        if {p.name for p in native.iterdir() if p.is_dir()} != OFF_TARGET_PLUGIN_TARGETS | {"licenses", "linux-x64-gnu"}:
            raise ValueError("Review changed native MCP targets")
        if not (app / LEGACY_PLUGIN_ADDON).is_file() or not (native / "THIRD_PARTY_NOTICES.txt").is_file():
            raise ValueError("Incomplete legacy plugin addon")
        for target in OFF_TARGET_PLUGIN_TARGETS:
            shutil.rmtree(native / target)
    known = {
        "bin/codex", "bin/codex-code-mode-host", "codex-resources/bwrap",
        "codex-path/rg", "codex-package.json",
    }
    vendor = app / VENDOR
    if {p.relative_to(vendor).as_posix() for p in vendor.rglob("*") if p.is_file()} != known:
        raise ValueError("Review changed Codex release files")


def write_attributions(root, app, wanted):
    """Write upstream notices and the source inventory into the staged license directory.

    Args:
        root (Path): Staged filesystem containing the license directory.
        app (Path): Directory containing the installed npm packages.
        wanted (dict): Target-specific lock records keyed by installed package path.

    Raises:
        ValueError: A notice, declared license, or source falls outside the reviewed set.
    """
    license_dir = root / LICENSE_DIR
    codex_version = wanted["node_modules/@openai/codex-linux-x64"]["version"]
    if codex_version not in CODEX_RIPGREP_SOURCES:
        raise ValueError(f"Review the bundled ripgrep source and notice for Codex {codex_version}")
    ripgrep_sha = CODEX_RIPGREP_SOURCES[codex_version]
    notices = read_json(HERE / "notices/sources.json")
    notices["RIPGREP-LICENSE-MIT"]["source"] = (
        f"https://raw.githubusercontent.com/BurntSushi/ripgrep/{ripgrep_sha}/LICENSE-MIT"
    )
    for name, item in notices.items():
        source = HERE / "notices" / name
        if hashlib.sha256(source.read_bytes()).hexdigest() != item["sha256"]:
            raise ValueError(f"Changed upstream notice: {name}")
        shutil.copyfile(source, license_dir / name)
    (license_dir / "NOTICE-SOURCES.json").write_text(json.dumps(notices, indent=2) + "\n")
    npm = []
    for key, lock_record in sorted(wanted.items()):
        pkg = read_json(app / key / "package.json")
        if pkg.get("license") != lock_record.get("license") or pkg.get("license") not in REVIEWED_NPM_LICENSES:
            raise ValueError(f"Review license for {key}: {pkg.get('license')}")
        npm.append({"path": key, "name": pkg["name"], "version": pkg["version"], "license": pkg["license"],
                    "repository": source_url(pkg), "input_archive": lock_record["resolved"], "integrity": lock_record["integrity"]})
    scanner_sha = os.environ.get("SCANNER_SHA") or "f05a0b096cc881242ddf34a4d6b3ce0f322f3cf9"
    scanner_source = f"https://github.com/openai/codex-security/tree/{scanner_sha}"
    # Identify the native archive actually installed, including npm's alias for Codex.
    native_sources = read_json(HERE / "native-sources.json")

    def native_source(package):
        pkg = wanted["node_modules/" + package]
        spec = f"{pkg.get('name', package)}@{pkg['version']}"
        if spec not in native_sources:
            raise ValueError(f"Review the native source and notices for {spec} in payload/native-sources.json")
        return native_sources[spec]

    codex_source = native_source("@openai/codex-linux-x64")
    codex_native = {
        VENDOR + "/bin/codex": codex_source + "/codex-rs/cli",
        VENDOR + "/bin/codex-code-mode-host": codex_source + "/codex-rs/code-mode-host",
        VENDOR + "/codex-resources/bwrap": codex_source + "/codex-rs/vendor/bubblewrap",
        VENDOR + "/codex-path/rg": f"https://github.com/BurntSushi/ripgrep/tree/{ripgrep_sha}",
    }
    omitted = [VENDOR + "/codex-resources/voice"]
    if (app / LEGACY_PLUGIN_ADDON).is_file():
        codex_native[LEGACY_PLUGIN_ADDON] = scanner_source + "/plugins/codex-security/native"
        omitted.extend(SDK + "/_bundled_plugin/mcp/native/" + target for target in sorted(OFF_TARGET_PLUGIN_TARGETS))
    codex_native["node_modules/@napi-rs/canvas-linux-x64-gnu/skia.linux-x64-gnu.node"] = native_source("@napi-rs/canvas-linux-x64-gnu")
    native_records = []
    for file, source in codex_native.items():
        hasher = hashlib.sha256()
        with (app / file).open("rb") as f:
            while chunk := f.read(1 << 20):
                hasher.update(chunk)
        native_records.append({"path": file, "source": source, "sha256": hasher.hexdigest()})
    manifest = {"scanner_source": scanner_source, "codex_source": codex_source, "npm": npm,
                "native_executables_and_addons": native_records,
                "omitted": omitted}
    (license_dir / "SOURCES.json").write_text(json.dumps(manifest, indent=2) + "\n")


def stage_root(root):
    """Stage the locked scanner runtime and return its count of target npm packages.

    Args:
        root (Path): Scratch filesystem root with space for a new runtime tree.
            A failed installation or verification can leave partial files here.

    SCANNER_RUNTIME_LOCK selects an alternate lock, and SCANNER_TARBALL supplies
    a local release archive in place of the registry's scanner package.
    """
    app = root / INSTALL
    app.mkdir(parents=True)
    lock_path = Path(os.environ.get("SCANNER_RUNTIME_LOCK") or HERE / "package-lock.json")
    if os.environ.get("SCANNER_TARBALL"):
        subprocess.run(["node", DOCKER / "prepare-release-package.mjs", os.environ["SCANNER_TARBALL"],
                        lock_path, app], check=True)
    else:
        for name in ("package.json", "package-lock.json"):
            shutil.copyfile(HERE / name, app / name)
    lock = read_json(lock_path)
    packages = {k: v for k, v in lock["packages"].items() if k}
    # An unexpected package manager script or nonregistry artifact requires review.
    for name, pkg in packages.items():
        if (not pkg["resolved"].startswith("https://registry.npmjs.org/")
                or not pkg["integrity"].startswith("sha512-") or pkg.get("hasInstallScript")):
            raise ValueError(f"Unexpected source, integrity, or lifecycle script: {name}")
    global_config = root.parent / "empty-npmrc"
    global_config.touch()
    subprocess.run([
        "npm", "ci", "--os=linux", "--cpu=x64", "--libc=glibc", "--omit=dev",
        "--include=optional", "--ignore-scripts", "--no-audit", "--no-fund",
        "--userconfig=/dev/null", f"--globalconfig={global_config}", "--registry=https://registry.npmjs.org",
    ], cwd=app, check=True)
    # npm treats failed optional installs as success. Check the full target graph,
    # including platform packages, before accepting the install.
    installed = read_json(app / "node_modules/.package-lock.json")["packages"]
    wanted = {k: v for k, v in packages.items() if matches_target(v)}
    if installed.keys() != wanted.keys():
        raise ValueError(f"Installed graph differs from lock: {sorted(installed.keys() ^ wanted.keys())}")
    for key, pkg in wanted.items():
        if installed[key]["integrity"] != pkg["integrity"] or read_json(app / key / "package.json")["version"] != pkg["version"]:
            raise ValueError(f"Installed version/integrity differs for {key}")
    if os.environ.get("SCANNER_TARBALL"):
        # Retain the registry lock, without the temporary archive or its local URL.
        (app / "scanner.tgz").unlink()
        shutil.copyfile(lock_path, app / "package-lock.json")
        # The pinned recipe includes this manifest's original bytes in its reviewed tar hash.
        if lock_path.read_bytes() == (HERE / "package-lock.json").read_bytes():
            shutil.copyfile(HERE / "package.json", app / "package.json")
    (app / "node_modules/.package-lock.json").unlink()  # transient local npm cache
    select_scanner_payload(app)
    for name in ("bin/codex", "bin/codex-code-mode-host", "codex-resources/bwrap", "codex-path/rg"):
        binary = app / VENDOR / name
        with binary.open("rb") as f:
            header = f.read(20)
        if header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\x00" or not os.access(binary, os.X_OK):
            raise ValueError(f"Missing executable ELF64 x86-64 {name}")
    for name in (".codex-plugin/plugin.json", "scripts/launch_codex_security_mcp", "mcp/server.mjs"):
        if not (app / SDK / "_bundled_plugin" / name).is_file():
            raise ValueError(f"Incomplete bundled plugin: {name}")
    bindir = root / "usr/bin"
    bindir.mkdir()
    for name in ("cs", "codex-security"):
        (bindir / name).symlink_to("../lib/codex-security/" + SDK + "/bin/codex-security.mjs")
    for source, (dest, sha) in EXTRAS.items():
        data = source.read_bytes()
        if hashlib.sha256(data).hexdigest() != sha:
            raise ValueError(f"Release file differs from pin: {source.name}")
        path = root / dest
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o755 if source.suffix == ".sh" else 0o644)
    write_attributions(root, app, wanted)
    return len(wanted)


def normalize(entry):
    """Set reproducible ownership, timestamp, and mode on a tar member and return it to tarfile."""
    if not (entry.isdir() or entry.isreg() or entry.issym()):
        raise ValueError(f"Unexpected file type: {entry.name}")
    entry.uid = entry.gid = entry.mtime = 0
    entry.uname = entry.gname = "root"
    entry.mode = (0o777 if entry.issym() else 0o755 if entry.isdir() or entry.mode & 0o111 else 0o644)
    return entry


def main():
    """Publish payload.tar.gz and print its package count and the digest of the uncompressed tar."""
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("stage", type=Path, help="melange --source-dir (only payload.tar.gz will be written)")
    output = args.parse_args().stage.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="codex-security-payload-") as work:
        root = Path(work) / "root"
        count = stage_root(root)
        # The recipe pins the uncompressed tar hash, independent of gzip/zlib.
        # Normalize sort order, mtime, owners and permissions across build hosts.
        with tempfile.NamedTemporaryFile(dir=output, prefix="payload-", delete=False) as temp:
            temporary = Path(temp.name)
        try:
            with temporary.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=3, mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w|", format=tarfile.GNU_FORMAT) as archive:
                    archive.add(root / "usr", arcname="usr", filter=normalize)
            digest = hashlib.sha256()
            with gzip.open(temporary, "rb") as gz:
                while chunk := gz.read(1024 * 1024):
                    digest.update(chunk)
            temporary.chmod(0o644)
            temporary.replace(output / "payload.tar.gz")
            print(f"{count} locked production packages; uncompressed tar SHA-256: {digest.hexdigest()}")
        finally:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
