#!/usr/bin/env python3
"""Read-only, bounded capability-signal comparison for two npm package tarballs.

Expected SRIs must come from reviewed lockfiles. Archives are fetched only from
registry.npmjs.org; no package files are extracted, installed, or executed.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import hmac
import io
import json
import re
import tarfile
import unicodedata
import urllib.error
import urllib.request
import zlib
from pathlib import Path, PurePosixPath
from urllib.parse import quote

MAX_COMPRESSED = 16 * 1024 * 1024
MAX_UNCOMPRESSED = 48 * 1024 * 1024
MAX_MEMBERS = 4000
MAX_SIGNALS = 2000
MAX_MATCHES = 10000
MAX_CAPABILITY_ENTRIES = 1000
MAX_CAPABILITY_TEXT = 4096
SOURCE_SUFFIXES = {".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx"}
EXEC_SUFFIXES = {".node", ".so", ".dll", ".dylib", ".exe", ".wasm"}
LIFECYCLE = {"preinstall", "install", "postinstall", "prepare", "prepack", "postpack"}
PATTERNS = {
    "process-execution": re.compile(
        r"(?:node:)?child_process|\b(?:Bun\.spawn|Deno\.Command)\b"
    ),
    "network": re.compile(
        r"(?:node:)?(?:https?|http2|net|tls|dgram|dns)(?=['\"])|\b(?:fetch|WebSocket|XMLHttpRequest)\s*\("
    ),
    "filesystem": re.compile(
        r"(?:node:)?fs(?:/promises)?(?=['\"])|\bDeno\.(?:read|write|open)\w*"
    ),
    "environment": re.compile(
        r"\b(?:process|Bun)\.env(?:\.[A-Za-z_][A-Za-z0-9_]*)?|\bDeno\.env\b"
    ),
    "dynamic-code": re.compile(
        r"\beval\s*\(|\bnew\s+Function\s*\(|(?:node:)?vm(?=['\"])|\bprocess\.dlopen\b"
    ),
    "dynamic-module": re.compile(r"\b(?:require|import)\s*\(\s*[^'\"\s)]"),
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def registry_url(name: str, version: str) -> str:
    if not re.fullmatch(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*", name):
        raise ValueError("Invalid npm package name")
    if not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", version
    ):
        raise ValueError("Invalid npm package version")
    leaf = name.rsplit("/", 1)[-1]
    return f"https://registry.npmjs.org/{quote(name, safe='@/')}/-/{quote(leaf + '-' + version, safe='')}.tgz"


def download(name: str, version: str) -> bytes:
    url = registry_url(name, version)
    with urllib.request.build_opener(NoRedirect).open(url, timeout=30) as response:
        length = response.headers.get("Content-Length")
        if length is not None and int(length) > MAX_COMPRESSED:
            raise ValueError("Archive exceeds compressed-byte limit")
        data = response.read(MAX_COMPRESSED + 1)
    if len(data) > MAX_COMPRESSED:
        raise ValueError("Archive exceeds compressed-byte limit")
    return data


def verify_sri(data: bytes, expected: str) -> bytes:
    if len(expected) > 100 or "-" not in expected:
        raise ValueError("Invalid SRI")
    algorithm, encoded = expected.split("-", 1)
    if algorithm not in {"sha256", "sha512"}:
        raise ValueError("Only SHA-256 and SHA-512 SRI are supported")
    digest = hashlib.new(algorithm, data).digest()
    if not hmac.compare_digest(digest, base64.b64decode(encoded, validate=True)):
        raise ValueError("SRI mismatch")
    return data


def valid_path(name: str) -> tuple[str, str]:
    if (
        len(name.encode("utf-8")) > 256
        or "\\" in name
        or ":" in name
        or any(ord(char) < 32 or ord(char) == 127 for char in name)
    ):
        raise ValueError(
            "Archive member has an oversized, ambiguous, or control-character path"
        )
    pieces = name.rstrip("/").split("/")
    if (
        not pieces
        or any(part in {"", ".", ".."} for part in pieces)
        or PurePosixPath(name).is_absolute()
    ):
        raise ValueError("Archive member has an invalid path")
    return pieces[0], "/".join(pieces[1:])


def header_number(field: bytes, *, required: bool = False) -> int:
    if not field.strip(b"\x00 ") and not required:
        return 0
    if not re.fullmatch(rb" *[0-7]+[\x00 ]+", field):
        raise ValueError("Noncanonical tar numeric field")
    return int(field.strip(b"\x00 "), 8)


def header_string(field: bytes) -> None:
    if b"\x00" in field and any(field[field.index(b"\x00") :]):
        raise ValueError("Noncanonical tar string padding")


def validate_header(header: bytes) -> None:
    if header[257:263] != b"ustar\x00" or header[263:265] != b"00":
        raise ValueError("Unsupported tar header format")
    header_string(header[:100])
    # node-tar uses the final 24 prefix bytes for optional atime/ctime fields.
    # Require a terminated prefix before that region so both parsers see the same path.
    prefix = header[345:475]
    if b"\x00" not in prefix or header[475]:
        raise ValueError("Ambiguous tar prefix")
    header_string(prefix)
    for field in (header[476:488], header[488:500]):
        header_number(field)
    if any(header[157:257]):
        raise ValueError("Unexpected tar link name")
    for start, end in (
        (100, 108),
        (108, 116),
        (116, 124),
        (124, 136),
        (136, 148),
        (329, 337),
        (337, 345),
    ):
        header_number(header[start:end], required=start in {100, 124})
    stored = header_number(header[148:156], required=True)
    if stored != sum(header[:148]) + 8 * ord(" ") + sum(header[156:]):
        raise ValueError("Invalid unsigned tar checksum")


def archive_members(data: bytes):
    # Read through gzip EOF so CRC, truncated streams, and concatenated members are checked.
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as zipped:
        raw = zipped.read(MAX_UNCOMPRESSED + 1)
    if len(raw) > MAX_UNCOMPRESSED:
        raise ValueError("Archive exceeds decompressed-byte limit")
    if len(raw) % tarfile.BLOCKSIZE:
        raise ValueError("Truncated tar block")
    view = memoryview(raw)
    offset = count = 0
    zero = bytes(tarfile.BLOCKSIZE)
    while offset < len(raw):
        header = raw[offset : offset + tarfile.BLOCKSIZE]
        offset += tarfile.BLOCKSIZE
        if header == zero:
            if raw[offset : offset + tarfile.BLOCKSIZE] != zero or any(
                view[offset + tarfile.BLOCKSIZE :]
            ):
                raise ValueError("Invalid tar terminator or nonzero trailing data")
            return
        validate_header(header)
        try:
            member = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
        except tarfile.HeaderError as error:
            raise ValueError("Invalid tar header checksum or format") from error
        count += 1
        if count > MAX_MEMBERS:
            raise ValueError("Archive exceeds member-count limit")
        if (
            member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE}
            or member.size < 0
            or (member.isdir() and member.size)
            or (not member.isdir() and member.name.endswith("/"))
        ):
            raise ValueError(
                "Archive contains an extension, sparse, link, or special member"
            )
        padded = (
            (member.size + tarfile.BLOCKSIZE - 1)
            // tarfile.BLOCKSIZE
            * tarfile.BLOCKSIZE
        )
        if offset + padded > len(raw) or any(
            view[offset + member.size : offset + padded]
        ):
            raise ValueError("Truncated member or nonzero member padding")
        yield member, view[offset : offset + member.size]
        offset += padded
    raise ValueError("Missing tar terminator")


def package(data: bytes, expected: str, expected_name: str, version: str) -> dict:
    verified = verify_sri(data, expected)
    files: dict[str, bytes] = {}
    executable: set[str] = set()
    native: set[str] = set()
    seen: set[str] = set()
    aliases: set[str] = set()
    digests: dict[str, str] = {}
    root = None
    for member, contents in archive_members(verified):
        member_root, relative = valid_path(member.name)
        if root is None:
            root = member_root
        if member_root != root or (not relative and not member.isdir()):
            raise ValueError("Archive does not use one top-level directory")
        alias = unicodedata.normalize("NFD", relative).casefold()
        if relative in seen or alias in aliases:
            raise ValueError("Archive contains duplicate or aliased member paths")
        seen.add(relative)
        aliases.add(alias)
        if member.isdir():
            continue
        if member.mode & 0o111:
            executable.add(relative)
        if Path(relative).suffix.lower() in EXEC_SUFFIXES:
            native.add(relative)
        digests[relative] = hashlib.sha256(contents).hexdigest()
        if (
            relative == "package.json"
            or Path(relative).suffix.lower() in SOURCE_SUFFIXES
        ):
            files[relative] = contents.tobytes()
    manifest = json.loads(files.get("package.json", b"{}"))
    if (
        not isinstance(manifest, dict)
        or manifest.get("name") != expected_name
        or manifest.get("version") != version
    ):
        raise ValueError("Archive manifest does not match requested package identity")
    signals: dict[tuple[str, str, str], dict] = {}
    match_count = 0
    for filename, contents in files.items():
        if filename == "package.json":
            continue
        text = contents.decode("utf-8", errors="replace")
        for category, pattern in PATTERNS.items():
            previous = 0
            line = 1
            for match in pattern.finditer(text):
                line += text.count("\n", previous, match.start())
                previous = match.start()
                match_count += 1
                if match_count > MAX_MATCHES:
                    raise ValueError("Archive exceeds static-match limit")
                token = match.group(0).strip()[:256]
                key = category, filename, token
                if key not in signals:
                    signals[key] = {
                        "category": category,
                        "file": filename,
                        "line": line,
                        "signal": token,
                    }
                if len(signals) > MAX_SIGNALS:
                    raise ValueError("Archive exceeds static-signal limit")
    return {
        "manifest": manifest,
        "signals": signals,
        "digests": digests,
        "native": native,
        "executable": executable,
        "members": len(seen),
    }


def changed_map(old: dict, new: dict) -> dict:
    return {
        key: {"old": old.get(key), "new": new.get(key)}
        for key in sorted(old.keys() | new.keys())
        if old.get(key) != new.get(key)
    }


def capability_text(value: object) -> bool:
    return isinstance(value, str) and len(value) <= MAX_CAPABILITY_TEXT


def capability_map(value: object) -> dict:
    if (
        not isinstance(value, dict)
        or len(value) > MAX_CAPABILITY_ENTRIES
        or not all(
            capability_text(key) and capability_text(item)
            for key, item in value.items()
        )
    ):
        raise ValueError("Malformed or oversized manifest capability map")
    return value


def manifest_capabilities(manifest: dict) -> dict:
    scripts = manifest.get("scripts", {})
    if not isinstance(scripts, dict) or len(scripts) > MAX_CAPABILITY_ENTRIES:
        raise ValueError("Malformed or oversized manifest scripts")
    lifecycle = capability_map(
        {key: scripts[key] for key in LIFECYCLE if key in scripts}
    )
    bins = manifest.get("bin", {})
    if isinstance(bins, str):
        bins = {manifest["name"]: bins}
    platform = {key: manifest[key] for key in ("os", "cpu", "libc") if key in manifest}
    for item in platform.values():
        if not (
            capability_text(item)
            or isinstance(item, list)
            and len(item) <= MAX_CAPABILITY_ENTRIES
            and all(capability_text(value) for value in item)
        ):
            raise ValueError("Malformed or oversized platform constraint")
    return {
        "lifecycle": lifecycle,
        "bin": capability_map(bins),
        "optionalDependencies": capability_map(
            manifest.get("optionalDependencies", {})
        ),
        "platform": platform,
    }


def compare(old: dict, new: dict) -> dict:
    a, b = old["manifest"], new["manifest"]
    if a["name"] != b["name"]:
        raise ValueError("Package identity changed")
    old_caps, new_caps = manifest_capabilities(a), manifest_capabilities(b)
    new_signals = [
        new["signals"][key]
        for key in sorted(new["signals"].keys() - old["signals"].keys())
    ]
    removed = [
        old["signals"][key]
        for key in sorted(old["signals"].keys() - new["signals"].keys())
    ]
    names = old["digests"].keys() | new["digests"].keys()
    changed_files = [
        {
            "file": name,
            "status": "added"
            if name not in old["digests"]
            else "removed"
            if name not in new["digests"]
            else "modified",
            "old_categories": sorted({k[0] for k in old["signals"] if k[1] == name}),
            "new_categories": sorted({k[0] for k in new["signals"] if k[1] == name}),
        }
        for name in sorted(names)
        if old["digests"].get(name) != new["digests"].get(name)
    ]
    return {
        "package": a["name"],
        "old_version": a.get("version"),
        "new_version": b.get("version"),
        "manifest_changes": {
            key: changed_map(old_caps[key], new_caps[key])
            for key in old_caps
            if old_caps[key] != new_caps[key]
        },
        "new_native_or_wasm": sorted(new["native"] - old["native"]),
        "new_executable_members": sorted(new["executable"] - old["executable"]),
        "new_static_signals": new_signals,
        "removed_static_signals": removed,
        "changed_files": changed_files,
        "archive_members": {"old": old["members"], "new": new["members"]},
        "interpretation": "Signals are review hints, not proof of behavior, safety, or provenance.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", help="npm package name")
    parser.add_argument("old_version")
    parser.add_argument("new_version")
    parser.add_argument(
        "--old-integrity", required=True, help="SRI from the old reviewed lockfile"
    )
    parser.add_argument(
        "--new-integrity", required=True, help="SRI from the new reviewed lockfile"
    )
    args = parser.parse_args()
    try:
        result = compare(
            package(
                download(args.name, args.old_version),
                args.old_integrity,
                args.name,
                args.old_version,
            ),
            package(
                download(args.name, args.new_version),
                args.new_integrity,
                args.name,
                args.new_version,
            ),
        )
        output = json.dumps(
            {"status": "inspected", **result}, indent=2, ensure_ascii=True
        )
    except (
        EOFError,
        RecursionError,
        TypeError,
        ValueError,
        OSError,
        tarfile.TarError,
        urllib.error.URLError,
        zlib.error,
    ) as error:
        print(
            json.dumps(
                {"status": "uninspected", "reason": str(error)}, ensure_ascii=True
            )
        )
        raise SystemExit(1) from error
    print(output)


if __name__ == "__main__":
    main()
