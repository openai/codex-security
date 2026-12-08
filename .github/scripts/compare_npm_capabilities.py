#!/usr/bin/env python3
"""Compare two npm archives using integrity values from reviewed lockfiles."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import ntpath
import posixpath
import re
import struct
import tarfile
import unicodedata
import urllib.request
import zlib
from collections.abc import Iterable
from http.client import HTTPException
from pathlib import PurePosixPath
from urllib.parse import quote

MAX_COMPRESSED = 16 * 1024 * 1024
MAX_UNCOMPRESSED = 48 * 1024 * 1024
MAX_MANIFEST = 4 * 1024 * 1024
MAX_MEMBERS = 4000
MAX_SIGNALS = 2000
MAX_MATCHES = 10000
MAX_CAPABILITY_ENTRIES = 1000
MAX_CAPABILITY_TEXT = 4096
SOURCE_SUFFIXES = {".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx"}
EXEC_SUFFIXES = {".node", ".so", ".dll", ".dylib", ".exe", ".wasm"}
MACH_O_HEADERS = {
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",  # Mach-O 32-bit
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",  # Mach-O 64-bit
}
NATIVE_HEADERS = MACH_O_HEADERS | {b"\x7fELF", b"\x00asm"}
# Each fat_arch entry contains two CPU fields, the slice offset and size,
# and an alignment field. fat_arch_64 also has a reserved word.
FAT_ARCH_FORMATS = {
    b"\xca\xfe\xba\xbe": ">8xII4x",
    b"\xbe\xba\xfe\xca": "<8xII4x",
    b"\xca\xfe\xba\xbf": ">8xQQ8x",
    b"\xbf\xba\xfe\xca": "<8xQQ8x",
}
NODE_SHEBANG = re.compile(
    rb"^#![ \t]*(?:[^ \t\r\n]*/)?(?:env[ \t]+(?:-S[ \t]+)?)?node(?:js)?(?=[ \t\r\n]|$)"
)
LIFECYCLE = {"prepack", "postpack", "prepublishOnly"} | {
    prefix + event
    for event in ("install", "prepare", "publish", "dependencies")
    for prefix in ("pre", "", "post")
}
DEVICE_NAME = re.compile(
    r"(?:con|prn|aux|nul|conin\$|conout\$|(?:lpt|com)[1-9¹²³]) *(?:\.|$)",
    re.IGNORECASE,
)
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
    return f"https://registry.npmjs.org/{name}/-/{leaf}-{quote(version)}.tgz"


def download(name: str, version: str) -> bytes:
    url = registry_url(name, version)
    with urllib.request.build_opener(NoRedirect).open(url, timeout=30) as response:
        length = response.headers.get("Content-Length")
        if length is not None and int(length) > MAX_COMPRESSED:
            raise ValueError("Archive exceeds compressed-byte limit")
        return response.read(MAX_COMPRESSED + 1)


def verify_sri(data: bytes, expected: str) -> None:
    if len(data) > MAX_COMPRESSED:
        raise ValueError("Archive exceeds compressed-byte limit")
    algorithm, _, encoded = expected.partition("-")
    if algorithm not in {"sha256", "sha512"}:
        raise ValueError("Only SHA-256 and SHA-512 SRI are supported")
    digest = hashlib.new(algorithm, data).digest()
    if encoded != base64.b64encode(digest).decode("ascii"):
        raise ValueError("SRI mismatch")


def valid_path(name: str) -> tuple[str, str]:
    parts = name.split("/")
    if (
        len(name.encode("utf-8")) > 256
        or re.search(r'[\\:<>"|?*\x00-\x1f\x7f]', name)
        or any(not p or p.endswith((".", " ")) or DEVICE_NAME.match(p) for p in parts)
    ):
        raise ValueError("Archive member has an invalid or ambiguous path")
    return parts[0], "/".join(parts[1:])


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
    header_number(header[100:108], required=True)  # mode
    header_number(header[124:136], required=True)  # size
    header_number(header[136:148])  # mtime
    for start in (108, 116, 329, 337):  # uid, gid, devmajor, devminor
        header_number(header[start : start + 8])
    stored = header_number(header[148:156], required=True)
    if stored != sum(header[:148]) + 8 * ord(" ") + sum(header[156:]):
        raise ValueError("Invalid unsigned tar checksum")


def gunzip(data: bytes) -> memoryview:
    # Node stops decoding gzip at a zero byte after a complete member.
    # Feed small chunks to bound copies of unused_data for adjacent members.
    stream = zlib.decompressobj(wbits=31)
    raw = bytearray()
    for offset in range(0, len(data), 8192):
        chunk = data[offset : offset + 8192]
        while chunk:
            if stream.eof:
                if chunk[0] == 0:
                    if any(chunk) or any(memoryview(data)[offset + 8192 :]):
                        raise ValueError("Nonzero data after gzip padding")
                    return memoryview(raw)
                stream = zlib.decompressobj(wbits=31)
            raw.extend(stream.decompress(chunk, MAX_UNCOMPRESSED + 1 - len(raw)))
            if len(raw) > MAX_UNCOMPRESSED:
                raise ValueError("Archive exceeds decompressed-byte limit")
            chunk = stream.unused_data
    if not stream.eof:
        raise ValueError("Truncated gzip stream")
    return memoryview(raw)


def archive_members(data: bytes):
    raw = gunzip(data)
    if len(raw) % tarfile.BLOCKSIZE:
        raise ValueError("Truncated tar block")
    offset = count = 0
    zero = bytes(tarfile.BLOCKSIZE)
    while offset < len(raw):
        header = bytes(raw[offset : offset + tarfile.BLOCKSIZE])
        offset += tarfile.BLOCKSIZE
        if header == zero:
            if raw[offset : offset + tarfile.BLOCKSIZE] != zero or any(
                raw[offset + tarfile.BLOCKSIZE :]
            ):
                raise ValueError("Invalid tar terminator or nonzero trailing data")
            return
        validate_header(header)
        member = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
        count += 1
        if count > MAX_MEMBERS:
            raise ValueError("Archive exceeds member-count limit")
        if (
            member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE}
            or (member.isdir() and member.size)
            or (not member.isdir() and member.name.endswith("/"))
        ):
            raise ValueError(
                "Archive contains an extension, sparse, link, or special member"
            )
        padded = member.size + (-member.size % tarfile.BLOCKSIZE)
        if offset + padded > len(raw) or any(
            raw[offset + member.size : offset + padded]
        ):
            raise ValueError("Truncated member or nonzero member padding")
        yield member, raw[offset : offset + member.size]
        offset += padded
    raise ValueError("Missing tar terminator")


def reject_constant(value: str):
    raise ValueError(f"Invalid JSON constant {value}")


def native_header(contents: memoryview) -> bool:
    magic = bytes(contents[:4])
    if magic in NATIVE_HEADERS:
        return True
    if magic in FAT_ARCH_FORMATS and len(contents) >= 8:
        # Java class files share the fat magic. Require a complete architecture
        # table with a Mach-O slice. The loader selects by CPU architecture.
        fmt = FAT_ARCH_FORMATS[magic]
        count = struct.unpack_from(fmt[0] + "I", contents, 4)[0]
        table_end = 8 + count * struct.calcsize(fmt)
        if count == 0 or table_end > len(contents):
            return False
        return any(
            offset >= table_end
            and size >= 4
            and offset + size <= len(contents)
            and bytes(contents[offset : offset + 4]) in MACH_O_HEADERS
            for offset, size in struct.iter_unpack(fmt, contents[8:table_end])
        )
    if contents[:2] == b"MZ" and len(contents) >= 64:
        offset = int.from_bytes(contents[60:64], "little")
        return contents[offset : offset + 4] == b"PE\0\0"
    return False


def package_files(data: bytes):
    """Index paths once, rejecting ambiguous layouts before interpreting any file."""
    paths, files, executable = {}, {}, set()
    root = None
    for member, contents in archive_members(data):
        member_root, relative = valid_path(member.name)
        if root is None:
            root = member_root
        if member_root != root or (not relative and not member.isdir()):
            raise ValueError("Archive does not use one top-level directory")
        alias = unicodedata.normalize("NFD", relative).casefold()
        if alias in paths:
            raise ValueError("Archive contains duplicate or aliased member paths")
        paths[alias] = relative
        if member.isfile():
            files[relative] = contents
            if member.mode & 0o111:
                executable.add(relative)
    for path in paths:
        while "/" in path:
            path = path.rsplit("/", 1)[0]
            if paths.get(path) in files:
                raise ValueError("Archive uses a file as a directory")
    return paths.values(), files, executable


def package(data: bytes, expected: str, expected_name: str, version: str) -> dict:
    verify_sri(data, expected)
    members, files, executable = package_files(data)
    manifest_data = files.get("package.json")
    if manifest_data is None:
        raise ValueError("Missing package.json")
    if len(manifest_data) > MAX_MANIFEST:
        raise ValueError("Archive exceeds manifest-byte limit")
    manifest = json.loads(
        str(manifest_data, "utf-8-sig"), parse_constant=reject_constant
    )
    if (
        not isinstance(manifest, dict)
        or manifest.get("name") != expected_name
        or manifest.get("version") != version
    ):
        raise ValueError("Archive manifest does not match requested package identity")
    capabilities = manifest_capabilities(manifest, members, files)
    signals, categories = source_indicators(files)
    return {
        "name": expected_name,
        "version": version,
        "capabilities": capabilities,
        "signals": signals,
        "digests": {
            name: hashlib.sha256(data).hexdigest() for name, data in files.items()
        },
        "native": {
            name
            for name, data in files.items()
            if PurePosixPath(name).suffix.lower() in EXEC_SUFFIXES
            or native_header(data)
        },
        "executable": executable,
        "members": len(members),
        "categories": categories,
    }


def source_indicators(files: dict[str, memoryview]):
    signals: dict[tuple[str, str, str], dict] = {}
    categories: dict[str, set[str]] = {}
    match_count = 0
    for filename, contents in files.items():
        suffix = PurePosixPath(filename).suffix.lower()
        if suffix not in SOURCE_SUFFIXES and not NODE_SHEBANG.match(contents):
            continue
        text = str(contents, "utf-8", "replace")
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
                    categories.setdefault(filename, set()).add(category)
                    signals[key] = {
                        "category": category,
                        "file": filename,
                        "line": line,
                        "signal": token,
                    }
                if len(signals) > MAX_SIGNALS:
                    raise ValueError("Archive exceeds static-signal limit")
    return signals, categories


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


def bin_path(path: str) -> str:
    if not capability_text(path) or "\0" in path:
        raise ValueError("Malformed or oversized bin path")
    # npm normalizes separators and resolves components from the package root.
    path = path.replace("\\", "/").replace(":", "/")
    return posixpath.normpath("/" + path).lstrip("/")


def directory_commands(directory: str, members: Iterable[str]):
    prefix = posixpath.join(bin_path(directory), "")
    # npm expands directories.bin with glob("**"), including implicit folders.
    for path in members:
        if not path.startswith(prefix):
            continue
        parent = prefix
        for name in path[len(prefix) :].split("/"):
            if not name or name.startswith("."):
                break
            yield name, parent + name
            parent += name + "/"


def normalized_commands(pairs) -> dict:
    commands = {}
    for name, path in pairs:
        command = posixpath.basename(bin_path(name))
        target = bin_path(path)
        if not command or not target:
            continue
        # npm can drop __proto__ when assigning a normalized name to a JS object.
        if command == "__proto__" or (
            command in commands and commands[command] != target
        ):
            raise ValueError(f"Ambiguous npm command: {command}")
        commands[command] = target
        if len(commands) > MAX_CAPABILITY_ENTRIES:
            raise ValueError("Oversized npm command map")
    return commands


def array_commands(entries: list[str]) -> dict:
    if not all(capability_text(entry) for entry in entries):
        raise ValueError("Malformed or oversized bin path")

    # npm takes the platform basename before resolving dot components.
    posix = normalized_commands(
        (posixpath.basename(entry.rstrip("/")), entry) for entry in entries
    )
    windows = normalized_commands(
        (ntpath.basename(entry.rstrip("/\\")), entry) for entry in entries
    )
    if posix != windows:
        raise ValueError("Ambiguous npm command names across platforms")
    return posix


def command_capabilities(manifest: dict, members: Iterable[str]) -> dict:
    bins = manifest.get("bin", "")
    if isinstance(bins, str):
        commands = normalized_commands([(manifest["name"], bins)])
    elif isinstance(bins, list) and len(bins) <= MAX_CAPABILITY_ENTRIES:
        commands = array_commands(bins)
    else:
        commands = normalized_commands(capability_map(bins).items())
    directories = manifest.get("directories")
    fallback = {}
    if not commands and isinstance(directories, dict) and directories.get("bin"):
        commands = normalized_commands(directory_commands(directories["bin"], members))
        # npm versions differ on whether binDir runs before or after bin.
        # Surface declaration changes even if the expanded targets stay equal.
        fallback = {
            "directory": directories["bin"],
            "requiresEmptyBinRemoval": bins != "",
        }
    # npm resolves aliases in declaration order, so reordering can change links.
    declaration = manifest.get("bin")
    if isinstance(declaration, dict):
        declaration = {"entries": list(declaration.items())}
    return {
        "bin": commands,
        "binDirectory": fallback,
        "declarations": {"bin": declaration},
    }


def manifest_capabilities(manifest: dict, members: Iterable[str], files: dict) -> dict:
    scripts = manifest.get("scripts", {})
    if not isinstance(scripts, dict) or len(scripts) > MAX_CAPABILITY_ENTRIES:
        raise ValueError("Malformed or oversized manifest scripts")
    lifecycle = capability_map(
        {key: scripts[key] for key in LIFECYCLE if key in scripts}
    )
    if (
        "binding.gyp" in files
        and manifest.get("gypfile") is not False
        and not scripts.get("preinstall")
        and not scripts.get("install")
    ):
        lifecycle["install"] = "node-gyp rebuild"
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
        **command_capabilities(manifest, members),
        "optionalDependencies": capability_map(
            manifest.get("optionalDependencies", {})
        ),
        "platform": platform,
    }


def compare(old: dict, new: dict) -> dict:
    if old["name"] != new["name"]:
        raise ValueError("Package identity changed")
    old_caps, new_caps = old["capabilities"], new["capabilities"]

    def added_signals(before, after):
        return [after[k] for k in sorted(after.keys() - before.keys())]

    names = old["digests"].keys() | new["digests"].keys()
    changed_files = [
        {
            "file": name,
            "status": "added"
            if name not in old["digests"]
            else "removed"
            if name not in new["digests"]
            else "modified",
            "old_categories": sorted(old["categories"].get(name, ())),
            "new_categories": sorted(new["categories"].get(name, ())),
        }
        for name in sorted(names)
        if old["digests"].get(name) != new["digests"].get(name)
    ]
    return {
        "package": old["name"],
        "old_version": old["version"],
        "new_version": new["version"],
        "manifest_changes": {
            key: changed_map(old_caps[key], new_caps[key])
            for key in old_caps
            if old_caps[key] != new_caps[key]
        },
        "new_native_or_wasm": sorted(new["native"] - old["native"]),
        "new_executable_members": sorted(new["executable"] - old["executable"]),
        "new_static_signals": added_signals(old["signals"], new["signals"]),
        "removed_static_signals": added_signals(new["signals"], old["signals"]),
        "changed_files": changed_files,
        "archive_members": {"old": old["members"], "new": new["members"]},
        "interpretation": "Use these literal signals to prioritize source review.",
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

    def inspect(version, integrity):
        return package(download(args.name, version), integrity, args.name, version)

    try:
        result = compare(
            inspect(args.old_version, args.old_integrity),
            inspect(args.new_version, args.new_integrity),
        )
        output = json.dumps({"status": "inspected", **result}, indent=2)
    except (
        HTTPException,
        RecursionError,
        TypeError,
        ValueError,
        OSError,
        tarfile.TarError,
        zlib.error,
    ) as error:
        print(json.dumps({"status": "uninspected", "reason": str(error)}))
        raise SystemExit(1) from error
    print(output)


if __name__ == "__main__":
    main()
