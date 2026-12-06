#!/usr/bin/env python3
"""Maintain the universal, hash-pinned plugin test dependency lock."""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import re
import shlex
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "plugins/codex-security/requirements-test.txt"
LOCK = ROOT / "plugins/codex-security/requirements-test.lock.txt"
COOLDOWN = dt.timedelta(days=7)
REQUIREMENT = re.compile(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+!-]+)(?:\s*;\s*(.+))?$")
HASH = re.compile(r"^--hash=sha256:([0-9a-f]{64})$")


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def read_requirements(path: Path) -> str:
    # pip uses coding declarations in the first two LF-delimited lines. An
    # alternate codec can turn a comment into a requirement after verification.
    data = path.read_bytes()
    for line in data.split(b"\n", 2)[:2]:
        if line.startswith(b"#") and re.search(rb"coding[:=]\s*[-\w.]+", line):
            raise ValueError(f"{path} must use UTF-8 without a coding declaration")
    return data.decode("utf-8")


@dataclass
class Entry:
    name: str
    version: str
    marker: str | None
    hashes: set[str] = field(default_factory=set)

    @property
    def key(self) -> tuple[str, str]:
        return canonical(self.name), self.version


def requirement(line: str) -> Entry:
    # pip accepts options such as --hash or -f on requirement lines. Every
    # permitted hash must instead appear alone on a checked continuation line.
    # pip substitutes ${NAME} before parsing options, including inside markers.
    if re.search(r"\$\{[A-Z0-9_]+\}", line):
        raise ValueError("Dependency pins and markers must be independent of the environment")
    if any(token.startswith("-") for token in shlex.split(line)):
        raise ValueError("Pip options are not permitted on dependency pin or marker lines")
    match = REQUIREMENT.fullmatch(line.strip())
    if not match:
        raise ValueError(f"Expected an exact dependency pin, got: {line}")
    return Entry(*match.groups())


def source_entries(text: str) -> list[Entry]:
    return [
        requirement(line)
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def lock_entries(text: str) -> list[Entry]:
    entries: list[Entry] = []
    current: Entry | None = None
    for raw in text.splitlines():
        if raw != raw.rstrip():
            raise ValueError("Trailing whitespace makes pip continuation ambiguous")
        physical = raw.strip()
        continued = physical.endswith("\\")
        line = physical[:-1].strip() if continued else physical
        if current is not None:
            match = HASH.fullmatch(line)
            if not match:
                raise ValueError("A continued dependency must be followed only by hash lines")
            current.hashes.add(match.group(1))
            if not continued:
                current = None
            continue
        if not line or line.startswith("#"):
            if continued:
                raise ValueError("A blank or comment line cannot be continued")
            continue
        if HASH.fullmatch(line):
            raise ValueError("Hash without a continued dependency pin")
        entry = requirement(line)
        if not continued:
            raise ValueError(f"Missing hashes for {entry.name}=={entry.version}")
        entries.append(entry)
        current = entry
    if current is not None:
        raise ValueError("Dependency hash continuation reaches end of file")
    return entries


def check_source(source: list[Entry], locked: list[Entry]) -> None:
    pins = {(item.key, item.marker) for item in locked}
    for direct in source:
        if (direct.key, direct.marker) not in pins:
            raise ValueError(
                f"Lock is missing source pin or marker: {direct.name}=={direct.version}. "
                "Regenerate it with: python .github/scripts/check_python_test_dependencies.py update"
            )


def registry_release(name: str, version: str) -> dict:
    url = "https://pypi.org/pypi/{}/{}/json".format(
        urllib.parse.quote(name, safe=""), urllib.parse.quote(version, safe="")
    )
    with urllib.request.urlopen(url, timeout=30) as response:
        return json.load(response)


def check_release(entry: Entry, now: dt.datetime, fetch=registry_release) -> None:
    release = fetch(canonical(entry.name), entry.version)
    artifacts = {item["digests"]["sha256"]: item for item in release["urls"]}
    unknown = entry.hashes - artifacts.keys()
    if unknown:
        raise ValueError(
            f"{entry.name}=={entry.version} contains {len(unknown)} hash(es) absent from PyPI"
        )
    # Dependabot excludes first-party openai releases from its pip cooldown.
    if canonical(entry.name) == "openai":
        return
    for digest in entry.hashes:
        uploaded = dt.datetime.fromisoformat(
            artifacts[digest]["upload_time_iso_8601"].replace("Z", "+00:00")
        )
        if uploaded > now - COOLDOWN:
            eligible = (uploaded + COOLDOWN).isoformat()
            raise ValueError(
                f"{entry.name}=={entry.version} has an artifact younger than seven days (eligible {eligible})"
            )


def check(offline: bool = False) -> None:
    locked = lock_entries(read_requirements(LOCK))
    check_source(source_entries(read_requirements(SOURCE)), locked)
    if not offline:
        now = dt.datetime.now(dt.timezone.utc)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(check_release, entry, now) for entry in locked]
            for future in futures:
                future.result()
    print(
        f"Verified {len(locked)} hash-pinned Python test dependencies"
        + (" (offline)" if offline else " and their seven-day cooldown")
    )


def update(cutoff: str | None) -> None:
    cutoff = cutoff or (dt.datetime.now(dt.timezone.utc) - COOLDOWN).strftime("%Y-%m-%dT%H:%M:%SZ")
    source = source_entries(read_requirements(SOURCE))
    direct = {item.key: item.marker for item in source}
    with tempfile.TemporaryDirectory(dir=LOCK.parent) as temp:
        output = Path(temp) / "requirements.txt"
        subprocess.run(
            [
                "uv",
                "pip",
                "compile",
                "--universal",
                "--generate-hashes",
                "--no-header",
                "--no-annotate",
                "--no-build",
                "--exclude-newer",
                cutoff,
                "--python-version",
                "3.10",
                "--output-file",
                str(output),
                str(SOURCE),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        lines = read_requirements(output).splitlines()
        for i, raw in enumerate(lines):
            line = raw.strip().removesuffix("\\").strip()
            match = REQUIREMENT.fullmatch(line)
            if match and (marker := direct.get((canonical(match[1]), match[2]))):
                lines[i] = f"{match.group(1)}=={match.group(2)} ; {marker} " + "\\"
        header = [
            "# Universal plugin test dependency lock; do not edit hashes by hand.",
            "# Regeneration requires an installed uv.",
            f"# Regenerate: python .github/scripts/check_python_test_dependencies.py update --cutoff {cutoff}",
            "",
        ]
        candidate = "\n".join(header + lines) + "\n"
        check_source(source, lock_entries(candidate))
        output.write_bytes(candidate.encode())
        output.replace(LOCK)
    print(f"Updated {LOCK}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("check")
    verify.add_argument(
        "--offline", action="store_true", help="check source/lock consistency without PyPI"
    )
    regenerate = commands.add_parser(
        "update", help="regenerate using an installed uv (not needed in CI)"
    )
    regenerate.add_argument(
        "--cutoff",
        help="fixed UTC cutoff for deterministic regeneration; defaults to seven days ago",
    )
    args = parser.parse_args()
    try:
        if args.command == "update":
            update(args.cutoff)
        else:
            check(args.offline)
    except (ValueError, OSError, urllib.error.URLError, subprocess.CalledProcessError) as error:
        print(f"Python dependency lock check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
