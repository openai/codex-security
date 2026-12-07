#!/usr/bin/env python3
"""Reproduce the universal plugin test lock with its recorded artifact cutoff."""

import argparse
import datetime as dt
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[2]
SOURCE = ROOT / "plugins/codex-security/requirements-test.txt"
LOCK = SOURCE.with_name("requirements-test.lock.txt")
COMPILER = SCRIPT.with_name("requirements-lock-compiler.txt")
COOLDOWN = dt.timedelta(days=7)
TIMESTAMP = "%Y-%m-%dT%H:%M:%SZ"
REQUIREMENT = re.compile(r"[A-Za-z0-9_.-]+==[A-Za-z0-9_.+!-]+(?:\s*;\s*.+)?")
UPDATE = f"python {SCRIPT.relative_to(ROOT).as_posix()} update"
HEADER = f"# Regenerate: {UPDATE} --cutoff "


def source_pins() -> str:
    data = SOURCE.read_bytes()
    # pip also reads the source as a constraints file. Exclude directives that
    # change how pip interprets it relative to the resolver's input.
    for line in data.split(b"\n", 2)[:2]:
        if line.startswith(b"#") and re.search(rb"coding[:=]\s*[-\w.]+", line):
            raise ValueError(f"{SOURCE} must use UTF-8 without a coding declaration")
    pins = []
    for raw in data.decode("utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if (
            not REQUIREMENT.fullmatch(line)
            or re.search(r"\$\{[A-Z0-9_]+\}", line)
            or any(token.startswith("-") for token in shlex.split(line))
        ):
            raise ValueError(f"Expected an exact source pin and optional marker, got: {line}")
        pins.append(line)
    return "\n".join(pins) + "\n"


def compile_lock(cutoff: str, offline: bool = False) -> bytes:
    date = dt.datetime.strptime(cutoff, TIMESTAMP).replace(tzinfo=dt.timezone.utc)
    if date + COOLDOWN > dt.datetime.now(dt.timezone.utc):
        raise ValueError("Artifact cutoff must be at least seven days old")
    expected = re.search(r"^uv==(\S+)", COMPILER.read_text(), re.MULTILINE)
    version = subprocess.check_output(["uv", "--version"], text=True).split()[1]
    if not expected or version != expected[1]:
        raise ValueError(f"Install the uv version pinned in {COMPILER.relative_to(ROOT)}")
    # The first-party exemption covers releases available at generation time.
    generated = (date + COOLDOWN).strftime(TIMESTAMP)
    command = [
        "uv",
        "--no-config",
        "--no-python-downloads",
        "pip",
        "compile",
        "--universal",
        "--python-version",
        "3.10",
        "--no-build",
        "--generate-hashes",
        "--no-header",
        "--no-annotate",
        "--exclude-newer",
        cutoff,
        "--exclude-newer-package",
        f"openai={generated}",
    ]
    if offline:
        command.append("--offline")
    pins = source_pins()
    resolved = subprocess.check_output([*command, "-"], input=pins.encode())
    return f"{HEADER}{cutoff}\n\n".encode() + resolved


def check(offline: bool = False) -> None:
    current = LOCK.read_bytes()
    header = current.partition(b"\n")[0].decode("utf-8")
    if not header.startswith(HEADER):
        raise ValueError(f"Missing artifact cutoff. Regenerate with {UPDATE}")
    if current != compile_lock(header.removeprefix(HEADER), offline):
        raise ValueError(
            f"Dependency lock differs from the resolved graph. Regenerate with {UPDATE}"
        )
    print("Verified the universal Python test dependency lock")


def update(cutoff: str | None) -> None:
    if cutoff is None:
        cutoff = (dt.datetime.now(dt.timezone.utc) - COOLDOWN).strftime(TIMESTAMP)
    resolved = compile_lock(cutoff)
    with tempfile.TemporaryDirectory(dir=LOCK.parent) as directory:
        candidate = Path(directory) / LOCK.name
        candidate.write_bytes(resolved)
        candidate.replace(LOCK)
    print(f"Updated {LOCK}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("check")
    verify.add_argument(
        "--offline", action="store_true", help="resolve from the populated uv cache"
    )
    regenerate = commands.add_parser("update")
    regenerate.add_argument("--cutoff", help="fixed UTC cutoff, defaults to seven days ago")
    args = parser.parse_args()
    try:
        if args.command == "update":
            update(args.cutoff)
        else:
            check(args.offline)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"Python dependency lock check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
