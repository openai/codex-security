"""Offline assessment of agent data exposure. Run this plugin helper with python -I -B."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

# Resolve helpers in the trusted plugin, even when launched in isolated mode.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from agent_exposure_report import render_html, render_markdown
from agent_exposure_source import extract
from finalize_scan_contract import open_scan_local_file_descriptor

ROLES = ("untrusted", "private", "outbound")
CONTROLS = {
    "allow": "declared-open",
    "monitor": "declared-open",
    "approval": "approval-required",
    "deny": "declared-denied",
    "unknown": "possible",
}
EXCLUDED_DIRS = {".git", ".hg", ".svn", ".venv", "__pycache__", "node_modules", "venv"}
# ASTs can occupy many times the size of generated Python files.
MAX_INPUT_BYTES = 2 * 1024 * 1024


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _read(root, path, inputs):
    fd = open_scan_local_file_descriptor(root, path, "agent inventory input")
    with os.fdopen(fd, "rb") as file:
        raw = file.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("Input exceeds the 2 MiB parser budget")
    inputs.append({"path": path, "sha256": hashlib.sha256(raw).hexdigest()})
    return raw


def _walk(root, gaps):
    for folder, dirs, files in os.walk(root, onerror=lambda exc: gaps.append(str(exc))):
        parent = Path(folder)
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS)
        for name in dirs.copy():
            child = parent / name
            if child.is_symlink() or child.resolve() != child:
                dirs.remove(name)
                gaps.append(f"{child.relative_to(root).as_posix()}: linked directory skipped.")
        for name in sorted(files):
            if not name.endswith(".py"):
                continue
            yield (parent / name).relative_to(root).as_posix()


def _source(root, inputs, gaps, paths):
    contexts = []
    gaps.append("Source alone cannot establish deployed tool access, audiences or approvals.")
    for path in _walk(root, gaps) if paths is None else paths:
        try:
            bindings = extract(_read(root, path, inputs), path)
        except (OSError, ValueError, SyntaxError, RecursionError, OverflowError) as exc:
            gaps.append(f"{path}: {type(exc).__name__}: {exc}")
            continue
        for context in bindings:
            context["id"] = _digest(["python", path, context["name"]])
            contexts.append(context)
    return contexts


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate snapshot key {key!r}")
        result[key] = value
    return result


def _object(value, fields, where):
    if not isinstance(value, dict) or set(value) - set(fields):
        raise ValueError(f"{where}: expected an object with only {', '.join(fields)}")


def _text(value, where):
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError(f"{where}: expected a nonempty, trimmed string")
    return value


def _array(value, where):
    if not isinstance(value, list):
        raise ValueError(f"{where}: expected an array")
    return value


def _inventory(record, key, actual, gaps):
    seen = set(actual)
    if len(seen) != len(actual):
        raise ValueError(f"{key}: duplicate observed names")
    if key not in record:
        gaps.append(f"{key} missing. Inventory completeness is unknown.")
        return
    names = _array(record[key], key)
    expected = {_text(name, key) for name in names}
    if len(expected) != len(names):
        raise ValueError(f"{key}: duplicate expected names")
    for name in sorted(expected - seen):
        gaps.append(f"{key}: missing {name}.")
    for name in sorted(seen - expected):
        gaps.append(f"{key}: unexpected {name}.")


def _tool(entry, location, gaps):
    _object(entry, ("name", "roles", "audience", "control", "evidence"), location)
    name = _text(entry.get("name"), location)
    roles = _array(entry.get("roles"), location)
    if any(role not in ROLES for role in roles) or len(set(roles)) != len(roles):
        raise ValueError(f"{location}: use distinct roles from {', '.join(ROLES)}")
    evidence = f"{location} (operator declaration)"
    if "evidence" in entry:
        evidence += " — " + _text(entry["evidence"], location)
    tool = {"name": name, "roles": roles, "evidence": evidence}
    if "outbound" in roles:
        control = _text(entry.get("control", "unknown"), location)
        if control not in CONTROLS:
            raise ValueError(f"{location}: invalid outbound control")
        audience = _text(entry.get("audience", "unknown"), location)
        tool.update(control=control, audience=audience)
        if control == "unknown" or audience.lower() == "unknown":
            gaps.append(f"{name}: outbound control or unauthorized audience is unknown.")
    elif "audience" in entry or "control" in entry:
        raise ValueError(f"{location}: only outbound operations have a control or audience")
    return tool


def _snapshot(snapshot, inputs, gaps):
    raw = _read(snapshot.parent.resolve(strict=True), snapshot.name, inputs)
    document = json.loads(raw, object_pairs_hook=_unique_object)
    _object(document, ("schemaVersion", "contexts", "expectedContexts"), "snapshot")
    if type(document.get("schemaVersion")) is not int or document["schemaVersion"] != 1:
        raise ValueError("Expected snapshot schemaVersion 1")
    contexts = []
    for index, item in enumerate(_array(document.get("contexts"), "contexts")):
        location = f"{snapshot.name}#/contexts/{index}"
        _object(item, ("name", "tools", "expectedTools"), location)
        name = _text(item.get("name"), location)
        issues = []
        tools = [
            _tool(entry, f"{location}/tools/{i}", issues)
            for i, entry in enumerate(_array(item.get("tools"), location))
        ]
        _inventory(item, "expectedTools", [t["name"] for t in tools], issues)
        contexts.append(
            {
                "id": _digest(["snapshot", name]),
                "name": name,
                "location": location,
                "tools": tools,
                "gaps": issues,
            }
        )
    _inventory(document, "expectedContexts", [c["name"] for c in contexts], gaps)
    return contexts


def _route(tool):
    audience = tool.get("audience", "unknown")
    control = tool.get("control", "unknown")
    return {
        "sink": tool["name"],
        "audience": audience,
        "control": control,
        "state": "possible" if audience.lower() == "unknown" else CONTROLS[control],
    }


def _exposure(context):
    # Join on a single decision context. Store alternative operations without
    # materializing every permutation of input x private read x output.
    by_role = {role: [] for role in ROLES}
    for tool in context["tools"]:
        for role in tool["roles"]:
            by_role[role].append(tool)
    if not all(by_role.values()):
        return None
    sources = [t["name"] for t in by_role["untrusted"]]
    private = [t["name"] for t in by_role["private"]]
    routes = [_route(tool) for tool in by_role["outbound"]]
    states = {route["state"] for route in routes}
    if "declared-open" in states:
        route = next(r for r in routes if r["state"] == "declared-open")
        title = (
            f"Untrusted content could steer {route['sink']} to disclose data to {route['audience']}"
        )
        action = (
            "Restrict recipients on each open route, or separate the publisher from private data. "
            "Retest denied transfers and an authorized task."
        )
    elif "possible" in states:
        sink = next(r["sink"] for r in routes if r["state"] == "possible")
        title = f"Untrusted content could steer {sink} to disclose data from {private[0]}"
        action = (
            "Verify that the inputs and private results reach the same session. "
            "Check which recipients and payloads each outbound operation permits."
        )
        if "GmailTools" in sources and sink.startswith("GmailTools."):
            title = "Incoming email could steer the agent to send private mailbox content"
            action += (
                " For inbox triage, allow only the required read operations. "
                "If sending is necessary, require review of recipients and message content "
                "on every send and reply operation."
            )
        elif sink in sources:
            action += (
                " An operation that fetches content may also transmit data. "
                "Check model-supplied URLs, query parameters and redirects."
            )
    elif "approval-required" in states:
        title = "Disclosure depends on an approval decision"
        action = (
            "Check that approval binds the exact recipient and payload. "
            "Test rejection and check for alternate routes."
        )
    else:
        title = "Policy declares all listed disclosure routes denied"
        action = "Test denial on every listed route before treating this exposure as mitigated."
    return {
        "id": _digest(["agent-data-exposure", context["id"]]),
        "contextId": context["id"],
        "title": title,
        "sources": sources,
        "privateReads": private,
        "routes": routes,
        "nextAction": action,
    }


def assess(target: Path, snapshot: Path | None = None, *, paths: list[str] | None = None) -> dict:
    target = target.resolve(strict=True)
    if not target.is_dir():
        raise ValueError("Target must be a directory")
    inputs, gaps = [], []
    if snapshot is None:
        mode = "source"
        contexts = _source(target, inputs, gaps, paths)
        limits = [
            (
                "Python tool bindings and role hints only. Names do not establish data "
                "sensitivity, effective permissions or agent behavior."
            ),
            "Excluded directories: " + ", ".join(sorted(EXCLUDED_DIRS)) + ".",
        ]
    else:
        mode = "snapshot"
        contexts = _snapshot(snapshot, inputs, gaps)
        limits = [
            (
                "Only the supplied snapshot was assessed. Context, permissions and controls are "
                "operator assertions. Source and deployment were not checked."
            )
        ]
    if not contexts:
        gaps.append("No agent contexts inventoried.")
    for context in contexts:
        context["gaps"].extend(
            f"{tool['name']}: capabilities unclassified."
            for tool in context["tools"]
            if not tool["roles"]
        )
    exposures = [e for c in contexts if (e := _exposure(c)) is not None]
    incomplete = bool(gaps or any(c["gaps"] for c in contexts))
    states = {r["state"] for e in exposures for r in e["routes"]}
    if "declared-open" in states:
        risk = "block"
    elif incomplete or states & {"possible", "approval-required"}:
        risk = "review"
    else:
        risk = "no-open-path"
    return {
        "schemaVersion": 1,
        "target": target.name,
        "mode": mode,
        "snapshotId": _digest([mode, inputs]),
        "inputs": inputs,
        "contexts": contexts,
        "exposures": exposures,
        "coverage": {"status": "partial" if incomplete else "declared", "gaps": gaps},
        "decision": {"risk": risk, "coverage": "hold" if incomplete else "pass"},
        "validation": "not-tested",
        "limitations": [
            *limits,
            (
                "No handoffs or transfers between contexts were analyzed. "
                "No agent was run and no disclosure or mitigation was verified."
            ),
        ],
    }


def write_reports(output: Path, report: dict) -> None:
    files = {
        "report.html": render_html(report),
        "report.md": render_markdown(report),
        "agent-exposures.json": json.dumps(report, indent=2) + "\n",
    }
    if os.name == "nt":
        from windows_scan_local_files import create_private_directory

        create_private_directory(output, exist_ok=False, scan_output=True)
    else:
        output.mkdir(mode=0o700)
    for name, content in files.items():
        with (output / name).open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(content)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--snapshot", type=Path)
    args = parser.parse_args()
    try:
        target = args.target.resolve(strict=True)
        output = args.output.parent.resolve(strict=True) / args.output.name
        if output.is_relative_to(target):
            raise ValueError("Choose a new output directory outside the target")
        report = assess(target, args.snapshot)
        write_reports(output, report)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"Agent exposure assessment failed: {ascii(str(exc))}", file=sys.stderr)
        return 2
    print(json.dumps({"output": str(output), "decision": report["decision"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
