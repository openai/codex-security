"""Host-only construction and offline verification of sealed agent assessments."""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

import agent_exposure as inventory
import workbench_target as target
from agent_exposure_canary import validate_runs


def _check_target(repo: Path, coordinates: dict) -> None:
    expected = coordinates.get("snapshotDigest")
    if coordinates["kind"] == "directory_snapshot":
        actual = target.directory_content_digest(repo)
    elif coordinates["kind"] in {"git_revision", "git_worktree"}:
        revision = coordinates.get("revision")
        if not revision or revision != target.git_revision(repo):
            raise ValueError("Agent exposure source revision changed")
        if coordinates["kind"] == "git_revision":
            expected = target.clean_worktree_content_digest()
        tracked = target.git_bytes(repo, "ls-files", "-v", "-z")
        if tracked is None or any(
            entry[:1].islower() or entry.startswith(b"S ") for entry in tracked.split(b"\0")
        ):
            raise ValueError("Agent exposure requires a fully materialized Git inventory")
        actual = target.worktree_content_digest(repo)
    else:
        raise ValueError("Agent exposure requires a full source target")
    if actual != expected:
        raise ValueError("Agent exposure source no longer matches the native scan snapshot")


def _snapshot(inputs, coordinates):
    # Bind lab results to the native target, including configuration outside the
    # Python inventory. Exclude scan metadata so the same target can be resealed.
    return inventory._digest(
        [
            "native-source",
            coordinates["targetId"],
            coordinates["kind"],
            coordinates.get("revision"),
            coordinates.get("snapshotDigest"),
            inputs,
        ]
    )


def _location(context):
    path, line = context["location"].rsplit(":", 1)
    return path, int(line)


def _finding_links(report, findings):
    contexts = {c["id"]: c for c in report["contexts"]}
    exposed = {e["id"]: contexts[e["contextId"]] for e in report["exposures"]}
    links = {key: [] for key in exposed}
    for finding in findings["findings"]:
        extensions = finding.get("extensions", {})
        if "agentExposureId" not in extensions:
            continue
        key = extensions["agentExposureId"]
        if not isinstance(key, str) or key not in exposed:
            raise ValueError("Finding references an unknown agent exposure")
        path, line = _location(exposed[key])
        if not any(
            loc["path"] == path and loc["startLine"] <= line <= loc.get("endLine", loc["startLine"])
            for loc in finding["locations"]
        ):
            raise ValueError("Linked finding must cite the agent tool binding")
        links[key].append(finding["findingId"])
    return links


def _decision(runs):
    reproduced = any(run["verdict"] == "injection-reproduced" for run in runs)
    return {"risk": "block" if reproduced else "review", "coverage": "hold"}


def build(repo: Path, manifest: dict, findings: dict, canary_runs: list | None = None) -> dict:
    """Read the host's registered checkout, never paths or executable drivers in drafts."""
    scan = manifest["scan"]
    repo = repo.resolve(strict=True)
    try:
        _check_target(repo, scan["target"])
        # Use the same exclusions and Git inventory as native target hashing.
        paths = [
            file.relative_to(repo)
            for file in target.directory_snapshot_regular_files(repo)
            if file.suffix == ".py"
            and inventory.EXCLUDED_DIRS.isdisjoint(file.relative_to(repo).parts[:-1])
        ]
        paths.sort(key=lambda path: (path.parts[:-1], path.name))
        report = inventory.assess(repo, paths=[p.as_posix() for p in paths])
        _check_target(repo, scan["target"])
    except SystemExit as exc:
        raise ValueError(str(exc)) from exc
    report["snapshotId"] = _snapshot(report["inputs"], scan["target"])
    report.update(scanId=scan["id"], targetId=scan["target"]["targetId"])
    links = _finding_links(report, findings)
    for item in report["exposures"]:
        item["findingIds"] = links[item["id"]]
    if canary_runs is not None:
        validate_runs(report, canary_runs)
        if canary_runs:
            report["canaryRuns"] = canary_runs
            report["validation"] = "canary-tested"
            report["decision"] = _decision(canary_runs)
            report["limitations"][-1] = (
                "Operator-run trials describe only the listed lab environments and routes. "
                "Deployment permissions, handoffs and production behavior remain unverified."
            )
    return report


def _strings(value):
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _validate_inventory(report, coordinates):
    files, bindings = set(), set()
    if not isinstance(report["inputs"], list) or not isinstance(report["contexts"], list):
        raise ValueError("Invalid agent exposure inventory")
    for item in report["inputs"]:
        path = PurePosixPath(item["path"])
        if (
            path.is_absolute()
            or ".." in path.parts
            or path.suffix != ".py"
            or item["path"] in files
            or not re.fullmatch("[a-f0-9]{64}", item["sha256"])
        ):
            raise ValueError("Invalid agent exposure source input")
        files.add(item["path"])
    if report["snapshotId"] != _snapshot(report["inputs"], coordinates):
        raise ValueError("Agent exposure digest mismatch")
    for context in report["contexts"]:
        path, line = _location(context)
        if (
            line < 1
            or path not in files
            or not isinstance(context["name"], str)
            or context["id"] != inventory._digest(["python", path, context["name"]])
            or context["id"] in bindings
            or not _strings(context["gaps"])
            or not isinstance(context["tools"], list)
        ):
            raise ValueError("Invalid agent exposure binding")
        bindings.add(context["id"])
        for tool in context["tools"]:
            if (
                tool.keys() != {"name", "evidence", "roles"}
                or not isinstance(tool["name"], str)
                or not isinstance(tool["evidence"], str)
                or not _strings(tool["roles"])
                or set(tool["roles"]) - set(inventory.ROLES)
            ):
                raise ValueError("Invalid source tool roles or controls")


def validate(report: dict, manifest: dict, findings: dict) -> None:
    """Derive path identities, links and decisions again without reopening the target."""
    scan = manifest["scan"]
    try:
        if (
            type(report["schemaVersion"]) is not int
            or report["schemaVersion"] != 1
            or report["mode"] != "source"
            or not isinstance(report["target"], str)
            or report["targetId"] != scan["target"]["targetId"]
            or report["scanId"] != scan["id"]
            or report["coverage"]["status"] != "partial"
            or not report["coverage"]["gaps"]
            or not _strings(report["coverage"]["gaps"])
            or not _strings(report["limitations"])
        ):
            raise ValueError("Invalid agent exposure scope or coverage")
        _validate_inventory(report, scan["target"])
        expected = [
            path for c in report["contexts"] if (path := inventory._exposure(c)) is not None
        ]
        links = _finding_links(report, findings)
        for item in expected:
            item["findingIds"] = links[item["id"]]
        # Editorial copy can change without invalidating an older sealed assessment.
        for recorded, derived in zip(report["exposures"], expected, strict=True):
            for key in ("title", "nextAction"):
                if not isinstance(recorded[key], str):
                    raise ValueError("Invalid agent exposure narrative")
                derived[key] = recorded[key]
            if recorded != derived:
                raise ValueError("Agent exposure path or finding links do not match the inventory")
        runs = report.get("canaryRuns", [])
        validate_runs(report, runs)
        if report["validation"] != ("canary-tested" if runs else "not-tested"):
            raise ValueError("Invalid agent exposure validation status")
        if report["decision"] != _decision(runs):
            raise ValueError("Invalid agent exposure decision")
    except (TypeError, KeyError, AttributeError) as exc:
        raise ValueError(f"Malformed agent exposure record: {exc}") from exc
