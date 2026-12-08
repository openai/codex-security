"""Read optional checkout owner suggestions from the packaged verifier."""

import json
import os
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any


def _read_owner_results(
    findings: list[dict[str, Any]], repository: Path, revision: str, warnings: list[str]
) -> tuple[str, bool]:
    """Return verifier output, including complete records emitted before a timeout."""
    helper = Path(__file__).resolve().parents[1] / "mcp" / "scan-owners.mjs"
    try:
        result = subprocess.run(
            [os.environ["CODEX_MCP_NODE_PATH"], str(helper), str(repository), revision],
            input=json.dumps(findings),
            capture_output=True,
            encoding="utf-8",
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        warnings.append("Optional owner verification timed out")
        return (error.stdout or b"").decode("utf-8", errors="replace"), False
    if result.returncode:
        warnings.append(
            f"Optional owner verification stopped: {result.stderr.strip() or result.returncode}"
        )
    return result.stdout, result.returncode == 0


def verified_owner_results(
    findings: list[dict[str, Any]],
    repository: Path | None,
    target: dict[str, Any],
    warnings: list[str],
) -> Iterator[tuple[dict[str, Any], str, Any]]:
    """Yield complete, matched records even if the verifier timed out."""
    # Only the checkout verifier may populate the report. Preserve the optional scan hint.
    for finding in findings:
        extensions = finding.get("extensions")
        hint = extensions.get("ownerSuggestion") if isinstance(extensions, dict) else None
        if isinstance(hint, dict):
            hint.pop("suggestions", None)
            hint.pop("revision", None)
            if not hint:
                del extensions["ownerSuggestion"]
    if not findings or repository is None or target.get("kind") != "git_revision":
        return
    revision = target["revision"]
    output, complete = _read_owner_results(findings, repository, revision, warnings)
    by_occurrence = {finding["occurrenceId"]: finding for finding in findings}
    *records, tail = output.split("\n")
    for line in records:
        item = json.loads(line)
        finding = by_occurrence.pop(item["occurrenceId"])
        if item["findingId"] != finding["findingId"]:
            raise ValueError("Owner result identities differ from the scan")
        if item.get("warning"):
            warnings.append(f"Owner verification for {item['occurrenceId']}: {item['warning']}")
        if item["status"] == "error":
            warnings.append(f"Skipped owner for {item['occurrenceId']}: {item['reason']}")
            continue
        yield finding, revision, item["suggestions"]
    if tail:
        raise ValueError("Incomplete owner result")
    if by_occurrence and complete:
        warnings.append(f"Owner verifier omitted results for {len(by_occurrence)} findings")
