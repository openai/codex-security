"""Keep review bookkeeping separate from published scan results."""

from __future__ import annotations

import argparse
import copy
import json
from typing import Any


def finalized_deferred_review(
    stored: str | None, manifest_digest: str | None
) -> list[dict[str, Any]] | None:
    """Read deferred work recorded by the workbench for this sealed manifest."""
    return deferred_review(finalized_review(stored, manifest_digest))


def finalized_review(stored: str | None, manifest_digest: str | None) -> dict[str, Any] | None:
    """Return only the workbench review bound to the recorded seal."""
    if stored is None or manifest_digest is None:
        return None
    try:
        receipt = json.loads(stored)
    except (ValueError, RecursionError):
        return None
    if not isinstance(receipt, dict) or receipt.get("manifestDigest") != manifest_digest:
        return None
    return receipt


def deferred_review(state: Any) -> list[dict[str, Any]] | None:
    """Return deferred work from a validated review document or completion record."""
    deferred = state.get("deferred") if isinstance(state, dict) else None
    if isinstance(deferred, list) and all(
        isinstance(row, dict)
        and isinstance(row.get("reason"), str)
        and isinstance(row.get("paths", []), list)
        and all(isinstance(path, str) for path in row.get("paths", []))
        for row in deferred
    ):
        return deferred
    return None


def uses_legacy_review(scan: dict[str, Any]) -> bool:
    """Return whether the manifest points to separate coverage or predates inline review metadata."""
    return "coverageRef" in scan or ("reviewState" not in scan and "review" not in scan)


def deferred_review_count(
    scan: dict[str, Any], coverage: dict[str, Any], saved_count: int | None = None
) -> int | None:
    if "coverageRef" in scan:
        return len(coverage.get("deferred", []))
    return scan.get("review", {}).get("deferredCount", saved_count)


def review_summary(state: dict[str, Any]) -> dict[str, Any]:
    """Return the excluded path patterns in the compact form stored on the scan manifest."""
    return {
        "excludedPaths": [item["pattern"] for item in state.get("explicitExclusions", [])],
    }


def review_state(scan: dict[str, Any]) -> dict[str, Any]:
    """Build the recovery coverage record from inline manifest metadata.

    Copy the saved review state, deriving exclusions from the summary when needed,
    and attach the inventory strategy and scope for this scan.
    """
    summary = scan.get("review", {})
    state = copy.deepcopy(scan.get("reviewState", {}))
    mode = scan.get("mode", "repository")
    state.setdefault("surfaces", [])
    state.setdefault("deferred", [])
    state.setdefault(
        "explicitExclusions",
        [
            {"pattern": path, "reason": "Excluded from review"}
            for path in summary.get("excludedPaths", [])
        ],
    )
    state.update(
        documentType="codex-security.coverage",
        schemaVersion="1.0",
        scanId=scan.get("id"),
        mode=mode,
        inventoryStrategy="scoped_path"
        if mode == "scoped_path"
        else "diff"
        if mode in {"diff", "commit", "branch_diff", "working_tree"}
        else "repository",
        includePaths=copy.deepcopy(scan.get("scope", {}).get("includePaths", [])),
        excludePaths=copy.deepcopy(scan.get("scope", {}).get("excludePaths", [])),
    )
    return state


def checkpoint_review_state(state: dict[str, Any]) -> dict[str, Any]:
    """Copy the review data needed for recovery, omitting per-surface risk areas and report metadata."""
    return {
        "surfaces": [
            {key: copy.deepcopy(value) for key, value in item.items() if key != "riskArea"}
            for item in state.get("surfaces", [])
        ],
        "explicitExclusions": copy.deepcopy(state.get("explicitExclusions", [])),
        "deferred": copy.deepcopy(state.get("deferred", [])),
        **{
            key: copy.deepcopy(state[key])
            for key in ("resolvedDeferred", "openQuestions", "reviews")
            if key in state
        },
    }


def final_review_checkpoint(
    scan: dict[str, Any], findings: dict[str, Any], coverage: dict[str, Any]
) -> dict[str, Any]:
    """Build the review checkpoint that preserves the finalized coverage and findings."""
    return {
        "scanId": scan["id"],
        "complete": scan["status"] == "completed",
        "scope": scan["scope"],
        "findings": findings["findings"],
        "reviewState": checkpoint_review_state(coverage),
        **({"threatModel": scan["threatModel"]} if "threatModel" in scan else {}),
    }


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
