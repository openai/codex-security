"""Keep review bookkeeping separate from published scan results."""

from __future__ import annotations

import argparse
import copy
from typing import Any


def manifest_is_sealed(scan: dict[str, Any]) -> bool:
    """Return whether the manifest claims an artifact index that must be verified."""
    return scan.get("artifacts") not in (None, [])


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
    state.setdefault("deferred", copy.deepcopy(summary.get("unresolvedCandidates", [])))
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
    """Retain unfinished work and candidate outcomes, without a coverage report."""
    surfaces = copy.deepcopy(state.get("surfaces", []))
    for surface in surfaces:
        if isinstance(surface, dict):
            surface.pop("riskArea", None)
    return {
        "surfaces": surfaces,
        "explicitExclusions": copy.deepcopy(state.get("explicitExclusions", [])),
        "deferred": copy.deepcopy(state.get("deferred", [])),
        **{
            key: copy.deepcopy(state[key])
            for key in ("resolvedDeferred", "openQuestions", "reviews")
            if key in state
        },
    }


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
