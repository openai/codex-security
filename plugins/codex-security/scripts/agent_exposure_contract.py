"""Bind optional host-built agent exposure evidence to a sealed scan."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def apply(
    manifest: dict[str, Any],
    findings: dict[str, Any],
    coverage: dict[str, Any],
    *,
    sealed: bool = True,
    target_path: Path | None = None,
    canary_runs: list[dict[str, Any]] | None = None,
) -> None:
    """Only the completion host builds the inventory. Readers need no checkout."""
    scan = manifest["scan"]
    scope = scan["scope"]
    requested = scope.get("requestAgentExposure") is True and scan["status"] == "completed"
    if canary_runs is not None and (sealed or not requested):
        raise ValueError("Canary evidence requires a new, opted-in agent exposure assessment")
    if "agentExposure" in findings and (not sealed or not requested):
        raise ValueError("findings.agentExposure is owned by the opted-in completion host")
    if not requested:
        for finding in findings["findings"]:
            if "agentExposureId" in finding.get("extensions", {}):
                if not sealed and scan["status"] != "completed":
                    # A stopped review retains its original checkpoint, but cannot
                    # bind an active finding to an ungenerated assessment.
                    del finding["extensions"]["agentExposureId"]
                else:
                    raise ValueError("agentExposureId requires an agent exposure assessment")
        return
    if (
        coverage["mode"] != "repository"
        or scan.get("mode", "repository") != "repository"
        or scan["target"]["kind"] == "git_diff"
        or scope["includePaths"] != ["."]
        or scope["excludePaths"]
        or coverage.get("explicitExclusions")
    ):
        raise ValueError(
            "Agent exposure requires a whole-repository Standard scan without exclusions"
        )

    import agent_exposure_native

    if not sealed:
        if target_path is None:
            raise ValueError("a host-supplied source root is required")
        findings["agentExposure"] = agent_exposure_native.build(
            target_path, manifest, findings, canary_runs
        )
    report = findings.get("agentExposure")
    if not isinstance(report, dict):
        raise ValueError("missing requested assessment")
    agent_exposure_native.validate(report, manifest, findings)
    if sealed and target_path is not None:
        # Running workbench scans can have a prepared seal before the DB
        # records its digest. Do not trust an inventory staged as a seal.
        if report != agent_exposure_native.build(target_path, manifest, findings):
            raise ValueError("prepared inventory does not match the managed source assessment")
