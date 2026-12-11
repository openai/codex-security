"""Carry phase receipts and historical preflight diagnostics through workbench progress updates."""

import json
import sqlite3
from pathlib import Path

import pytest
from test_workbench_deep_scan import start_target_scan
from workbench_test_support import (
    create_saved_workspace,
    empty_target_paths,
    run_workbench,
    start_delivered_scan,
    update_progress,
)


@pytest.mark.cross_platform
def test_quota_pause_is_visible_in_scan_progress_and_history(tmp_path: Path) -> None:
    deep = start_target_scan(tmp_path)

    def check(paused):
        scan = deep.command("get-scan")["scan"]
        (summary,) = run_workbench(deep.state_dir, "list-scans")["scans"]
        assert scan["scanId"] == summary["scanId"] == deep.id
        assert deep.command("get-scan", "--progress-only")["scan"]["progress"] == scan["progress"]
        for progress in (scan["progress"], summary["progress"]):
            assert progress["status"] == "running"
            if paused:
                assert progress["resumeAvailable"] is True
                assert progress["pauseReason"] == "usage_limit"
            else:
                assert "resumeAvailable" not in progress
                assert "pauseReason" not in progress

    check(False)
    deep.pause_for_quota("usage limit")
    check(True)
    deep.resume()
    check(False)


def test_progress_preserves_phase_receipts_until_validation(tmp_path: Path) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    saved = create_saved_workspace(state_dir, target)
    started = start_delivered_scan(state_dir, str(saved["id"]))
    scan_id = str(started["scanId"])

    issues = [
        {
            "capability": "delegated_workers",
            "reason": "Unavailable",
            "severity": "warn",
            "status": "fail",
        }
    ]
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        connection.execute(
            "UPDATE scan_progress SET preflight_issues_json = ? WHERE scan_id = ?",
            (json.dumps(issues), scan_id),
        )
    advanced = update_progress(state_dir, scan_id, "--phase", "threat_model")
    assert advanced["scan"]["progress"]["preflightIssues"] == issues

    def counts(total, completed, unit):
        return (
            "--phase-items-total",
            total,
            "--phase-items-completed",
            completed,
            "--phase-progress-unit",
            unit,
        )

    def advance(*args):
        return update_progress(state_dir, scan_id, *args)["scan"]["progress"]

    discovery = advance(
        "--phase",
        "discovery",
        "--reportable-findings-count",
        "8",
        *counts("6", "2", "review_receipts"),
    )
    assert discovery["candidates"] == {"reportable": 8}
    assert discovery["phaseProgress"] == {"completed": 2, "total": 6, "unit": "review_receipts"}
    regressed = update_progress(state_dir, scan_id, "--phase-items-completed", "1", check=False)
    assert regressed["returncode"] != 0
    assert "Completed phase items cannot decrease" in regressed["stderr"]
    validation = advance("--phase", "validation")
    assert validation["candidates"] == {"reportable": 0}
    assert validation["phaseProgress"] == {"completed": 0, "total": 0, "unit": None}
    after = advance(*counts("3", "1", "candidate_findings"))
    assert after["phaseProgress"] == {"completed": 1, "total": 3, "unit": "candidate_findings"}
    assert after["preflightIssues"] == issues
