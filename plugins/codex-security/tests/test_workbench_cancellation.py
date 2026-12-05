"""Test scan ownership and coherent workbench responses when cancellation or replacement races a request."""

from __future__ import annotations

import argparse
import json
import sqlite3
import uuid
from contextlib import closing
from pathlib import Path

import pytest
from workbench_test_support import (
    cancel_scan,
    create_saved_workspace,
    empty_target_paths,
    empty_target_scan,
    fail_scan,
    get_scan,
    load_script,
    mark_handoff_delivered,
    run_workbench,
    scan_claim_command,
    scan_command,
    scan_cost,
    start_delivered_scan,
    start_scan_command,
    write_completed_contract,
)


def test_get_scan_returns_consistent_progress_when_canceled_during_read(tmp_path, monkeypatch):
    workbench = load_script("workbench_db")
    state_dir, target = empty_target_paths(tmp_path)
    thread_id = "thread-cancel-owner"
    workspace = create_saved_workspace(state_dir, target, thread_id=thread_id)
    scan_id = start_scan_command(state_dir, workspace["id"])["results"]["scanId"]
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(state_dir))
    backfill = workbench.backfill_legacy_finding_details

    def cancel_after_backfill(connection, scan):
        backfill(connection, scan)
        cancel_scan(state_dir, scan_id, thread_id)

    monkeypatch.setattr(workbench, "backfill_legacy_finding_details", cancel_after_backfill)
    with closing(workbench.connect(deferred=True)) as connection:
        result = workbench.get_scan(
            connection, argparse.Namespace(scan_id=scan_id, occurrence_id=None)
        )
    scan = result["scan"]
    assert scan["progress"]["status"] == scan["lifecycle"]["status"] == "canceled"
    assert scan["canceledAt"] == scan["lifecycle"]["finishedAt"]
    assert scan["canceledAt"] is not None


@pytest.mark.parametrize("rejoin", [False, True])
def test_start_scan_returns_selected_scan_when_replaced_before_response(
    tmp_path, monkeypatch, rejoin
):
    workbench = load_script("workbench_db")
    state_dir, target = empty_target_paths(tmp_path)
    thread_id = "thread-cancel-owner"
    workspace_id = create_saved_workspace(state_dir, target, thread_id=thread_id)["id"]
    if rejoin:
        start_scan_command(state_dir, workspace_id)
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(state_dir))
    workspace_state = workbench.workspace_state
    replaced_id = None

    def replace_then_read(connection, workspace_id, **selection):
        nonlocal replaced_id
        replaced_id = workbench.require_workspace(connection, workspace_id)["active_scan_id"]
        cancel_scan(state_dir, replaced_id, thread_id)
        replacement = start_scan_command(state_dir, workspace_id)
        assert replacement["results"]["scanId"] != replaced_id
        return workspace_state(connection, workspace_id, **selection)

    monkeypatch.setattr(workbench, "workspace_state", replace_then_read)
    args = argparse.Namespace(
        workspace_id=workspace_id, scan_root=None, model=None, reasoning_effort=None
    )
    with closing(workbench.connect()) as connection:
        result = workbench.start_scan(connection, args)
    assert result["results"]["scanId"] == replaced_id
    assert result["results"]["progress"]["status"] == "canceled"


@pytest.mark.parametrize("app", [False, True])
def test_cancellation_identifies_committed_scan_when_workspace_has_replacement(
    tmp_path, monkeypatch, app
):
    workbench = load_script("workbench_db")
    state_dir, target = empty_target_paths(tmp_path)
    thread_id = "thread-cancel-owner"
    workspace_id = create_saved_workspace(state_dir, target, thread_id=thread_id)["id"]
    scan_id = start_scan_command(state_dir, workspace_id)["results"]["scanId"]
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(state_dir))
    preserve = workbench.saved_results.preserve_stopped_results_after_transition
    replacement_id = None

    def start_replacement(db, connection, canceled_id):
        nonlocal replacement_id
        assert canceled_id == scan_id
        replacement_id = start_scan_command(state_dir, workspace_id)["results"]["scanId"]
        preserve(db, connection, canceled_id)

    monkeypatch.setattr(
        workbench.saved_results, "preserve_stopped_results_after_transition", start_replacement
    )
    with closing(workbench.connect()) as connection:
        canceled = workbench.saved_results.cancel_scan(
            workbench._WORKBENCH_DB_CONTEXT,
            connection,
            argparse.Namespace(scan_id=scan_id, thread_id=None if app else thread_id),
        )
    replay = (
        scan_command(state_dir, "cancel-scan", scan_id)
        if app
        else cancel_scan(state_dir, scan_id, thread_id)
    )
    assert replacement_id and replacement_id != scan_id
    for response in (canceled, replay):
        assert response["canceledScanId"] == scan_id
        assert response["results"]["scanId"] == (replacement_id if app else scan_id)
        assert response["results"]["progress"]["status"] == ("running" if app else "canceled")


@pytest.mark.parametrize(
    ("name", "statement"),
    [
        (
            "bind new finding decisions to admitted scans",
            "ALTER TABLE finding_decisions ADD COLUMN scan_sequence INTEGER;",
        ),
        (
            "persist selected deep scan finalization input",
            "ALTER TABLE deep_scan_runs ADD COLUMN finalization_input_json TEXT;",
        ),
    ],
)
@pytest.mark.parametrize("already_added", [False, True])
def test_saved_phase_on_another_version_74_preview(tmp_path, name, statement, already_added):
    state_dir, _, scan_id, _ = empty_target_scan(tmp_path)
    database = state_dir / "workbench.sqlite3"
    with sqlite3.connect(database) as connection:
        if not already_added:
            connection.execute("ALTER TABLE scan_progress DROP COLUMN last_observed_phase_json")
        connection.execute("DELETE FROM schema_migrations WHERE version = 79")
        connection.execute(statement)
        connection.execute("INSERT INTO schema_migrations VALUES (74, ?, 'preview-time')", (name,))

    for _ in range(2):
        scan = get_scan(state_dir, scan_id, "--progress-only")["scan"]
        assert "lastObservedPhase" not in scan["progress"]
    with sqlite3.connect(database) as connection:
        assert connection.execute(
            "SELECT name, applied_at FROM schema_migrations WHERE version = 74"
        ).fetchone() == (name, "preview-time")


@pytest.mark.parametrize("stop", ["fail-scan", "cancel-scan"])
@pytest.mark.parametrize("coordinator_first", [False, True])
def test_stop_retains_observation_separately_from_committed_progress(
    tmp_path: Path, stop: str, coordinator_first: bool
):
    state_dir, _, scan_id, _ = empty_target_scan(tmp_path)
    before = get_scan(state_dir, scan_id)["scan"]["progress"]
    assert "lastObservedPhase" not in before
    extra = ["--message", "Fixture interruption"] if stop == "fail-scan" else []
    observed_at = before["updatedAt"]
    if coordinator_first:
        scan_command(state_dir, stop, scan_id, *extra)
        stopped = get_scan(state_dir, scan_id)["scan"]
        if stop == "fail-scan":
            extra = ["--message", "Cleanup interruption"]
    for phase in ("discovery", "reporting"):
        scan_command(
            state_dir,
            stop,
            scan_id,
            *extra,
            "--observed-phase",
            phase,
            "--phase-observed-at",
            observed_at,
        )
    detail = get_scan(state_dir, scan_id)["scan"]
    if coordinator_first:
        assert detail["lifecycle"] == stopped["lifecycle"]
        assert detail["progress"] == {
            **stopped["progress"],
            "lastObservedPhase": {"phase": "discovery", "observedAt": observed_at},
        }
    summary = run_workbench(state_dir, "list-scans")["scans"][0]
    compact = get_scan(state_dir, scan_id, "--progress-only")["scan"]
    for entry in (detail, summary, compact):
        progress = entry["progress"]
        assert progress["lastObservedPhase"] == {"phase": "discovery", "observedAt": observed_at}
        assert progress["phase"] == before["phase"]
        assert progress["coverage"] == before["coverage"]
        assert progress["updatedAt"] == detail["lifecycle"]["finishedAt"]
    if stop == "fail-scan":
        assert detail["failureMessage"] == "Fixture interruption"


@pytest.mark.parametrize("status", ["failed", "complete"])
def test_cancellation_after_stop_preserves_only_failed_scan_observation(
    tmp_path: Path, status: str
):
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    if status == "failed":
        fail_scan(state_dir, scan_id, "Coordinator failure")
    else:
        write_completed_contract(scan_dir, scan_id, target)
        scan_command(state_dir, "complete-scan", scan_id)
    before = get_scan(state_dir, scan_id)["scan"]
    observed_at = before["progress"]["updatedAt"]
    observation = ["--observed-phase", "discovery", "--phase-observed-at", observed_at]
    wrong_thread = scan_command(
        state_dir,
        "cancel-scan",
        scan_id,
        "--thread-id",
        "another-thread",
        *observation,
        check=False,
    )
    assert wrong_thread["returncode"] != 0
    assert "owning Codex thread" in wrong_thread["stderr"]
    assert get_scan(state_dir, scan_id)["scan"]["progress"] == before["progress"]
    for phase in ("discovery", "reporting"):
        rejected = scan_command(
            state_dir,
            "cancel-scan",
            scan_id,
            "--observed-phase",
            phase,
            "--phase-observed-at",
            observed_at,
            check=False,
        )
        assert rejected["returncode"] != 0
        assert rejected["stderr"].strip() == "Only a running scan can be canceled."
        after = get_scan(state_dir, scan_id)["scan"]
        expected_progress = dict(before["progress"])
        if status == "failed":
            expected_progress["lastObservedPhase"] = {
                "phase": "discovery",
                "observedAt": observed_at,
            }
        assert after["progress"] == expected_progress
        assert after["lifecycle"] == before["lifecycle"]
        assert after["failureMessage"] == before["failureMessage"]


def test_workbench_records_scan_failure(tmp_path: Path) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    saved = create_saved_workspace(state_dir, target)
    started = start_scan_command(
        state_dir, str(saved["id"]), "--scan-root", str(tmp_path / "scans")
    )
    scan_id = str(started["results"]["scanId"])
    claim_token = str(uuid.uuid4())
    scan_claim_command(state_dir, "claim-handoff-delivery", scan_id, claim_token)
    failed = fail_scan(
        state_dir, scan_id, "Repository checkout became unavailable.", "--claim-token", claim_token
    )
    assert failed["scan"]["progress"]["status"] == "failed"
    assert failed["scan"]["failureMessage"] == "Repository checkout became unavailable."
    assert failed["scan"]["logCompletedAt"] is not None
    repeated = fail_scan(
        state_dir, scan_id, "Ignored repeated failure.", "--claim-token", claim_token
    )
    assert repeated["scan"]["logCompletedAt"] == failed["scan"]["logCompletedAt"]

    delivered = mark_handoff_delivered(state_dir, scan_id, claim_token)
    assert delivered["results"]["handoffStatus"] == "delivered"
    replayed = mark_handoff_delivered(state_dir, scan_id, claim_token)
    assert replayed["results"]["handoffStatus"] == "delivered"


def test_workbench_cancels_running_scan_and_rejects_late_updates(tmp_path: Path) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    thread_id = "thread-cancel-owner"
    saved = create_saved_workspace(state_dir, target, thread_id=thread_id)
    started = start_scan_command(state_dir, str(saved["id"]))
    scan_id = str(started["results"]["scanId"])
    claim_token = str(uuid.uuid4())
    claimed = scan_claim_command(state_dir, "claim-handoff-delivery", scan_id, claim_token)
    assert claimed["results"]["handoffClaimToken"] == claim_token

    wrong_thread = cancel_scan(state_dir, scan_id, "thread-cancel-other", check=False)
    assert wrong_thread["returncode"] != 0
    assert "owning Codex thread" in str(wrong_thread["stderr"])

    cost = scan_cost("synthetic-model", input_tokens=25, output_tokens=1, usd=0.001)
    canceled = scan_command(
        state_dir, "cancel-scan", scan_id, "--thread-id", thread_id, "--cost-json", json.dumps(cost)
    )
    assert canceled["results"]["cost"] == cost
    assert canceled["results"]["progress"]["status"] == "canceled"
    assert canceled["results"]["canceledAt"]
    assert canceled["results"]["logCompletedAt"] == canceled["results"]["canceledAt"]
    assert canceled["results"]["handoffClaimToken"] == claim_token

    replayed = cancel_scan(state_dir, scan_id, thread_id)
    assert replayed["results"]["cost"] == cost
    assert replayed["results"]["canceledAt"] == canceled["results"]["canceledAt"]
    assert replayed["results"]["logCompletedAt"] == canceled["results"]["logCompletedAt"]

    for command in (
        ("update-progress", "--phase", "discovery"),
        ("complete-scan",),
    ):
        rejected = scan_command(state_dir, command[0], scan_id, *command[1:], check=False)
        assert rejected["returncode"] != 0

    delivered = mark_handoff_delivered(state_dir, scan_id, claim_token, "--thread-id", thread_id)
    assert delivered["results"]["progress"]["status"] == "canceled"
    assert delivered["results"]["handoffStatus"] == "delivered"

    restarted = start_delivered_scan(state_dir, str(saved["id"]))
    restarted_scan_id = str(restarted["scanId"])
    assert restarted_scan_id != scan_id
    assert restarted["progress"]["status"] == "running"
    assert restarted["logCompletedAt"] is None
    previous_scan = get_scan(state_dir, scan_id)
    lifecycle = previous_scan["scan"]["lifecycle"]
    assert lifecycle["status"] == "canceled"
    assert lifecycle["finishedAt"] == canceled["results"]["canceledAt"]
    assert lifecycle["hasReportableFindings"] is None
    assert previous_scan["scan"]["scanId"] == scan_id
    assert previous_scan["workspace"]["results"]["scanId"] == scan_id
    assert previous_scan["workspace"]["results"]["progress"]["status"] == "canceled"
    write_completed_contract(Path(str(restarted["scanDir"])), restarted_scan_id, target)
    scan_command(state_dir, "complete-scan", restarted_scan_id)
    rejected = cancel_scan(state_dir, restarted_scan_id, thread_id, check=False)
    assert rejected["returncode"] != 0
    assert "Only a running scan can be canceled" in str(rejected["stderr"])


def test_workbench_rejects_unconfirmed_cross_thread_handoff_delivery(tmp_path: Path) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    thread_id = "thread-handoff-owner"
    saved = create_saved_workspace(state_dir, target, thread_id=thread_id)
    started = start_scan_command(state_dir, str(saved["id"]))
    scan_id = str(started["results"]["scanId"])
    claim_token = str(uuid.uuid4())
    scan_claim_command(state_dir, "claim-handoff-delivery", scan_id, claim_token)

    wrong_thread = mark_handoff_delivered(
        state_dir, scan_id, claim_token, "--thread-id", "thread-handoff-other", check=False
    )
    assert wrong_thread["returncode"] != 0
    assert "owning Codex thread" in str(wrong_thread["stderr"])

    delivered = mark_handoff_delivered(state_dir, scan_id, claim_token, "--thread-id", thread_id)
    assert delivered["results"]["handoffStatus"] == "delivered"
    assert delivered["results"]["handoffClaimToken"] == claim_token

    wrong_replay = mark_handoff_delivered(
        state_dir, scan_id, str(uuid.uuid4()), "--thread-id", thread_id, check=False
    )
    assert wrong_replay["returncode"] != 0
    assert "owned by another continuation" in str(wrong_replay["stderr"])


def test_workbench_allows_user_confirmed_recovery_in_another_thread(tmp_path: Path) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    saved = create_saved_workspace(state_dir, target, thread_id="thread-recovery-owner")
    started = start_scan_command(state_dir, str(saved["id"]))
    scan_id = str(started["results"]["scanId"])
    claim_token = f"recovery_{uuid.uuid4()}"
    scan_claim_command(state_dir, "claim-handoff-delivery", scan_id, claim_token)

    thread = "thread-recovery-confirmed"

    def allowance(*extra: str, token: str = claim_token, check: bool = False):
        return scan_claim_command(
            state_dir,
            "update-scan-context",
            scan_id,
            token,
            "--thread-id",
            thread,
            "--max-time-minutes",
            "10",
            *extra,
            check=check,
        )

    assert allowance()["returncode"] != 0
    delivered = mark_handoff_delivered(state_dir, scan_id, claim_token, "--thread-id", thread)

    assert delivered["results"]["handoffStatus"] == "delivered"
    assert delivered["results"]["handoffClaimToken"] == claim_token

    assert allowance(token=f"recovery_{uuid.uuid4()}")["returncode"] != 0
    assert allowance("--user-context", "replacement")["returncode"] != 0
    assert "investigationPolicy" not in get_scan(state_dir, scan_id)
    updated = allowance(check=True)
    assert updated["investigationPolicy"]
    assert updated["scan"]["userContext"] == delivered["results"]["userContext"]
