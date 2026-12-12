"""Check that scan context counts concurrent deep scans while excluding the current run."""

from __future__ import annotations

from argparse import Namespace
from contextlib import closing

import pytest
from test_workbench_setup_and_migrations import insert_historical_row, insert_legacy_scan
from workbench_test_support import (
    create_saved_workspace,
    load_script,
    save_workspace,
    start_scan_command,
)


def test_scan_context_reports_only_other_running_deep_scans(
    workbench_api, workbench_db, publication_scan
):
    scan = publication_scan()
    old = "2000-01-01T00:00:00Z"
    insert_historical_row(workbench_db, "workspaces", old, id="legacy-workspace")
    insert_legacy_scan(workbench_db, old, mode="deep", phase="preflight")
    for name, mode, status in [
        ("other", "deep", "running"),
        ("standard", "standard", "running"),
        ("failed", "deep", "failed"),
        ("done", "deep", "complete"),
    ]:
        insert_historical_row(workbench_db, "workspaces", "2026-01-02", id=name)
        insert_legacy_scan(
            workbench_db,
            "2026-01-02",
            id=name,
            workspace_id=name,
            target_path=f"target/{name}",
            scan_dir=f"scan/{name}",
            started_at="2026-01-01",
            mode=mode,
            status=status,
            handoff_status="delivered",
        )
    request = Namespace(scan_id=scan.scan_id, occurrence_id=None)
    assert workbench_api["get_scan"](workbench_db, request)["otherRunningDeepScans"] == [
        {
            "scanId": "other",
            "targetPath": "target/other",
            "phase": "discovery",
            "startedAt": "2026-01-01",
            "updatedAt": "2026-01-02",
        }
    ]
    workbench_db.execute("UPDATE scans SET status='failed' WHERE id='other'")
    assert workbench_api["get_scan"](workbench_db, request)["otherRunningDeepScans"] == []


@pytest.fixture
def competing_workspace(tmp_path, monkeypatch):
    state = tmp_path / "state"
    target = tmp_path / "target"
    target.mkdir()
    first = create_saved_workspace(state, target, thread_id="first", mode="deep")
    start_scan_command(state, first["id"])
    second = create_saved_workspace(state, target, thread_id="second", mode="deep")
    wb = load_script("workbench_db")
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(state))
    monkeypatch.setattr(wb.deep_scan, "dependencies", lambda: wb)

    return wb, state, target, second["id"]


def test_pending_consent_skips_new_checkout_walks(competing_workspace, monkeypatch):
    wb, _, target, workspace_id = competing_workspace

    def unexpected_walk(*args, **kwargs):
        raise AssertionError("Walked the checkout before concurrent launch consent")

    monkeypatch.setattr(wb, "scan_target_identity", unexpected_walk)
    with closing(wb.connect()) as connection:
        app = wb.start_scan(connection, Namespace(workspace_id=workspace_id))
        assert app["confirmationRequired"] and app["workspaceVersion"]
        request = Namespace(
            target_path=str(target),
            scope=".",
            user_context=None,
            project_config_path=None,
            join_only=False,
            confirmed_concurrent_scan_id=[],
        )
        direct = wb.deep_scan.begin_deep_scan_for_target(connection, request, "second")
        assert direct["confirmationRequired"]


def test_stale_confirmation_cannot_rejoin_a_changed_workspace(competing_workspace, monkeypatch):
    wb, state, target, workspace_id = competing_workspace
    args = Namespace(workspace_id=workspace_id, scan_root=None, model=None, reasoning_effort=None)
    original_scopes = wb.capture_source_scopes

    def start_changed_scan(*args, **kwargs):
        save_workspace(state, workspace_id, str(target), ".", "standard")
        start_scan_command(state, workspace_id)
        return original_scopes(*args, **kwargs)

    with closing(wb.connect()) as connection:
        pending = wb.start_scan(connection, args)
        args.workspace_version = pending["workspaceVersion"]
        args.confirmed_concurrent_scan_id = [pending["otherRunningDeepScans"][0]["scanId"]]
        monkeypatch.setattr(wb, "capture_source_scopes", start_changed_scan)
        # The competing scan arrives during preparation, then already exists on the retry.
        for _ in range(2):
            with pytest.raises(SystemExit, match="current workspace setup"):
                wb.start_scan(connection, args)
