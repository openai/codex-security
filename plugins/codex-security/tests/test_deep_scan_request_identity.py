"""Match resumable deep scans to their original target and discovery context, including older records."""

from __future__ import annotations

import json
import sqlite3
from functools import partial
from pathlib import Path

import pytest
from test_workbench_deep_scan import begin_target_scan
from workbench_test_support import (
    empty_target_paths,
    get_scan,
    mark_deep_coordinator_succeeded,
    resume_deep_scan,
    run_workbench,
)


@pytest.fixture
def request_target(tmp_path):
    state_dir, target = empty_target_paths(tmp_path)
    home = tmp_path / "codex-home"
    begin = partial(begin_target_scan, state_dir, home, target, tmp_path / "scans")
    return state_dir, begin, {"CODEX_HOME": str(home)}


@pytest.mark.parametrize(
    "original,edited",
    [
        ("Review authentication only.", "Review SQL injection only."),
        ("Review authentication only.", None),
        (None, "Review SQL injection only."),
    ],
)
def test_reuse_matches_original_discovery_context_after_edit(request_target, original, edited):
    state, begin, environment = request_target
    first = begin(user_context=original)["deepScan"]
    scan_id = first["scanId"]
    run_workbench(
        state,
        "update-scan-context",
        "--scan-id",
        scan_id,
        "--thread-id",
        "thread-deep-scan",
        "--user-context-stdin",
        input_text=edited or "",
        environment=environment,
    )

    active = begin(user_context="A different request.")
    resumed = resume_deep_scan(state, scan_id, "thread-deep-scan", environment=environment)
    mark_deep_coordinator_succeeded(state, scan_id, Path(first["scanDir"]))
    joined = begin(thread_id="thread-new-request", user_context=original)
    for response in (active, resumed, joined):
        assert response["startDisposition"] == "joined"
        assert response["deepScan"]["scanId"] == scan_id
        assert response["deepScan"]["userContext"] == original

    assert get_scan(state, scan_id)["scan"]["userContext"] == edited
    replacement = begin(
        thread_id="thread-new-request", user_context=edited, confirmed_concurrent_scans=(scan_id,)
    )
    assert replacement["startDisposition"] == "created"
    assert replacement["deepScan"]["scanId"] != scan_id
    assert replacement["deepScan"]["userContext"] == edited


@pytest.mark.parametrize("resume_existing", (False, True))
def test_begin_and_resume_after_recorded_deep_scan_tables_are_repaired(
    request_target, resume_existing: bool
) -> None:
    state_dir, begin, environment = request_target
    original_context = "Review authentication only."
    first = begin(user_context=original_context)["deepScan"]
    database = state_dir / "workbench.sqlite3"
    with sqlite3.connect(database) as connection:
        connection.execute("DROP TABLE deep_scan_dedup_inputs")
        connection.execute("DROP TABLE deep_scan_workers")
        connection.execute("DROP TABLE deep_scan_runs")

    thread_id = "thread-deep-scan" if resume_existing else "thread-new-request"
    expected_context = original_context if resume_existing else "Review SQL injection only."
    if resume_existing:
        started = resume_deep_scan(
            state_dir, str(first["scanId"]), thread_id, environment=environment
        )
    else:
        started = begin(
            thread_id=thread_id,
            user_context=expected_context,
            confirmed_concurrent_scans=(str(first["scanId"]),),
        )
    scan_id = str(started["deepScan"]["scanId"])
    assert started["startDisposition"] == "created"
    assert (scan_id == first["scanId"]) is resume_existing
    assert started["deepScan"]["userContext"] == expected_context
    resumed = resume_deep_scan(state_dir, scan_id, thread_id, environment=environment)
    assert resumed["startDisposition"] == "joined"
    assert resumed["deepScan"]["userContext"] == expected_context
    with sqlite3.connect(database) as connection:
        assert connection.execute(
            "SELECT discovery_user_context_json FROM deep_scan_runs WHERE scan_id = ?",
            (scan_id,),
        ).fetchone() == (json.dumps(expected_context),)


@pytest.mark.parametrize(
    "migration_recorded,current_context", [(True, None), (False, "Review authentication only.")]
)
def test_upgrade_keeps_unknown_discovery_context_resumable_but_not_reusable(
    request_target, current_context: str | None, migration_recorded: bool
) -> None:
    state_dir, begin, environment = request_target
    first = begin(user_context=current_context)["deepScan"]
    scan_id = str(first["scanId"])
    mark_deep_coordinator_succeeded(state_dir, scan_id, Path(str(first["scanDir"])))
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        connection.execute("ALTER TABLE deep_scan_runs DROP COLUMN discovery_user_context_json")
        if not migration_recorded:
            connection.execute("DELETE FROM schema_migrations WHERE version = 47")
    resumed = resume_deep_scan(state_dir, scan_id, "thread-deep-scan", environment=environment)
    assert resumed["startDisposition"] == "joined"
    assert resumed["deepScan"]["userContext"] == current_context
    requested = begin(
        thread_id="thread-new-request",
        user_context=current_context,
        confirmed_concurrent_scans=(scan_id,),
    )
    assert requested["startDisposition"] == "created"
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        assert connection.execute(
            "SELECT discovery_user_context_json FROM deep_scan_runs WHERE scan_id = ?",
            (scan_id,),
        ).fetchone() == (None,)
