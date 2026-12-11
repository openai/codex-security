"""Check ownership, target identity, and backwards compatibility when starting scans without setup."""

from __future__ import annotations

import argparse
import re
import sqlite3
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from threading import Barrier, local

import pytest
from workbench_test_support import (
    create_saved_workspace,
    empty_target_paths,
    get_scan,
    initialize_git_repository,
    run_workbench,
    scan_command,
    start_scan_command,
    update_progress,
)


def start_prompt_only_scan(
    state_dir: Path,
    target: Path,
    scan_root: Path,
    *,
    thread_id: str = "thread-prompt-only-scan",
    mode: str = "standard",
    extra_args: tuple[str, ...] = (),
) -> dict[str, object]:
    return run_workbench(
        state_dir,
        "start-prompt-only-scan",
        "--thread-id",
        thread_id,
        "--target-path",
        str(target),
        "--scope",
        ".",
        "--mode",
        mode,
        "--target-summary",
        "Prompt-only scan",
        "--user-context",
        "Inspect authentication boundaries",
        "--scan-root",
        str(scan_root),
        *extra_args,
    )


@pytest.fixture
def registration(workbench_api, tmp_path, monkeypatch):
    state, target = empty_target_paths(tmp_path)
    source = target / "fixture.py"
    source.write_text("original\n")
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(state))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "workbench",
            "start-prompt-only-scan",
            "--target-path",
            str(target),
            "--thread-id",
            "thread-fixture",
            "--scope",
            ".",
            "--mode",
            "standard",
            "--scan-root",
            str(tmp_path / "scans"),
        ],
    )
    args = workbench_api["parse_args"]("")
    start = workbench_api["_start_prompt_driven_scan"]

    def register(db, headless=False):
        return start(db, args, headless_standard=headless)

    with closing(workbench_api["connect"]()) as db:
        yield state, source, db, register, workbench_api


@pytest.mark.cross_platform
@pytest.mark.parametrize("name", [".+", "..+"])
def test_scan_uses_a_regular_subdirectory_for_normalized_dot_names(tmp_path, name):
    target = tmp_path / name
    target.mkdir()
    root = tmp_path / "scans"
    scan = start_prompt_only_scan(tmp_path / "state", target, root)["scan"]
    directory = Path(scan["scanDir"])
    assert directory.is_dir()
    assert directory.parent == root / "scan"


def test_headless_scan_delivers_one_claim_per_owning_thread(tmp_path):
    state = tmp_path / "state"
    target = tmp_path / "target-"
    target.mkdir()
    root = tmp_path / "scans"
    context = "Repository: https://github.com/example/security-review\nOAuth issuer: https://accounts.example.test"
    start = partial(
        run_workbench,
        state,
        "start-headless-standard-scan",
        "--scope",
        ".",
        "--target-path",
        str(target),
        "--user-context",
        context,
        "--scan-root",
        str(root),
        "--thread-id",
    )
    first = start("owner")
    scan = first["scan"]
    assert first["startDisposition"] == "created"
    assert Path(scan["scanDir"]).parent == root / target.name
    assert scan["mode"] == "standard"
    assert scan["progress"]["status"] == "running"
    assert scan["progress"]["phase"] == "threat_model"
    assert scan["handoffStatus"] == "delivered"
    assert scan["continuationThreadId"] == "owner"
    assert str(uuid.UUID(scan["handoffClaimToken"])) == scan["handoffClaimToken"]
    assert (
        scan["lifecycle"].items()
        >= {"surface": "plugin", "packageVersion": None, "mock": False}.items()
    )
    workspace = first["workspace"]
    assert workspace["setup"] == {"submitted": True}
    assert workspace["results"]["scanId"] == scan["scanId"]
    assert workspace["userContext"] == scan["userContext"] == context
    detail = get_scan(state, scan["scanId"])["scan"]
    assert detail["threadIds"] == ["owner"]
    assert detail["executionThreadIds"] == []
    assert detail["continuationThreadId"] == "owner"
    joined = start("owner")
    assert joined["startDisposition"] == "joined"
    for field in ("lifecycle", "scanId", "handoffClaimToken"):
        assert joined["scan"][field] == scan[field]
    other = start("other")
    assert other["startDisposition"] == "created"
    assert other["scan"]["scanId"] != scan["scanId"]
    assert other["scan"]["handoffClaimToken"] != scan["handoffClaimToken"]


def test_prompt_only_rejoin_and_next_phase_follow_the_attached_continuation(tmp_path):
    state, target = empty_target_paths(tmp_path)
    start = partial(start_prompt_only_scan, state, target, tmp_path / "scans")
    assert start(extra_args=("--join-only",)) == {"newScanTarget": str(target.resolve())}
    first = start()
    scan = first["scan"]
    scan_id = scan["scanId"]
    assert first["startDisposition"] == "created"
    assert scan["mode"] == "standard"
    assert scan["progress"]["status"] == "running"
    assert scan["handoffStatus"] == "delivered"
    assert first["workspace"]["setup"] == {"submitted": True}
    assert first["workspace"]["results"]["scanId"] == scan_id
    detail = get_scan(state, scan_id)["scan"]
    assert detail["threadIds"] == ["thread-prompt-only-scan"]
    assert detail["executionThreadIds"] == []
    scan_command(state, "set-scan-thread", scan_id, "--thread-id", "attached")
    context = "Review the password-reset flow."
    scan_command(
        state, "update-scan-context", scan_id, "--thread-id", "attached", "--user-context", context
    )
    replacement = start()
    assert replacement["startDisposition"] == "created"
    assert replacement["scan"]["scanId"] != scan_id
    joined = start(thread_id="attached", extra_args=("--join-only",))
    assert joined["startDisposition"] == "joined"
    assert joined["scan"]["scanId"] == scan_id
    assert joined["scan"]["userContext"] == context
    next_phase = update_progress(state, scan_id, "--phase", "discovery")["scan"]
    assert next_phase["progress"]["phase"] == "discovery"
    assert next_phase["userContext"] == context


def test_lifecycle_keeps_first_observed_phase_and_reportable_offsets(registration, monkeypatch):
    state, _, db, start, api = registration
    scan = start(db)["scan"]
    scan_id = scan["scanId"]
    lifecycle = scan["lifecycle"]
    assert lifecycle["phaseStartedMs"] == {"threat_model": 0}
    assert lifecycle["firstReportableMs"] is None
    started = datetime.fromisoformat(lifecycle["startedAt"].replace("Z", "+00:00"))
    wb = api["_WORKBENCH_DB_CONTEXT"]

    def observe(ms, phase, count):
        timestamp = (started + timedelta(milliseconds=ms)).isoformat()
        monkeypatch.setattr(wb, "now", lambda: timestamp)
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "workbench",
                "update-progress",
                "--scan-id",
                scan_id,
                "--phase",
                phase,
                "--reportable-findings-count",
                str(count),
            ],
        )
        api["progress"].update_progress(wb, db, api["parse_args"](""))

    observe(123, "discovery", 0)
    observe(456, "validation", 1)
    observe(789, "validation", 2)
    observe(1234, "reporting", 0)
    saved = get_scan(state, scan_id)["scan"]["lifecycle"]
    assert saved["phaseStartedMs"] == {
        "threat_model": 0,
        "discovery": 123,
        "validation": 456,
        "reporting": 1234,
    }
    # A positive progress counter can be revised before the scan is sealed.
    assert saved["firstReportableMs"] == 456
    assert saved["hasReportableFindings"] is None


@pytest.mark.parametrize("mode", ["standard", "diff"])
def test_native_investigation_policy_survives_retries_and_rejoin(tmp_path: Path, mode: str) -> None:
    state, target = tmp_path / "state", tmp_path / "target"
    extra = ()
    if mode == "diff":
        initialize_git_repository(target)
        (target / "README.md").write_text("local change\n")
        extra = ("--diff-target-kind", "working_tree")
    else:
        target.mkdir()

    def start():
        return start_prompt_only_scan(
            state, target, tmp_path / "scans", mode=mode, extra_args=extra
        )

    started = start()
    scan_id = started["scan"]["scanId"]
    assert "investigationPolicy" not in started

    def request(minutes: str, *args: str, thread="thread-prompt-only-scan", **kwargs):
        return scan_command(
            state,
            "update-scan-context",
            scan_id,
            "--thread-id",
            thread,
            "--max-time-minutes",
            minutes,
            *args,
            **kwargs,
        )

    denied = request("10", thread="another-thread", check=False)
    assert denied["returncode"] != 0
    assert "investigationPolicy" not in get_scan(state, scan_id)
    if mode == "standard":
        for invalid in ("0", "-1", "nan", "inf", "1e100"):
            assert request(invalid, check=False)["returncode"] != 0

    context = "Review authentication."
    updated = request("1.5", "--user-context-stdin", input_text=context)
    assert updated["scan"]["userContext"] == context
    policy = updated["investigationPolicy"]
    times = re.findall(r"\d{4}-\d{2}-\d{2}T[\d:.]+Z", policy)
    started_at, deadline = (datetime.fromisoformat(t.replace("Z", "+00:00")) for t in times)
    assert deadline - started_at == timedelta(seconds=90)
    assert "{{" not in policy
    assert request("nan", check=False)["returncode"] != 0
    retry = request("10")
    assert retry["investigationPolicy"] == policy
    assert retry["scan"]["userContext"] == context
    assert get_scan(state, scan_id)["investigationPolicy"] == policy
    joined = start()
    assert joined["startDisposition"] == "joined"
    assert joined["investigationPolicy"] == policy


@pytest.mark.parametrize("change", ["none", "source", "status"])
def test_prompt_registration_leaves_history_available_while_hashing(
    registration, monkeypatch, change
):
    state, source, db, start, api = registration
    first = start(db)["scan"]["scanId"]
    inspect = api["scan_target_identity"]
    changed = False

    def concurrent_update(*args, **kwargs):
        nonlocal changed
        result = inspect(*args, **kwargs)
        # Simulate a real requester between target inspection and registration.
        with closing(sqlite3.connect(state / "workbench.sqlite3", timeout=0)) as other, other:
            other.execute("BEGIN IMMEDIATE")
            if not changed and change == "status":
                other.execute("UPDATE scans SET status='failed' WHERE id=?", (first,))
            if not changed and change == "source":
                source.write_text("changed during hashing")
        if not changed:
            assert get_scan(state, first)["scan"]["scanId"] == first
            assert run_workbench(state, "list-scans")["scans"][0]["scanId"] == first
        changed = True
        return result

    monkeypatch.setitem(api, "scan_target_identity", concurrent_update)
    if change == "source":
        with pytest.raises(SystemExit, match="target changed"):
            start(db)
    else:
        result = start(db)
        assert result["startDisposition"] == ("created" if change == "status" else "joined")
        assert (result["scan"]["scanId"] == first) == (change == "none")
    assert changed
    assert not db.in_transaction
    assert db.execute("SELECT count(*) FROM scans").fetchone()[0] == (
        2 if change == "status" else 1
    )


@pytest.mark.parametrize(
    ("arrival", "changes"), [("before_hash", True), ("after_hash", True), ("after_hash", False)]
)
def test_prompt_scan_revalidates_target_after_database_lock_wait(registration, arrival, changes):
    state, source, db, start, _ = registration
    db.execute("PRAGMA busy_timeout = 1375")
    attempts = 0
    contention = 1 if arrival == "before_hash" else 2
    with closing(sqlite3.connect(state / "workbench.sqlite3")) as writer:

        class ContendedConnection:
            def __getattr__(self, name):
                return getattr(db, name)

            def execute(self, sql, *params):
                nonlocal attempts
                if sql == "BEGIN IMMEDIATE":
                    attempts += 1
                    if attempts == contention:
                        with writer:
                            writer.execute("BEGIN IMMEDIATE")
                            if changes:
                                source.write_text("changed before admission")
                            if arrival == "after_hash":
                                # The checked snapshot cannot survive another wait.
                                assert db.execute("PRAGMA busy_timeout").fetchone()[0] == 0
                                return db.execute(sql, *params)
                return db.execute(sql, *params)

        if changes:
            with pytest.raises(SystemExit, match="target changed"):
                start(ContendedConnection())
        else:
            assert start(ContendedConnection())["startDisposition"] == "created"
    assert attempts >= contention
    assert db.execute("SELECT count(*) FROM scans").fetchone()[0] == (0 if changes else 1)
    assert not db.in_transaction
    assert db.execute("PRAGMA busy_timeout").fetchone()[0] == 1375


def setup_args(workspace, scan_root):
    return argparse.Namespace(
        workspace_id=workspace["id"], model=None, reasoning_effort=None, scan_root=str(scan_root)
    )


@pytest.mark.parametrize("entry", ["setup", "prompt", "headless"])
def test_concurrent_scan_starts_join_the_winner(registration, tmp_path, monkeypatch, entry):
    state, source, db, start, api = registration
    if entry == "setup":
        args = setup_args(create_saved_workspace(state, source.parent), tmp_path / "scans")
    inspect = api["scan_target_identity"]
    ready = Barrier(2)
    caller = local()

    def synchronize(*args, **kwargs):
        result = inspect(*args, **kwargs)
        if not getattr(caller, "ready", False):
            caller.ready = True
            ready.wait(timeout=10)
        return result

    monkeypatch.setitem(api, "scan_target_identity", synchronize)

    def launch():
        with closing(api["connect"]()) as connection:
            if entry == "setup":
                return api["start_scan"](connection, args)
            return start(connection, entry == "headless")

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = [pool.submit(launch) for _ in range(2)]
        a, b = first.result(timeout=20), second.result(timeout=20)
    if entry != "setup":
        assert {a["startDisposition"], b["startDisposition"]} == {"created", "joined"}
    if entry == "headless":
        assert a["scan"]["handoffClaimToken"] == b["scan"]["handoffClaimToken"]
    key = "results" if entry == "setup" else "scan"
    [row] = db.execute("SELECT id, status FROM scans")
    assert row["status"] == "running"
    assert a[key]["scanId"] == b[key]["scanId"] == row["id"]


def test_setup_scan_records_the_original_directory_identity(registration, tmp_path, monkeypatch):
    state, source, db, _, api = registration
    target = source.parent
    saved = create_saved_workspace(state, target)
    inspect = api["scan_target_identity"]
    original = tmp_path / "original"
    replacement = tmp_path / "replacement"
    replacement.mkdir()
    (replacement / source.name).write_bytes(source.read_bytes())

    def inspect_replacement(*args, **kwargs):
        target.rename(original)
        replacement.rename(target)
        try:
            return inspect(*args, **kwargs)
        finally:
            target.rename(replacement)
            original.rename(target)

    monkeypatch.setitem(api, "scan_target_identity", inspect_replacement)
    args = setup_args(saved, tmp_path / "scans")
    scan = api["start_scan"](db, args)["results"]
    row = api["require_scan"](db, scan["scanId"])
    assert api["require_scan_target_identity"](row) == target


def test_prompt_only_scan_does_not_join_setup_owned_scans(tmp_path: Path) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    scan_root = tmp_path / "scans"
    saved = create_saved_workspace(
        state_dir,
        target,
        thread_id="thread-prompt-only-scan",
    )
    pending = start_scan_command(state_dir, str(saved["id"]), "--scan-root", str(scan_root))
    assert pending["results"]["handoffStatus"] == "pending"
    prompt_only = start_prompt_only_scan(state_dir, target, scan_root)
    assert prompt_only["startDisposition"] == "created"
    assert prompt_only["scan"]["handoffStatus"] == "delivered"
    assert prompt_only["scan"]["scanId"] != pending["results"]["scanId"]


def test_prompt_only_diff_scan_validates_and_persists_canonical_diff_identity(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    head = initialize_git_repository(target)
    (target / "README.md").write_text("changed fixture\n")
    (target / "binary.dat").write_bytes(b"\0")
    started = start_prompt_only_scan(
        state_dir,
        target,
        tmp_path / "scans",
        thread_id="thread-diff",
        mode="diff",
        extra_args=("--diff-target-kind", "working_tree"),
    )
    assert started["scan"]["diffTarget"]["kind"] == "working_tree"
    assert started["scan"]["diffTarget"]["baseRevision"] == head
    assert started["scan"]["diffTarget"]["headRevision"] == head
    assert started["workspace"]["diffTarget"] == started["scan"]["diffTarget"]
