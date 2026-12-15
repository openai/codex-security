"""Exercise output archiving when registrations race, fail, or encounter aliases to active state."""

from __future__ import annotations

import json
import signal
import sqlite3
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from threading import Event
from unittest.mock import Mock

import pytest
from workbench_test_support import (
    archive_registration_args,
    register_scan,
    reject,
    run_workbench,
    scan_command,
    write_completed_contract,
)


@pytest.fixture
def previous_scan(tmp_path):
    state, target, output = (tmp_path / name for name in ("state", "target", "scan"))
    target.mkdir()
    (target / "fixture.py").write_text("value = 1\n")
    output.mkdir(mode=0o700)
    previous = register_scan(state, target, output)
    (output / "report.md").write_text("previous scan\n")
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        connection.execute(
            "INSERT INTO scan_artifacts VALUES (?, 'markdownReport', ?, 'before')",
            (previous["scanId"], str(output / "report.md")),
        )
    return state, target, output, previous["scanId"]


def mark_stopped(state, scan_id):
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        connection.execute("UPDATE scans SET status = 'failed' WHERE id = ?", (scan_id,))


def stored_paths(state, scan_id):
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        return (
            connection.execute("SELECT scan_dir FROM scans WHERE id = ?", (scan_id,)).fetchone()[0],
            connection.execute(
                "SELECT path FROM scan_artifacts WHERE scan_id = ?", (scan_id,)
            ).fetchone()[0],
        )


def workflow(state, workflow_id="synthetic-workflow", **payload):
    return run_workbench(
        state,
        "finding-workflow",
        input_text=json.dumps({"id": workflow_id, "action": "get", **payload}),
    )["workflow"]


@pytest.fixture
def workflow_scan(previous_scan):
    state, _, output, scan_id = previous_scan
    workflow(state, action="bind", binding={"scanId": scan_id, "scanDir": str(output)})
    workflow(
        state,
        action="complete",
        stage="scan",
        result={"sarifPath": str(output / "exports" / "results.sarif"), "threadId": "synthetic"},
    )
    return previous_scan


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("archive", "legacy"),
    [
        ("same-state", True),
        ("same-state-staged", False),
        ("same-state-before-digest", False),
        ("other-state", True),
        ("before-write", False),
        ("after-write", False),
        ("after-digest", False),
    ],
)
def test_generate_patch_keeps_completed_scan_identity_during_archive(
    pending_generation, monkeypatch, archive, legacy
):
    attempt = pending_generation
    state, target, output = attempt.state, attempt.target, attempt.output
    patch = attempt.patch
    archived = False

    def archive_output():
        nonlocal archived
        if archived:
            return
        owner = state if archive.startswith("same-state") else state.with_name("other-state")
        replacement = register_scan(owner, target, output, "--archive-existing")
        archived = True
        if owner != state:
            write_completed_contract(
                output, replacement["scanId"], target, relative_path="source.txt"
            )
            scan_command(owner, "complete-scan", replacement["scanId"])

    def archive_while_reading_patch():
        if archive in {"same-state", "other-state"}:
            archive_output()
        return patch

    if legacy:
        with sqlite3.connect(state / "workbench.sqlite3") as connection:
            connection.execute(
                "UPDATE scans SET seal_manifest_digest = NULL WHERE id = ?", (attempt.scan_id,)
            )
    if archive in {"before-write", "after-write", "same-state-staged"}:
        remediation = attempt.api["remediation_state"]
        stage = remediation.stage_scan_local_bytes

        @contextmanager
        def stage_with_archive(*args, **kwargs):
            if archive == "before-write":
                archive_output()
            with stage(*args, **kwargs) as publish:
                if archive == "same-state-staged":
                    archive_output()
                yield publish
            if archive == "after-write":
                archive_output()

        monkeypatch.setattr(remediation, "stage_scan_local_bytes", stage_with_archive)
    elif archive in {"same-state-before-digest", "after-digest"}:
        patch_path = attempt.destination
        patch_path.parent.mkdir(parents=True)
        patch_path.write_bytes(patch)
        db = attempt.api["_WORKBENCH_DB_CONTEXT"]
        open_file = db.open_scan_local_file

        @contextmanager
        def open_with_archive(directory, relative, **options):
            is_patch = Path(relative).suffix == ".patch"
            if is_patch and archive == "same-state-before-digest":
                archive_output()
            with open_file(directory, relative, **options) as source:
                yield source
            if is_patch and archive == "after-digest":
                archive_output()

        monkeypatch.setattr(db, "open_scan_local_file", open_with_archive)

    monkeypatch.setattr(sys, "stdin", Mock(buffer=Mock(read=archive_while_reading_patch)))
    if not archive.startswith("same-state"):
        with pytest.raises(SystemExit, match="Could not save the remediation patch"):
            attempt.generate()
        assert archived
        assert not list(output.rglob("*.patch"))
        attempt.assert_pending()
        return
    result = attempt.generate()
    assert archived
    patch_path = result["findings"][0]["remediationState"]["patchPath"]
    assert not (output / patch_path).exists()
    assert (Path(result["scanDir"]) / patch_path).read_bytes() == patch


@pytest.mark.cross_platform
@pytest.mark.parametrize("rollback", [False, True], ids=["commit", "rollback"])
@pytest.mark.parametrize("phase", ["before-seal", "after-root-sample", "before-stage"])
def test_generate_waits_for_the_archive_transaction(
    pending_generation, monkeypatch, rollback, phase
):
    attempt = pending_generation
    target, output = attempt.target, attempt.output
    database, patch = attempt.database, attempt.patch
    workbench_api = attempt.api
    start_archive, moved, finish_archive = Event(), Event(), Event()

    class PausedArchive(sqlite3.Connection):
        def execute(self, sql, *args):
            result = super().execute(sql, *args)
            if sql.startswith("UPDATE scans SET scan_dir"):
                moved.set()
                assert finish_archive.wait(10)
                if rollback:
                    raise sqlite3.OperationalError("fixture archive rollback")
            return result

    def archive():
        assert start_archive.wait(10)
        with sqlite3.connect(database, factory=PausedArchive) as connection:
            connection.row_factory = sqlite3.Row
            args = archive_registration_args(target, output)
            if rollback:
                with pytest.raises(sqlite3.OperationalError, match="fixture archive rollback"):
                    workbench_api["register_cli_scan"](connection, args)
                return output
            return Path(workbench_api["register_cli_scan"](connection, args)["archivedScanDir"])

    def pause_for_archive():
        start_archive.set()
        assert moved.wait(10)

    if phase == "before-stage":
        remediation = workbench_api["remediation_state"]
        stage = remediation.stage_scan_local_bytes

        def stage_during_archive(*args, **kwargs):
            pause_for_archive()
            return stage(*args, **kwargs)

        monkeypatch.setattr(remediation, "stage_scan_local_bytes", stage_during_archive)
    else:

        def read_patch():
            pause_for_archive()
            return patch

        monkeypatch.setattr(sys, "stdin", Mock(buffer=Mock(read=read_patch)))
    with ThreadPoolExecutor(max_workers=1) as pool:
        attempt.connection.set_trace_callback(
            lambda sql: (
                finish_archive.set() if sql == "BEGIN IMMEDIATE" and moved.is_set() else None
            )
        )
        registered = pool.submit(archive)
        if phase == "after-root-sample":
            remediation = workbench_api["remediation_state"]
            sample = remediation.scan_root_identity

            def sample_then_finish_archive(directory):
                observed = sample(directory)
                if not finish_archive.is_set():
                    assert moved.is_set()
                    finish_archive.set()
                    registered.result(timeout=10)
                return observed

            monkeypatch.setattr(remediation, "scan_root_identity", sample_then_finish_archive)
        try:
            result = attempt.generate()
        finally:
            finish_archive.set()
        destination = registered.result()
    relative = result["findings"][0]["remediationState"]["patchPath"]
    assert Path(result["scanDir"]) == destination
    assert (destination / relative).read_bytes() == patch
    if not rollback:
        assert not (output / relative).exists()


def test_archiving_preserves_other_workflow_bindings_and_result_metadata(previous_scan):
    state, target, output, scan_id = previous_scan
    mark_stopped(state, scan_id)
    bindings = {
        "unrelated-export": (scan_id, output, {"sarifPath": "unrelated"}),
        "no-result": (scan_id, output, None),
        "copied-directory": (scan_id, output.with_name("copy"), {}),
        "other-scan": (str(uuid.uuid4()), output, {}),
    }
    before = {}
    for name, (owner, path, result) in bindings.items():
        workflow(state, name, action="bind", binding={"scanId": owner, "scanDir": str(path)})
        before[name] = workflow(state, name, action="complete", stage="scan", result=result)
    registered = register_scan(state, target, output, "--archive-existing")
    for name in ("unrelated-export", "no-result"):
        before[name]["scanDir"] = registered["archivedScanDir"]
    assert {name: workflow(state, name) for name in bindings} == before


@pytest.mark.cross_platform
def test_registration_waits_for_in_progress_archive_rename(
    workflow_scan, monkeypatch, workbench_api
):
    state, target, output, scan_id = workflow_scan
    saved_workflow = workflow(state)
    mark_stopped(state, scan_id)
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(state))
    module = workbench_api
    connection = module["connect"]()
    ready, renamed, attempted = Event(), Event(), Event()
    args = archive_registration_args(target, output)

    def competing_registration():
        other = module["connect"]()
        other.set_trace_callback(lambda sql: attempted.set() if sql == "BEGIN IMMEDIATE" else None)
        try:
            ready.set()
            assert renamed.wait(5)
            with pytest.raises(SystemExit) as error:
                module["register_cli_scan"](other, args)
            return str(error.value)
        finally:
            attempted.set()
            other.close()

    rename = Path.rename

    def pause_after_rename(path, destination):
        result = rename(path, destination)
        if path == output:
            # The second caller reaches registration while output is absent.
            # It must wait for the writer before inspecting the replacement.
            renamed.set()
            assert attempted.wait(5)
        return result

    monkeypatch.setattr(Path, "rename", pause_after_rename)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            competing = pool.submit(competing_registration)
            assert ready.wait(5)
            registered = module["register_cli_scan"](connection, args)
            assert competing.result(timeout=5) == "Cannot archive the output of a running scan."
        archive = Path(registered["archivedScanDir"])
        assert (archive / "report.md").read_text() == "previous scan\n"
        assert Path(registered["scanDir"]) == output
        assert output.is_dir()
        assert not (output / "report.md").exists()
        assert stored_paths(state, scan_id) == (str(archive), str(archive / "report.md"))
    finally:
        renamed.set()
        connection.close()
    saved_workflow["scanDir"] = str(archive)
    saved_workflow["stages"]["scan"]["result"]["sarifPath"] = str(archive / "exports/results.sarif")
    assert workflow(state) == saved_workflow
    assert (
        workflow(state, action="bind", binding={"scanId": scan_id, "scanDir": str(archive)})
        == saved_workflow
    )


def test_commit_failure_restores_archived_output(workflow_scan, workbench_api):
    state, target, output, scan_id = workflow_scan
    mark_stopped(state, scan_id)
    saved_workflow = workflow(state)
    reject(
        "scan not found",
        register_scan,
        state,
        target,
        output,
        "--archive-existing",
        "--parent-scan-id",
        str(uuid.uuid4()),
    )
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript("""
            CREATE TEMP TABLE parent (id INTEGER PRIMARY KEY);
            CREATE TEMP TABLE deferred (id REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
            CREATE TEMP TRIGGER reject AFTER INSERT ON scans BEGIN INSERT INTO deferred VALUES (1); END;
        """)
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            workbench_api["register_cli_scan"](
                connection, archive_registration_args(target, output)
            )
        assert not connection.in_transaction
    assert (output / "report.md").read_text() == "previous scan\n"
    assert list(output.parent.glob("scan.previous-*")) == []
    assert stored_paths(state, scan_id) == (str(output), str(output / "report.md"))
    assert workflow(state) == saved_workflow


def test_registration_does_not_archive_an_ancestor_of_its_repository(tmp_path):
    state = tmp_path / "state"
    output = tmp_path / "output"
    target = output / "repository"
    target.mkdir(parents=True)
    output.chmod(0o700)
    source = target / "fixture.py"
    source.write_text("preserved source\n")
    reject("selected target", register_scan, state, target, output, "--archive-existing")
    assert source.read_text() == "preserved source\n"
    assert list(tmp_path.glob("output.previous-*")) == []
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        assert connection.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0


@pytest.mark.parametrize("committed", [False, True])
def test_interrupted_commit_keeps_files_at_their_saved_paths(
    previous_scan, workbench_api, committed
):
    state, target, output, scan_id = previous_scan
    mark_stopped(state, scan_id)

    class InterruptedCommit(sqlite3.Connection):
        def commit(self):
            if committed:
                super().commit()
            else:
                # SQLite may end a failed transaction before reporting its error.
                self.rollback()
            signal.raise_signal(signal.SIGINT)

    with sqlite3.connect(state / "workbench.sqlite3", factory=InterruptedCommit) as connection:
        connection.row_factory = sqlite3.Row
        with pytest.raises(KeyboardInterrupt):
            workbench_api["register_cli_scan"](
                connection, archive_registration_args(target, output)
            )
    saved_directory, saved_report = stored_paths(state, scan_id)
    assert Path(saved_report).read_text() == "previous scan\n"
    assert (Path(saved_directory) / "report.md").read_text() == "previous scan\n"
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        assert connection.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 1 + committed
    assert output.is_dir()
    assert (output / "report.md").exists() == (not committed)
