from __future__ import annotations

import io
import json
import os
import sqlite3
import subprocess
import sys
from argparse import Namespace

import pytest
from test_accepted_publication_references import accept_reducer
from test_checkpoint_publication_authority import save_disposition
from test_deep_scan_publication_authority import stage_publication
from workbench_test_support import SCRIPT, read_review_state


def saved_selection(connection, scan, accepted, omitted=None, *, reason="saturated"):
    selection = {
        "version": 1,
        "resultPath": accepted.relative_to(scan.scan_dir).as_posix(),
        "resultSha256": accepted.stem,
        "terminalReason": reason,
        "omittedWorkerIds": [omitted.parent.name] if omitted is not None else [],
        "selectedAt": scan.timestamp,
    }
    with connection:
        connection.execute(
            "UPDATE deep_scan_runs SET workflow_version = 'deep-security-scan/v2', "
            "finalization_input_json = ?, terminal_reason = ?, phase = 'terminal' "
            "WHERE scan_id = ?",
            (json.dumps(selection), reason, scan.scan_id),
        )
    return selection


@pytest.mark.parametrize("attempt", ["missing", "path-only", "digest-only"])
@pytest.mark.parametrize("changed", [False, True])
def test_stopping_uses_selected_result_with_incomplete_attempt(
    workbench_db, publication_scan, attempt, changed
):
    scan = publication_scan()
    result, accepted, _ = accept_reducer(workbench_db, scan)
    saved_selection(workbench_db, scan, accepted)
    with workbench_db:
        if attempt == "missing":
            workbench_db.execute("DELETE FROM deep_scan_attempts")
        elif attempt == "path-only":
            workbench_db.execute("UPDATE deep_scan_attempts SET accepted_result_sha256 = NULL")
        else:
            workbench_db.execute("UPDATE deep_scan_attempts SET accepted_result_path = NULL")

    # The replaceable output is present but has no authority once selection commits.
    result.write_bytes(accepted.read_bytes() + b" ")
    if changed:
        accepted.write_bytes(accepted.read_bytes() + b" ")
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))

    stopped = scan.fail()
    sources = scan.manifest()["preservedSources"]
    assert result.relative_to(scan.scan_dir).as_posix() not in sources
    assert (accepted.relative_to(scan.scan_dir).as_posix() in sources) == (not changed)
    assert stopped["findingCount"] == (0 if changed else 1)


@pytest.mark.parametrize("invalid", ["unrelated", "nested", "path", "digest"])
def test_stopping_does_not_attribute_an_unowned_selection(workbench_db, publication_scan, invalid):
    scan = publication_scan()
    result, accepted, _ = accept_reducer(workbench_db, scan)
    selection = saved_selection(workbench_db, scan, accepted)
    if invalid in {"unrelated", "nested"}:
        other = scan.scan_dir if invalid == "unrelated" else result.parent
        moved = other / "another-worker" / "accepted" / accepted.name
        moved.parent.mkdir(parents=True)
        accepted.rename(moved)
        selection["resultPath"] = moved.relative_to(scan.scan_dir).as_posix()
    else:
        selection["resultPath" if invalid == "path" else "resultSha256"] = [accepted.stem]
    with workbench_db:
        workbench_db.execute("DELETE FROM deep_scan_attempts")
        workbench_db.execute(
            "UPDATE deep_scan_runs SET finalization_input_json = ?", (json.dumps(selection),)
        )
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    assert scan.fail()["findingCount"] == 0
    assert scan.manifest()["status"] == "failed"


def reject_worker_candidate(scan, result):
    reported = save_disposition(scan, result.parent, "reported")
    result.write_text(json.dumps(reported))
    save_disposition(scan, result.parent, "rejected")
    # The selected head still wins when the filesystem timestamps cannot order the writes.
    stamp = (result.parent / "checkpoint-head.json").stat().st_mtime_ns
    os.utime(result, ns=(stamp, stamp))


def stop_scan(api, connection, scan, cause):
    if cause == "cancel":
        return api["saved_results"].cancel_scan(
            api["_WORKBENCH_DB_CONTEXT"],
            connection,
            Namespace(scan_id=scan.scan_id, thread_id=None),
        )
    return api["saved_results"].fail_scan(
        api["_WORKBENCH_DB_CONTEXT"],
        connection,
        Namespace(
            scan_id=scan.scan_id,
            claim_token=None,
            cost_json=None,
            message="Scan stopped after reaching the configured cost limit.",
        ),
    )


def published_bytes(scan):
    return {
        path.relative_to(scan.scan_dir).as_posix(): path.read_bytes()
        for path in scan.scan_dir.rglob("*")
        if path.is_file() and "drafts" not in path.relative_to(scan.scan_dir).parts
    }


def assert_process_loss(script, database, *args, expected_status):
    child = subprocess.run(
        [sys.executable, "-c", script, str(SCRIPT), str(database), *args],
        capture_output=True,
        text=True,
    )
    assert child.returncode == expected_status, (child.stdout, child.stderr)


_CRASH_SELECTION = """
import io, json, os, runpy, sqlite3, sys
from argparse import Namespace

api = runpy.run_path(sys.argv[1], run_name="selection_commit_crash_test")
deep = api["deep_scan"]
from types import SimpleNamespace
deep.configure(SimpleNamespace(**{**api, "preserve_stopped_results": api["preserve_stopped_results_after_transition"]}))
class CrashConnection(sqlite3.Connection):
    def commit(self):
        if sys.argv[4] == "before":
            os._exit(72)
        super().commit()
        os._exit(73)
connection = sqlite3.connect(sys.argv[2], factory=CrashConnection)
connection.row_factory = sqlite3.Row
connection.execute("PRAGMA foreign_keys = ON")
sys.stdin = io.StringIO(json.dumps({"resultPath": sys.argv[5]}))
deep.finish_deep_scan(connection, Namespace(**json.loads(sys.argv[3])), select_finalization=True)
raise AssertionError("selection never reached its commit boundary")
"""


_CRASH_STOPPED_PUBLICATION = """
import os, runpy, sqlite3, sys
from argparse import Namespace

api = runpy.run_path(sys.argv[1], run_name="stopped_publication_crash_test")
scan_id, cause, boundary = sys.argv[3:]

class CrashConnection(sqlite3.Connection):
    def __exit__(self, *args):
        sealing = self.execute(
            "SELECT seal_manifest_digest FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()[0] is not None
        if sealing and boundary == "sqlite-before":
            os._exit(72)
        result = super().__exit__(*args)
        if sealing and boundary == "sqlite-after":
            os._exit(73)
        return result

connection = sqlite3.connect(sys.argv[2], factory=CrashConnection)
connection.row_factory = sqlite3.Row
connection.execute("PRAGMA foreign_keys = ON")
import finalize_scan_contract as contract
original_write = contract.write_scan_local_bytes
def crash_after_write(root, relative, contents, **kwargs):
    original_write(root, relative, contents, **kwargs)
    if relative == boundary:
        os._exit(71)
contract.write_scan_local_bytes = crash_after_write
if cause == "cancel":
    api["saved_results"].cancel_scan(api["_WORKBENCH_DB_CONTEXT"], connection, Namespace(scan_id=scan_id, thread_id=None))
else:
    api["saved_results"].fail_scan(api["_WORKBENCH_DB_CONTEXT"], connection, Namespace(
        scan_id=scan_id, claim_token=None, cost_json=None,
        message="Scan stopped after reaching the configured cost limit."
    ))
raise AssertionError("stop never reached the requested publication boundary")
"""

_CRASH_SELECTION_RECOVERY = """
import os, runpy, sqlite3, sys
from argparse import Namespace

api = runpy.run_path(sys.argv[1], run_name="selection_recovery_crash_test")
deep = api["deep_scan"]
from types import SimpleNamespace
deep.configure(SimpleNamespace(**{**api, "preserve_stopped_results": api["preserve_stopped_results_after_transition"]}))

class CrashConnection(sqlite3.Connection):
    def __exit__(self, kind, error, traceback):
        if kind is None:
            if sys.argv[4] == "before":
                os._exit(72)
            super().__exit__(kind, error, traceback)
            os._exit(73)
        return super().__exit__(kind, error, traceback)

    def commit(self):
        if sys.argv[4] == "before":
            os._exit(72)
        super().commit()
        os._exit(73)

connection = sqlite3.connect(sys.argv[2], factory=CrashConnection)
connection.row_factory = sqlite3.Row
connection.execute("PRAGMA foreign_keys = ON")
deep.claim_deep_scan_coordinator(connection, Namespace(
    scan_id=sys.argv[3], thread_id="fixture-owner",
    claim_token=None, coordinator_generation=None,
))
raise AssertionError("recovery never reached the requested commit boundary")
"""


@pytest.mark.parametrize("cause", ["cancel", "cost"])
@pytest.mark.parametrize("cut", ["before-selection", "selected", "published", "sealed"])
def test_stop_and_publication_keep_the_winning_terminal_outcome(
    workbench_api, workbench_db, publication_scan, tmp_path, cause, cut
):
    scan = publication_scan()
    _, accepted, coverage = accept_reducer(workbench_db, scan)
    omitted = scan.add_worker()
    reject_worker_candidate(scan, omitted)
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_workers SET merge_state = 'buffered' WHERE id = ?",
            (omitted.parent.name,),
        )
        if cut in {"before-selection", "selected"}:
            workbench_db.execute(
                "UPDATE deep_scan_runs SET status = 'running', phase = 'reducing', "
                "terminal_reason = NULL, completed_at = NULL WHERE scan_id = ?",
                (scan.scan_id,),
            )
    selection = (
        None
        if cut == "before-selection"
        else saved_selection(workbench_db, scan, accepted, omitted)
    )
    staged = stage_publication(
        scan, generation=3, result_path=accepted, title="Selected accepted aggregate"
    )
    # The stop path must recover the accepted bytes and the rejection disposition.
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    evidence = {accepted: accepted.read_bytes(), omitted: omitted.read_bytes()}
    database_path = tmp_path / "stop-publication.sqlite3"
    with sqlite3.connect(database_path) as connection:
        workbench_db.backup(connection)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        if cut in {"published", "sealed"}:
            workbench_api["saved_results"].write_scan_draft(
                workbench_api["_WORKBENCH_DB_CONTEXT"], connection, staged
            )
        complete_args = Namespace(scan_id=scan.scan_id, claim_token=None, cost_json=None)
        if cut == "sealed":
            workbench_api["complete_scan"](connection, complete_args)
        before_stop = published_bytes(scan)
        if cut == "sealed":
            with pytest.raises(SystemExit, match="running|completed"):
                stop_scan(workbench_api, connection, scan, cause)
            assert published_bytes(scan) == before_stop
        else:
            stop_scan(workbench_api, connection, scan, cause)

    # Reconnect after the winning commit, then deliver the old publisher response.
    with sqlite3.connect(database_path) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        row = dict(connection.execute("SELECT * FROM scans").fetchone())
        run = dict(connection.execute("SELECT * FROM deep_scan_runs").fetchone())
        assert row["status"] == ("complete" if cut == "sealed" else "failed")
        assert bool(row["canceled_at"]) == (cause == "cancel" and cut != "sealed")
        if cause == "cost" and cut != "sealed":
            assert row["failure_message"] == (
                "Scan stopped after reaching the configured cost limit."
            )
        recorded_selection = json.loads(run["finalization_input_json"] or "null")
        if selection is None:
            assert recorded_selection is None
        else:
            digest = recorded_selection.pop("publicationSha256", None)
            assert recorded_selection == selection
            if cut in {"published", "sealed"}:
                assert isinstance(digest, str) and len(digest) == 64
            else:
                assert digest is None
        if selection is not None:
            assert run["terminal_reason"] == selection["terminalReason"]
        if cut != "sealed" and cause == "cancel":
            assert run["status"] == "canceled"
        if cut in {"published", "sealed"}:
            assert run["terminal_reason"] == "saturated"
        frozen = published_bytes(scan)
        with pytest.raises(SystemExit, match="stopped"):
            workbench_api["saved_results"].write_scan_draft(
                workbench_api["_WORKBENCH_DB_CONTEXT"], connection, staged
            )
        if cut == "sealed":
            workbench_api["complete_scan"](connection, complete_args)
        else:
            with pytest.raises(SystemExit):
                workbench_api["complete_scan"](connection, complete_args)
            workbench_api["saved_results"].preserve_scan_results(
                workbench_api["_WORKBENCH_DB_CONTEXT"],
                connection,
                Namespace(
                    scan_id=scan.scan_id,
                    claim_token=None,
                    thread_id=None,
                    coordinator_generation=None,
                ),
            )
        assert published_bytes(scan) == frozen
        assert dict(connection.execute("SELECT * FROM scans").fetchone()) == row
        assert dict(connection.execute("SELECT * FROM deep_scan_runs").fetchone()) == run
        assert all(path.read_bytes() == contents for path, contents in evidence.items())
        findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
        assert len(findings) == 1
        assert all(
            finding.get("extensions", {}).get("candidateId") != "candidate-disposition"
            for finding in findings
        )
        if cut != "sealed":
            published_coverage = read_review_state(connection, scan.scan_dir)
            assert coverage["deferred"][0] in published_coverage["deferred"]
            assert "completeness" not in published_coverage


@pytest.mark.parametrize("cause", ["cancel", "cost"])
@pytest.mark.parametrize(
    "boundary",
    ["findings.json", "report.md", "scan-manifest.json", "sqlite-before", "sqlite-after"],
)
def test_stopped_publication_process_loss_keeps_frozen_rejection_and_original_selection(
    workbench_api, workbench_db, publication_scan, tmp_path, cause, boundary
):
    scan = publication_scan()
    _, accepted, _ = accept_reducer(workbench_db, scan)
    omitted = scan.add_worker()
    reject_worker_candidate(scan, omitted)
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_workers SET merge_state = 'buffered' WHERE id = ?",
            (omitted.parent.name,),
        )
        workbench_db.execute(
            "UPDATE deep_scan_runs SET status = 'running', phase = 'reducing', "
            "terminal_reason = NULL, completed_at = NULL WHERE scan_id = ?",
            (scan.scan_id,),
        )
    selection = saved_selection(workbench_db, scan, accepted, omitted)
    staged = stage_publication(
        scan, generation=3, result_path=accepted, title="Obsolete selected publication"
    )
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    evidence = {accepted: accepted.read_bytes(), omitted: omitted.read_bytes()}
    database_path = tmp_path / "stopped-crash.sqlite3"
    with sqlite3.connect(database_path) as connection:
        workbench_db.backup(connection)
    assert_process_loss(
        _CRASH_STOPPED_PUBLICATION,
        database_path,
        scan.scan_id,
        cause,
        boundary,
        expected_status={"sqlite-before": 72, "sqlite-after": 73}.get(boundary, 71),
    )
    with sqlite3.connect(database_path) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        row = connection.execute("SELECT * FROM scans").fetchone()
        assert row["status"] == "failed"
        assert bool(row["canceled_at"]) == (cause == "cancel")
        assert bool(row["seal_manifest_digest"]) == (boundary == "sqlite-after")
        frozen_sources = row["retained_source_digests_json"]
        frozen_heads = row["retained_checkpoint_heads_json"]
        assert frozen_sources and frozen_heads
        run = dict(connection.execute("SELECT * FROM deep_scan_runs").fetchone())
        workers = [dict(row) for row in connection.execute("SELECT * FROM deep_scan_workers")]
        assert json.loads(run["finalization_input_json"]) == selection
        assert run["terminal_reason"] == selection["terminalReason"]
        assert run["status"] == ("canceled" if cause == "cancel" else "failed")
        # The replacement process sees a different live head, but replays the
        # already committed stopped selection instead of restoring the candidate.
        save_disposition(scan, omitted.parent, "reported")
        interrupted = published_bytes(scan)
        with pytest.raises(SystemExit, match="stopped"):
            workbench_api["saved_results"].write_scan_draft(
                workbench_api["_WORKBENCH_DB_CONTEXT"], connection, staged
            )
        assert published_bytes(scan) == interrupted
        args = Namespace(
            scan_id=scan.scan_id,
            claim_token=None,
            thread_id=None,
            coordinator_generation=None,
        )
        workbench_api["saved_results"].preserve_scan_results(
            workbench_api["_WORKBENCH_DB_CONTEXT"], connection, args
        )
        row = connection.execute("SELECT * FROM scans").fetchone()
        assert row["status"] == "failed"
        assert bool(row["canceled_at"]) == (cause == "cancel")
        assert row["retained_source_digests_json"] == frozen_sources
        assert row["retained_checkpoint_heads_json"] == frozen_heads
        assert row["seal_manifest_digest"]
        assert dict(connection.execute("SELECT * FROM deep_scan_runs").fetchone()) == run
        assert [
            dict(row) for row in connection.execute("SELECT * FROM deep_scan_workers")
        ] == workers
        findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
        assert len(findings) == 1
        assert findings[0].get("extensions", {}).get("candidateId") != "candidate-disposition"
        assert all(path.read_bytes() == contents for path, contents in evidence.items())
        sealed = published_bytes(scan)
        workbench_api["saved_results"].preserve_scan_results(
            workbench_api["_WORKBENCH_DB_CONTEXT"], connection, args
        )
        assert published_bytes(scan) == sealed
        assert connection.execute("SELECT COUNT(*) FROM finding_occurrences").fetchone()[0] == 1


@pytest.mark.parametrize("cut", ["before", "after"])
def test_interrupted_selection_recovery_fences_observers_and_keeps_original_deadline(
    workbench_api, workbench_db, publication_scan, tmp_path, cut
):
    scan = publication_scan()
    _, accepted, _ = accept_reducer(workbench_db, scan)
    omitted = scan.add_worker()
    selection = saved_selection(workbench_db, scan, accepted, omitted)
    with workbench_db:
        workbench_db.execute(
            "UPDATE scans SET deep_scan_owner_thread_id = 'fixture-owner' WHERE id = ?",
            (scan.scan_id,),
        )
        workbench_db.execute(
            "UPDATE deep_scan_runs SET status = 'running', "
            "completed_at = NULL, max_time_hours = 1, "
            "created_at = '2000-01-01T00:00:00Z', updated_at = '2000-01-01T00:00:00Z' "
            "WHERE scan_id = ?",
            (scan.scan_id,),
        )
        workbench_db.execute(
            "UPDATE deep_scan_workers SET merge_state = 'buffered' WHERE id = ?",
            (omitted.parent.name,),
        )
    database_path = tmp_path / "recovery.sqlite3"
    with sqlite3.connect(database_path) as connection:
        workbench_db.backup(connection)
        original = "\n".join(connection.iterdump())
    before = published_bytes(scan)
    assert_process_loss(
        _CRASH_SELECTION_RECOVERY,
        database_path,
        scan.scan_id,
        cut,
        expected_status=(72 if cut == "before" else 73),
    )
    deep = workbench_api["deep_scan"]
    args = Namespace(
        scan_id=scan.scan_id,
        thread_id="fixture-owner",
        claim_token=None,
        coordinator_generation=None,
    )
    with sqlite3.connect(database_path) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        if cut == "before":
            assert "\n".join(connection.iterdump()) == original
        run = connection.execute("SELECT * FROM deep_scan_runs").fetchone()
        assert run["coordinator_generation"] == (3 if cut == "before" else 4)
        workers = [dict(row) for row in connection.execute("SELECT * FROM deep_scan_workers")]
        attempts = [dict(row) for row in connection.execute("SELECT * FROM deep_scan_attempts")]
        replayed = deep.claim_deep_scan_coordinator(connection, args)
        assert replayed["coordinatorDisposition"] == ("adopted" if cut == "before" else "observing")
        assert replayed["deepScan"]["coordinatorGeneration"] == 4
        assert replayed["deepScan"]["finalizationInput"] == selection
        assert replayed["deepScan"]["createdAt"] == "2000-01-01T00:00:00Z"
        assert replayed["deepScan"]["config"]["maxTimeHours"] == 1
        assert replayed["deepScan"]["phase"] == "terminal"
        assert replayed["deepScan"]["terminalReason"] == selection["terminalReason"]
        assert deep.deep_scan_deadline_reached(
            connection.execute("SELECT * FROM deep_scan_runs").fetchone()
        )
        stable = "\n".join(connection.iterdump())
        stale_claim = Namespace(**{**vars(args), "coordinator_generation": 3})
        with pytest.raises(SystemExit, match="generation"):
            deep.claim_deep_scan_coordinator(connection, stale_claim)
        assert "\n".join(connection.iterdump()) == stable
        stale = stage_publication(scan, generation=3, result_path=accepted, title="Old coordinator")
        with pytest.raises(SystemExit, match="generation"):
            workbench_api["saved_results"].write_scan_draft(
                workbench_api["_WORKBENCH_DB_CONTEXT"], connection, stale
            )
        assert published_bytes(scan) == before
        assert [
            dict(row) for row in connection.execute("SELECT * FROM deep_scan_workers")
        ] == workers
        assert [
            dict(row) for row in connection.execute("SELECT * FROM deep_scan_attempts")
        ] == attempts
        current = stage_publication(
            scan, generation=4, result_path=accepted, title="Recovered selected aggregate"
        )
        workbench_api["saved_results"].write_scan_draft(
            workbench_api["_WORKBENCH_DB_CONTEXT"], connection, current
        )
        assert accepted.read_bytes() == before[accepted.relative_to(scan.scan_dir).as_posix()]
        recorded_selection = json.loads(
            connection.execute("SELECT finalization_input_json FROM deep_scan_runs").fetchone()[0]
        )
        digest = recorded_selection.pop("publicationSha256")
        assert isinstance(digest, str) and len(digest) == 64
        assert recorded_selection == selection
        # Successful host publication adds only its binding; every other database byte is stable.
        with sqlite3.connect(":memory:") as comparison:
            connection.backup(comparison)
            comparison.execute(
                "UPDATE deep_scan_runs SET finalization_input_json = ?",
                (json.dumps(selection),),
            )
            comparison.commit()
            assert "\n".join(comparison.iterdump()) == stable


@pytest.mark.parametrize("reason", ["saturated", "capped"])
@pytest.mark.parametrize("cut", ["before", "after"])
@pytest.mark.parametrize("cause", ["cancel", "cost"])
@pytest.mark.parametrize("stop_before_replay", [False, True])
def test_selection_commit_loss_replays_accepted_identity_before_stopping(
    workbench_api,
    workbench_db,
    publication_scan,
    tmp_path,
    monkeypatch,
    reason,
    cut,
    cause,
    stop_before_replay,
):
    scan = publication_scan()
    result, accepted, _ = accept_reducer(workbench_db, scan)
    omissions = []
    if reason == "saturated":
        omitted = scan.add_worker()
        reject_worker_candidate(scan, omitted)
        omissions.append(omitted.parent.name)
        with workbench_db:
            workbench_db.execute(
                "UPDATE deep_scan_workers SET merge_state = 'buffered' WHERE id = ?",
                (omitted.parent.name,),
            )
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_runs SET workflow_version = 'deep-security-scan/v2', "
            "status = 'running', phase = 'reducing', terminal_reason = NULL, completed_at = NULL, "
            "consecutive_no_new = stop_after_no_new, discovery_runs_dispatched = max_discovery_runs "
            "WHERE scan_id = ?",
            (scan.scan_id,),
        )
    args = Namespace(
        scan_id=scan.scan_id,
        coordinator_generation=3,
        terminal_reason=reason,
        manifest_path=str(scan.scan_dir / "scan-manifest.json"),
        staged_manifest_path=None,
        omitted_worker_id=omissions,
    )
    database = tmp_path / "selection.sqlite3"
    with sqlite3.connect(database) as connection:
        workbench_db.backup(connection)
    before = published_bytes(scan)
    assert_process_loss(
        _CRASH_SELECTION,
        database,
        json.dumps(vars(args)),
        cut,
        str(result),
        expected_status=(72 if cut == "before" else 73),
    )
    assert published_bytes(scan) == before
    with sqlite3.connect(database) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        run = connection.execute("SELECT * FROM deep_scan_runs").fetchone()
        selected = json.loads(run["finalization_input_json"]) if cut == "after" else None
        if cut == "before":
            assert run["finalization_input_json"] is None
            assert run["terminal_reason"] is None
        # The request names the deleted output. Selection resolves its committed
        # accepted attempt rather than reading that replaceable file again.
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"resultPath": str(result)})))
        if stop_before_replay:
            stop_scan(workbench_api, connection, scan, cause)
            stopped = published_bytes(scan)
            stopped_database = "\n".join(connection.iterdump())
            with pytest.raises(SystemExit, match="running|stopped|failed|canceled"):
                workbench_api["deep_scan"].finish_deep_scan(
                    connection, args, select_finalization=True
                )
            assert "\n".join(connection.iterdump()) == stopped_database
            assert published_bytes(scan) == stopped
            run = connection.execute("SELECT * FROM deep_scan_runs").fetchone()
            assert run["status"] == ("canceled" if cause == "cancel" else "failed")
            assert run["terminal_reason"] == (reason if cut == "after" else None)
            assert (
                json.loads(run["finalization_input_json"]) if cut == "after" else None
            ) == selected
            assert accepted.read_bytes() == before[accepted.relative_to(scan.scan_dir).as_posix()]
            return
        replayed = workbench_api["deep_scan"].finish_deep_scan(
            connection, args, select_finalization=True
        )["deepScan"]
        selection = replayed["finalizationInput"]
        if selected is not None:
            assert selection == selected
        assert selection["resultPath"] == accepted.relative_to(scan.scan_dir).as_posix()
        assert selection["resultSha256"] == accepted.stem
        assert selection["terminalReason"] == reason
        assert selection["omittedWorkerIds"] == omissions
        assert replayed["terminalReason"] == reason
        assert replayed["status"] == "running"
        assert published_bytes(scan) == before
        stale = stage_publication(scan, generation=2, result_path=accepted, title="Stale aggregate")
        with pytest.raises(SystemExit, match="generation"):
            workbench_api["saved_results"].write_scan_draft(
                workbench_api["_WORKBENCH_DB_CONTEXT"], connection, stale
            )
        assert published_bytes(scan) == before
        stop_scan(workbench_api, connection, scan, cause)
        stopped = published_bytes(scan)
        late = stage_publication(scan, generation=3, result_path=accepted, title="Late aggregate")
        with pytest.raises(SystemExit, match="stopped"):
            workbench_api["saved_results"].write_scan_draft(
                workbench_api["_WORKBENCH_DB_CONTEXT"], connection, late
            )
        assert published_bytes(scan) == stopped
        run = connection.execute("SELECT * FROM deep_scan_runs").fetchone()
        assert run["status"] == ("canceled" if cause == "cancel" else "failed")
        assert run["terminal_reason"] == reason
        assert json.loads(run["finalization_input_json"]) == selection
        assert accepted.read_bytes() == before[selection["resultPath"]]
        findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
        assert len(findings) == 1
        assert findings[0].get("extensions", {}).get("candidateId") != "candidate-disposition"
