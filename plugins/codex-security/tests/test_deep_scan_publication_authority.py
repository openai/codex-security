"""Check coordinator ownership and receipt validation when publishing or replaying a deep scan."""

from __future__ import annotations

import copy
import errno
import json
import os
import uuid
from argparse import Namespace
from contextlib import contextmanager
from pathlib import Path

import pytest
from publication_fixtures import published_files, stage_publication
from workbench_test_support import read_review_state


def stage_accepted_aggregate(scan, workflow="deep-security-scan/v1", *, generation=2):
    result = scan.add_worker()
    with scan.connection:
        scan.connection.execute(
            "UPDATE deep_scan_runs SET workflow_version = ?, coordinator_generation = ?, status='running' WHERE scan_id=?",
            (workflow, generation or 1, scan.scan_id),
        )
        scan.connection.execute(
            "UPDATE deep_scan_workers SET kind='dedup', merge_state='none' WHERE scan_id=?",
            (scan.scan_id,),
        )
    return stage_publication(
        scan, generation=generation, result_path=result, title="Accepted aggregate"
    )


@pytest.mark.parametrize(
    "generation,older_result,complete",
    [(2, False, True), (2, False, False), (3, True, False), (None, False, True)],
)
def test_stale_coordinator_cannot_replace_newer_canonical_publication(
    workbench_db, publication_scan, generation, older_result, complete
):
    scan = publication_scan()
    old_result = scan.add_worker()
    new_result = scan.add_worker()
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_runs SET coordinator_generation = 3 WHERE scan_id = ?",
            (scan.scan_id,),
        )
        for sequence, result in enumerate((old_result, new_result), start=1):
            workbench_db.execute(
                "UPDATE deep_scan_workers SET kind = 'dedup', merge_state = 'none', "
                "prompt_path = ?, completed_at = ? "
                "WHERE result_manifest_path = ?",
                (
                    str(scan.scan_dir / f"dedup-{sequence:04d}" / "prompt.md"),
                    f"2026-01-0{sequence}",
                    str(result),
                ),
            )
    current = stage_publication(
        scan, generation=3, result_path=new_result, title="Current accepted aggregate"
    )
    scan.publish(current)
    saved = published_files(scan)
    old = stage_publication(
        scan,
        generation=generation,
        result_path=old_result if older_result else new_result,
        title="Superseded aggregate",
        complete=complete,
    )

    with pytest.raises(SystemExit, match="coordinator|aggregate"):
        scan.publish(old)

    assert published_files(scan) == saved


def test_generation_one_accepts_a_legacy_unfenced_aggregate(publication_scan, monkeypatch):
    scan = publication_scan()
    instant = scan.api["now"]()
    monkeypatch.setattr(scan.api["_WORKBENCH_DB_CONTEXT"], "now", lambda: instant)
    args = stage_accepted_aggregate(scan, generation=None)
    scan.publish(args)
    published = published_files(scan)
    assert scan.publish(args)["status"] == "draft_written"
    assert published_files(scan) == published
    assert (
        json.loads((scan.scan_dir / "findings.json").read_text())["findings"][0]["title"]
        == "Accepted aggregate"
    )


def test_legacy_terminal_aggregate_survives_a_late_partial_draft_after_write_failure(
    workbench_db, publication_scan, monkeypatch
):
    scan = publication_scan()
    scan.coverage["deferred"] = [
        {"id": "remaining-review", "reason": "The bounded scan retained unfinished review."}
    ]
    (scan.scan_dir / "coverage.json").write_text(json.dumps(scan.coverage))
    import finalize_scan_contract as finalizer

    write_bytes = finalizer.write_scan_local_bytes

    def fail_report(scan_dir, relative_path, payload, **kwargs):
        if relative_path == "report.md":
            raise finalizer.ContractError("Synthetic report write interruption")
        return write_bytes(scan_dir, relative_path, payload, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(finalizer, "write_scan_local_bytes", fail_report)
        with pytest.raises(SystemExit, match="Synthetic report write interruption"):
            scan.complete()

    run = scan.run_row()
    assert (run["status"], run["coordinator_generation"]) == ("succeeded", 1)
    assert scan.scan_row()["status"] == "running"
    saved = published_files(scan)
    late = stage_publication(
        scan, generation=None, result_path=None, title="Late incomplete progress", complete=False
    )
    with pytest.raises(SystemExit, match="terminal|publication"):
        scan.publish(late)
    assert published_files(scan) == saved
    assert scan.complete()["progress"]["status"] == "complete"
    findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
    assert [finding["title"] for finding in findings] == [scan.findings[0]["title"]]
    assert read_review_state(workbench_db, scan.scan_dir)["deferred"] == scan.coverage["deferred"]


def staged_files(scan):
    return {path: path.read_bytes() for path in (scan.scan_dir / "drafts").iterdir()}


@contextmanager
def fail_storage(monkeypatch, operation):
    import finalize_scan_contract as finalizer

    def full(*args, **kwargs):
        raise OSError(errno.ENOSPC, "Synthetic disk full")

    with monkeypatch.context() as patch:
        if os.name == "nt":
            backend = finalizer._windows_scan_local_files()
            patch.setattr(
                backend, {"write": "_write_all", "rename": "_rename_handle"}[operation], full
            )
        elif operation == "rename":
            patch.setattr(os, "replace", full)
        else:
            patch.setattr(os, "fsync", full)
        yield


@pytest.mark.cross_platform
@pytest.mark.parametrize("failure", ["validation", "findings.json", "scan-manifest.json"])
def test_failed_publication_does_not_acknowledge_staged_input(
    publication_scan, monkeypatch, failure
):
    scan = publication_scan()
    args = stage_accepted_aggregate(scan, "deep-scan-mcp/v1")
    staged = staged_files(scan)
    saved = scan.api["saved_results"]
    original = saved.write_scan_local_bytes

    def fail_validation(*args):
        raise OSError("Synthetic validation failure")

    def fail_write(directory, filename, contents):
        if filename == failure:
            with fail_storage(monkeypatch, "rename"):
                return original(directory, filename, contents)
        return original(directory, filename, contents)

    with monkeypatch.context() as patch:
        if failure == "validation":
            patch.setattr(saved, "_validate_completion_binding", fail_validation)
        else:
            patch.setattr(saved, "write_scan_local_bytes", fail_write)
        with pytest.raises((saved.ScanLocalIOError, OSError), match="Synthetic"):
            scan.publish(args)
    assert staged_files(scan) == staged
    assert scan.publish(args)["status"] == "draft_written"
    assert Path(args.draft_path).with_suffix(".accepted.json").is_file()


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    "workflow,operation", [("deep-security-scan/v1", "write"), ("deep-scan-mcp/v1", "rename")]
)
def test_receipt_io_failure_preserves_successful_publication(
    publication_scan, monkeypatch, workflow, operation
):
    scan = publication_scan()
    args = stage_accepted_aggregate(scan, workflow)
    staged = staged_files(scan)
    saved = scan.api["saved_results"]
    write = saved.write_scan_local_bytes
    published = {}

    def write_receipt(scan_dir, filename, contents):
        if filename.endswith(".accepted.json"):
            published.update(published_files(scan))
            assert (
                json.loads((scan_dir / "findings.json").read_text())["findings"][0]["title"]
                == "Accepted aggregate"
            )
            assert scan.manifest()["reviewState"]
            with fail_storage(monkeypatch, operation):
                return write(scan_dir, filename, contents)
        return write(scan_dir, filename, contents)

    monkeypatch.setattr(saved, "write_scan_local_bytes", write_receipt)
    assert scan.publish(args) == {"status": "draft_written", "scanId": scan.scan_id}
    assert published_files(scan) == published
    assert staged_files(scan) == staged


@pytest.mark.cross_platform
@pytest.mark.parametrize("operation", ["root-stat", "root-resolve", "root-open", "parent-open"])
def test_receipt_directory_io_failure_preserves_successful_publication(
    publication_scan, monkeypatch, operation
):
    scan = publication_scan()
    args = stage_accepted_aggregate(scan)
    saved = scan.api["saved_results"]
    write = saved.write_scan_local_bytes
    failed = []

    def write_receipt(directory, filename, contents):
        if not filename.endswith(".accepted.json"):
            return write(directory, filename, contents)

        def fail(*args, **kwargs):
            failed.append(filename)
            raise OSError(errno.EIO, "Receipt directory unavailable")

        with monkeypatch.context() as patch:
            if operation in {"root-stat", "root-resolve"}:
                patch.setattr(Path, "lstat" if operation == "root-stat" else "resolve", fail)
            elif os.name == "nt":
                import finalize_scan_contract as finalizer

                backend = finalizer._windows_scan_local_files()
                create = backend._create_file

                def open_windows(path, **kwargs):
                    if path == (directory if operation == "root-open" else directory / "drafts"):
                        fail()
                    return create(path, **kwargs)

                patch.setattr(backend, "_create_file", open_windows)
            else:
                open_fd = os.open

                def open_posix(path, *args, **kwargs):
                    if path == (directory if operation == "root-open" else "drafts"):
                        fail()
                    return open_fd(path, *args, **kwargs)

                patch.setattr(os, "open", open_posix)
                patch.setattr(os, "supports_dir_fd", {*os.supports_dir_fd, open_posix})
            return write(directory, filename, contents)

    monkeypatch.setattr(saved, "write_scan_local_bytes", write_receipt)
    assert scan.publish(args)["status"] == "draft_written"
    assert failed
    assert not Path(args.draft_path).with_suffix(".accepted.json").exists()


@pytest.mark.cross_platform
def test_unsafe_receipt_still_rejects_publication(publication_scan, monkeypatch):
    scan = publication_scan()
    args = stage_accepted_aggregate(scan)
    saved = scan.api["saved_results"]
    write = saved.write_scan_local_bytes

    def escape(directory, filename, contents):
        if filename.endswith(".accepted.json"):
            filename = "../outside.accepted.json"
        return write(directory, filename, contents)

    monkeypatch.setattr(saved, "write_scan_local_bytes", escape)
    with pytest.raises(saved.ContractError, match="safe"):
        scan.publish(args)
    assert not (scan.scan_dir.parent / "outside.accepted.json").exists()
    assert not Path(args.draft_path).with_suffix(".accepted.json").exists()


def test_accepted_publication_replay_retains_original_warning_and_bytes(
    workbench_api, workbench_db, publication_scan, monkeypatch
):
    scan = publication_scan()
    args = stage_accepted_aggregate(scan)
    saved = workbench_api["saved_results"]
    args.expected_draft_digest = saved._scan_draft_digest(scan.scan_dir)
    warnings = iter(["Original projection warning", "Replay must not reproject"])
    monkeypatch.setattr(
        saved, "write_threat_model_projection_if_possible", lambda *_: next(warnings)
    )
    first = scan.publish(args)
    run = scan.run_row()
    worker = workbench_db.execute("SELECT * FROM deep_scan_workers").fetchone()
    published = published_files(scan)
    assert args.expected_draft_digest != saved._scan_draft_digest(scan.scan_dir)
    monkeypatch.setattr(
        workbench_api["_WORKBENCH_DB_CONTEXT"], "now", lambda: "2099-01-01T00:00:00Z"
    )

    assert (
        scan.publish(args)
        == first
        == {
            "scanId": scan.scan_id,
            "status": "draft_written",
            "warnings": ["Original projection warning"],
        }
    )
    assert published_files(scan) == published
    assert next(warnings) == "Replay must not reproject"
    assert scan.run_row() == run
    assert workbench_db.execute("SELECT * FROM deep_scan_workers").fetchone() == worker
    (scan.scan_dir / "findings.json").write_text('{"findings":[]}')
    with pytest.raises(SystemExit, match="changed after publication"):
        scan.publish(args)
    assert (scan.scan_dir / "findings.json").read_text() == '{"findings":[]}'


@pytest.fixture
def active_publication(workbench_db, publication_scan):
    scan = publication_scan(scope="subdir")
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_runs SET status = 'running', manifest_path = NULL, coordinator_generation = 2 "
            "WHERE scan_id = ?",
            (scan.scan_id,),
        )

    return scan


def read_feed(scan, after=0):
    return scan.api["list_finding_updates"](
        scan.api["_WORKBENCH_DB_CONTEXT"],
        scan.connection,
        Namespace(scan_id=scan.scan_id, after_cursor=after, limit=20),
    )


def stage_iteration(scan, number, findings):
    worker = scan.add_worker()
    pending = copy.deepcopy(scan.findings[0])
    pending["title"] = "Pending worker observation"
    pending["identity"]["instance"] = "worker-only"
    worker.write_text(json.dumps(scan.worker_draft([pending])))
    with scan.connection:
        scan.connection.execute(
            "UPDATE deep_scan_workers SET merge_state = 'buffered' WHERE id = ?",
            (worker.parent.name,),
        )
    result = scan.scan_dir / f"dedup-{number:04d}" / "result.json"
    result.parent.mkdir()
    result.write_text(json.dumps(scan.worker_draft(findings)))
    return Namespace(
        scan_id=scan.scan_id,
        worker_id=str(uuid.uuid4()),
        input_worker_id=[worker.parent.name],
        result_manifest_path=str(result),
        coordinator_generation=2,
        no_new_streak=number - 1,
        consecutive_errors=0,
    )


def test_deep_feed_tracks_only_selected_in_scope_results(workbench_db, active_publication):
    scan = active_publication
    kept = scan.findings[0]
    removed = copy.deepcopy(kept)
    removed["identity"]["instance"] = "removed"
    removed["title"] = "First pass observation"
    outside = copy.deepcopy(kept)
    outside["identity"]["instance"] = "outside"
    outside["title"] = "Outside the requested directory"
    outside["locations"] = [{"path": "subdirectory/extract.py", "startLine": 1}]
    first = stage_iteration(scan, 1, [kept, removed, outside])
    admit = scan.api["deep_scan"].record_deep_scan_iteration
    assert read_feed(scan)["updates"] == []
    with pytest.raises(SystemExit, match="coordinator"):
        admit(workbench_db, Namespace(**{**vars(first), "coordinator_generation": 1}))
    assert read_feed(scan)["updates"] == []
    admit(workbench_db, first)
    page = read_feed(scan)
    assert page["status"] == "running"
    assert [(u["kind"], u["title"]) for u in page["updates"]] == [
        ("reviewed", kept["title"]),
        ("reviewed", removed["title"]),
    ]
    kept_id, removed_id = [u["findingId"] for u in page["updates"]]
    admit(workbench_db, first)
    assert read_feed(scan, page["nextCursor"])["updates"] == []

    kept["severity"]["level"] = "medium"
    second = stage_iteration(scan, 2, [kept, outside])
    admit(workbench_db, second)
    revised = read_feed(scan, page["nextCursor"])
    assert [(u["kind"], u["findingId"]) for u in revised["updates"]] == [
        ("updated", kept_id),
        ("withdrawn", removed_id),
    ]
    assert revised["updates"][0]["changedFields"] == ["severity"]
    parent = stage_publication(
        scan, generation=2, result_path=second.result_manifest_path, title=kept["title"]
    )
    scan.api["saved_results"].write_scan_draft(
        scan.api["_WORKBENCH_DB_CONTEXT"], workbench_db, parent
    )
    assert read_feed(scan, revised["nextCursor"])["updates"] == []
    # A late parent checkpoint can be retained as evidence after selection.
    # It must not replace the accepted aggregate or its live preview.
    late = stage_publication(
        scan, generation=None, result_path=None, title="Unselected late parent", complete=False
    )
    scan.api["saved_results"].write_scan_draft(
        scan.api["_WORKBENCH_DB_CONTEXT"], workbench_db, late
    )
    assert read_feed(scan, revised["nextCursor"])["updates"] == []
    scan.api["deep_scan"].finish_deep_scan(
        workbench_db,
        Namespace(
            scan_id=scan.scan_id,
            coordinator_generation=2,
            terminal_reason="saturated",
            manifest_path=str(scan.scan_dir / "scan-manifest.json"),
            staged_manifest_path=None,
            omitted_worker_id=[],
        ),
    )
    scan.complete()
    terminal = read_feed(scan, revised["nextCursor"])
    assert terminal["status"] == "complete"
    assert [(u["kind"], u["findingId"]) for u in terminal["updates"]] == [("finalized", kept_id)]
    [sealed] = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
    assert sealed["findingId"] == kept_id and sealed["severity"]["level"] == "medium"
    assert read_feed(scan, terminal["nextCursor"])["updates"] == []


def test_failed_deep_feed_write_preserves_iteration_and_recovers_at_next_pass(active_publication):
    scan = active_publication
    db = scan.connection
    finding = scan.findings[0]
    other = copy.deepcopy(finding)
    other["identity"]["instance"] = "sibling"
    other["title"] = "Another reviewed finding"
    findings = [finding, other]
    first = stage_iteration(scan, 1, findings)
    db.execute(
        """CREATE TRIGGER fail_second_update BEFORE INSERT ON scan_finding_updates
           WHEN NEW.cursor = 2 BEGIN SELECT RAISE(ABORT, 'feed unavailable'); END"""
    )
    admit = scan.api["deep_scan"].record_deep_scan_iteration
    admit(db, first)
    assert (
        db.execute(
            "SELECT merge_state FROM deep_scan_workers WHERE id=?", first.input_worker_id
        ).fetchone()[0]
        == "merged"
    )
    assert read_feed(scan)["updates"] == []

    db.execute("DROP TRIGGER fail_second_update")
    selected = stage_iteration(scan, 3, findings)
    admit(db, selected)
    page = read_feed(scan)
    assert [(e["cursor"], e["kind"], e["title"]) for e in page["updates"]] == [
        (1, "reviewed", finding["title"]),
        (2, "reviewed", other["title"]),
    ]
    # A late, lower-numbered aggregate cannot withdraw the current pass's findings.
    admit(db, stage_iteration(scan, 2, []))
    assert read_feed(scan, page["nextCursor"])["updates"] == []


@pytest.mark.parametrize("invalid_scope", [None, "unrecognized legacy scope"])
def test_deep_feed_ignores_invalid_saved_scope(active_publication, invalid_scope):
    scan = active_publication
    first = stage_iteration(scan, 1, scan.findings)
    saved = Path(first.result_manifest_path)
    saved.write_text(json.dumps({**json.loads(saved.read_text()), "scope": invalid_scope}))

    admit = scan.api["deep_scan"].record_deep_scan_iteration
    admit(scan.connection, first)
    assert read_feed(scan)["updates"] == []
    admit(scan.connection, stage_iteration(scan, 2, scan.findings))
    [reviewed] = read_feed(scan)["updates"]
    assert (reviewed["cursor"], reviewed["kind"], reviewed["title"]) == (
        1,
        "reviewed",
        scan.findings[0]["title"],
    )


@pytest.mark.parametrize(
    "invalid",
    [
        {"locations": None},
        {"locations": []},
        {"locations": [{"path": "subdir/extract.py", "startLine": "1"}]},
        {"locations": [{"path": "subdir/extract.py", "startLine": True}]},
        {"severity": {"level": None}},
    ],
)
def test_deep_feed_keeps_prior_finding_when_saved_preview_is_malformed(active_publication, invalid):
    scan = active_publication
    admit = scan.api["deep_scan"].record_deep_scan_iteration
    admit(scan.connection, stage_iteration(scan, 1, scan.findings))
    [reviewed] = read_feed(scan)["updates"]
    damaged = {**scan.findings[0], **invalid}
    admit(scan.connection, stage_iteration(scan, 2, [damaged]))
    assert read_feed(scan, reviewed["cursor"])["updates"] == []
    admit(scan.connection, stage_iteration(scan, 3, []))
    [withdrawn] = read_feed(scan, reviewed["cursor"])["updates"]
    assert (withdrawn["kind"], withdrawn["findingId"]) == ("withdrawn", reviewed["findingId"])
