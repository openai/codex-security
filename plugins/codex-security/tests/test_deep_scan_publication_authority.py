"""Check coordinator ownership and receipt validation when publishing or replaying a deep scan."""

from __future__ import annotations

import errno
import json
import os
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


@pytest.mark.parametrize(
    ("run_status", "accepted_complete", "draft_complete", "rejected"),
    [
        ("succeeded", True, False, True),
        ("running", True, False, False),
        ("succeeded", None, False, False),
        ("succeeded", True, True, False),
    ],
)
def test_legacy_partial_draft_preserves_accepted_completion(
    workbench_api,
    workbench_db,
    publication_scan,
    monkeypatch,
    run_status,
    accepted_complete,
    draft_complete,
    rejected,
):
    scan = publication_scan()
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_runs SET status = ? WHERE scan_id = ?",
            (run_status, scan.scan_id),
        )
        if not rejected:
            # These legacy runs have not selected the canonical parent yet.
            workbench_db.execute(
                "UPDATE deep_scan_runs SET manifest_path = NULL WHERE scan_id = ?",
                (scan.scan_id,),
            )
    if accepted_complete is not None:
        result = scan.add_worker()
        with workbench_db:
            workbench_db.execute(
                "UPDATE deep_scan_workers SET kind = 'dedup', merge_state = 'none' "
                "WHERE result_manifest_path = ?",
                (str(result),),
            )
        result.write_text(
            json.dumps(
                {
                    "scanId": scan.scan_id,
                    "complete": accepted_complete,
                    "findings": scan.findings,
                    "sourceCoverage": scan.coverage,
                }
            )
        )
    if rejected:
        finalizer = workbench_api["_write_prepared_scan_finalization"].__globals__
        write_bytes = finalizer["write_scan_local_bytes"]

        def fail_report(root, relative_path, payload, **kwargs):
            if relative_path == "report.md":
                raise finalizer["ContractError"]("Synthetic report write interruption")
            return write_bytes(root, relative_path, payload, **kwargs)

        with monkeypatch.context() as patch:
            patch.setitem(finalizer, "write_scan_local_bytes", fail_report)
            with pytest.raises(SystemExit, match="Synthetic report write interruption"):
                scan.complete()
    args = stage_publication(scan, generation=None, result_path=None, title="Legacy aggregate")
    draft = json.loads(Path(args.draft_path).read_text())
    draft["manifest"]["scan"]["complete"] = draft_complete
    Path(args.draft_path).write_text(json.dumps(draft))
    artifact_names = ("scan-manifest.json", "findings.json", "coverage.json")
    before = {name: (scan.scan_dir / name).read_bytes() for name in artifact_names}
    writer = workbench_api["saved_results"].write_scan_draft
    if rejected:
        with pytest.raises(SystemExit, match="accepted complete|terminal"):
            writer(workbench_api["_WORKBENCH_DB_CONTEXT"], workbench_db, args)
        assert {name: (scan.scan_dir / name).read_bytes() for name in artifact_names} == before
        assert scan.complete()["progress"]["status"] == "complete"
    else:
        assert writer(workbench_api["_WORKBENCH_DB_CONTEXT"], workbench_db, args)["status"] == (
            "draft_written"
        )
