"""Check how final deep scan reports preserve remediation, selected paths, and worker evidence."""

from __future__ import annotations

import copy
import errno
import json
import os
import shutil
import uuid
from argparse import Namespace
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from publication_fixtures import assert_published_aggregate, published_files, worker_finding
from workbench_test_support import (
    review_surface,
    saved_coverage,
    saved_draft,
    write_checkpoint,
)


def save_findings(scan, findings):
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": findings}))


def save_sources(scan, findings):
    originals = {}
    for kind in ("discovery", "dedup"):
        result = scan.add_worker()
        draft = saved_draft(scan.scan_id, findings=findings, complete=True)
        result.write_text(json.dumps(draft))
        checkpoint = write_checkpoint(result.parent / "checkpoints", draft)
        originals[result] = result.read_bytes()
        originals[checkpoint] = checkpoint.read_bytes()
        with scan.connection:
            scan.connection.execute(
                "UPDATE deep_scan_workers SET kind=?,merge_state='none' WHERE id=?",
                (kind, result.parent.name),
            )
    return originals


def assert_recovers_same_files(scan, count):
    before = published_files(scan)
    recovered = scan.recover()
    assert recovered["findingCount"] == count
    assert not recovered["resultsRecoveryNeeded"]
    assert published_files(scan) == before


def assert_notified(run, warning, *, successful):
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is successful
    assert {"level": "warning", "message": {"text": warning}} in invocation[
        "toolExecutionNotifications"
    ]


def interrupt_output(monkeypatch, filename):
    import finalize_scan_contract as finalizer

    write = finalizer.write_scan_local_bytes

    def fail_once(directory, relative, contents, **kwargs):
        if relative == filename:
            monkeypatch.setattr(finalizer, "write_scan_local_bytes", write)
            raise finalizer.ContractError("Synthetic output failure")
        write(directory, relative, contents, **kwargs)

    monkeypatch.setattr(finalizer, "write_scan_local_bytes", fail_once)


def test_deep_publication_renders_nested_remediations_once(publication_scan):
    scan = publication_scan()
    primary = scan.findings[0]
    primary["remediation"] = "Check the destination."
    derived = worker_finding(scan, "derived")
    derived["remediation"] = "Reject symbolic links."
    derived["remediationTests"] = ["Reject a linked destination."]
    previous = {**derived, "preventiveControls": ["Use a directory-relative handle."]}
    alternative = {**derived, "remediation": "Create the output exclusively."}
    derived["provenance"] = {
        "source": "local_plugin",
        "previousFindings": [previous],
        "sourceFindings": [{"id": "review-3:0", "finding": alternative}],
    }
    primary["provenance"]["sourceFindings"] = [{"id": "review-2:0", "finding": derived}]
    writeup = scan.scan_dir / "findings/archive/archive.md"
    primary["writeup"] = {"reportPath": "findings/archive/archive.md"}
    writeup.parent.mkdir(parents=True)
    writeup.write_text("# Representative source writeup")
    save_findings(scan, scan.findings)

    scan.complete()

    assert_published_aggregate(scan)
    report = (scan.scan_dir / "report.md").read_text()
    assert "findings/archive/archive.md" in report
    assert writeup.read_text() == "# Representative source writeup"
    fixes = [primary["remediation"], derived["remediation"], alternative["remediation"]]
    for text in [*fixes, *derived["remediationTests"], *previous["preventiveControls"]]:
        assert report.count(text) == 1
    assert report.index(fixes[0]) < report.index(fixes[1]) < report.index(fixes[2])


@pytest.mark.parametrize("scope", [".", "subdir"], ids=["repository", "scoped"])
def test_deep_publication_keeps_configured_scope_without_worker_observations(
    publication_scan, scope
):
    scan = publication_scan(scope=scope)
    result = scan.add_worker()
    worker_coverage = {
        "surfaces": [review_surface("worker-surface", "Worker review")],
        "explicitExclusions": [{"pattern": "docs/", "reason": "Worker-local exclusion."}],
        "deferred": [{"id": "worker-follow-up", "reason": "Review this path again."}],
        "openQuestions": [{"question": "Which deployment controls apply?"}],
    }
    result.write_text(json.dumps(scan.worker_draft(**worker_coverage)))
    source_bytes = result.read_bytes()
    missing = scan.add_worker()
    invalid = scan.add_worker()
    invalid.write_text("{unfinished")
    canceled = scan.add_worker(status="canceled")
    checkpoint = scan.checkpoint(canceled.parent)
    before = checkpoint.read_bytes()

    completed = scan.complete()

    assert completed["warnings"] == []
    assert not missing.exists() and not canceled.exists()
    assert invalid.read_text() == "{unfinished"
    assert checkpoint.read_bytes() == before
    assert_published_aggregate(scan)
    assert result.read_bytes() == source_bytes
    coverage = json.loads((scan.scan_dir / "coverage.json").read_text())
    assert coverage["mode"] == ("deep_repository" if scope == "." else "scoped_path")
    assert coverage["includePaths"] == [scope]
    assert coverage["excludePaths"] == []
    report = (scan.scan_dir / "report.md").read_text()
    assert f"- Included paths: {scope}" in report
    assert "- Excluded paths: none" in report
    assert "## Reviewed Surfaces" not in report
    assert "Which deployment controls apply?" not in report


REVIEWED_SURFACE = review_surface("archive", "Archive review", "no_issue_found")


@pytest.fixture(params=[False, True], ids=["review-state", "coverage-file"])
def reviewed_deep_scan(publication_scan, request):
    scan = publication_scan()
    scan.coverage["surfaces"] = [REVIEWED_SURFACE]
    if request.param:
        (scan.scan_dir / "coverage.json").write_text(json.dumps(scan.coverage))
    else:
        manifest_path = scan.scan_dir / "scan-manifest.json"
        draft = json.loads(manifest_path.read_text())
        draft["scan"].update(mode="deep_repository", reviewState=scan.coverage)
        manifest_path.write_text(json.dumps(draft))
        (scan.scan_dir / "coverage.json").unlink()
    return scan


def test_deep_prepare_and_complete_preserve_the_same_aggregate(
    workbench_db, reviewed_deep_scan, monkeypatch
):
    scan = reviewed_deep_scan
    clock = datetime.fromisoformat(scan.timestamp.replace("Z", "+00:00")) + timedelta(minutes=1)

    def now():
        return clock.isoformat().replace("+00:00", "Z")

    monkeypatch.setitem(scan.api, "now", now)
    scan.api["set_scan_thread"](
        workbench_db, Namespace(scan_id=scan.scan_id, thread_id="thread-prepared-resume")
    )
    assert scan.run_row()["terminal_reviewed_surface_count"] is None
    prepared = scan.complete(prepare_only=True)
    assert prepared["progress"]["status"] == "running"
    assert prepared["logCompletedAt"] is None
    assert scan.run_row()["terminal_reviewed_surface_count"] == 1
    published = {
        name: (scan.scan_dir / name).read_bytes()
        for name in ("scan-manifest.json", "findings.json")
    }

    clock += timedelta(minutes=1)
    current = scan.api["require_scan"](workbench_db, scan.scan_id)
    resumed = scan.api["scan_history"].cli_scan_resume(
        scan.api["_WORKBENCH_DB_CONTEXT"],
        workbench_db,
        current,
        scan.api["require_workspace"](workbench_db, current["workspace_id"]),
    )
    assert resumed["threadId"] == "thread-prepared-resume"
    assert scan.complete(prepare_only=True)["logCompletedAt"] is None

    clock += timedelta(minutes=1)
    terminal_at = now()
    assert scan.complete()["logCompletedAt"] == terminal_at
    history = scan.api["scan_history"].list_scans(workbench_db)
    assert history["scans"][0]["logCompletedAt"] == terminal_at
    clock += timedelta(minutes=1)
    # A capped scan with a failed worker cannot publish anew, but its sealed result can be read.
    scan.add_worker(status="failed")
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_runs SET terminal_reason = 'capped' WHERE scan_id = ?",
            (scan.scan_id,),
        )
    repeated = scan.complete()

    assert repeated["logCompletedAt"] == terminal_at
    assert repeated["progress"]["status"] == "complete"
    assert scan.run_row()["terminal_reviewed_surface_count"] == 1
    assert all((scan.scan_dir / name).read_bytes() == value for name, value in published.items())
    assert_published_aggregate(scan)


def test_complete_prepared_deep_scan_after_count_migration(workbench_db, reviewed_deep_scan):
    scan = reviewed_deep_scan
    scan.complete(prepare_only=True)
    clear = "UPDATE deep_scan_runs SET terminal_reviewed_surface_count = NULL WHERE scan_id = ?"
    # A seal produced before the migration has no stored count.
    with workbench_db:
        workbench_db.execute(clear, (scan.scan_id,))
    scan.complete()
    sealed = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    expected = 1 if "coverageRef" in sealed["scan"] else None
    assert scan.run_row()["terminal_reviewed_surface_count"] == expected

    with workbench_db:
        workbench_db.execute(clear, (scan.scan_id,))
    scan.complete()
    assert scan.run_row()["terminal_reviewed_surface_count"] is None


@pytest.mark.parametrize(
    ("state", "count"),
    [({}, None), ({"surfaces": []}, 0), ({"surfaces": [REVIEWED_SURFACE]}, 1)],
    ids=["omitted", "empty", "reviewed"],
)
def test_complete_sealed_deep_scan_with_inline_review_state(
    workbench_api, workbench_db, publication_scan, state, count
):
    scan = publication_scan()
    path = scan.scan_dir / "scan-manifest.json"
    draft = json.loads(path.read_bytes())
    draft["scan"].update(mode="deep_repository", reviewState=state)
    path.write_text(json.dumps(draft))
    (scan.scan_dir / "coverage.json").unlink()
    binding = workbench_api["workbench_completion_binding"](
        workbench_api["require_scan"](workbench_db, scan.scan_id), workbench_api["now"](), draft
    )
    sealed, _, _ = workbench_api["finalize_scan"](scan.scan_dir, completion_binding=binding)
    sealed["scan"]["reviewState"] = state
    path.write_text(json.dumps(sealed, indent=2, sort_keys=True) + "\n")

    scan.complete()
    assert scan.run_row()["terminal_reviewed_surface_count"] == count


@pytest.mark.parametrize("stop", ["cancel", "fail"])
def test_stopping_prepared_deep_scan_clears_its_surface_count(reviewed_deep_scan, stop):
    scan = reviewed_deep_scan
    scan.complete(prepare_only=True)
    assert scan.run_row()["terminal_reviewed_surface_count"] == 1
    if stop == "cancel":
        scan.cancel()
    else:
        scan.fail()
    assert scan.run_row()["terminal_reviewed_surface_count"] is None


@pytest.mark.parametrize(
    "mode,after_sealing", [("standard", False), ("deep", False), ("deep", True)]
)
def test_completion_captures_target_warnings_before_first_seal(
    workbench_api, publication_scan, monkeypatch, tmp_path, mode, after_sealing
):
    scan = publication_scan(mode=mode)
    source = tmp_path / "target" / "subdir" / "extract.py"
    prepare = workbench_api["_prepare_scan_finalization"]

    def prepare_then_change_target(*args, **kwargs):
        prepared = prepare(*args, **kwargs)
        if not after_sealing:
            source.write_text("# Changed during finalization\n")
        return prepared

    with monkeypatch.context() as patch:
        patch.setitem(workbench_api, "_prepare_scan_finalization", prepare_then_change_target)
        scan.complete(prepare_only=True)
    manifest_path = scan.scan_dir / "scan-manifest.json"
    sealed_bytes = manifest_path.read_bytes()
    if after_sealing:
        source.write_text("# Changed after preparation sealed the scan\n")

    completed = scan.complete()

    assert completed["progress"]["status"] == "complete"
    assert len(completed["warnings"]) == 1
    assert manifest_path.read_bytes() == sealed_bytes
    manifest = json.loads(sealed_bytes)
    assert manifest["scan"].get("warnings", []) == ([] if after_sealing else completed["warnings"])
    sarif = json.loads((scan.scan_dir / "exports/results.sarif").read_text())
    if after_sealing:
        assert "invocations" not in sarif["runs"][0]
    else:
        assert_notified(sarif["runs"][0], completed["warnings"][0], successful=True)


@pytest.mark.skipif(os.name == "nt", reason="Unix filenames can contain non-UTF-8 bytes")
def test_completion_preserves_non_utf8_filename_warning(publication_scan, tmp_path):
    scan = publication_scan()
    try:
        os.mkfifo(os.fsencode(tmp_path / "target") + b"/new-pipe-\xff")
    except OSError as exc:
        if exc.errno == errno.EILSEQ:
            pytest.skip("Filesystem rejects non-UTF-8 filenames")
        raise

    completed = scan.complete()

    assert completed["progress"]["status"] == "complete"
    warning = completed["warnings"][0]
    assert "new-pipe-\udcff" in warning
    portable_warning = warning.replace("\udcff", "\\udcff")
    manifest_path = scan.scan_dir / "scan-manifest.json"
    sealed_bytes = manifest_path.read_bytes()
    assert json.loads(sealed_bytes)["scan"]["warnings"] == [portable_warning]
    sarif = json.loads((scan.scan_dir / "exports/results.sarif").read_text())
    assert_notified(sarif["runs"][0], portable_warning, successful=True)
    scan.complete()
    assert manifest_path.read_bytes() == sealed_bytes


@pytest.mark.cross_platform
@pytest.mark.parametrize("mode", ["standard", "deep"])
def test_preseal_target_warning_survives_failed_publication(
    publication_scan, monkeypatch, tmp_path, mode
):
    scan = publication_scan(mode=mode)
    scan.findings[0]["writeup"] = {"reportPath": "findings/missing/missing.md"}
    save_findings(scan, scan.findings)
    source_path = tmp_path / "target" / "subdir" / "extract.py"
    source_before = source_path.read_bytes()
    source_path.write_text("# Changed before sealing\n")
    import finalize_scan_contract as finalizer

    with monkeypatch.context() as patch:
        interrupt_output(patch, "report.md")
        with pytest.raises(SystemExit, match="Synthetic output failure"):
            scan.complete()

    row = scan.scan_row()
    assert row["status"] == ("failed" if mode == "standard" else "running")
    if mode == "deep":
        # The failed output write must not erase an earlier observation if the
        # next attempt finds that the target has returned to its original state.
        source_path.write_bytes(source_before)
        completed = scan.complete()
        assert completed["progress"]["status"] == "complete"
        row = scan.scan_row()
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["status"] == ("failed" if mode == "standard" else "completed")
    run = json.loads((scan.scan_dir / "exports/results.sarif").read_text())["runs"][0]
    warnings = json.loads(row["completion_warnings_json"])
    target_warning = next(
        message for message in warnings if "Directory contents changed" in message
    )
    assert target_warning in manifest["scan"]["warnings"]
    assert_notified(run, target_warning, successful=mode == "deep")
    portable = tmp_path / "portable"
    shutil.copytree(scan.scan_dir, portable)
    exported = json.loads(finalizer.build_findings_export(portable, "sarif"))
    assert exported["runs"][0] == run


@pytest.mark.cross_platform
@pytest.mark.parametrize("scope", [".", "subdir"])
def test_deep_completion_preserves_findings_with_missing_optional_writeups(publication_scan, scope):
    scan = publication_scan(scope=scope)
    valid_path = "findings/valid/valid.md"
    valid_file = scan.scan_dir / valid_path
    valid_file.parent.mkdir(parents=True)
    valid_file.write_text("# Retained writeup\n")
    scan.findings[0]["writeup"] = {"reportPath": valid_path}
    (scan.scan_dir / "findings" / "missing-file").mkdir()
    missing_findings = []
    for anchor in ("missing-file", "missing-directory"):
        finding = copy.deepcopy(scan.findings[0])
        finding["identity"]["anchor"] = anchor
        finding["summary"] = f"An independent finding with a missing writeup ({anchor})."
        finding["writeup"] = {"reportPath": f"findings/{anchor}/{anchor}.md"}
        missing_findings.append(finding)
    scan.findings.extend(missing_findings)
    if scope != ".":
        excluded = copy.deepcopy(missing_findings[0])
        excluded["identity"]["anchor"] = "excluded-writeup"
        excluded["locations"] = [{"path": "unrelated/extract.py", "startLine": 1}]
        excluded["writeup"] = {"reportPath": "findings/excluded/excluded.md"}
        scan.findings.insert(0, excluded)
    save_findings(scan, scan.findings)
    original_files = save_sources(scan, scan.findings)
    original_files[valid_file] = valid_file.read_bytes()
    # Preparing and then completing also exercises replay of the sealed parent.
    prepared = scan.complete(prepare_only=True)
    completed = scan.complete()

    assert completed["progress"]["status"] == "complete"
    assert completed["findingCount"] == 3
    assert completed["warnings"] == prepared["warnings"]
    assert len(completed["warnings"]) == 2
    if scope != ".":
        scan.findings.pop(0)
    report = (scan.scan_dir / "report.md").read_text()
    for index, (finding, warning) in enumerate(zip(missing_findings, completed["warnings"]), 1):
        assert warning.startswith(f"Skipped missing writeup for finding {index + 1}:")
        assert f"findings[{index}].writeup.reportPath" in warning
        missing_path = finding.pop("writeup")["reportPath"]
        assert missing_path not in report
        assert finding["summary"] in report
    assert_published_aggregate(scan)
    assert {path: path.read_bytes() for path in original_files} == original_files
    assert valid_path in report
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["status"] == "completed"
    assert manifest["scan"]["artifacts"]


@pytest.mark.cross_platform
@pytest.mark.parametrize("invalid", ["unsafe-path", "directory"])
def test_deep_scope_filter_does_not_hide_invalid_writeups(publication_scan, invalid):
    scan = publication_scan(scope="subdir")
    finding = scan.findings[0]
    finding["locations"] = [{"path": "unrelated/extract.py", "startLine": 1}]
    report_path = "findings/invalid/invalid.md"
    if invalid == "unsafe-path":
        report_path = "../invalid.md"
    else:
        (scan.scan_dir / report_path).mkdir(parents=True)
    finding["writeup"] = {"reportPath": report_path}
    save_findings(scan, scan.findings)

    with pytest.raises(SystemExit, match="reportPath|regular non-symlink file"):
        scan.complete()
    assert scan.scan_row()["status"] != "complete"


@pytest.mark.cross_platform
@pytest.mark.parametrize("invalid", ["finding", "coverage"])
def test_missing_deep_writeup_does_not_enable_general_recovery(publication_scan, invalid):
    scan = publication_scan()
    scan.findings[0]["writeup"] = {"reportPath": "findings/missing/missing.md"}
    if invalid == "finding":
        scan.findings[0]["severity"]["level"] = "invalid"
    else:
        scan.coverage["surfaces"] = "invalid"
    save_findings(scan, scan.findings)
    (scan.scan_dir / "coverage.json").write_text(json.dumps(scan.coverage))

    with pytest.raises(SystemExit, match="severity|surfaces"):
        scan.complete()
    assert scan.scan_row()["status"] != "complete"


@pytest.mark.parametrize(
    ("source", "scope", "has_parent"),
    [
        ("standard-worker-checkpoint", ".", True),
        ("deep-reducer-checkpoint", ".", True),
        ("deep-reducer-archived-checkpoint", ".", True),
        ("deep-reducer-result", ".", True),
        ("deep-reducer-result", "subdir", False),
    ],
    ids=[
        "standard-worker-checkpoint",
        "deep-reducer-checkpoint",
        "deep-reducer-archived-checkpoint",
        "deep-reducer-result",
        "scoped-reducer-without-parent",
    ],
)
def test_stopped_deep_scan_still_salvages_saved_findings(
    workbench_db, publication_scan, source, scope, has_parent
):
    scan = publication_scan(scope=scope)
    if not has_parent:
        for name in ("scan-manifest.json", "findings.json", "coverage.json"):
            (scan.scan_dir / name).unlink()
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_runs SET status = 'running', phase = 'reducing', "
            "terminal_reason = NULL, completed_at = NULL WHERE scan_id = ?",
            (scan.scan_id,),
        )
    result = scan.add_worker(status="succeeded" if source == "deep-reducer-result" else "running")
    if source.startswith("deep-reducer"):
        with workbench_db:
            workbench_db.execute(
                "UPDATE deep_scan_workers SET kind = 'dedup', merge_state = 'none' WHERE id = ?",
                (result.parent.name,),
            )
    later_finding = copy.deepcopy(scan.findings[0])
    later_finding["identity"]["anchor"] = "later-checkpoint-finding"
    later_finding["summary"] = "Finding saved after the last completed aggregate."
    saved = {
        "scanId": scan.scan_id,
        "complete": source == "deep-reducer-result",
        "findings": [later_finding],
    }
    if source == "standard-worker-checkpoint":
        saved["coverage"] = saved_coverage()
    if source == "deep-reducer-result":
        checkpoint = None
        result.write_text(json.dumps(saved))
    else:
        checkpoint_root = (
            result.parent / "attempts" / "attempt-01"
            if source == "deep-reducer-archived-checkpoint"
            else result.parent
        )
        checkpoint = write_checkpoint(checkpoint_root / "checkpoints", saved)
        result.write_text("{interrupted worker output")
    result_bytes = result.read_bytes()

    invalid = worker_finding(scan, "no review coverage")
    invalid["summary"] = "Unsupported source without review coverage"
    missing = {"scanId": scan.scan_id, "findings": [invalid], "complete": False}
    worker = scan.add_worker()
    worker.write_text(json.dumps({**missing, "complete": True}))
    skipped = [
        worker,
        write_checkpoint(worker.parent / "checkpoints", missing),
        write_checkpoint(scan.scan_dir / "checkpoints", missing),
    ]
    invalid_sources = {path: path.read_bytes() for path in skipped}

    stopped = scan.fail("Scan interrupted.")

    assert stopped["progress"]["status"] == "failed"
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["status"] == "failed"

    findings = scan.published_findings()
    expected_summaries = {later_finding["summary"]}
    if has_parent:
        expected_summaries.add(scan.findings[0]["summary"])
    assert {finding["summary"] for finding in findings} == expected_summaries

    frozen = manifest["scan"]["preservedSources"]
    for path, contents in invalid_sources.items():
        assert path.relative_to(scan.scan_dir).as_posix() not in frozen
        assert path.read_bytes() == contents
    assert_recovers_same_files(scan, len(expected_summaries))
    if checkpoint is not None:
        assert json.loads(checkpoint.read_text()) == saved
    assert result.read_bytes() == result_bytes


def test_standard_publication_preserves_deferred_work(publication_scan):
    scan = publication_scan(mode="standard")
    scan.coverage["deferred"] = [{"id": "remaining-review", "reason": "Another surface remains."}]
    (scan.scan_dir / "coverage.json").write_text(json.dumps(scan.coverage))

    scan.complete()

    assert_published_aggregate(scan)


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    "missing_writeup,interrupted_file", [(False, "report.md"), (True, "findings.json")]
)
def test_deep_publication_write_failure_keeps_original_terminal_cause(
    workbench_db, publication_scan, monkeypatch, missing_writeup, interrupted_file
):
    scan = publication_scan()
    if missing_writeup:
        scan.findings[0]["writeup"] = {"reportPath": "findings/missing/missing.md"}
        save_findings(scan, scan.findings)
    with monkeypatch.context() as patch:
        for _ in range(2):
            interrupt_output(patch, interrupted_file)
            with pytest.raises(SystemExit, match="Synthetic output failure"):
                scan.complete()
            warnings = json.loads(scan.scan_row()["completion_warnings_json"])
            assert len(warnings) == int(missing_writeup)

    assert scan.scan_row()["status"] == "running"
    run = workbench_db.execute(
        "SELECT status, terminal_reason, terminal_reviewed_surface_count "
        "FROM deep_scan_runs WHERE scan_id = ?",
        (scan.scan_id,),
    ).fetchone()
    assert tuple(run) == ("succeeded", "saturated", 0)
    scan.coverage["surfaces"] = [review_surface("entry", "Entry review", "no_issue_found")]
    (scan.scan_dir / "coverage.json").write_text(json.dumps(scan.coverage))
    completed = scan.complete()
    assert completed["progress"]["status"] == "complete"
    assert scan.run_row()["terminal_reviewed_surface_count"] == 1
    assert completed["warnings"] == warnings
    if missing_writeup:
        scan.findings[0].pop("writeup")
    assert_published_aggregate(scan)


def test_resumed_sealed_out_of_scope_deep_scan_is_not_rewritten(
    workbench_api, workbench_db, publication_scan
):
    scan = publication_scan(paths=["subdir", "background jobs"])
    scan.findings[0]["locations"] = [{"path": "unrelated/extract.py", "startLine": 1}]
    save_findings(scan, scan.findings)
    row = workbench_api["require_scan"](workbench_db, scan.scan_id)
    # Simulate the historical finalizer that sealed before scoping its output.
    workbench_api["finalize_scan"](
        scan.scan_dir,
        completion_binding=workbench_api["workbench_completion_binding"](
            row, workbench_api["now"]()
        ),
    )
    names = ["scan-manifest.json", "findings.json", "coverage.json", "report.md"]
    original = {name: (scan.scan_dir / name).read_bytes() for name in names}
    with pytest.raises(SystemExit, match="sealed Deep scan contains findings outside"):
        scan.complete()
    assert {name: (scan.scan_dir / name).read_bytes() for name in names} == original
    # Historical sealed reads are retained; this change is not a migration.
    workbench_api["finalize_scan"](scan.scan_dir)
    assert {name: (scan.scan_dir / name).read_bytes() for name in names} == original


def test_deep_scope_filter_does_not_hide_unsafe_finding_locations(publication_scan):
    scan = publication_scan(paths=["subdir", "background jobs"])
    scan.findings[0]["locations"] = [{"path": "../outside.py", "startLine": 1}]
    save_findings(scan, scan.findings)
    with pytest.raises(SystemExit, match="path"):
        scan.complete()
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"].get("status") != "completed"


@pytest.mark.parametrize(
    "scope,stopped,change_checkout",
    [
        ("./subdir/", True, True),
        ("./subdir/", False, True),
        ("./subdir/extract.py", True, True),
        ("./subdir/extract.py", False, True),
        ("subdir", False, False),
        ("subdir/extract.py", False, False),
    ],
)
def test_deep_publication_preserves_original_scope_kinds_after_checkout_changes(
    workbench_api, workbench_db, publication_scan, scope, stopped, change_checkout
):
    scan = publication_scan(paths=[scope, "background jobs"])
    row = workbench_api["require_scan"](workbench_db, scan.scan_id)
    file_paths = [scope] if scope.endswith(".py") else []
    assert workbench_api["requested_scan_file_paths"](row) == file_paths
    assert workbench_api["scan_contract"](row)["scope"]["filePaths"] == file_paths
    other = "background jobs/extract.py"
    generated = "subdir/extract.py/generated"
    findings = [*scan.findings]
    for name, path in (
        ("background", other),
        ("excluded", "unrelated/extract.py"),
        ("descendant", generated),
    ):
        finding = worker_finding(scan, name)
        finding["locations"] = [{"path": path, "startLine": 1}]
        findings.append(finding)
    save_findings(scan, findings)
    originals = {}
    if change_checkout:
        originals = save_sources(scan, findings)
        target_path = Path(row["target_path"]) / scope
        if file_paths:
            target_path.unlink()
            target_path.mkdir()
        else:
            shutil.rmtree(target_path)
            target_path.write_text("new checkout file\n")
    assert (
        workbench_api["deep_scan"].deep_scan_result(workbench_db, scan.scan_id)["deepScan"][
            "filePaths"
        ]
        == file_paths
    )
    if stopped:
        scan.fail("interrupted")
    else:
        assert scan.complete()["progress"]["status"] == "complete"
    expected = ["subdir/extract.py", other]
    if not file_paths:
        expected.append(generated)
    paths = [row["locations"][0]["path"] for row in scan.published_findings()]
    assert paths == expected
    assert "unrelated/extract.py" not in (scan.scan_dir / "report.md").read_text()
    if not stopped:
        indexed = workbench_db.execute("SELECT details_json FROM findings")
        assert sorted(json.loads(row[0])["locations"][0]["path"] for row in indexed) == sorted(
            expected
        )
    assert all(path.read_bytes() == contents for path, contents in originals.items())
    # Reading a sealed report keeps the original projection even after the checkout changes.
    sealed = (scan.scan_dir / "findings.json").read_bytes()
    workbench_api["finalize_scan"](scan.scan_dir)
    assert (scan.scan_dir / "findings.json").read_bytes() == sealed


def test_legacy_deep_scope_does_not_reclassify_a_changed_checkout(
    workbench_api, workbench_db, publication_scan
):
    scan = publication_scan(paths=["subdir"])
    row = workbench_api["require_scan"](workbench_db, scan.scan_id)
    recipe = json.loads(row["recipe_json"])
    recipe.pop("scopeFilePaths", None)
    with workbench_db:
        workbench_db.execute(
            "UPDATE scans SET recipe_json = ? WHERE id = ?", (json.dumps(recipe), scan.scan_id)
        )
    row = workbench_api["require_scan"](workbench_db, scan.scan_id)
    target = Path(row["target_path"]) / "subdir"
    shutil.rmtree(target)
    target.write_text("new checkout file\n")
    assert scan.complete()["progress"]["status"] == "complete"
    findings = scan.published_findings()
    assert len(findings) == 1


def test_stopped_deep_scope_can_exclude_every_finding(publication_scan):
    scan = publication_scan(paths=["subdir", "background jobs"])
    scan.findings[0]["locations"] = [{"path": "unrelated/extract.py", "startLine": 1}]
    save_findings(scan, scan.findings)
    stopped = scan.fail("Scan interrupted.")
    assert stopped["progress"]["status"] == "failed"
    assert stopped["findingCount"] == 0
    assert scan.published_findings() == []


def test_stopped_file_scope_filters_siblings_before_assigning_identity(publication_scan):
    scan = publication_scan(paths=["./subdir/extract.py"])
    finding = copy.deepcopy(scan.findings[0])
    for key in ("identity", "findingId", "occurrenceId", "fingerprints"):
        finding.pop(key, None)
    finding["extensions"] = {"candidateId": "candidate-review"}
    descendant = copy.deepcopy(finding)
    descendant["locations"] = [{"path": "subdir/extract.py/generated", "startLine": 1}]
    checkpoint = scan.checkpoint(scan.scan_dir, findings=[finding, descendant])
    checkpoint_bytes = checkpoint.read_bytes()
    for name in ("scan-manifest.json", "findings.json", "coverage.json"):
        (scan.scan_dir / name).unlink()
    scan.fail("Interrupted.")
    findings = scan.published_findings()
    assert len(findings) == 1
    assert findings[0]["locations"][0]["path"] == "subdir/extract.py"
    assert findings[0]["identity"] == {"anchor": "candidate-review"}
    assert_recovers_same_files(scan, 1)
    assert checkpoint.read_bytes() == checkpoint_bytes


def test_stopped_worker_finding_survives_ambiguous_parent_history(publication_scan):
    scan = publication_scan()
    independent = worker_finding(scan, "independent")
    parents = [worker_finding(scan, title) for title in ("first", "second")]
    for parent in parents:
        parent["provenance"]["sourceFindings"] = [{"id": "review:0", "finding": independent}]
    save_findings(scan, parents)
    scan.add_worker().write_text(json.dumps(scan.worker_draft([independent])))
    scan.fail()
    assert {row["title"] for row in scan.published_findings()} == {"first", "second", "independent"}


@pytest.mark.parametrize("prepare_only", [False, True], ids=["complete", "prepare"])
@pytest.mark.parametrize("pending_artifact", ["writeup", "receipt"])
def test_incomplete_deep_draft_remains_publishable_with_pending_artifacts(
    workbench_api, workbench_db, publication_scan, prepare_only, pending_artifact
):
    scan = publication_scan()
    # Discovery has handed the unfinished draft back to the parent; no terminal
    # canonical publication has been selected yet.
    discovery_manifest = scan.scan_dir / "artifacts" / "deep_discovery" / "manifest.json"
    discovery_manifest.parent.mkdir(parents=True, exist_ok=True)
    discovery_manifest.write_bytes((scan.scan_dir / "scan-manifest.json").read_bytes())
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_runs SET manifest_path = ? WHERE scan_id = ?",
            (str(discovery_manifest), scan.scan_id),
        )
    manifest_path = scan.scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"]["complete"] = False
    if pending_artifact == "writeup":
        relative_path = "findings/pending/pending.md"
        scan.findings[0]["writeup"] = {"reportPath": relative_path}
    else:
        relative_path = "artifacts/receipts/pending.md"
        scan.coverage["surfaces"] = [
            {
                "id": "source-review",
                "label": "Source review",
                "disposition": "no_issue_found",
                "receiptRefs": [relative_path],
            }
        ]
    draft_dir = scan.scan_dir / "drafts"
    draft_dir.mkdir()
    draft_path = draft_dir / f"{uuid.uuid4()}.json"
    documents = {
        "manifest": manifest,
        "findings": {"findings": scan.findings},
        "coverage": scan.coverage,
    }
    args = Namespace(
        scan_id=scan.scan_id,
        claim_token=None,
        draft_path=str(draft_path),
        checkpoint_path=None,
        expected_draft_digest=None,
    )
    saved_results = workbench_api["saved_results"]
    context = workbench_api["_WORKBENCH_DB_CONTEXT"]
    draft_path.write_text(json.dumps(documents))
    assert saved_results.write_scan_draft(context, workbench_db, args)["status"] == "draft_written"
    names = (
        "scan-manifest.json",
        "findings.json",
        "checkpoint-head.json",
        "report.md",
    )
    before = {name: (scan.scan_dir / name).read_bytes() for name in names}

    with pytest.raises(SystemExit, match="The latest saved scan draft is incomplete"):
        scan.complete(prepare_only=prepare_only)

    assert (
        workbench_db.execute("SELECT status FROM scans WHERE id = ?", (scan.scan_id,)).fetchone()[0]
        == "running"
    )
    assert {name: (scan.scan_dir / name).read_bytes() for name in names} == before
    assert not (scan.scan_dir / relative_path).exists()

    artifact = scan.scan_dir / relative_path
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("# Completed source review\n\nSynthetic review evidence.\n")
    manifest["scan"]["complete"] = True
    draft_path.write_text(json.dumps(documents))
    assert saved_results.write_scan_draft(context, workbench_db, args)["status"] == "draft_written"
    completed = scan.complete()
    assert completed["progress"]["status"] == "complete"
    assert_published_aggregate(scan)


def test_deep_publication_renders_each_source_remediation(
    workbench_api, workbench_db, publication_scan
):
    scan = publication_scan()
    finding = scan.findings[0]
    first = copy.deepcopy(finding)
    first.pop("provenance")
    first["remediation"] = "Check the destination before writing the archive entry."
    first["remediationTests"] = ["Reject an archive entry outside the destination."]
    second = copy.deepcopy(first)
    second["remediation"] = "Reject symbolic links before opening the destination."
    second["remediationTests"] = ["Reject a symbolic link inside the destination."]
    second["preventiveControls"] = ["Use a directory-relative file handle."]
    finding["remediation"] = first["remediation"]
    finding["remediationTests"] = first["remediationTests"]
    finding["provenance"]["sourceFindings"] = [
        {"id": "review-1:0", "finding": first},
        {"id": "review-2:0", "finding": second},
    ]
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": scan.findings}))

    scan.complete()

    assert_published_aggregate(scan)
    report = (scan.scan_dir / "report.md").read_text()
    for source in (first, second):
        assert report.count(source["remediation"]) == 1
        for test in source["remediationTests"]:
            assert report.count(test) == 1
    assert "Use a directory-relative file handle." in report


@pytest.mark.parametrize("operation", ["fail", "cancel"])
def test_stopped_legacy_reducers_keep_latest_completed_result(
    workbench_api, workbench_db, publication_scan, operation
):
    scan = publication_scan()
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_runs SET status = 'running', phase = 'reducing', "
            "terminal_reason = NULL, completed_at = NULL WHERE scan_id = ?",
            (scan.scan_id,),
        )
    evidence = {}
    for index, worker_id in enumerate(
        ("ffffffff-ffff-4fff-8fff-ffffffffffff", "00000000-0000-4000-8000-000000000001")
    ):
        result = scan.add_worker()
        finding = copy.deepcopy(scan.findings[0])
        finding["identity"]["anchor"] = f"legacy-reducer-{index}"
        finding["summary"] = f"Synthetic reducer result {index}."
        result.write_text(
            json.dumps({"scanId": scan.scan_id, "complete": True, "findings": [finding]})
        )
        evidence[result] = result.read_bytes()
        with workbench_db:
            workbench_db.execute(
                "UPDATE deep_scan_workers SET id = ?, kind = 'dedup', merge_state = 'none', "
                "prompt_path = ?, completed_at = ? WHERE result_manifest_path = ?",
                (
                    worker_id,
                    str(scan.scan_dir / f"legacy-review-{index}" / "prompt.md"),
                    f"2026-01-0{index + 1}T00:00:00Z",
                    str(result),
                ),
            )
    for name in ("scan-manifest.json", "findings.json", "coverage.json"):
        (scan.scan_dir / name).unlink()
    saved_results = workbench_api["saved_results"]
    args = Namespace(
        scan_id=scan.scan_id,
        claim_token=None,
        thread_id=None,
        cost_json=None,
        message="Synthetic stop.",
    )
    getattr(saved_results, f"{operation}_scan")(
        workbench_api["_WORKBENCH_DB_CONTEXT"], workbench_db, args
    )
    findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
    assert [finding["summary"] for finding in findings] == ["Synthetic reducer result 1."]
    published = (scan.scan_dir / "findings.json").read_bytes()
    getattr(saved_results, f"{operation}_scan")(
        workbench_api["_WORKBENCH_DB_CONTEXT"], workbench_db, args
    )
    assert (scan.scan_dir / "findings.json").read_bytes() == published
    assert {path: path.read_bytes() for path in evidence} == evidence


@pytest.mark.parametrize("existing_results", [False, True])
def test_unsupported_partial_draft_rejects_before_publishing(
    workbench_api, workbench_db, publication_scan, existing_results
):
    scan = publication_scan()
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_runs SET workflow_version = 'future/v99', "
            "status = 'running', phase = 'discovery', manifest_path = NULL "
            "WHERE scan_id = ?",
            (scan.scan_id,),
        )
    documents = {
        key: json.loads((scan.scan_dir / filename).read_text())
        for key, filename in (
            ("manifest", "scan-manifest.json"),
            ("findings", "findings.json"),
            ("coverage", "coverage.json"),
        )
    }
    documents["manifest"]["scan"].update(
        complete=False, threatModel={"summary": "Uncommitted setup model"}
    )
    drafts = scan.scan_dir / "drafts"
    drafts.mkdir(exist_ok=True)
    staged = drafts / f"{uuid.uuid4()}.json"
    staged.write_text(json.dumps(documents))
    if existing_results:
        (scan.scan_dir / "checkpoint-head.json").write_text(
            json.dumps({"checkpoint": "existing.json"})
        )
    else:
        for filename in ("scan-manifest.json", "findings.json", "coverage.json"):
            (scan.scan_dir / filename).unlink()

    def saved_files():
        return {
            path.relative_to(scan.scan_dir): path.read_bytes()
            for path in scan.scan_dir.rglob("*")
            if path.is_file()
        }

    before = saved_files()
    database_before = "\n".join(workbench_db.iterdump())
    with pytest.raises(SystemExit, match="unsupported workflow or schema version"):
        workbench_api["saved_results"].write_scan_draft(
            workbench_api["_WORKBENCH_DB_CONTEXT"],
            workbench_db,
            Namespace(
                scan_id=scan.scan_id,
                claim_token=None,
                draft_path=str(staged),
                checkpoint_path=None,
                expected_draft_digest=None,
            ),
        )
    assert saved_files() == before
    assert "\n".join(workbench_db.iterdump()) == database_before
