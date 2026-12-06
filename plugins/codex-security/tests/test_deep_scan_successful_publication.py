"""Check how final deep scan reports preserve remediation, selected paths, and worker evidence."""

from __future__ import annotations

import copy
import errno
import json
import os
import shutil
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


@pytest.mark.parametrize("scope", ["subdir/extract.py", "./subdir/extract.py", "subdir"])
@pytest.mark.parametrize("retry", [False, True])
@pytest.mark.parametrize("source_kind", ["discovery", "dedup"])
@pytest.mark.parametrize("out_of_scope_source", ["worker", "parent"])
def test_stopped_exact_file_filters_replays_before_identity_reconciliation(
    workbench_api,
    workbench_db,
    publication_scan,
    monkeypatch,
    scope,
    retry,
    source_kind,
    out_of_scope_source,
):
    scan = publication_scan(paths=[scope])
    result_path = scan.add_worker()
    accepted = copy.deepcopy(scan.findings[0])
    for key in ("findingId", "occurrenceId", "fingerprints"):
        accepted.pop(key, None)
    accepted.update(
        identity={"anchor": "accepted-exact-file"},
        summary="Accepted exact-file observation",
        provenance={"source": "local_plugin", "workerId": result_path.parent.name},
    )
    accepted["severity"]["level"] = "low"
    if source_kind == "dedup":
        result_path.write_text(json.dumps(saved_draft(scan.scan_id, findings=[accepted])))
        os.utime(result_path, ns=(1_000_000_000, 1_000_000_000))
        result_path = scan.add_worker()
        with workbench_db:
            workbench_db.execute(
                "UPDATE deep_scan_workers SET kind = 'dedup', merge_state = 'none' WHERE id = ?",
                (result_path.parent.name,),
            )
    stronger = copy.deepcopy(accepted)
    stronger.update(
        summary="Stronger descendant observation",
        locations=[{"path": "subdir/extract.py/generated", "startLine": 1}],
    )
    stronger["severity"]["level"] = "critical"
    parent = stronger if out_of_scope_source == "parent" else accepted
    worker = accepted if out_of_scope_source == "parent" else stronger
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": [parent]}))
    for name in ("scan-manifest.json", "findings.json", "coverage.json"):
        os.utime(scan.scan_dir / name, ns=(1_000_000_000, 1_000_000_000))
    result = saved_draft(scan.scan_id, findings=[worker])
    if source_kind == "dedup":
        result.pop("coverage", None)
    result_path.write_text(json.dumps(result))
    os.utime(result_path, ns=(2_000_000_000, 2_000_000_000))
    worker_bytes = result_path.read_bytes()
    saved = workbench_api["saved_results"]
    if retry:

        def fail(*args, **kwargs):
            raise OSError("Synthetic publication failure")

        with monkeypatch.context() as patch:
            patch.setattr(saved, "_write_prepared_scan_finalization", fail)
            stopped = scan.fail("Interrupted.")
        assert stopped["resultsRecoveryNeeded"]
        scan.recover()
    else:
        scan.fail("Interrupted.")
    findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
    assert len(findings) == 1
    expected = parent if scope == "subdir" else accepted
    assert findings[0]["summary"] == expected["summary"]
    assert findings[0]["locations"] == expected["locations"]
    assert findings[0]["identity"] == accepted["identity"]
    if scope == "subdir":
        assert any(
            row["summary"] == worker["summary"]
            for row in findings[0]["provenance"].get("previousFindings", [])
        )
    names = ("scan-manifest.json", "findings.json")
    published = {name: (scan.scan_dir / name).read_bytes() for name in names}
    scan.recover()
    assert {name: (scan.scan_dir / name).read_bytes() for name in names} == published
    assert result_path.read_bytes() == worker_bytes


@pytest.mark.parametrize("worker_stronger", [False, True])
@pytest.mark.parametrize("excluded_source", ["worker", "parent_first", "parent_last"])
@pytest.mark.parametrize("parent_kind", ["canonical", "checkpoint", "reducer"])
def test_stopped_scope_retains_identity_ambiguity_from_excluded_findings(
    workbench_db, publication_scan, worker_stronger, excluded_source, parent_kind
):
    scan = publication_scan(paths=["subdir/extract.py"])
    result_path = scan.add_worker()
    parent = copy.deepcopy(scan.findings[0])
    for key in ("findingId", "occurrenceId", "fingerprints"):
        parent.pop(key, None)
    parent.update(
        identity={"anchor": "reused-report-anchor"},
        extensions={"candidateId": "reused-report-candidate"},
        locations=[{"path": "subdir/extract.py", "startLine": 1}],
        summary="Accepted parent observation.",
        provenance={"source": "local_plugin", "workerId": result_path.parent.name},
    )
    parent["severity"]["level"] = "low"
    inside = copy.deepcopy(parent)
    inside.update(
        locations=[{"path": "subdir/extract.py", "startLine": 2}],
        summary="Independent in-scope observation.",
    )
    if worker_stronger:
        inside["severity"]["level"] = "critical"
    outside = copy.deepcopy(inside)
    outside["locations"] = [{"path": "subdir/extract.py/generated", "startLine": 1}]
    parent_findings = (
        [outside, parent]
        if excluded_source == "parent_first"
        else [parent, outside]
        if excluded_source == "parent_last"
        else [parent]
    )
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": parent_findings}))
    names = ("scan-manifest.json", "findings.json", "coverage.json")
    for name in names:
        os.utime(scan.scan_dir / name, ns=(1_000_000_000, 1_000_000_000))
    selected_parent = None
    if parent_kind != "canonical":
        for name in names:
            (scan.scan_dir / name).unlink()
        if parent_kind == "checkpoint":
            draft = saved_draft(scan.scan_id, findings=parent_findings)
            draft["coverage"] = {
                key: value
                for key, value in scan.coverage.items()
                if key not in {"documentType", "schemaVersion", "scanId"}
            }
            selected_parent = write_checkpoint(scan.scan_dir / "checkpoints", draft)
            head = scan.scan_dir / "checkpoint-head.json"
            head.write_text(json.dumps({"checkpoint": selected_parent.name}))
            os.utime(head, ns=(1_000_000_000, 1_000_000_000))
        else:
            selected_parent = scan.add_worker()
            with workbench_db:
                workbench_db.execute(
                    "UPDATE deep_scan_workers SET kind = 'dedup', merge_state = 'none' WHERE id = ?",
                    (selected_parent.parent.name,),
                )
            reduction = saved_draft(scan.scan_id, findings=parent_findings)
            reduction.pop("coverage", None)
            selected_parent.write_text(json.dumps(reduction))
        os.utime(selected_parent, ns=(1_000_000_000, 1_000_000_000))
    parent_bytes = selected_parent.read_bytes() if selected_parent else None
    worker_findings = [inside, outside] if excluded_source == "worker" else [inside]
    result_path.write_text(json.dumps(saved_draft(scan.scan_id, findings=worker_findings)))
    os.utime(result_path, ns=(2_000_000_000, 2_000_000_000))
    original = result_path.read_bytes()
    scan.fail("Interrupted.")
    findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
    assert [finding["locations"] for finding in findings] == [
        parent["locations"],
        inside["locations"],
    ]
    assert findings[0]["identity"] != findings[1]["identity"]
    names = ("scan-manifest.json", "findings.json")
    published = {name: (scan.scan_dir / name).read_bytes() for name in names}
    scan.recover()
    assert {name: (scan.scan_dir / name).read_bytes() for name in names} == published
    assert result_path.read_bytes() == original
    if selected_parent:
        assert selected_parent.read_bytes() == parent_bytes
