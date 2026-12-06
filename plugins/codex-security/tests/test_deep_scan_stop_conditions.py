"""Recover findings and checkpoint evidence when deep scans hit a stop condition."""

from __future__ import annotations

import copy
import json
import os
import sqlite3

import pytest
from publication_fixtures import (
    assert_published_aggregate,
    date_parent,
    published_files,
    reject_deadline,
    versioned_files,
    zero_discovery_deadline,
)
from workbench_test_support import (
    pending_review,
    review_surface,
    saved_draft,
    select_checkpoint,
)


@pytest.mark.parametrize("missing_writeup", [False, True], ids=["present", "missing"])
def test_deadline_preserves_optional_reduced_writeup_behavior(deadline_scan, missing_writeup):
    scan = deadline_scan
    report_path = "findings/reduced/reduced.md"
    scan.findings[0]["writeup"] = {"reportPath": report_path}
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": scan.findings}))
    if not missing_writeup:
        report = scan.scan_dir / report_path
        report.parent.mkdir(parents=True)
        report.write_text("# Reduced finding\n")
    _, output = scan.canceled_discovery_output()
    scan.checkpoint(output, deferred=[{"reason": "Review the remaining upload paths."}])

    completed = scan.finish_deadline()

    assert completed["progress"]["status"] == "complete"
    finding = scan.published_findings()[0]
    assert finding["title"] == scan.findings[0]["title"]
    assert ("writeup" not in finding) == missing_writeup
    assert any("Skipped missing writeup" in warning for warning in completed["warnings"]) == (
        missing_writeup
    )


def test_deadline_preserves_worker_findings_with_optional_and_shared_identity(deadline_scan):
    scan = deadline_scan
    _, output = scan.canceled_discovery_output()
    no_identity = copy.deepcopy(scan.findings[0])
    no_identity.pop("identity")
    no_identity["title"] = "Worker finding without authored identity"
    no_identity["provenance"] = {"source": "local_plugin"}
    first = copy.deepcopy(no_identity)
    first["title"] = "Shared semantic anchor at distinct locations"
    first["identity"] = {"anchor": "shared-worker-anchor"}
    first["locations"] = [{"path": "src/first.py", "startLine": 1}]
    second = copy.deepcopy(first)
    second["locations"] = [{"path": "src/second.py", "startLine": 1}]
    malformed = copy.deepcopy(first)
    malformed.pop("remediation")
    scan.checkpoint(output, findings=[no_identity, first, second, malformed])

    completed = scan.finish_deadline()

    findings = scan.published_findings()
    assert len(findings) == 4
    assert any(item["title"] == no_identity["title"] for item in findings)
    shared = [item for item in findings if item["identity"]["anchor"] == "shared-worker-anchor"]
    assert {item["locations"][0]["path"] for item in shared} == {"src/first.py", "src/second.py"}
    assert any("remediation" in warning for warning in completed["warnings"])


def test_deadline_does_not_turn_invalid_worker_receipts_into_parent_artifacts(deadline_scan):
    scan = deadline_scan
    _, output = scan.canceled_discovery_output()
    (output / "notes.txt").write_text("Not a worker receipt under artifacts/.\n")
    scan.checkpoint(
        output,
        surfaces=[
            review_surface(
                "entry",
                "Unverified review",
                "no_issue_found",
                receipts=["notes.txt", "../review.txt", "/artifacts/review.txt"],
            )
        ],
    )

    completed = scan.finish_deadline()

    surface = scan.review()["surfaces"][0]
    assert surface["receiptRefs"] == []
    assert surface["disposition"] == "needs_follow_up"
    assert (
        len(
            [
                warning
                for warning in completed["warnings"]
                if "malformed coverage receipt" in warning
            ]
        )
        == 3
    )


@pytest.mark.parametrize("reduced", [False, True])
def test_deadline_preserves_worker_receipts_and_surface_links(publication_scan, request, reduced):
    scan = (
        request.getfixturevalue("deadline_scan")
        if reduced
        else zero_discovery_deadline(publication_scan())
    )
    parent_worker = scan.completed_worker_id if reduced else "previous-worker"
    canonical_receipt = scan.scan_dir / "artifacts" / "reduced.txt"
    canonical_receipt.parent.mkdir()
    canonical_receipt.write_text("Reduced review evidence.\n")
    canonical_surface = {
        "id": f"{parent_worker}/entry",
        "workerId": parent_worker,
        "label": "Reduced review",
        "disposition": "no_issue_found",
        "receiptRefs": ["artifacts/reduced.txt"],
    }
    scan.coverage["surfaces"] = [canonical_surface]
    (scan.scan_dir / "coverage.json").write_text(json.dumps(scan.coverage))
    expected = {}
    for label, archived in (("upload", True), ("download", False)):
        worker_id, output = scan.canceled_discovery_output(attempt=2 if archived else 1)
        source = output.parent / "attempts" / "attempt-1" if archived else output
        receipt = source / "artifacts" / "review.txt"
        receipt.parent.mkdir(parents=True)
        receipt.write_text(f"Reviewed {label}.\n")
        if archived:
            current_receipt = output / "artifacts" / "review.txt"
            current_receipt.parent.mkdir(parents=True)
            current_receipt.write_text("Different current-attempt evidence.\n")
        checkpoint = scan.checkpoint(
            source,
            surfaces=[
                review_surface("entry", label, "no_issue_found", receipts=["artifacts/review.txt"])
            ],
            deferred=[pending_review("follow-up", label, "entry")],
        )
        select_checkpoint(source, checkpoint)
        expected[label] = (worker_id, receipt, checkpoint, checkpoint.read_bytes())

    finished = scan.finish(terminal_reason="capped")
    assert finished["completionSequence"] == int(reduced)
    scan.complete()
    coverage = scan.review()
    assert len(coverage["surfaces"]) == 3
    assert canonical_surface in coverage["surfaces"]
    sources = scan.manifest()["preservedSources"]
    for label, (worker_id, receipt, checkpoint, original) in expected.items():
        surface = next(item for item in coverage["surfaces"] if item["label"] == label)
        deferred = next(item for item in coverage["deferred"] if item["reason"] == label)
        assert surface["id"] == f"{worker_id}/entry"
        assert deferred["id"] == f"{worker_id}/follow-up"
        assert deferred["surfaceIds"] == [surface["id"]]
        assert surface["workerId"] == deferred["workerId"] == worker_id
        assert surface["disposition"] == "no_issue_found"
        assert surface["receiptRefs"] == [receipt.relative_to(scan.scan_dir).as_posix()]
        assert (scan.scan_dir / surface["receiptRefs"][0]).read_text() == f"Reviewed {label}.\n"
        assert checkpoint.relative_to(scan.scan_dir).as_posix() in sources
        assert checkpoint.read_bytes() == original


def test_saturated_finish_cancels_unfinished_discovery_without_using_its_drafts(saturated_scan):
    scan = saturated_scan
    unfinished = []
    for status in ("queued", "running"):
        result = scan.add_worker(status=status)
        result.write_text("{unfinished worker draft")
        unfinished.append(result)

    result = scan.add_worker(status="failed")
    error = "Worker stopped while persisting its result."
    with scan.connection:
        scan.connection.execute(
            "UPDATE deep_scan_workers SET error_message = ? WHERE id = ?",
            (error, result.parent.name),
        )

    finished = scan.finish()

    assert finished["status"] == "succeeded"
    assert finished["terminalReason"] == "saturated"
    workers = {worker["id"]: worker for worker in finished["workers"]}
    assert workers[scan.completed_worker_id]["status"] == "succeeded"
    assert workers[scan.reducer_id]["status"] == "succeeded"
    assert workers[result.parent.name]["status"] == "failed"
    assert workers[result.parent.name]["error"] == error
    for result in unfinished:
        worker = workers[result.parent.name]
        assert worker["status"] == "canceled"
        assert worker["completedAt"] is not None
        assert worker["completionSequence"] is None
        assert worker["mergeState"] == "none"
        assert result.read_text() == "{unfinished worker draft"

    scan.complete()
    assert_published_aggregate(scan)


@pytest.mark.parametrize("stop", ["deadline", "run-limit", "saturated"])
def test_unfinished_checkpoints_after_a_completed_reduction(workbench_db, saturated_scan, stop):
    scan = saturated_scan
    result = scan.add_worker(status="canceled")
    recovered = copy.deepcopy(scan.findings[0])
    recovered["identity"]["anchor"] = "unfinished-upload-review"
    recovered["title"] = "Separate upload handler bypasses containment"
    recovered["provenance"] = {"source": "local_plugin"}
    duplicate = copy.deepcopy(scan.findings[0])
    duplicate["severity"]["level"] = "critical"
    duplicate["remediation"] = "Unreduced remediation from an unfinished review."
    pending = {
        "id": "pending-upload",
        "reason": "The remaining upload paths need review.",
        "paths": ["subdir/extract.py"],
        "surfaceIds": ["upload"],
    }
    checkpoint = scan.checkpoint(
        result.parent,
        findings=[recovered, duplicate],
        deferred=[pending],
        surfaces=[review_surface("upload", "Upload handler")],
    )
    source_bytes = checkpoint.read_bytes()
    # Earlier parent, discovery, and reducer drafts must not undo reduction.
    discarded = copy.deepcopy(recovered)
    discarded["identity"]["anchor"] = "discarded-during-reduction"
    for directory in (
        scan.scan_dir,
        scan.scan_dir / "workers" / scan.completed_worker_id,
        scan.scan_dir / "workers" / scan.reducer_id,
    ):
        discarded_checkpoint = scan.checkpoint(directory, findings=[discarded])
        if directory == scan.scan_dir:
            head = select_checkpoint(directory, discarded_checkpoint)
            observed = (
                max(
                    (directory / name).stat().st_mtime_ns
                    for name in ("scan-manifest.json", "findings.json", "coverage.json")
                )
                + 1_000_000_000
            )
            for path in (discarded_checkpoint, head):
                os.utime(path, ns=(observed, observed))
    with workbench_db:
        if stop == "deadline":
            workbench_db.execute(
                "UPDATE deep_scan_runs SET created_at = '2000-01-01T00:00:00+00:00' "
                "WHERE scan_id = ?",
                (scan.scan_id,),
            )
        elif stop == "run-limit":
            workbench_db.execute(
                "UPDATE deep_scan_runs SET discovery_runs_dispatched = max_discovery_runs "
                "WHERE scan_id = ?",
                (scan.scan_id,),
            )

    reason = "saturated" if stop == "saturated" else "capped"
    finished = scan.finish(terminal_reason=reason)

    assert finished["status"] == "succeeded"
    worker = next(item for item in finished["workers"] if item["id"] == result.parent.name)
    assert worker["status"] == "canceled"
    assert worker["completionSequence"] is None
    assert scan.scan_row()["status"] == "running"
    assert scan.scan_row()["seal_manifest_digest"] is None
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    assert "artifacts" not in manifest["scan"]
    completed = scan.complete()
    assert completed["progress"]["status"] == "complete"
    findings = scan.published_findings()
    expected_anchors = {scan.findings[0]["identity"]["anchor"]}
    if stop == "deadline":
        expected_anchors.add(recovered["identity"]["anchor"])
        retained = next(item for item in findings if item["title"] == recovered["title"])
        assert retained["provenance"]["workerId"] == result.parent.name
        assert (
            checkpoint.relative_to(scan.scan_dir).as_posix() in manifest["scan"]["preservedSources"]
        )
    assert {item["identity"]["anchor"] for item in findings} == expected_anchors
    canonical = next(item for item in findings if item["title"] == scan.findings[0]["title"])
    for field in ("severity", "confidence", "remediation"):
        assert canonical[field] == scan.findings[0][field]
    assert (
        canonical["provenance"]["sourceFindings"]
        == scan.findings[0]["provenance"]["sourceFindings"]
    )
    if stop == "deadline":
        assert any(
            item["remediation"] == duplicate["remediation"]
            for item in canonical["provenance"]["previousFindings"]
        )
    coverage = scan.review()
    assert any(item["reason"] == pending["reason"] for item in coverage["deferred"]) == (
        stop == "deadline"
    )
    assert any(item["disposition"] == "needs_follow_up" for item in coverage["surfaces"]) == (
        stop == "deadline"
    )
    assert checkpoint.read_bytes() == source_bytes
    sealed = published_files(scan)
    scan.finish(terminal_reason=reason)
    scan.complete()
    assert published_files(scan) == sealed


def test_deadline_after_all_reviews_complete_keeps_reduced_coverage(deadline_scan):
    deadline_scan.finish_deadline()
    assert_published_aggregate(deadline_scan)


@pytest.mark.parametrize(
    ("terminal_reason", "kind"),
    [("saturated", "setup"), ("saturated", "dedup"), ("capped", "discovery")],
    ids=["saturated-setup", "saturated-reducer", "capped-discovery"],
)
def test_finish_preserves_other_worker_failure_checks(
    workbench_db, saturated_scan, terminal_reason, kind
):
    scan = saturated_scan
    result = scan.add_worker(status="failed")
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_workers SET kind = ? WHERE id = ?", (kind, result.parent.name)
        )
        if terminal_reason == "capped":
            workbench_db.execute(
                "UPDATE deep_scan_runs SET discovery_runs_dispatched = max_discovery_runs "
                "WHERE scan_id = ?",
                (scan.scan_id,),
            )

    with pytest.raises(SystemExit, match="after a worker has failed"):
        scan.finish(terminal_reason=terminal_reason)

    run = workbench_db.execute(
        "SELECT status, terminal_reason FROM deep_scan_runs WHERE scan_id = ?", (scan.scan_id,)
    ).fetchone()
    assert tuple(run) == ("running", None)


def test_rejected_reduced_deadline_publication_restores_the_parent(deadline_scan):
    scan = deadline_scan
    date_parent(scan, 100)
    pending = {"id": "authorization-review", "reason": "Review the remaining authorization path."}
    result = scan.add_worker(status="canceled")
    scan.checkpoint(result.parent, deferred=[pending])
    checkpoint = scan.checkpoint(
        scan.scan_dir, findings=scan.findings, deferred=[pending], mtime_ns=200
    )
    select_checkpoint(scan.scan_dir, checkpoint, mtime_ns=200)
    before = versioned_files(scan.scan_dir)
    with reject_deadline(scan.connection, "commit"):
        with pytest.raises(sqlite3.IntegrityError, match="deadline write failed"):
            scan.finish(terminal_reason="capped")
    assert versioned_files(scan.scan_dir) == before
    assert scan.run_row()["status"] == "running"
    scan.finish_deadline()
    assert pending["reason"] in {row["reason"] for row in scan.review()["deferred"]}


@pytest.mark.parametrize("scope", ["subdir/extract.py", "./subdir/extract.py", "subdir"])
def test_deadline_scope_filters_replays_before_identity_reconciliation(
    workbench_db, publication_scan, scope
):
    scan = publication_scan(paths=[scope])
    result_path = scan.add_worker(status="canceled")
    accepted = copy.deepcopy(scan.findings[0])
    for key in ("findingId", "occurrenceId", "fingerprints"):
        accepted.pop(key, None)
    accepted.update(
        identity={"anchor": "accepted-exact-file"},
        summary="Accepted exact-file observation",
        provenance={"source": "local_plugin", "workerId": result_path.parent.name},
    )
    accepted["severity"]["level"] = "low"
    stronger = copy.deepcopy(accepted)
    stronger.update(
        summary="Stronger descendant observation",
        locations=[{"path": "subdir/extract.py/generated", "startLine": 1}],
    )
    stronger["severity"]["level"] = "critical"
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": [accepted]}))
    for name in ("scan-manifest.json", "findings.json", "coverage.json"):
        os.utime(scan.scan_dir / name, ns=(1_000_000_000, 1_000_000_000))
    result_path.write_text(json.dumps(saved_draft(scan.scan_id, findings=[stronger])))
    os.utime(result_path, ns=(2_000_000_000, 2_000_000_000))
    worker_bytes = result_path.read_bytes()
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_runs SET status = 'running', phase = 'discovery', "
            "created_at = '2000-01-01T00:00:00+00:00', manifest_path = NULL, "
            "terminal_reason = NULL, completed_at = NULL WHERE scan_id = ?",
            (scan.scan_id,),
        )
    assert scan.finish(terminal_reason="capped")["status"] == "succeeded"
    assert scan.complete()["findingCount"] == 1
    findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
    assert len(findings) == 1
    assert findings[0]["summary"] == accepted["summary"]
    assert findings[0]["locations"] == accepted["locations"]
    assert findings[0]["identity"] == accepted["identity"]
    history = findings[0]["provenance"].get("previousFindings", [])
    assert any(row["summary"] == stronger["summary"] for row in history) == (scope == "subdir")
    assert result_path.read_bytes() == worker_bytes
