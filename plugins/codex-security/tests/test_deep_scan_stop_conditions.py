"""Recover findings and checkpoint evidence when deep scans hit a stop condition."""

from __future__ import annotations

import copy
import json
import os
import sqlite3
from argparse import Namespace
from datetime import datetime, timedelta

import pytest
from publication_fixtures import (
    assert_published_aggregate,
    date_parent,
    published_files,
    reject_deadline,
    stage_publication,
    versioned_files,
    zero_discovery_deadline,
)
from workbench_test_support import (
    pending_review,
    read_review_state,
    review_surface,
    saved_draft,
    select_checkpoint,
    sort_checkpoint_entries,
    write_checkpoint,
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


def test_count_capped_repair_after_deadline_preserves_original_cutoff(
    workbench_api, workbench_db, saturated_scan, monkeypatch
):
    scan = saturated_scan
    deep = workbench_api["deep_scan"]
    _, output = scan.canceled_discovery_output()
    write_checkpoint(
        output / "checkpoints",
        saved_draft(scan.scan_id, deferred=[{"id": "surplus", "reason": "Unfinished review."}]),
    )
    owner = "count-cap-owner"
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_runs SET max_discovery_runs = 2, discovery_runs_dispatched = 2, "
            "max_time_hours = 1 WHERE scan_id = ?",
            (scan.scan_id,),
        )
        workbench_db.execute(
            "UPDATE scans SET deep_scan_owner_thread_id = ? WHERE id = ?", (owner, scan.scan_id)
        )
    selected = scan.finish(terminal_reason="capped")
    selected_at = selected["completedAt"]
    coverage = read_review_state(workbench_db, scan.scan_dir)
    findings_path = scan.scan_dir / "findings.json"
    complete_findings = findings_path.read_bytes()
    sparse = json.loads(complete_findings)
    sparse["findings"][0].pop("validation")
    findings_path.write_text(json.dumps(sparse))
    selection_time = datetime.fromisoformat(selected_at.replace("Z", "+00:00"))
    later = (selection_time + timedelta(hours=2)).isoformat()
    monkeypatch.setattr(deep.dependencies(), "now", lambda: later)
    claimed = deep.claim_deep_scan_coordinator(
        workbench_db,
        Namespace(
            scan_id=scan.scan_id, thread_id=owner, claim_token=None, coordinator_generation=None
        ),
    )
    assert claimed["deepScan"]["completedAt"] is None
    findings_path.write_bytes(complete_findings)
    repaired = scan.finish(
        terminal_reason="capped", generation=claimed["deepScan"]["coordinatorGeneration"]
    )
    assert read_review_state(workbench_db, scan.scan_dir) == coverage
    assert repaired["completedAt"] == selected_at


@pytest.mark.parametrize(
    "checkpoint",
    ["late", "complete", "sparse", "sparse-normalized", "sparse-collision", "sparse-interrupted"],
)
def test_evidence_repair_preserves_selected_deadline_findings(
    workbench_api, workbench_db, deadline_scan, checkpoint, monkeypatch
):
    scan = deadline_scan
    sparse = checkpoint.startswith("sparse")
    worker_id, output = scan.canceled_discovery_output(attempt=2 if sparse else 1)
    worker_finding = copy.deepcopy(scan.findings[0])
    worker_finding.update(
        identity={"anchor": "separate-canceled-review"}, provenance={"source": "local_plugin"}
    )
    if sparse:
        del worker_finding["validation"]
        output = output.parent / "attempts" / "attempt-1"
    if checkpoint == "sparse-normalized":
        worker_finding["codeEvidence"].append(None)
    surface = {"id": "entry", "label": "Worker review", "disposition": "reported"}
    if sparse:
        receipt = output / "artifacts" / "proof.md"
        receipt.parent.mkdir(parents=True, exist_ok=True)
        receipt.write_text("Checkpoint evidence.")
        surface["receiptRefs"] = ["artifacts/proof.md"]
    earlier_checkpoints = {}
    if checkpoint == "sparse-collision":
        earlier = write_checkpoint(
            output / "checkpoints",
            saved_draft(
                scan.scan_id,
                surfaces=[
                    {
                        "id": "entry",
                        "label": "Independent clean path",
                        "disposition": "no_issue_found",
                    }
                ],
            ),
            mtime_ns=100,
        )
        earlier_checkpoints[earlier] = earlier.read_bytes()
        sort_checkpoint_entries(monkeypatch, key=lambda name: (name != earlier.name, name))
    draft = saved_draft(scan.scan_id, findings=[worker_finding], surfaces=[surface])
    if checkpoint != "late":
        source = write_checkpoint(output / "checkpoints", draft)
    owner = "selected-report-owner"
    with workbench_db:
        workbench_db.execute(
            "UPDATE scans SET deep_scan_owner_thread_id = ? WHERE id = ?", (owner, scan.scan_id)
        )
    with monkeypatch.context() as legacy:
        if sparse:
            # Earlier versions selected canceled worker findings before checking their proof.
            legacy.setattr(
                workbench_api["saved_results"],
                "_defer_incomplete_deadline_findings",
                lambda *args: None,
            )
        selected = scan.finish(terminal_reason="capped")
    if checkpoint == "late":
        source = write_checkpoint(output / "checkpoints", draft)
    elif sparse:
        # Later evidence for the same worker must not change the selected attempt.
        corrected = {**worker_finding, "validation": scan.findings[0]["validation"]}
        write_checkpoint(
            output.parent.parent / "output" / "checkpoints",
            saved_draft(scan.scan_id, findings=[corrected], surfaces=[surface]),
        )
    original_checkpoint = source.read_bytes()
    findings_path = scan.scan_dir / "findings.json"
    original = json.loads(findings_path.read_text())
    identities = [row["identity"] for row in original["findings"]]
    assert len(identities) == 1 + (checkpoint != "late")
    if sparse:
        assert "validation" not in original["findings"][1]
        identities = identities[:1]
        monkeypatch.setattr(
            workbench_api["deep_scan"],
            "require_scan_target_unchanged",
            lambda scan: pytest.fail("Host-only deadline repair inspected the target checkout."),
        )
    else:
        original["findings"][0].pop("validation")
        findings_path.write_text(json.dumps(original))
    coverage = read_review_state(workbench_db, scan.scan_dir)

    claim = workbench_api["deep_scan"].claim_deep_scan_coordinator(
        workbench_db,
        Namespace(
            scan_id=scan.scan_id, thread_id=owner, claim_token=None, coordinator_generation=None
        ),
    )
    generation = claim["deepScan"]["coordinatorGeneration"]
    reducer_path = workbench_db.execute(
        "SELECT result_manifest_path FROM deep_scan_workers WHERE id = ?", (scan.reducer_id,)
    ).fetchone()[0]
    publication = stage_publication(
        scan, generation=generation, result_path=reducer_path, title=scan.findings[0]["title"]
    )
    if checkpoint == "sparse-interrupted":
        saved_results = workbench_api["saved_results"]
        write_bytes = saved_results.write_scan_local_bytes

        def interrupt_manifest(scan_dir, relative, contents):
            if relative == "scan-manifest.json":
                raise OSError("Coordinator stopped before replacing the manifest.")
            write_bytes(scan_dir, relative, contents)

        with monkeypatch.context() as interrupted:
            interrupted.setattr(saved_results, "write_scan_local_bytes", interrupt_manifest)
            with pytest.raises(OSError, match="Coordinator stopped"):
                saved_results.write_scan_draft(
                    workbench_api["_WORKBENCH_DB_CONTEXT"], workbench_db, publication
                )
        assert len(json.loads(findings_path.read_text())["findings"]) == 1
        assert read_review_state(workbench_db, scan.scan_dir) == coverage
    for _ in range(2 if sparse else 1):
        workbench_api["saved_results"].write_scan_draft(
            workbench_api["_WORKBENCH_DB_CONTEXT"], workbench_db, publication
        )
    assert [
        row["identity"] for row in json.loads(findings_path.read_text())["findings"]
    ] == identities
    repaired = scan.finish(terminal_reason="capped", generation=generation)
    assert repaired["completedAt"] == selected["completedAt"]
    completed = scan.complete()
    assert completed["progress"]["status"] == "complete"
    rows = json.loads(findings_path.read_text())["findings"]
    assert [row["identity"] for row in rows] == identities
    assert rows[0]["validation"] == scan.findings[0]["validation"]
    sealed_coverage = read_review_state(workbench_db, scan.scan_dir)
    if sparse:
        selected_surface = next(
            row
            for row in coverage["surfaces"]
            if row.get("workerId") == worker_id and row["label"] == "Worker review"
        )
        repaired_surface = next(
            row for row in sealed_coverage["surfaces"] if row["id"] == selected_surface["id"]
        )
        assert selected_surface["disposition"] == "reported"
        assert repaired_surface == {**selected_surface, "disposition": "needs_follow_up"}
        deferred = sealed_coverage["deferred"][-1]
        assert deferred["workerId"] == worker_id
        assert deferred["surfaceIds"] == [selected_surface["id"]]
        assert deferred["provenance"]["attempt"] == 1
        assert "validation" in deferred["reason"]
        assert completed["warnings"].count(deferred["reason"]) == 1
        assert sealed_coverage["deferred"][:-1] == coverage["deferred"]
        if checkpoint == "sparse-collision":
            assert selected_surface["id"].startswith(f"{worker_id}/entry-")
            independent = next(
                row for row in coverage["surfaces"] if row["label"] == "Independent clean path"
            )
            assert independent["disposition"] == "no_issue_found"
            assert independent["id"] != selected_surface["id"]
            assert independent in sealed_coverage["surfaces"]
    else:
        assert sealed_coverage["surfaces"] == coverage["surfaces"]
        assert sealed_coverage["deferred"] == coverage["deferred"]
    assert source.read_bytes() == original_checkpoint
    for earlier, original in earlier_checkpoints.items():
        assert earlier.read_bytes() == original


@pytest.mark.parametrize(
    "legacy_match", ["ordinary", "matching", "identity", "provenance", "content", "ambiguous"]
)
def test_scoped_evidence_repair_ignores_sparse_outside_findings(
    workbench_api, workbench_db, publication_scan, monkeypatch, legacy_match
):
    from finalize_scan_contract import ContractError

    scan = publication_scan(scope="subdir")
    reducer = scan.add_worker()
    saved = scan.worker_draft(copy.deepcopy(scan.findings))
    if legacy_match != "ordinary":
        saved["findings"][0]["provenance"].pop("sourceFindings")
    if legacy_match == "ambiguous":
        saved["findings"][0].pop("identity")
    outside = copy.deepcopy(saved["findings"][0])
    outside["identity"] = {"anchor": "excluded-finding"}
    outside["provenance"] = {"source": "local_plugin"}
    outside["locations"][0]["path"] = "unrelated/extract.py"
    outside.pop("validation")
    saved["findings"].append(outside)
    reducer.write_text(json.dumps(saved))
    original = reducer.read_bytes()
    parent = scan.scan_dir / "findings.json"
    selected = json.loads(parent.read_text())
    selected["findings"][0] = copy.deepcopy(saved["findings"][0])
    selected["findings"][0].pop("validation")
    if legacy_match == "identity":
        selected["findings"][0]["identity"] = {"anchor": "another-authored-identity"}
    elif legacy_match == "provenance":
        selected["findings"][0]["provenance"]["candidateId"] = "another-candidate"
    elif legacy_match == "content":
        selected["findings"][0]["summary"] = "A different underlying problem."
    elif legacy_match == "ambiguous":
        first = selected["findings"][0]
        first["identity"] = {"anchor": "first-selected-finding"}
        second = copy.deepcopy(first)
        second["identity"] = {"anchor": "second-selected-finding"}
        for row in (first, second):
            for field in ("findingId", "occurrenceId", "fingerprints"):
                row.pop(field, None)
        selected["findings"].append(second)
    selected["findings"].append(outside)
    parent.write_text(json.dumps(selected))
    owner = "scoped-repair-owner"
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_runs SET consecutive_no_new = stop_after_no_new WHERE scan_id = ?",
            (scan.scan_id,),
        )
        workbench_db.execute(
            "UPDATE deep_scan_workers SET kind = 'dedup', merge_state = 'none' "
            "WHERE result_manifest_path = ?",
            (str(reducer),),
        )
        workbench_db.execute(
            "UPDATE scans SET deep_scan_owner_thread_id = ? WHERE id = ?", (owner, scan.scan_id)
        )
    checked = []

    def changed_target(selected_scan):
        checked.append(selected_scan["id"])
        raise SystemExit("Checkout changed after the accepted review.")

    deep = workbench_api["deep_scan"]
    monkeypatch.setattr(deep, "require_scan_target_unchanged", changed_target)
    claimed = deep.claim_deep_scan_coordinator(
        workbench_db,
        Namespace(
            scan_id=scan.scan_id, thread_id=owner, claim_token=None, coordinator_generation=None
        ),
    )
    assert claimed["deepScan"]["status"] == "running"
    assert checked == []
    assert reducer.read_bytes() == original
    saved["findings"][0].pop("validation")
    reducer.write_text(json.dumps(saved))
    selected_scan = workbench_db.execute(
        "SELECT * FROM scans WHERE id = ?", (scan.scan_id,)
    ).fetchone()
    with pytest.raises(SystemExit, match="Checkout changed"):
        deep.require_selected_repair_target(workbench_db, selected_scan)
    assert checked == [scan.scan_id]
    reducer.write_bytes(original)
    original_mtime = reducer.stat().st_mtime_ns
    generation = claimed["deepScan"]["coordinatorGeneration"]
    publication = stage_publication(
        scan, generation=generation, result_path=reducer, title=scan.findings[0]["title"]
    )
    if legacy_match != "ordinary":
        previous = copy.deepcopy(saved["findings"][0])
        previous["validation"] = scan.findings[0]["validation"]
        repaired = copy.deepcopy(previous)
        repaired["provenance"].update(
            sourceFindingIds=["previous:0"],
            sourceFindings=[{"id": "previous:0", "finding": previous}],
        )
        for filename in (publication.draft_path, publication.checkpoint_path):
            path = scan.scan_dir / filename
            document = json.loads(path.read_text())
            if filename == publication.draft_path:
                document["findings"]["findings"] = [repaired]
            else:
                document["findings"] = [repaired]
            path.write_text(json.dumps(document))
    if legacy_match in {"identity", "provenance", "content", "ambiguous"}:
        canonical = {
            path: path.read_bytes()
            for path in scan.scan_dir.rglob("*.json")
            if "drafts" not in path.parts
        }
        with pytest.raises(ContractError, match=r"findings\[0\]\.validation"):
            workbench_api["saved_results"].write_scan_draft(
                workbench_api["_WORKBENCH_DB_CONTEXT"], workbench_db, publication
            )
        assert {
            path: path.read_bytes()
            for path in scan.scan_dir.rglob("*.json")
            if "drafts" not in path.parts
        } == canonical
        assert reducer.stat().st_mtime_ns == original_mtime
        return
    for _ in range(2):
        workbench_api["saved_results"].write_scan_draft(
            workbench_api["_WORKBENCH_DB_CONTEXT"], workbench_db, publication
        )
    repaired = scan.finish(generation=generation)
    assert repaired["completedAt"] == scan.timestamp
    assert scan.complete()["progress"]["status"] == "complete"
    (finding,) = json.loads(parent.read_text())["findings"]
    assert finding["validation"] == scan.findings[0]["validation"]
    assert finding["locations"] == scan.findings[0]["locations"]
    assert reducer.read_bytes() == original
    assert reducer.stat().st_mtime_ns == original_mtime
