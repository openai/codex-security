"""Replay deadline completion across crashes while preserving pending work and prior rejection decisions."""

from __future__ import annotations

import copy
import hashlib
import json
import os

import pytest
from publication_fixtures import worker_finding
from workbench_test_support import (
    pending_review,
    review_surface,
    saved_draft,
    select_checkpoint,
    write_checkpoint,
    write_result_draft,
)


@pytest.mark.parametrize(
    ("task_state", "task_id", "marker_count"),
    [
        ("resolvedDeferred", "scan-deadline", 0),
        ("resolvedDeferred", "prior-review", 1),
        ("deferred", "scan-deadline", 0),
    ],
)
def test_deadline_completion_preserves_existing_tasks_and_recovered_findings(
    deadline_scan, task_state, task_id, marker_count
):
    scan = deadline_scan
    task = {"id": task_id, "reason": "Existing review outcome."}
    scan.coverage[task_state] = [task]
    (scan.scan_dir / "coverage.json").write_text(json.dumps(scan.coverage))
    worker_id, output = scan.canceled_discovery_output()
    recovered = worker_finding(scan, "saved-before-deadline")
    checkpoint = scan.checkpoint(
        output,
        findings=[recovered],
        deferred=[{"id": "unfinished-review", "reason": "Review remains unfinished."}],
    )
    original_checkpoint = checkpoint.read_bytes()

    completed = scan.finish_deadline()

    assert completed["progress"]["status"] == "complete"
    assert scan.scan_row()["status"] == "complete"
    coverage = scan.review()
    assert task in coverage[task_state]
    assert coverage["surfaces"] == []
    assert scan.run_row()["terminal_reviewed_surface_count"] == 0
    if task_state == "resolvedDeferred":
        assert coverage[task_state] == [task]
    assert any(
        row.get("workerId") == worker_id and row["reason"] == "Review remains unfinished."
        for row in coverage["deferred"]
    )
    assert (
        sum(row.get("id") == "scan-deadline" and row != task for row in coverage["deferred"])
        == marker_count
    )
    findings = scan.published_findings()
    assert {row["title"] for row in findings} == {scan.findings[0]["title"], recovered["title"]}
    assert (
        next(row for row in findings if row["title"] == recovered["title"])["provenance"][
            "workerId"
        ]
        == worker_id
    )
    assert checkpoint.read_bytes() == original_checkpoint


def test_discarded_worker_finding_leaves_its_review_pending(deadline_scan):
    scan = deadline_scan
    canonical = review_surface("accepted", "Accepted review", "reported")
    scan.coverage["surfaces"] = [canonical]
    (scan.scan_dir / "coverage.json").write_text(json.dumps(scan.coverage))
    worker_id, output = scan.canceled_discovery_output()
    invalid = worker_finding(scan, "incomplete-worker-finding")
    invalid.pop("remediation")
    checkpoint = scan.checkpoint(
        output,
        findings=[invalid],
        surfaces=[review_surface("entry", "Worker review", "reported")],
    )
    original = checkpoint.read_bytes()

    completed = scan.finish_deadline()

    coverage = scan.review()
    assert canonical in coverage["surfaces"]
    surface = next(row for row in coverage["surfaces"] if row.get("workerId") == worker_id)
    assert surface["disposition"] == "needs_follow_up"
    assert any(
        row.get("workerId") == worker_id and "remediation" in row["reason"]
        for row in coverage["deferred"]
    )
    assert completed["progress"]["status"] == "complete"
    assert len(scan.published_findings()) == 1
    assert checkpoint.read_bytes() == original


def test_terminal_worker_authority_requires_valid_findings(deadline_scan):
    scan = deadline_scan
    _, output = scan.canceled_discovery_output()
    previous = worker_finding(scan, "earlier-valid-finding")
    checkpoint = scan.checkpoint(
        output,
        findings=[previous],
        deferred=[{"id": "review", "reason": "Review pending."}],
        mtime_ns=100,
    )
    sibling = worker_finding(scan, "valid-terminal-sibling")
    invalid = copy.deepcopy(previous)
    invalid.pop("remediation")
    result = output / "result.json"
    write_result_draft(
        result,
        saved_draft(
            scan.scan_id,
            complete=True,
            findings=[sibling, invalid],
            closures=[{"id": "review", "reason": "Review completed."}],
        ),
        mtime_ns=200,
    )
    original = {path: path.read_bytes() for path in (checkpoint, result)}

    scan.finish_deadline()

    findings = scan.published_findings()
    assert any(row["title"] == previous["title"] for row in findings)
    assert any(row["title"] == sibling["title"] for row in findings)
    coverage = scan.review()
    assert not any(row["reason"] == "Review pending." for row in coverage["deferred"])
    assert {path: path.read_bytes() for path in original} == original


@pytest.mark.parametrize("worker_writeup_exists", [False, True], ids=["missing", "present"])
def test_worker_writeups_remain_bound_to_their_source_directory(
    deadline_scan, worker_writeup_exists
):
    scan = deadline_scan
    report_path = "findings/review/review.md"
    scan.findings[0]["writeup"] = {"reportPath": report_path}
    parent_writeup = scan.scan_dir / report_path
    parent_writeup.parent.mkdir(parents=True)
    parent_writeup.write_text("# Accepted parent writeup\n")
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": scan.findings}))
    originals = {parent_writeup: parent_writeup.read_bytes()}
    sources = []
    for archived in (False, True):
        _, output = scan.canceled_discovery_output(attempt=2 if archived else 1)
        source = output.parent / "attempts" / "attempt-1" if archived else output
        sources.append(source.relative_to(scan.scan_dir).as_posix())
        finding = worker_finding(scan, "archived-worker" if archived else "current-worker")
        if worker_writeup_exists:
            writeup = source / report_path
            writeup.parent.mkdir(parents=True)
            writeup.write_text(f"# Separate worker writeup: {finding['title']}\n")
            originals[writeup] = writeup.read_bytes()
        checkpoint = scan.checkpoint(source, findings=[finding])
        originals[checkpoint] = checkpoint.read_bytes()

    completed = scan.finish_deadline()

    findings = scan.published_findings()
    assert len(findings) == 3
    assert next(row for row in findings if row["title"] == scan.findings[0]["title"])[
        "writeup"
    ] == {"reportPath": report_path}
    assert all(
        "writeup" not in row for row in findings if row["title"] != scan.findings[0]["title"]
    )
    writeup_warnings = [warning for warning in completed["warnings"] if "writeup" in warning]
    assert len(writeup_warnings) == 2
    expected = (
        "Retained worker writeup at" if worker_writeup_exists else "Skipped malformed writeup"
    )
    assert all(expected in warning for warning in writeup_warnings)
    assert all(any(source in warning for warning in writeup_warnings) for source in sources)
    report = (scan.scan_dir / "report.md").read_text()
    assert "archived-worker" in report and "current-worker" in report
    assert {path: path.read_bytes() for path in originals} == originals


def test_deadline_replays_colliding_surface_ids_and_prior_closure_after_crash(
    deadline_scan, finish_after_crashes
):
    scan = deadline_scan
    prior = {"id": "prior-review", "reason": "Earlier review completed."}
    scan.coverage["resolvedDeferred"] = [prior]
    (scan.scan_dir / "coverage.json").write_text(json.dumps(scan.coverage))
    worker_id, output = scan.canceled_discovery_output()
    nested_id = f"{worker_id}/reviewed"
    surfaces = [
        review_surface("entry", "Worker review"),
        review_surface("entry", "Separate review"),
        review_surface(nested_id, "Reviewed", "no_issue_found"),
    ]
    scan.checkpoint(
        output,
        surfaces=surfaces,
        findings=[worker_finding(scan, "saved-before-crash"), copy.deepcopy(scan.findings[0])],
        deferred=[pending_review("review", "Review pending.", "entry")],
    )
    _, coverage = finish_after_crashes()
    assigned = {row["label"]: row["id"] for row in coverage["surfaces"]}
    assert assigned["Reviewed"] == f"{worker_id}/{nested_id}"
    assert len(set(assigned.values())) == 3
    task = next(item for item in coverage["deferred"] if item["reason"] == "Review pending.")
    assert set(task["surfaceIds"]) == {assigned["Worker review"], assigned["Separate review"]}
    assert sum(row["id"] == "scan-deadline" for row in coverage["deferred"]) == 1
    assert prior in coverage["resolvedDeferred"]
    assert sorted(row["title"] for row in scan.published_findings()) == sorted(
        [scan.findings[0]["title"], "saved-before-crash"]
    )


@pytest.mark.parametrize("earlier_checkpoint_first", [False, True])
def test_deadline_rejection_history_is_stable_across_repeated_crashes(
    deadline_scan, finish_after_crashes, earlier_checkpoint_first
):
    scan = deadline_scan
    worker_id, output = scan.canceled_discovery_output()
    finding = worker_finding(scan, "reviewed-candidate")
    finding["provenance"]["candidateId"] = "candidate"
    earlier = saved_draft(scan.scan_id, findings=[finding])
    outcomes = [
        {**review_surface("entry", label, "rejected", candidate_id="candidate"), "finding": finding}
        for label in ("Candidate reviewed", "Separate observation")
    ]
    terminal = saved_draft(scan.scan_id, complete=True, surfaces=outcomes)

    def digest(draft):
        return hashlib.sha256(json.dumps(draft).encode()).digest()

    # Both child processes read in lexical filename order. Vary only the title across drafts.
    for attempt in range(100):
        finding["title"] = f"Candidate review {attempt}"
        if (digest(earlier) < digest(terminal)) == earlier_checkpoint_first:
            break
    old_checkpoint = write_checkpoint(output / "checkpoints", earlier)
    checkpoint = write_checkpoint(output / "checkpoints", terminal)
    assert (old_checkpoint.name < checkpoint.name) == earlier_checkpoint_first
    os.utime(old_checkpoint, ns=(100, 100))
    os.utime(checkpoint, ns=(200, 200))
    select_checkpoint(output, checkpoint)
    _, coverage = finish_after_crashes()
    surfaces = [row for row in coverage["surfaces"] if row.get("workerId") == worker_id]
    assert {row["label"] for row in surfaces} == {row["label"] for row in outcomes}
    assert len(surfaces) == len({row["id"] for row in surfaces}) == len(outcomes)
    assert all(len(row["previousFindings"]) == 1 for row in surfaces)
    assert all(row["previousFindings"][0]["title"] == finding["title"] for row in surfaces)
    assert all(row["disposition"] == "rejected" for row in surfaces)
    findings = scan.published_findings()
    assert len(findings) == 1 and findings[0]["title"] == scan.findings[0]["title"]
