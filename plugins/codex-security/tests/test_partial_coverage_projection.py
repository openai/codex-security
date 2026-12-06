"""Preserve source-specific receipts, surface links, and pending work when projecting partial coverage."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import uuid
from argparse import Namespace

import pytest
from workbench_test_support import (
    pending_review,
    read_review_state,
    review_surface,
    select_checkpoint,
    write_checkpoint,
    write_result_draft,
    write_selected_checkpoint,
)


def remove_parent(scan):
    for name in ("scan-manifest.json", "findings.json", "coverage.json"):
        (scan.scan_dir / name).unlink()


def parent_coverage(scan, *, mtime_ns=None, **updates):
    coverage = scan.scan_dir / "coverage.json"
    coverage.write_text(json.dumps({**scan.coverage, **updates}))
    if mtime_ns is not None:
        os.utime(coverage, ns=(mtime_ns, mtime_ns))
    return coverage


def partial_review(worker_id, attempt=1):
    return {"workerId": worker_id, "attempt": attempt, "completeness": "partial"}


def projected_row(worker_id, row, suffix, *, attempt=1):
    """A record left in the parent by worker aggregation before interruption."""
    prefix = f"{worker_id}-attempt-{attempt}"
    provenance = {"workerId": worker_id, "attempt": attempt}
    if "id" in row:
        provenance["sourceId"] = row["id"]
    projected = {**row, "id": f"{prefix}-{suffix}", "provenance": provenance}
    if "candidateId" in row:
        provenance["candidateId"] = row["candidateId"]
        projected["candidateId"] = (
            f"{prefix}-candidate-{hashlib.sha256(row['candidateId'].encode()).hexdigest()}"
        )
    return projected


def recovered_coverage(scan):
    assert scan.recover()["resultsRecoveryNeeded"] is False
    manifest = scan.scan_dir / "scan-manifest.json"
    published = manifest.read_bytes()
    scan.recover()
    assert manifest.read_bytes() == published
    return read_review_state(scan.connection, scan.scan_dir)


@pytest.fixture
def stop_scan(workbench_api, monkeypatch):
    saved = workbench_api["saved_results"]

    def fail_publication(*args, **kwargs):
        raise OSError("Synthetic publication interruption.")

    def stop(scan, interrupt_publication=True):
        with monkeypatch.context() as patch:
            if interrupt_publication:
                patch.setattr(saved, "_write_prepared_scan_finalization", fail_publication)
            stopped = scan.fail()
        assert stopped["resultsRecoveryNeeded"] is interrupt_publication

    return stop


@pytest.fixture
def stopped_coverage(stop_scan):
    def stop(scan, retry=True):
        originals = {
            path: path.read_bytes()
            for directory in ("workers", "artifacts")
            for path in (scan.scan_dir / directory).rglob("*")
            if path.is_file()
        }
        stop_scan(scan, retry)
        coverage = recovered_coverage(scan)
        assert all(path.read_bytes() == original for path, original in originals.items())
        return coverage

    return stop


@pytest.mark.parametrize(
    ("has_head", "newer_parent", "provenance_attempt", "review_attempt"),
    [
        (False, True, 1, 1),
        (False, False, 1, 1),
        (True, True, 1, 1),
        (True, False, 1, 1),
        pytest.param(False, True, True, 1, id="boolean-provenance"),
        pytest.param(True, True, 1.0, 1, id="float-provenance"),
        pytest.param(False, True, 1, True, id="boolean-review"),
        pytest.param(True, True, 1, 1.0, id="float-review"),
    ],
)
def test_parent_candidate_outcome_compares_headless_worker_chronology(
    publication_scan, stopped_coverage, has_head, newer_parent, provenance_attempt, review_attempt
):
    scan = publication_scan()
    result = scan.add_worker()
    worker_id = result.parent.name
    candidate = "pending-candidate"
    surface = review_surface("worker-surface", "Worker follow-up", candidate_id=candidate)
    task = {"id": "worker-task", "candidateId": candidate, "reason": "Validate worker evidence."}
    draft = scan.worker_draft(completeness="partial", surfaces=[surface], deferred=[task])
    write_result_draft(result, draft, mtime_ns=300)
    originals = {result: result.read_bytes()}
    if has_head:
        checkpoint = write_checkpoint(result.parent / "checkpoints", draft, mtime_ns=300)
        head = select_checkpoint(result.parent, checkpoint, mtime_ns=300)
        originals.update({path: path.read_bytes() for path in (checkpoint, head)})
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    rejection = {
        **surface,
        "id": "parent-rejection",
        "label": "Parent reviewed candidate",
        "disposition": "rejected",
        "provenance": {
            "workerId": worker_id,
            "attempt": provenance_attempt,
            "candidateId": candidate,
            "sourceId": surface["id"],
        },
    }
    parent_coverage(
        scan,
        mtime_ns=400 if newer_parent else 200,
        surfaces=[rejection],
        reviews=[partial_review(worker_id, review_attempt)],
    )
    coverage = stopped_coverage(scan)
    pending = [row for row in coverage["deferred"] if row.get("reason") == task["reason"]]
    assert [
        row["completeness"]
        for row in coverage["reviews"]
        if row.get("workerId") == worker_id
        and type(row.get("attempt")) is int
        and row["attempt"] == 1
    ] == ["partial"]
    needs_follow_up = not (newer_parent and type(provenance_attempt) is int)
    assert len(pending) == int(needs_follow_up)
    assert (
        any(
            row.get("label") == surface["label"] and row.get("disposition") == "needs_follow_up"
            for row in coverage["surfaces"]
        )
        is needs_follow_up
    )
    assert all(path.read_bytes() == contents for path, contents in originals.items())


@pytest.mark.parametrize(
    ("provenance_attempt", "expected_surface"),
    [(1, "saved-surface"), (True, "source-surface"), (1.0, "source-surface")],
    ids=["integer", "boolean", "float"],
)
def test_recovery_links_deferred_to_saved_surface_only_for_integer_attempt(
    publication_scan, stopped_coverage, provenance_attempt, expected_surface
):
    scan = publication_scan()
    result = scan.add_worker()
    worker_id = result.parent.name
    deferred = pending_review("pending", "Verify saved boundary.", "source-surface")
    # The worker has no surface row of its own. Only the saved parent can link it.
    draft = scan.worker_draft(completeness="partial", surfaces=[], deferred=[deferred])
    write_result_draft(result, draft, mtime_ns=300)
    surface = projected_row(
        worker_id,
        review_surface("source-surface", "Saved boundary"),
        "surface-1",
        attempt=provenance_attempt,
    )
    surface["id"] = "saved-surface"
    parent_coverage(
        scan, mtime_ns=200, surfaces=[surface], deferred=[], reviews=[partial_review(worker_id)]
    )
    coverage = stopped_coverage(scan)
    pending = [row for row in coverage["deferred"] if row.get("reason") == deferred["reason"]]
    assert len(pending) == 1
    assert pending[0]["surfaceIds"] == [expected_surface]


@pytest.mark.parametrize(
    ("parent_surfaces", "tagged_surface", "merge_state"),
    [
        ("missing", True, "buffered"),
        ("renamed", False, "merging"),
        ("second-only", True, "merged"),
        ("no-parent", False, "buffered"),
        ("edited", True, "merged"),
        ("projected", False, "merged"),
    ],
)
def test_missing_deferred_projection_links_first_duplicate_surface(
    workbench_db, publication_scan, stopped_coverage, parent_surfaces, merge_state, tagged_surface
):
    scan = publication_scan()
    result = scan.add_worker()
    worker_id = result.parent.name
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_workers SET merge_state = ? WHERE id = ?",
            (merge_state, worker_id),
        )
    surfaces = [
        review_surface("shared-surface", label, disposition)
        for label, disposition in (
            ("Archive route", "needs_follow_up"),
            ("Archive settings", "no_issue_found"),
        )
    ]
    if tagged_surface:
        surfaces[0]["candidateId"] = "source-candidate"
    deferred = pending_review("pending", "Verify entry boundaries.", "shared-surface")
    result.write_text(
        json.dumps(
            scan.worker_draft(completeness="partial", surfaces=surfaces, deferred=[deferred])
        )
    )
    original = result.read_bytes()
    projected = [
        projected_row(worker_id, surface, f"surface-{index}")
        for index, surface in enumerate(surfaces, 1)
    ]
    if parent_surfaces == "renamed":
        projected[0]["id"] = "canonical-first-surface"
    if parent_surfaces == "edited":
        projected[0]["label"] = "Parent requested a different review."
    parent_tasks = []
    if parent_surfaces == "edited":
        parent_tasks = [
            pending_review(
                f"{worker_id}-attempt-1-deferred-1",
                "Parent requested different proof.",
                projected[0]["id"],
            )
        ]
    saved_surfaces = {"missing": [], "second-only": projected[1:]}.get(parent_surfaces, projected)
    if parent_surfaces == "no-parent":
        remove_parent(scan)
    else:
        parent_coverage(
            scan,
            mtime_ns=200,
            completeness="partial",
            reviews=[partial_review(worker_id)],
            surfaces=saved_surfaces,
            deferred=parent_tasks,
        )
    if tagged_surface:
        earlier = json.loads(result.read_text())
        earlier["coverage"]["surfaces"][0]["disposition"] = "no_issue_found"
        earlier["coverage"]["deferred"] = []
        earlier["coverage"]["resolvedDeferred"] = [
            {"id": deferred["id"], "reason": "Earlier source follow-up completed."}
        ]
        write_checkpoint(result.parent / "checkpoints", earlier, mtime_ns=100)
        os.utime(result, ns=(300, 300))
    coverage = stopped_coverage(scan, False)
    pending = [item for item in coverage["deferred"] if item.get("reason") == deferred["reason"]]
    assert len(pending) == 1
    if parent_surfaces == "edited":
        worker_surface = next(
            surface for surface in coverage["surfaces"] if surface["label"] == surfaces[0]["label"]
        )
        assert worker_surface["id"] != projected[0]["id"]
        assert pending[0]["surfaceIds"] == [worker_surface["id"]]
        parent_task = next(
            task
            for task in coverage["deferred"]
            if task["reason"] == "Parent requested different proof."
        )
        assert parent_task["surfaceIds"] == [projected[0]["id"]]
        assert len(coverage["surfaces"]) == len(projected) + 1
    else:
        assert pending[0]["surfaceIds"] == [projected[0]["id"]]
        assert len(coverage["surfaces"]) == len(projected)
    assert all(surface in coverage["surfaces"] for surface in projected)
    assert result.read_bytes() == original

    if parent_surfaces in ("no-parent", "edited"):
        check_late_checkpoint(scan, result, coverage)


@pytest.mark.parametrize("parent_review", [False, True])
def test_missing_accepted_result_does_not_project_an_archived_attempt(
    workbench_db, publication_scan, parent_review
):
    scan = publication_scan()
    result = scan.add_worker(canonical=True, attempt=2)
    worker_id = result.parent.parent.name
    archive = result.parent.parent / "attempts" / "attempt-01"
    receipt = archive / "artifacts" / "prior.txt"
    receipt.parent.mkdir(parents=True)
    receipt.write_text("Prior attempt receipt.\n")
    checkpoint = write_checkpoint(
        archive / "checkpoints",
        {
            "scanId": scan.scan_id,
            "complete": False,
            "findings": [],
            "coverage": {
                **scan.coverage,
                "completeness": "partial",
                "surfaces": [
                    review_surface(
                        "prior-surface", "Prior unfinished review", receipts=["artifacts/prior.txt"]
                    )
                ],
                "deferred": [{"reason": "Prior proof gap.", "surfaceIds": ["prior-surface"]}],
            },
        },
    )
    original = checkpoint.read_bytes()
    if parent_review:
        (scan.scan_dir / "coverage.json").write_text(
            json.dumps(
                {
                    **scan.coverage,
                    "reviews": [{"workerId": worker_id, "attempt": 2, "completeness": "complete"}],
                }
            )
        )
    else:
        remove_parent(scan)
    scan.fail()
    scan.recover()
    coverage = read_review_state(workbench_db, scan.scan_dir)
    surface = next(
        item for item in coverage["surfaces"] if item["label"] == "Prior unfinished review"
    )
    assert surface["id"] == f"{worker_id}/prior-surface"
    assert surface["workerId"] == worker_id
    assert "provenance" not in surface
    assert surface["receiptRefs"] == [receipt.relative_to(scan.scan_dir).as_posix()]
    assert len(coverage.get("reviews", [])) == int(parent_review)
    pending = next(
        item for item in coverage["deferred"] if item.get("reason") == "Prior proof gap."
    )
    assert pending["surfaceIds"] == [surface["id"]]
    assert checkpoint.read_bytes() == original


@pytest.mark.parametrize("failed_first", [False, True])
def test_failed_worker_reviews_do_not_replace_accepted_reviews(
    workbench_db, publication_scan, stopped_coverage, failed_first
):
    scan = publication_scan()
    # These fixture rows share created_at; recovery reads them in worker-ID order.
    first, second = sorted([scan.add_worker(), scan.add_worker()])
    failed, accepted = (first, second) if failed_first else (second, first)
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_workers SET status = 'failed', merge_state = 'none' WHERE id = ?",
            (failed.parent.name,),
        )
    review = {"workerId": accepted.parent.name, "attempt": 1, "completeness": "partial"}
    for label, result in (("accepted", accepted), ("failed", failed)):
        coverage = {
            **scan.coverage,
            "completeness": "partial",
            "surfaces": [review_surface(f"{label}-surface", f"{label} source review")],
            "deferred": [
                pending_review(f"{label}-gap", f"{label} source needs proof.", f"{label}-surface")
            ],
            "explicitExclusions": [
                {
                    "id": f"{label}-exclusion",
                    "pattern": "vendor/",
                    "reason": f"{label} source excludes external dependencies.",
                }
            ],
            "openQuestions": [{"question": f"Which controls apply to the {label} source?"}],
        }
        if result == failed:
            coverage["reviews"] = [{**review, "completeness": "complete"}]
        draft = {
            "scanId": scan.scan_id,
            "complete": result == accepted,
            "findings": [],
            "coverage": coverage,
        }
        result.write_text(json.dumps(draft))
        write_checkpoint(result.parent / "checkpoints", draft)
    remove_parent(scan)
    coverage = stopped_coverage(scan, False)
    assert coverage["reviews"] == [review]
    tasks = {row["reason"]: row for row in coverage["deferred"]}
    assert "accepted source needs proof." in tasks
    failed_id = failed.parent.name
    task = tasks["failed source needs proof."]
    (surface,) = [row for row in coverage["surfaces"] if row.get("workerId") == failed_id]
    assert task["surfaceIds"] == [surface["id"]]
    assert task["workerId"] == failed_id
    assert task["id"] == f"{failed_id}/failed-gap"
    assert any(
        row.get("workerId") == failed_id and row["pattern"] == "vendor/"
        for row in coverage["explicitExclusions"]
    )
    assert {
        "workerId": failed_id,
        "question": "Which controls apply to the failed source?",
    } in coverage["openQuestions"]
    check_late_checkpoint(scan, accepted, coverage)


def check_late_checkpoint(scan, result, coverage):
    original = result.read_bytes()
    late = write_checkpoint(
        result.parent / "checkpoints",
        {
            **json.loads(original),
            "complete": False,
            "coverage": {**scan.coverage, "openQuestions": ["Late worker checkpoint."]},
        },
    )
    late_bytes = late.read_bytes()
    assert recovered_coverage(scan) == coverage
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    assert late.relative_to(scan.scan_dir).as_posix() in manifest["scan"]["preservedSources"]
    assert result.read_bytes() == original
    assert late.read_bytes() == late_bytes


@pytest.mark.parametrize("malformed_surfaces", [False, True])
def test_missing_projection_keeps_surface_links_and_independent_reviews(
    publication_scan, malformed_surfaces
):
    scan = publication_scan()
    surface = review_surface("source-surface", "Source review")
    background = {"label": "Background review", "disposition": "reviewed", "receiptRefs": []}
    task = {
        **pending_review("pending-check", "Unresolved", surface["id"]),
        "candidateId": "pending-candidate",
    }
    draft = scan.worker_draft(
        completeness="partial", surfaces=[background, surface], deferred=[task]
    )
    reviews = []
    surfaces = []
    tasks = []
    for result in (scan.add_worker(), scan.add_worker()):
        worker = result.parent.name
        result.write_text(json.dumps(draft))
        reviews.append(partial_review(worker))
        surfaces.extend(
            [
                projected_row(worker, background, "surface-1"),
                projected_row(worker, surface, "surface-2"),
            ]
        )
        tasks.append(
            {**projected_row(worker, task, "deferred-1"), "surfaceIds": [surfaces[-1]["id"]]}
        )
    # Only the first of two identical worker tasks made it into the parent.
    parent_coverage(
        scan,
        completeness="partial",
        reviews=reviews,
        surfaces=None if malformed_surfaces else surfaces,
        deferred=tasks[:1],
    )
    stopped = scan.fail()
    coverage = recovered_coverage(scan)
    pending = [row for row in coverage["deferred"] if row["reason"] == "Unresolved"]
    assert len(pending) == 2
    assert {row["provenance"]["workerId"] for row in pending} == {r["workerId"] for r in reviews}
    if malformed_surfaces:
        assert coverage["surfaces"] == []
        assert any("surface" in warning for warning in stopped["warnings"])
    else:
        assert all(task in pending for task in tasks)
        assert len(coverage["surfaces"]) == 4
        by_id = {row["id"]: row for row in coverage["surfaces"]}
        for row in pending:
            linked = by_id[row["surfaceIds"][0]]
            assert linked["label"] == "Source review"
            assert linked["provenance"]["workerId"] == row["provenance"]["workerId"]
    assert "completeness" not in coverage


@pytest.mark.parametrize("attempt", [1, 2])
def test_previous_attempt_resolution_does_not_clear_current_gap(
    publication_scan, attempt, stopped_coverage
):
    scan = publication_scan()
    result = scan.add_worker(attempt=attempt)
    worker_id = result.parent.name
    deferred = {"candidateId": "candidate-1", "reason": "Validate the current attempt."}
    result.write_text(json.dumps(scan.worker_draft(completeness="partial", deferred=[deferred])))
    original = result.read_bytes()
    parent_path = scan.scan_dir / "coverage.json"
    parent_path.write_text(
        json.dumps(
            {
                **scan.coverage,
                "reviews": [{"workerId": worker_id, "attempt": 1, "completeness": "complete"}],
                "surfaces": [
                    {
                        "id": "resolved",
                        "label": "Earlier disposition",
                        "disposition": "rejected",
                        "candidateId": "projected-candidate",
                        "receiptRefs": [],
                        "provenance": {
                            "workerId": worker_id,
                            "attempt": 1,
                            "candidateId": "candidate-1",
                        },
                    }
                ],
            }
        )
    )
    os.utime(result, ns=(100, 100))
    os.utime(parent_path, ns=(200, 200))
    coverage = stopped_coverage(scan)
    pending = [item for item in coverage["deferred"] if item.get("reason") == deferred["reason"]]
    assert len(pending) == (0 if attempt == 1 else 1)
    assert result.read_bytes() == original


@pytest.mark.parametrize("selected_checkpoint", [False, True])
def test_recovery_compares_open_questions_using_canonical_normalization(
    workbench_db, publication_scan, selected_checkpoint
):
    scan = publication_scan()
    result = scan.add_worker()
    worker_id = result.parent.name
    questions = [
        "  Which deployment controls apply?  ",
        {"question": "  Which runtime settings apply?  ", "followUpPrompt": " \t"},
    ]
    result.write_text(json.dumps(scan.worker_draft(openQuestions=questions)))
    original = result.read_bytes()
    if selected_checkpoint:
        checkpoint = write_checkpoint(result.parent / "checkpoints", json.loads(result.read_text()))
        os.utime(result, ns=(100, 100))
        os.utime(checkpoint, ns=(150, 150))
        select_checkpoint(result.parent, checkpoint)
    projected = [
        {"question": question, "provenance": {"workerId": worker_id, "attempt": 1}}
        for question in ("Which deployment controls apply?", "Which runtime settings apply?")
    ]
    (scan.scan_dir / "coverage.json").write_text(
        json.dumps(
            {
                **scan.coverage,
                "reviews": [{"workerId": worker_id, "attempt": 1, "completeness": "complete"}],
                "openQuestions": projected,
            }
        )
    )
    scan.fail()
    recovered = scan.recover()
    assert recovered["resultsRecoveryNeeded"] is False
    coverage = read_review_state(workbench_db, scan.scan_dir)
    assert coverage["openQuestions"] == projected
    assert result.read_bytes() == original


@pytest.mark.parametrize("parent_projection", ["raw", "projected", "missing"])
def test_rejected_retry_preserves_original_finding_history(
    publication_scan, stopped_coverage, parent_projection
):
    scan = publication_scan()
    result = scan.add_worker(attempt=2)
    worker_id = result.parent.name
    candidate_id = "candidate-1"
    finding = copy.deepcopy(scan.findings[0])
    finding["provenance"]["candidateId"] = candidate_id
    previous = result.parent / "attempts" / "attempt-01" / "result.json"
    previous.parent.mkdir(parents=True)
    previous.write_text(
        json.dumps(
            {
                "scanId": scan.scan_id,
                "complete": False,
                "findings": [finding],
                "coverage": scan.coverage,
            }
        )
    )
    surface = review_surface("review", "Rejected candidate", "rejected", candidate_id=candidate_id)
    result.write_text(json.dumps(scan.worker_draft(surfaces=[surface])))
    other_result = scan.add_worker()
    other_result.write_text(
        json.dumps({"scanId": scan.scan_id, "findings": [], "coverage": scan.coverage})
    )
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    if parent_projection == "projected":
        owners = [(worker_id, 2), (worker_id, 1), (other_result.parent.name, 1)]
        parent_coverage(
            scan,
            surfaces=[
                projected_row(owner, surface, "surface-1", attempt=attempt)
                for owner, attempt in owners
            ],
            reviews=[
                {"workerId": owner, "attempt": attempt, "completeness": "complete"}
                for owner, attempt in owners
            ],
        )
    else:
        parent_coverage(scan, surfaces=[surface], reviews=[])
    if parent_projection == "missing":
        remove_parent(scan)
    coverage = stopped_coverage(scan)
    assert json.loads((scan.scan_dir / "findings.json").read_text())["findings"] == []
    history = [row for row in coverage["surfaces"] if row.get("previousFindings") == [finding]]
    assert history
    for item in coverage["surfaces"]:
        provenance = item.get("provenance")
        if provenance is None or (
            provenance["workerId"] == worker_id and provenance["attempt"] == 2
        ):
            assert item in history
        else:
            assert "previousFindings" not in item


@pytest.mark.parametrize(
    ("older_complete", "recovery"),
    [
        (True, "missing"),
        (False, "changed"),
        (True, "incomplete"),
        (True, "late"),
        (False, "fallback-late"),
    ],
)
def test_stopped_recovery_keeps_current_parent_projection(
    workbench_db, publication_scan, stop_scan, older_complete, recovery
):
    retry_publication = recovery not in {None, "fallback-late"}
    scan = publication_scan()
    result = scan.add_worker()
    worker_id = result.parent.name
    deferred = {"candidateId": "candidate-1", "reason": "The current review remains unresolved."}
    result.write_text(json.dumps(scan.worker_draft(completeness="partial", deferred=[deferred])))
    reducer = scan.add_worker()
    reducer.write_text(json.dumps({"scanId": scan.scan_id, "findings": []}))
    reducer_checkpoint = write_checkpoint(
        reducer.parent / "checkpoints", json.loads(reducer.read_text())
    )
    with workbench_db:
        workbench_db.execute(
            "UPDATE deep_scan_workers SET kind = 'dedup', merge_state = 'none' WHERE id = ?",
            (reducer.parent.name,),
        )
    reviews = [{"workerId": worker_id, "attempt": 1, "completeness": "partial"}]
    obsolete = write_checkpoint(
        scan.scan_dir / "checkpoints",
        {
            "scanId": scan.scan_id,
            "complete": older_complete,
            "previousParentCheckpoints": [],
            "findings": [],
            "coverage": {
                **scan.coverage,
                "reviews": reviews,
                "openQuestions": ["This question was answered by the final parent draft."],
                "surfaces": [
                    {
                        "id": "old-disposition",
                        "label": "Earlier disposition",
                        "disposition": "rejected",
                        "candidateId": "projected-candidate",
                        "receiptRefs": [],
                        "provenance": {
                            "workerId": worker_id,
                            "attempt": 1,
                            "candidateId": "candidate-1",
                        },
                    }
                ],
            },
        },
    )
    question = {
        "question": "Which deployment control remains unverified?",
        "provenance": {"workerId": worker_id, "attempt": 1},
    }
    (scan.scan_dir / "coverage.json").write_text(
        json.dumps(
            {
                **scan.coverage,
                "completeness": "partial",
                "reviews": reviews,
                "openQuestions": [question],
            }
        )
    )
    if recovery == "incomplete":
        manifest_path = scan.scan_dir / "scan-manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["scan"]["complete"] = False
        manifest_path.write_text(json.dumps(manifest))
    original_sources = {
        path: path.read_bytes() for path in (result, reducer, reducer_checkpoint, obsolete)
    }
    if recovery == "fallback-late":
        remove_parent(scan)
        obsolete.unlink()
        del original_sources[obsolete]
    stop_scan(scan, retry_publication)
    frozen_sources = {
        path: path.read_bytes() for path in (scan.scan_dir / "checkpoints").glob("*.json")
    }
    if recovery == "missing":
        remove_parent(scan)
    elif recovery == "changed":
        (scan.scan_dir / "coverage.json").write_text(
            json.dumps({**scan.coverage, "openQuestions": ["Late parent content must be ignored."]})
        )
    elif recovery in {"late", "fallback-late"}:
        late = write_checkpoint(
            scan.scan_dir / "checkpoints",
            {
                "scanId": scan.scan_id,
                "complete": False,
                "findings": [],
                "coverage": {
                    **scan.coverage,
                    "completeness": "partial",
                    "openQuestions": ["Late proof gap."],
                },
            },
        )
        original_sources[late] = late.read_bytes()
    recovered = scan.recover()
    assert recovered["resultsRecoveryNeeded"] is False
    coverage = read_review_state(workbench_db, scan.scan_dir)
    expected_questions = [] if recovery == "fallback-late" else [question]
    if recovery in {"late", "fallback-late"}:
        expected_questions.append({"question": "Late proof gap."})
    if recovery == "incomplete":
        expected_questions.append(
            {"question": "This question was answered by the final parent draft."}
        )
    assert coverage["openQuestions"] == expected_questions
    assert coverage.get("reviews", []) == reviews
    assert [item["id"] for item in coverage["surfaces"]] == (
        ["old-disposition"] if recovery == "incomplete" else []
    )
    assert (
        len([item for item in coverage["deferred"] if item.get("reason") == deferred["reason"]])
        == 1
    )
    assert all(path.read_bytes() == original for path, original in original_sources.items())
    assert all(path.read_bytes() == original for path, original in frozen_sources.items())
    published = (scan.scan_dir / "scan-manifest.json").read_bytes()
    scan.recover()
    assert (scan.scan_dir / "scan-manifest.json").read_bytes() == published


@pytest.mark.parametrize("select_head", [False, True])
def test_matching_accepted_checkpoint_preserves_receipt_path(
    workbench_db, publication_scan, select_head
):
    scan = publication_scan()
    result = scan.add_worker(canonical=True)
    receipt = result.parent / "artifacts" / "evidence.txt"
    receipt.parent.mkdir(parents=True, exist_ok=True)
    receipt.write_text("Synthetic source-review evidence.")
    draft = scan.worker_draft(
        completeness="complete",
        deferred=[],
        surfaces=[
            review_surface(
                "source-review",
                "Accepted source review",
                "no_issue_found",
                receipts=["artifacts/evidence.txt"],
            )
        ],
    )
    result.write_text(json.dumps(draft))
    checkpoint = write_checkpoint(result.parent / "checkpoints", draft)
    os.utime(result, ns=(100, 100))
    os.utime(checkpoint, ns=(150, 150))
    if select_head:
        select_checkpoint(result.parent, checkpoint, mtime_ns=200)
    remove_parent(scan)
    scan.fail()
    coverage = read_review_state(workbench_db, scan.scan_dir)
    (surface,) = coverage["surfaces"]
    assert surface["receiptRefs"] == [receipt.relative_to(scan.scan_dir).as_posix()]
    assert surface["disposition"] == "no_issue_found"
    assert receipt.read_text() == "Synthetic source-review evidence."


@pytest.mark.parametrize("retry_publication", [False, True])
def test_accepted_worker_missing_completeness_keeps_valid_findings(
    workbench_db, publication_scan, stop_scan, retry_publication
):
    scan = publication_scan()
    result = scan.add_worker()
    worker_id = result.parent.name
    finding = copy.deepcopy(scan.findings[0])
    finding["summary"] = "Synthetic accepted worker evidence."
    finding["identity"] = {"anchor": "accepted-worker-report"}
    draft = scan.worker_draft([finding])
    draft["coverage"].pop("completeness", None)
    result.write_text(json.dumps(draft))
    original = result.read_bytes()
    stop_scan(scan, retry_publication)
    recovered = scan.recover()
    assert recovered["resultsRecoveryNeeded"] is False
    findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
    assert any(row["summary"] == finding["summary"] for row in findings)
    coverage = read_review_state(workbench_db, scan.scan_dir)
    assert {"workerId": worker_id, "attempt": 1, "completeness": "partial"} in coverage["reviews"]
    assert "completeness" not in coverage
    assert result.read_bytes() == original


@pytest.mark.parametrize("retry_publication", [False, True])
def test_idless_accepted_surface_matches_projection_after_checkpoint_id_inference(
    workbench_db, publication_scan, stop_scan, retry_publication
):
    scan = publication_scan()
    result = scan.add_worker()
    worker_id = result.parent.name
    surface = {
        "label": "Accepted source review",
        "disposition": "no_issue_found",
        "receiptRefs": [],
    }
    draft = scan.worker_draft(surfaces=[surface])
    result.write_text(json.dumps(draft))
    checkpoint = write_checkpoint(
        result.parent / "checkpoints",
        {
            **draft,
            "complete": False,
            "coverage": {**scan.coverage, "surfaces": [{**surface, "id": "older-source-id"}]},
        },
        mtime_ns=100,
    )
    os.utime(result, ns=(200, 200))
    projected = {
        **surface,
        "id": f"{worker_id}-attempt-1-surface-1",
        "provenance": {"workerId": worker_id, "attempt": 1},
    }
    (scan.scan_dir / "coverage.json").write_text(
        json.dumps(
            {
                **scan.coverage,
                "surfaces": [projected],
                "reviews": [{"workerId": worker_id, "attempt": 1, "completeness": "complete"}],
            }
        )
    )
    originals = {path: path.read_bytes() for path in (result, checkpoint)}
    stop_scan(scan, retry_publication)
    recovered = scan.recover()
    assert recovered["resultsRecoveryNeeded"] is False
    coverage = read_review_state(workbench_db, scan.scan_dir)
    assert coverage["surfaces"] == [projected]
    published = (scan.scan_dir / "scan-manifest.json").read_bytes()
    scan.recover()
    assert (scan.scan_dir / "scan-manifest.json").read_bytes() == published
    assert all(path.read_bytes() == original for path, original in originals.items())


@pytest.mark.parametrize(
    ("claimed_worker", "selected_checkpoint"), [(True, True), (True, False), (False, True)]
)
def test_parent_candidate_provenance_cannot_override_accepted_worker_evidence(
    publication_scan,
    stopped_coverage,
    claimed_worker,
    selected_checkpoint,
):
    scan = publication_scan()
    result = scan.add_worker()
    worker_id = result.parent.name
    finding = copy.deepcopy(scan.findings[0])
    finding["provenance"]["candidateId"] = "source-candidate"
    finding["summary"] = "Accepted independent source evidence."
    result.write_text(json.dumps(scan.worker_draft([finding])))
    if selected_checkpoint:
        write_selected_checkpoint(
            result.parent, scan.worker_draft([finding]), mtime_ns=300, head_mtime_ns=300
        )
        task = {
            "id": "source-review",
            "candidateId": "source-candidate",
            "reason": "Verify source evidence.",
        }
        write_result_draft(
            result, scan.worker_draft(completeness="partial", deferred=[task]), mtime_ns=100
        )
    rejection = review_surface(
        "parent-review", "Parent candidate assessment", "rejected", candidate_id="source-candidate"
    )
    if claimed_worker:
        rejection["provenance"] = {
            "workerId": worker_id,
            "attempt": 1,
            "candidateId": "source-candidate",
        }
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    parent_coverage(scan, mtime_ns=400, surfaces=[rejection])
    stopped_coverage(scan)
    findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
    assert [row["summary"] for row in findings] == [finding["summary"]]


@pytest.mark.parametrize("other_worker", [True, False])
def test_projected_generic_closure_updates_parent_copy_in_its_worker_namespace(
    publication_scan, stopped_coverage, other_worker
):
    scan = publication_scan()
    result = scan.add_worker()
    worker_id = result.parent.name
    surface = review_surface("source-surface", "Source follow-up")
    task = pending_review("source-task", "Complete source follow-up.", surface["id"])
    draft = scan.worker_draft(completeness="partial", surfaces=[surface], deferred=[task])
    result.write_text(json.dumps(draft))
    projected_surface = projected_row(worker_id, surface, "surface-1")
    projected_task = {
        **projected_row(worker_id, task, "deferred-1"),
        "surfaceIds": [projected_surface["id"]],
    }
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    parent_coverage(
        scan,
        mtime_ns=200,
        completeness="partial",
        surfaces=[projected_surface],
        deferred=[projected_task],
        reviews=[partial_review(worker_id)],
    )
    closure_result = scan.add_worker() if other_worker else result
    if other_worker:
        closure_result.write_text(json.dumps({**draft, "coverage": scan.coverage}))
    closure = {
        **draft,
        "coverage": {
            **scan.coverage,
            "surfaces": [{**surface, "disposition": "no_issue_found"}],
            "deferred": [],
            "resolvedDeferred": [{"id": task["id"], "reason": "Source follow-up completed."}],
        },
    }
    checkpoint = write_checkpoint(closure_result.parent / "checkpoints", closure)
    os.utime(result, ns=(100, 100))
    os.utime(checkpoint, ns=(300, 300))
    select_checkpoint(closure_result.parent, checkpoint)
    coverage = stopped_coverage(scan)
    pending = [row for row in coverage["deferred"] if row.get("reason") == task["reason"]]
    assert len(pending) == int(other_worker)
    source_surfaces = [
        row
        for row in coverage["surfaces"]
        if row.get("provenance", {}).get("workerId") == worker_id
    ]
    assert len(source_surfaces) == 1
    assert source_surfaces[0]["disposition"] == (
        "needs_follow_up" if other_worker else "no_issue_found"
    )


@pytest.mark.parametrize(
    ("disposition", "parent_review"),
    [
        ("reported", "copied-later"),
        ("rejected", "copied-later"),
        ("reported", "changed-later"),
        ("rejected", "changed-later"),
        ("rejected", "earlier"),
    ],
)
def test_selected_candidate_outcome_removes_its_projected_parent_pending_rows(
    publication_scan,
    stopped_coverage,
    disposition,
    parent_review,
):
    scan = publication_scan()
    result = scan.add_worker()
    worker_id = result.parent.name
    candidate = "source-candidate"
    surface = review_surface("source-surface", "Candidate follow-up", candidate_id=candidate)
    task = {
        "id": "source-task",
        "candidateId": candidate,
        "reason": "Complete candidate follow-up.",
    }
    draft = scan.worker_draft(completeness="partial", surfaces=[surface], deferred=[task])
    result.write_text(json.dumps(draft))
    projected = {
        "surfaces": [projected_row(worker_id, surface, "surface-1")],
        "deferred": [projected_row(worker_id, task, "deferred-1")],
    }
    if parent_review == "changed-later":
        projected["surfaces"][0]["label"] = "Parent requested additional review."
        projected["deferred"][0]["reason"] = "Parent requested additional proof."
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    parent_coverage(
        scan,
        mtime_ns=200 if parent_review == "earlier" else 400,
        completeness="partial",
        reviews=[partial_review(worker_id)],
        **projected,
    )
    finding = copy.deepcopy(scan.findings[0])
    finding["provenance"]["candidateId"] = candidate
    checkpoint = write_checkpoint(
        result.parent / "checkpoints",
        {
            **draft,
            "findings": [finding] if disposition == "reported" else [],
            "coverage": {
                **scan.coverage,
                "surfaces": [{**surface, "disposition": disposition}],
                "deferred": [],
            },
        },
    )
    os.utime(result, ns=(100, 100))
    os.utime(checkpoint, ns=(300, 300))
    select_checkpoint(result.parent, checkpoint, mtime_ns=300)
    coverage = stopped_coverage(scan)
    if parent_review != "changed-later":
        assert not any(row.get("reason") == task["reason"] for row in coverage["deferred"])
    assert any(
        row.get("reason") == "Parent requested additional proof." for row in coverage["deferred"]
    ) is (parent_review == "changed-later")
    assert any(
        row.get("disposition") == "needs_follow_up"
        and row.get("provenance", {}).get("workerId") == worker_id
        for row in coverage["surfaces"]
    ) is (parent_review == "changed-later")
    findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
    assert len(findings) == int(disposition == "reported")


def project_followup(scan, result, draft):
    """Persist the parent copy before the next worker update."""
    worker = result.parent.parent.name
    coverage = draft["coverage"]
    (surface,) = coverage["surfaces"]
    row = projected_row(worker, surface, "surface-1")
    row["receiptRefs"] = [
        (result.parent / ref).relative_to(scan.scan_dir).as_posix()
        for ref in surface["receiptRefs"]
    ]
    tasks = [
        {**projected_row(worker, task, f"deferred-{index}"), "surfaceIds": [row["id"]]}
        for index, task in enumerate(coverage["deferred"], 1)
    ]
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    parent_coverage(
        scan,
        mtime_ns=200,
        completeness="partial",
        reviews=[partial_review(worker)],
        surfaces=[row],
        deferred=tasks,
    )


def select_update(result, initial, updated):
    write_result_draft(result, initial, mtime_ns=100)
    write_selected_checkpoint(result.parent, updated, mtime_ns=300, head_mtime_ns=300)


@pytest.mark.parametrize(
    ("previously_open", "new_surface"), [(False, "new"), (False, "original"), (True, "original")]
)
def test_updated_pending_task_links_to_the_updated_surface(
    publication_scan, stopped_coverage, previously_open, new_surface
):
    scan = publication_scan()
    result = scan.add_worker(canonical=True)
    old = review_surface(
        "original", "Old review", "needs_follow_up" if previously_open else "no_issue_found"
    )
    pending = pending_review("task", "Verify proof.", "original")
    initial = scan.worker_draft(
        completeness="partial", surfaces=[old], deferred=[pending] if previously_open else []
    )
    project_followup(scan, result, initial)
    updated = scan.worker_draft(
        completeness="partial",
        surfaces=[review_surface(new_surface, "New follow-up")],
        deferred=[{**pending, "surfaceIds": [new_surface]}],
    )
    select_update(result, initial, updated)
    coverage = stopped_coverage(scan)
    (task,) = [row for row in coverage["deferred"] if row.get("reason") == pending["reason"]]
    indexed = {row["id"]: row for row in coverage["surfaces"]}
    assert len(indexed) == len(coverage["surfaces"])
    assert [indexed[ref]["label"] for ref in task["surfaceIds"]] == ["New follow-up"]


@pytest.mark.parametrize("reopened", [False, True])
def test_reopening_or_closing_a_linked_review_preserves_both_receipts(
    publication_scan, stopped_coverage, reopened
):
    scan = publication_scan()
    result = scan.add_worker(canonical=True)
    receipts = result.parent / "artifacts"
    receipts.mkdir()
    pending = pending_review("task", "Complete source follow-up.", "source")

    def draft(name, is_open):
        (receipts / name).write_text(name)
        surface = review_surface(
            "source",
            name if reopened else "Shared review",
            "needs_follow_up" if is_open else "no_issue_found",
            receipts=[f"artifacts/{name}"],
        )
        state = scan.worker_draft(
            completeness="partial", surfaces=[surface], deferred=[pending] if is_open else []
        )
        if not is_open:
            state["coverage"]["resolvedDeferred"] = [{"id": "task", "reason": "Reviewed"}]
        return state

    initial = draft("old.txt", not reopened)
    latest = draft("new.txt", reopened)
    project_followup(scan, result, initial)
    if reopened:
        write_checkpoint(result.parent / "checkpoints", initial, mtime_ns=100)
        write_result_draft(result, latest, mtime_ns=300)
    else:
        select_update(result, initial, latest)
    coverage = stopped_coverage(scan)
    tasks = [row for row in coverage["deferred"] if row.get("reason") == pending["reason"]]
    (reviewed,) = [
        row
        for row in coverage["surfaces"]
        if row["label"] == latest["coverage"]["surfaces"][0]["label"]
    ]
    assert [row["surfaceIds"] for row in tasks] == ([[reviewed["id"]]] if reopened else [])
    assert reviewed["disposition"] == ("needs_follow_up" if reopened else "no_issue_found")
    assert {(scan.scan_dir / ref).read_text() for ref in reviewed["receiptRefs"]} == {
        "old.txt",
        "new.txt",
    }


@pytest.mark.parametrize("generic_sibling", [False, True])
def test_candidate_rejection_closes_projected_task(
    publication_scan, stopped_coverage, generic_sibling
):
    scan = publication_scan()
    result = scan.add_worker(canonical=True)
    candidate = review_surface("candidate-proof", "Proof", candidate_id="candidate")
    rejected = {**candidate, "disposition": "rejected"}
    if generic_sibling:
        surface = review_surface("source", "Source review")
        task = pending_review("generic", "Verify proof.", "source")
        initial = scan.worker_draft(
            completeness="partial",
            surfaces=[surface],
            deferred=[task, {**task, "id": "pending", "candidateId": "candidate"}],
        )
        latest = scan.worker_draft(
            completeness="partial",
            surfaces=[{**surface, "disposition": "no_issue_found"}, rejected],
            deferred=[],
            resolvedDeferred=[{"id": "generic", "reason": "Reviewed"}],
        )
    else:
        task = {
            **pending_review("candidate", "Verify proof.", "candidate-proof"),
            "candidate": scan.findings[0],
        }
        initial = scan.worker_draft(completeness="partial", surfaces=[candidate], deferred=[task])
        latest = scan.worker_draft(completeness="partial", surfaces=[rejected], deferred=[])
    project_followup(scan, result, initial)
    select_update(result, initial, latest)
    coverage = stopped_coverage(scan)
    assert not any(row["reason"] == "Verify proof." for row in coverage["deferred"])
    if generic_sibling:
        assert any(
            row["label"] == "Source review" and row["disposition"] == "no_issue_found"
            for row in coverage["surfaces"]
        )


def publish_review_projection(workbench_api, connection, scan, coverage):
    # Publish through an active coordinator before exercising stopped recovery.
    with connection:
        connection.execute(
            "UPDATE deep_scan_runs SET status = 'running', coordinator_generation = 2, "
            "terminal_reason = NULL, completed_at = NULL WHERE scan_id = ?",
            (scan.scan_id,),
        )
    documents = {
        "deepScanPublication": {"coordinatorGeneration": 2, "resultPath": None},
        "manifest": json.loads((scan.scan_dir / "scan-manifest.json").read_text()),
        "findings": {"findings": []},
        "coverage": coverage,
    }
    staged = scan.scan_dir / "drafts" / f"{uuid.uuid4()}.json"
    staged.parent.mkdir(exist_ok=True)
    staged.write_text(json.dumps(documents))
    saved = workbench_api["saved_results"]
    saved.write_scan_draft(
        workbench_api["_WORKBENCH_DB_CONTEXT"],
        connection,
        Namespace(
            scan_id=scan.scan_id,
            claim_token=None,
            draft_path=str(staged),
            checkpoint_path=None,
            expected_draft_digest=None,
        ),
    )


@pytest.mark.parametrize(
    ("spelling", "parent"),
    [("equivalent", True), ("scan relative", False), ("omitted", True), ("omitted", False)],
)
def test_linked_archived_receipts_preserve_accepted_surface_links(
    publication_scan, stopped_coverage, spelling, parent
):
    scan = publication_scan()
    result = scan.add_worker(canonical=True)
    output = result.parent
    worker_id = output.parent.name
    receipt = output / "artifacts" / "review.txt"
    receipt.parent.mkdir()
    receipt.write_text("Synthetic completed review.\n")
    surface = review_surface("source-surface", "Source review", receipts=["artifacts/review.txt"])
    draft = scan.worker_draft(completeness="partial", surfaces=[surface], deferred=[])
    result.write_text(json.dumps(draft))
    projected = projected_row(worker_id, surface, "surface-1")
    projected["receiptRefs"] = [receipt.relative_to(scan.scan_dir).as_posix()]
    project_followup(scan, result, draft)
    selected = copy.deepcopy(draft)
    selected["complete"] = False
    selected["coverage"]["deferred"] = [
        pending_review("pending", "Verify accepted source review.", surface["id"])
    ]
    if spelling == "equivalent":
        selected["coverage"]["surfaces"][0]["receiptRefs"] = ["artifacts/./review.txt"]
    elif spelling == "scan relative":
        selected["coverage"]["surfaces"][0]["receiptRefs"] = [
            receipt.relative_to(scan.scan_dir).as_posix()
        ]
    elif spelling == "omitted":
        selected["coverage"]["surfaces"] = []
    select_update(result, draft, selected)
    if not parent:
        remove_parent(scan)
    coverage = stopped_coverage(scan)
    pending = [
        row for row in coverage["deferred"] if row.get("reason") == "Verify accepted source review."
    ]
    assert len(pending) == 1
    assert pending[0]["surfaceIds"] == [projected["id"]]
    assert coverage["surfaces"] == [projected]


@pytest.mark.parametrize(("parent", "closed"), [(False, False), (True, False), (True, True)])
def test_recovery_projects_receipts_from_their_source_directory(
    publication_scan, stopped_coverage, parent, closed
):
    scan = publication_scan()
    result = scan.add_worker(canonical=True)
    worker = result.parent.parent.name
    shared = scan.scan_dir / "artifacts/01_context/false_positive_feedback.json"
    local = result.parent / "artifacts/review.txt"
    explicit = local.with_name("second.txt")
    unrelated = scan.scan_dir / "artifacts/review.txt"
    for path in (shared, local, explicit, unrelated):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(path))
    refs = [path.relative_to(scan.scan_dir).as_posix() for path in (shared, local, explicit)]
    surface = review_surface(
        "review",
        "Completed source review",
        "no_issue_found",
        receipts=[refs[0], "artifacts/./review.txt", refs[2]],
    )
    draft = scan.worker_draft(surfaces=[surface], deferred=[])
    if closed:
        draft["coverage"]["resolvedDeferred"] = [{"id": "review", "reason": "Reviewed"}]
    result.write_text(json.dumps(draft))
    projected = {**projected_row(worker, surface, "surface-1"), "receiptRefs": refs}
    if parent:
        publish_review_projection(
            scan.api,
            scan.connection,
            scan,
            {
                **scan.coverage,
                "surfaces": [projected],
                "deferred": [],
                "reviews": [{"workerId": worker, "attempt": 1, "completeness": "complete"}],
            },
        )
    else:
        remove_parent(scan)
    coverage = stopped_coverage(scan)
    assert coverage["surfaces"] == [projected]


def test_deferred_projection_preserves_each_referenced_source_surface(
    workbench_db, publication_scan
):
    scan = publication_scan()
    result = scan.add_worker()
    worker_id = result.parent.name
    surfaces = [
        review_surface(f"source-{index}", f"Source boundary {index}") for index in range(12)
    ]
    deferred = [
        pending_review(f"task-{index}", f"Verify source {index}.", surface["id"])
        for index, surface in enumerate(surfaces)
    ]
    draft = scan.worker_draft(completeness="partial", surfaces=surfaces, deferred=deferred)
    result.write_text(json.dumps(draft))
    original = result.read_bytes()
    remove_parent(scan)
    scan.fail()
    coverage = read_review_state(workbench_db, scan.scan_dir)
    projected = {row["provenance"]["sourceId"]: row for row in coverage["surfaces"]}
    assert set(projected) == {surface["id"] for surface in surfaces}
    pending = {
        row["provenance"]["sourceId"]: row for row in coverage["deferred"] if row.get("surfaceIds")
    }
    assert set(pending) == {row["id"] for row in deferred}
    for task in deferred:
        row = pending[task["id"]]
        assert row["surfaceIds"] == [projected[task["surfaceIds"][0]]["id"]]
        assert row["provenance"]["workerId"] == worker_id
    assert result.read_bytes() == original
