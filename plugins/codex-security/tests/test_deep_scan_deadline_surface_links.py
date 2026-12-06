"""Track source-to-surface links through deadline recovery, reused IDs, and repeated crashes."""

from __future__ import annotations

import json
import os

import pytest
from publication_fixtures import zero_discovery_deadline
from workbench_test_support import (
    merge_interrupted,
    pending_review,
    read_review_state,
    replay_saved_results,
    review_surface,
    saved_binding,
    saved_discovery_worker,
    saved_draft,
    select_checkpoint,
    write_checkpoint,
    write_draft_checkpoint,
)


def surface(label, identity="entry", disposition="needs_follow_up"):
    return review_surface(identity, label, disposition)


def collide_with_parent(scan, worker_id):
    identity = f"{worker_id}/entry"
    parent = surface("Canonical parent", identity)
    task = pending_review("parent-review", "Parent review remains.", identity)
    scan.coverage.update(surfaces=[parent], deferred=[task])
    (scan.scan_dir / "coverage.json").write_text(json.dumps(scan.coverage))
    return parent, task


def task_links(coverage, worker_id):
    surfaces = {
        row["id"]: row["label"] for row in coverage["surfaces"] if row.get("workerId") == worker_id
    }
    tasks = [row for row in coverage["deferred"] if row.get("workerId") == worker_id]
    links = {row["reason"]: [surfaces[identity] for identity in row["surfaceIds"]] for row in tasks}
    assert len(tasks) == len(links)
    return links


@pytest.mark.cross_platform
def test_deadline_surface_links_follow_sources_across_repeated_crashes(
    deadline_scan, finish_after_crashes
):
    scan = deadline_scan
    worker_id, output = scan.canceled_discovery_output(attempt=2)
    archived = output.parent / "attempts" / "attempt-01"
    shared = pending_review("shared-review", "Review all retained observations.")
    for index, (source, label) in enumerate(
        [(archived, "download"), (output, "upload"), (output, "export")], start=1
    ):
        # Each is a valid raw input checkpoint saved before the writer merges history.
        scan.checkpoint(
            source,
            surfaces=[surface(label)],
            deferred=[pending_review(f"{label}-review", f"Review {label}."), shared],
            mtime_ns=index * 100,
        )
    canonical_surface, canonical_pending = collide_with_parent(scan, worker_id)
    _, coverage = finish_after_crashes()
    assert canonical_surface in coverage["surfaces"]
    assert canonical_pending in coverage["deferred"]
    surfaces = [row for row in coverage["surfaces"] if row.get("workerId") == worker_id]
    assert {row["label"] for row in surfaces} == {"download", "upload", "export"}
    assert len(surfaces) == len({row["id"] for row in surfaces}) == 3
    links = task_links(coverage, worker_id)
    for label in ("download", "upload", "export"):
        assert links[f"Review {label}."] == [label]
    assert links[shared["reason"]] == [row["label"] for row in surfaces]


@pytest.mark.parametrize("with_reduction", [False, True], ids=["zero-accepted", "reduced"])
def test_deadline_retains_all_targets_of_one_legacy_surface_id(
    workbench_db, publication_scan, request, with_reduction
):
    scan = (
        request.getfixturevalue("deadline_scan")
        if with_reduction
        else zero_discovery_deadline(publication_scan())
    )
    _, output = scan.canceled_discovery_output()
    checkpoint = scan.checkpoint(
        output,
        surfaces=[surface("download"), surface("upload")],
        deferred=[pending_review("review", "Review both legacy observations.")],
    )
    original = checkpoint.read_bytes()

    scan.finish(terminal_reason="capped")
    scan.complete()

    coverage = read_review_state(workbench_db, scan.scan_dir)
    surfaces = [row for row in coverage["surfaces"] if row["label"] in {"download", "upload"}]
    assert len(surfaces) == len({row["id"] for row in surfaces}) == 2
    task = next(
        row for row in coverage["deferred"] if row["reason"] == "Review both legacy observations."
    )
    assert task["surfaceIds"] == [row["id"] for row in surfaces]
    assert checkpoint.read_bytes() == original


def test_deadline_reopened_generic_surface_copy_retains_its_link(workbench_db, deadline_scan):
    scan = deadline_scan
    worker_id, output = scan.canceled_discovery_output()
    canonical = surface("Canonical parent", f"{worker_id}/entry")
    scan.coverage["surfaces"] = [canonical]
    (scan.scan_dir / "coverage.json").write_text(json.dumps(scan.coverage))
    drafts = [
        saved_draft(
            scan.scan_id,
            surfaces=[surface("Worker review")],
            deferred=[pending_review("review", "Initial review pending.")],
        ),
        saved_draft(
            scan.scan_id,
            complete=True,
            surfaces=[surface("Worker review", disposition="no_issue_found")],
            closures=[{"id": "review", "reason": "Initial review completed."}],
        ),
        saved_draft(
            scan.scan_id,
            surfaces=[surface("Worker review")],
            deferred=[pending_review("review", "Review reopened.")],
        ),
    ]
    originals = {}
    for index, draft in enumerate(drafts, start=1):
        checkpoint = write_checkpoint(output / "checkpoints", draft, mtime_ns=index * 100)
        originals[checkpoint] = checkpoint.read_bytes()
    head = select_checkpoint(output, checkpoint)
    originals[head] = head.read_bytes()

    scan.finish(terminal_reason="capped")
    scan.complete()

    coverage = read_review_state(workbench_db, scan.scan_dir)
    retained = [row for row in coverage["surfaces"] if row.get("workerId") == worker_id]
    assert len(retained) == 1
    assert retained[0]["disposition"] == "needs_follow_up"
    task = next(row for row in coverage["deferred"] if row["reason"] == "Review reopened.")
    assert task["surfaceIds"] == [retained[0]["id"]]
    assert canonical in coverage["surfaces"]
    assert {path: path.read_bytes() for path in originals} == originals


def test_stopped_recovery_preserves_source_link_union(workbench_api, tmp_path):
    saved = workbench_api["saved_results"]
    scan_id = "surface-links"
    binding = saved_binding("deep_repository")
    output = tmp_path / "worker" / "output"
    archived = output.parent / "attempts" / "attempt-01"
    shared = pending_review("review", "Review retained observations.")
    originals = {}
    for source, label in ((archived, "download"), (output, "upload")):
        checkpoint = write_draft_checkpoint(
            source, scan_id, surfaces=[surface(label)], deferred=[shared]
        )
        originals[checkpoint] = checkpoint.read_bytes()
    workers = [saved_discovery_worker(output, "worker", 2)]

    documents = merge_interrupted(saved, tmp_path, scan_id, binding, workers)
    replay = replay_saved_results(saved, documents, tmp_path, scan_id, binding, workers)

    assert replay[2] == documents[2]
    coverage = documents[2]
    assert {row["label"] for row in coverage["surfaces"]} == {"download", "upload"}
    tasks = [row for row in coverage["deferred"] if row["reason"] == shared["reason"]]
    assert len(tasks) == 1
    assert tasks[0]["surfaceIds"] == [row["id"] for row in coverage["surfaces"]]
    assert {path: path.read_bytes() for path in originals} == originals


@pytest.mark.parametrize("changed_task", [False, True], ids=["copied-task", "updated-task"])
def test_deadline_retains_equal_task_origins_from_selected_worker_result(
    deadline_scan, finish_after_crashes, changed_task
):
    scan = deadline_scan
    worker_id, output = scan.canceled_discovery_output(attempt=2)
    archived = output.parent / "attempts" / "attempt-01"
    previous_task = pending_review("download-review", "Download review pending.")
    archived_draft = saved_draft(
        scan.scan_id, surfaces=[surface("download")], deferred=[previous_task]
    )
    checkpoint = write_checkpoint(archived / "checkpoints", archived_draft, mtime_ns=100)
    select_checkpoint(archived, checkpoint, mtime_ns=110)
    archived_result = archived / "result.json"
    archived_result.write_bytes(checkpoint.read_bytes())
    os.utime(archived_result, ns=(120, 120))
    current_task = pending_review("upload-review", "Upload review pending.")
    retained_task = (
        pending_review("download-review", "Download review updated.")
        if changed_task
        else previous_task
    )
    incoming = saved_draft(
        scan.scan_id,
        surfaces=[surface("upload")],
        deferred=[current_task, retained_task] if changed_task else [current_task],
    )
    write_checkpoint(output / "checkpoints", incoming, mtime_ns=200)
    # The writer preserves the old pending task while publishing its latest surface.
    merged = saved_draft(
        scan.scan_id, surfaces=[surface("upload")], deferred=[current_task, retained_task]
    )
    selected = write_checkpoint(output / "checkpoints", merged, mtime_ns=210)
    select_checkpoint(output, selected, mtime_ns=220)
    result = output / "result.json"
    result.write_bytes(selected.read_bytes())
    os.utime(result, ns=(230, 230))
    _, coverage = finish_after_crashes()
    surfaces = [row for row in coverage["surfaces"] if row.get("workerId") == worker_id]
    assert {row["label"] for row in surfaces} == {"download", "upload"}
    assert task_links(coverage, worker_id) == {
        current_task["reason"]: ["upload"],
        retained_task["reason"]: ["upload"] if changed_task else [row["label"] for row in surfaces],
    }


@pytest.mark.parametrize(
    "selected_result", [False, True], ids=["raw-checkpoint", "selected-result"]
)
def test_deadline_dropped_legacy_surface_does_not_rebind_its_pending_task(
    deadline_scan, finish_after_crashes, selected_result
):
    scan = deadline_scan
    worker_id, output = scan.canceled_discovery_output(attempt=2)
    archived = output.parent / "attempts" / "attempt-01"
    download_task = pending_review("download-review", "Download review pending.")
    archived_checkpoint = scan.checkpoint(
        archived,
        surfaces=[surface("download")],
        deferred=[download_task],
        mtime_ns=100,
    )
    archived_result = archived / "result.json"
    archived_result.write_bytes(archived_checkpoint.read_bytes())
    os.utime(archived_result, ns=(110, 110))
    upload_task = pending_review("upload-review", "Upload review pending.")
    # Historical artifacts can contain labels rejected during finalization.
    malformed_surface = surface("\u0085")
    raw_checkpoint = scan.checkpoint(
        output, surfaces=[malformed_surface], deferred=[upload_task], mtime_ns=200
    )
    if selected_result:
        selected = scan.checkpoint(
            output,
            surfaces=[malformed_surface],
            deferred=[upload_task, download_task],
            mtime_ns=210,
        )
        select_checkpoint(output, selected, mtime_ns=220)
        result = output / "result.json"
        result.write_bytes(selected.read_bytes())
        os.utime(result, ns=(230, 230))
    completed, coverage = finish_after_crashes()
    surfaces = [row for row in coverage["surfaces"] if row.get("workerId") == worker_id]
    assert len(surfaces) == 1 and surfaces[0]["label"] == "download"
    assert task_links(coverage, worker_id) == {
        upload_task["reason"]: [],
        download_task["reason"]: ["download"],
    }
    assert any(
        raw_checkpoint.relative_to(scan.scan_dir).as_posix() in warning
        and "coverage.surfaces[0].label: expected a non-empty string" in warning
        for warning in completed["warnings"]
    )


@pytest.mark.parametrize(
    "history",
    ["parent-collision", "current-checkpoints", "retry-checkpoints", "coalesced-history"],
)
def test_deadline_inherited_surface_links_follow_historical_observations(
    deadline_scan, finish_after_crashes, history
):
    scan = deadline_scan
    worker_id, output = scan.canceled_discovery_output(
        attempt=2 if history == "retry-checkpoints" else 1
    )
    archived = output.parent / "attempts" / "attempt-01"
    first_output = archived if history == "retry-checkpoints" else output
    scan.checkpoint(first_output, surfaces=[surface("Earlier observation")], mtime_ns=100)
    expected_labels = {"Earlier observation"}
    if history != "parent-collision":
        scan.checkpoint(output, surfaces=[surface("Newer observation")], mtime_ns=200)
        expected_labels.add("Newer observation")
    inherited_task = pending_review("history-review", "Review the inherited surface.")
    unknown_task = pending_review(
        "unknown-review", "Review an unresolved reference.", "not-declared"
    )
    scan.checkpoint(output, deferred=[inherited_task, unknown_task], mtime_ns=300)
    if history == "coalesced-history":
        # The merged checkpoint copies a task whose earlier raw source inherited history.
        selected = scan.checkpoint(
            output,
            surfaces=[surface("Newer observation")],
            deferred=[inherited_task, unknown_task],
            mtime_ns=400,
        )
        select_checkpoint(output, selected, mtime_ns=410)
    if history == "current-checkpoints":
        # An interrupted later write cannot identify an earlier task's target.
        scan.checkpoint(output, surfaces=[surface("Later observation")], mtime_ns=400)
    canonical_surface, canonical_task = collide_with_parent(scan, worker_id)
    _, coverage = finish_after_crashes()
    assert canonical_surface in coverage["surfaces"]
    assert canonical_task in coverage["deferred"]
    worker_surfaces = [row for row in coverage["surfaces"] if row.get("workerId") == worker_id]
    historical = [row for row in worker_surfaces if row["label"] in expected_labels]
    assert {row["label"] for row in historical} == expected_labels
    assert len(historical) == len(expected_labels)
    if history == "current-checkpoints":
        assert any(row["label"] == "Later observation" for row in worker_surfaces)
    tasks = [row for row in coverage["deferred"] if row.get("workerId") == worker_id]
    inherited = next(row for row in tasks if row["reason"] == inherited_task["reason"])
    unknown = next(row for row in tasks if row["reason"] == unknown_task["reason"])
    assert inherited["surfaceIds"] == [row["id"] for row in historical]
    assert unknown["surfaceIds"] == [f"{worker_id}/not-declared"]


@pytest.mark.parametrize(
    ("changed_surface_id", "legacy_duplicate_id"),
    [(False, False), (True, False), (True, True)],
    ids=["same-id", "changed-id", "legacy-duplicate-id"],
)
def test_deadline_candidate_supersession_preserves_independent_surface_links(
    deadline_scan, finish_after_crashes, changed_surface_id, legacy_duplicate_id
):
    scan = deadline_scan
    worker_id, output = scan.canceled_discovery_output()
    canonical_surface, canonical_task = collide_with_parent(scan, worker_id)
    independent = pending_review("independent-review", "Review another caller.")
    candidate_surface = {**surface("Candidate review"), "candidateId": "candidate"}
    earlier_surfaces = [candidate_surface]
    if legacy_duplicate_id:
        # Legacy artifacts may reuse an ID for a candidate and an independent observation.
        earlier_surfaces.append(surface("Independent observation"))
    scan.checkpoint(output, surfaces=earlier_surfaces, deferred=[independent], mtime_ns=100)
    outcome_id = "outcome" if changed_surface_id else "entry"
    outcome = {
        **surface("Candidate reviewed", outcome_id, "rejected"),
        "candidateId": "candidate",
    }
    scan.checkpoint(output, complete=True, surfaces=[outcome], mtime_ns=200)
    # The selected merged checkpoint retains independent work before result publication.
    selected = scan.checkpoint(
        output,
        complete=True,
        surfaces=[outcome],
        deferred=[independent],
        mtime_ns=210,
    )
    select_checkpoint(output, selected, mtime_ns=220)
    _, coverage = finish_after_crashes()
    assert canonical_surface in coverage["surfaces"]
    assert canonical_task in coverage["deferred"]
    retained = [row for row in coverage["surfaces"] if row.get("workerId") == worker_id]
    assert len(retained) == (2 if legacy_duplicate_id else 1)
    outcome = next(row for row in retained if row["label"] == "Candidate reviewed")
    assert outcome["disposition"] == "rejected"
    if legacy_duplicate_id:
        observation = next(row for row in retained if row["label"] == "Independent observation")
        assert observation["disposition"] == "needs_follow_up"
    assert all(row["id"] != canonical_surface["id"] for row in retained)
    tasks = [row for row in coverage["deferred"] if row.get("workerId") == worker_id]
    assert len(tasks) == 1 and tasks[0]["reason"] == independent["reason"]
    assert tasks[0]["surfaceIds"] == [row["id"] for row in retained]
