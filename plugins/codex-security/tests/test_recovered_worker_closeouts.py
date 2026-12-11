"""Track worker closeouts through parent copies, reopened work, and archived attempts."""

from __future__ import annotations

from pathlib import Path

import pytest
from workbench_test_support import (
    merge_interrupted,
    replay_saved_results,
    saved_binding,
    saved_discovery_worker,
    saved_draft,
    select_checkpoint,
    write_checkpoint,
    write_draft_checkpoint,
    write_result_draft,
)

SCAN_ID = "worker-closeout-scan"
CLOSURES = [
    {"id": "review-a", "reason": "Source review completed."},
    {"id": "review-b", "reason": "Source review completed."},
]


def saved_worker(root: Path, worker_id: str, *, headed: bool = False):
    output = root / worker_id / "output"
    pending = saved_draft(
        SCAN_ID, deferred=[{"id": row["id"], "reason": "Review remains."} for row in CLOSURES]
    )
    write_checkpoint(output / "checkpoints", pending, mtime_ns=10_000)
    complete = saved_draft(SCAN_ID, closures=CLOSURES, complete=True)
    checkpoint = write_checkpoint(output / "checkpoints", complete, mtime_ns=20_000)
    result = output / "result.json"
    write_result_draft(result, complete, mtime_ns=20_000)
    if headed:
        select_checkpoint(output, checkpoint, mtime_ns=20_000)
    worker = saved_discovery_worker(output, worker_id, 2)
    worker.update(status="succeeded", result_manifest_path=str(result))
    return worker


def expected_closures(worker_id, attempt=2):
    return [
        {**row, "id": f"{worker_id}-attempt-{attempt}-resolved-{row['id']}"} for row in CLOSURES
    ]


def recover(root: Path, module, workers):
    binding = saved_binding("deep_repository", repository="synthetic")
    documents = merge_interrupted(module, root, SCAN_ID, binding, workers)
    assert documents is not None
    replay = replay_saved_results(module, documents, root, SCAN_ID, binding, workers)
    assert replay is not None
    assert replay[2] == documents[2]
    return documents[2]


def test_closeouts_stay_distinct_across_workers_and_merge_with_a_parent_copy(
    tmp_path, workbench_api
):
    workers = [saved_worker(tmp_path, "first", headed=True), saved_worker(tmp_path, "second")]
    copied = expected_closures("first")
    write_draft_checkpoint(tmp_path, SCAN_ID, closures=copied, complete=True, mtime_ns=40_000)
    originals = {path: path.read_bytes() for path in tmp_path.rglob("*.json")}
    coverage = recover(tmp_path, workbench_api["saved_results"], workers)
    assert sorted(
        coverage["resolvedDeferred"], key=lambda row: row["id"]
    ) == copied + expected_closures("second")
    assert {path: path.read_bytes() for path in originals} == originals


@pytest.mark.parametrize(
    ("timestamp", "reopened"), [(19_000, False), (20_000, True), (21_000, True)]
)
def test_worker_reopening_invalidates_its_copied_parent_closeout(
    tmp_path, workbench_api, timestamp, reopened
):
    worker = saved_worker(tmp_path, "worker")
    output = Path(worker["artifact_dir"])
    first, second = expected_closures("worker")
    write_draft_checkpoint(
        tmp_path, SCAN_ID, closures=[first, second], complete=True, mtime_ns=40_000
    )
    pending = {"id": "review-a", "reason": "New evidence."}
    checkpoint = write_draft_checkpoint(output, SCAN_ID, deferred=[pending], mtime_ns=timestamp)
    select_checkpoint(output, checkpoint, mtime_ns=timestamp)
    coverage = recover(tmp_path, workbench_api["saved_results"], [worker])
    assert sorted(coverage["resolvedDeferred"], key=lambda row: row["id"]) == (
        [second] if reopened else [first, second]
    )
    reasons = [row["reason"] for row in coverage["deferred"] if row["id"] != "scan-stopped"]
    assert reasons == (["New evidence."] if reopened else [])


def test_archived_worker_closeout_keeps_its_original_attempt(tmp_path, workbench_api):
    worker = saved_worker(tmp_path, "worker")
    output = Path(worker["artifact_dir"])
    archive = output.parent / "attempts" / "attempt-01"
    archive.parent.mkdir(parents=True)
    output.rename(archive)
    output.mkdir()
    result = output / "result.json"
    write_result_draft(result, saved_draft(SCAN_ID, complete=True), mtime_ns=30_000)
    coverage = recover(tmp_path, workbench_api["saved_results"], [worker])
    assert sorted(coverage["resolvedDeferred"], key=lambda row: row["id"]) == expected_closures(
        "worker", attempt=1
    )
