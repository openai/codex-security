"""Rebuild stopped scan coverage from worker surfaces, deferred links, and matching artifact receipts."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest
from test_workbench_standard_deep_results import (
    accepted_standard_worker,
    deep_scan_fixture,
)
from workbench_test_support import (
    archive_finding,
    cancel_scan,
    fail_deep_scan,
    get_scan,
    pending_review,
    preserve_scan_results,
    read_review_state,
    review_surface,
    saved_draft,
    select_checkpoint,
    upsert_deep_worker,
    worker_paths,
    write_draft_checkpoint,
    write_result_draft,
)


def coverage_worker(
    state_dir: Path, codex_home: Path, scan_dir: Path, scan_id: str, name: str, accepted: bool
) -> tuple[str, Path]:
    if accepted:
        return accepted_standard_worker(state_dir, codex_home, scan_dir, scan_id, name=name)
    worker_id = str(uuid.uuid4())
    prompt, artifacts, result = worker_paths(scan_dir, name)
    upsert_deep_worker(
        state_dir,
        scan_id,
        worker_id,
        "discovery",
        "running",
        str(prompt),
        str(artifacts),
        "--attempt",
        "1",
        environment={"CODEX_HOME": str(codex_home)},
    )
    return worker_id, result


def assert_frozen(state, home, scan_dir, scan_id):
    originals = {path: path.read_bytes() for path in scan_dir.rglob("*") if path.is_file()}
    replay = preserve_scan_results(
        state, scan_id, "standard-worker-thread", environment={"CODEX_HOME": str(home)}
    )["scan"]
    assert {path: path.read_bytes() for path in originals} == originals
    return replay


@pytest.mark.parametrize("termination", ["failed", "interrupted", "canceled"])
def test_stopped_deep_scan_projects_accepted_and_unfinished_workers_without_a_parent(
    tmp_path, termination
):
    state, home, _, scan_dir, scan_id = deep_scan_fixture(tmp_path, workers=2)
    workers = {}
    originals = {}
    for name in ("accepted", "running"):
        accepted = name == "accepted"
        worker_id, result = coverage_worker(state, home, scan_dir, scan_id, name, accepted)
        receipt = result.parent / "artifacts/review.md"
        receipt.parent.mkdir()
        receipt.write_text(name)
        draft = saved_draft(
            scan_id,
            complete=accepted,
            findings=[archive_finding("app.py")] if accepted else [],
            surfaces=[
                review_surface("api", name, "no_issue_found", receipts=["artifacts/review.md"])
            ],
            deferred=[pending_review("review", f"Review {name}.", "api")],
        )
        result.write_text(json.dumps(draft))
        workers[name] = (worker_id, receipt.relative_to(scan_dir).as_posix())
        originals[result] = result.read_bytes()
    assert not (scan_dir / "coverage.json").exists()
    assert not (scan_dir / "checkpoints").exists()
    if termination == "canceled":
        cancel_scan(state, scan_id, "standard-worker-thread", environment={"CODEX_HOME": str(home)})
    else:
        fail_deep_scan(state, home, scan_id, deep_status=termination)

    coverage = read_review_state(state, scan_dir)
    assert "completeness" not in coverage
    surfaces = {row["label"]: row for row in coverage["surfaces"]}
    tasks = {row["reason"]: row for row in coverage["deferred"]}
    assert len(coverage["surfaces"]) == 2
    for name, (worker_id, receipt) in workers.items():
        surface = surfaces[name]
        task = tasks[f"Review {name}."]
        if name == "accepted":
            assert surface["id"] == f"{worker_id}-attempt-1-surface-1"
            assert task["id"] == f"{worker_id}-attempt-1-deferred-1"
            assert surface["provenance"] == {"workerId": worker_id, "attempt": 1, "sourceId": "api"}
            assert task["provenance"] == {"workerId": worker_id, "attempt": 1, "sourceId": "review"}
        else:
            assert surface["id"] == f"{worker_id}/api"
            assert task["id"] == f"{worker_id}/review"
            assert surface["workerId"] == task["workerId"] == worker_id
        assert surface["disposition"] == "no_issue_found"
        assert surface["receiptRefs"] == [receipt]
        assert (scan_dir / receipt).read_text() == name
        assert task["surfaceIds"] == [surface["id"]]
    assert {path: path.read_bytes() for path in originals} == originals
    manifest = json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]
    assert manifest["status"] == termination
    assert manifest["artifacts"]
    stopped = get_scan(state, scan_id)["scan"]
    assert stopped["findingCount"] == 1
    assert not any("coverage receipt" in warning for warning in stopped["warnings"])
    assert assert_frozen(state, home, scan_dir, scan_id)["findingCount"] == 1


@pytest.mark.parametrize("accepted", [False, True], ids=["running", "accepted"])
def test_invalid_worker_receipt_is_dropped_without_losing_the_explicit_surface_link(
    tmp_path, accepted
):
    state, home, _, scan_dir, scan_id = deep_scan_fixture(tmp_path)
    _, result = coverage_worker(state, home, scan_dir, scan_id, "standard-worker", accepted)
    explicit = review_surface("api", "Explicit", "no_issue_found", receipts=["result.json"])
    anonymous = {"candidateId": "api", "label": "Anonymous", "disposition": "needs_follow_up"}
    draft = saved_draft(
        scan_id,
        complete=accepted,
        surfaces=[anonymous, explicit],
        deferred=[pending_review("review", "Review remains.", "api")],
    )
    result.write_text(json.dumps(draft))
    original = result.read_bytes()
    fail_deep_scan(state, home, scan_id)
    coverage = read_review_state(state, scan_dir)
    rows = {row["label"]: row for row in coverage["surfaces"]}
    retained = rows["Explicit"]
    assert retained["id"] != rows["Anonymous"]["id"]
    assert retained["disposition"] == "needs_follow_up"
    assert retained["receiptRefs"] == []
    task = next(row for row in coverage["deferred"] if row["reason"] == "Review remains.")
    assert task["surfaceIds"] == [retained["id"]]
    assert any(
        "under artifacts/" in warning for warning in get_scan(state, scan_id)["scan"]["warnings"]
    )
    assert result.read_bytes() == original
    assert_frozen(state, home, scan_dir, scan_id)


def test_pending_worker_surface_receipt_precedes_historical_receipt_repair(tmp_path: Path) -> None:
    state_dir, codex_home, _, scan_dir, scan_id = deep_scan_fixture(tmp_path)
    worker_id, result = accepted_standard_worker(state_dir, codex_home, scan_dir, scan_id)
    output = result.parent
    artifacts = output / "artifacts"
    artifacts.mkdir()
    current_receipt = artifacts / "Review.md"
    current_receipt.write_text("Current API review.\n")
    historical_receipt = artifacts / "review.md"
    if historical_receipt.exists():
        pytest.skip("This regression requires case-sensitive receipt paths.")
    historical_receipt.write_text("Historical writer review.\n")
    other_receipt = artifacts / "other.md"
    other_receipt.write_text("Current writer review.\n")
    surface = review_surface("api", "API", "no_issue_found", receipts=["artifacts/Review.md"])
    writer = {
        **surface,
        "id": "writer",
        "label": "Writer",
        "receiptRefs": ["artifacts/other.md"],
    }
    task = pending_review("review-api", "Review remains.", "api")
    write_result_draft(
        result,
        saved_draft(scan_id, complete=True, surfaces=[surface, writer], deferred=[task]),
        mtime_ns=100,
    )
    historical = write_draft_checkpoint(
        output,
        scan_id,
        complete=True,
        surfaces=[
            {
                **writer,
                "receiptRefs": ["artifacts/review.md", "artifacts/missing.md"],
            }
        ],
        mtime_ns=50,
    )
    selected = write_draft_checkpoint(
        output, scan_id, complete=True, surfaces=[writer], mtime_ns=300
    )
    head = select_checkpoint(output, selected, mtime_ns=400)
    originals = {
        path: path.read_bytes()
        for path in (result, historical, selected, head, current_receipt, historical_receipt)
    }
    assert not (scan_dir / "coverage.json").exists()

    fail_deep_scan(state_dir, codex_home, scan_id)

    coverage = read_review_state(state_dir, scan_dir)
    surfaces = {row["label"]: row for row in coverage["surfaces"]}
    retained = surfaces["API"]
    assert retained["disposition"] == "no_issue_found"
    assert retained["receiptRefs"] == [current_receipt.relative_to(scan_dir).as_posix()]
    assert surfaces["Writer"]["receiptRefs"] == [other_receipt.relative_to(scan_dir).as_posix()]
    retained_task = next(
        row
        for row in coverage["deferred"]
        if row.get("provenance") == {"workerId": worker_id, "attempt": 1, "sourceId": "review-api"}
    )
    assert retained_task["surfaceIds"] == [retained["id"]]
    assert not any(
        "Skipped malformed coverage receipt" in warning
        for warning in get_scan(state_dir, scan_id)["scan"]["warnings"]
    )
    assert_frozen(state_dir, codex_home, scan_dir, scan_id)
    assert all(path.read_bytes() == content for path, content in originals.items())
