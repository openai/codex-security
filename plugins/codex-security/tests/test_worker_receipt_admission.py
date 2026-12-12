"""Check which worker receipts and surface links a stopped scan may retain from saved checkpoints."""

from __future__ import annotations

import copy
import hashlib
import json
import os
from argparse import Namespace
from pathlib import Path

import pytest
from test_partial_coverage_projection import stop_scan as stop_scan
from test_partial_coverage_projection import stopped_coverage as stopped_coverage
from test_saved_deferred_identity import replayed, save_worker
from workbench_test_support import (
    pending_review,
    read_review_state,
    review_surface,
    saved_draft,
    write_checkpoint,
    write_selected_checkpoint,
)


def test_unselected_reordered_checkpoint_links_to_accepted_worker_surface(tmp_path):

    api = review_surface("api", "API boundary")
    other = review_surface("other", "Other boundary")
    accepted = saved_draft("identity-scan", surfaces=[other, api], complete=True)
    worker = save_worker(tmp_path, "reviewer", [], accepted)
    output = tmp_path / "reviewer"
    result_path = output / "result.json"
    accepted_at = 1_000_000_000
    write_selected_checkpoint(output, accepted, mtime_ns=accepted_at, head_mtime_ns=accepted_at)
    os.utime(result_path, ns=(accepted_at, accepted_at))
    pending = saved_draft(
        "identity-scan",
        surfaces=[{**api, "notes": "Additional context"}, other],
        deferred=[pending_review("task", "Check boundary", "api")],
    )
    write_checkpoint(output / "checkpoints", pending, mtime_ns=2_000_000_000)
    worker.update(status="succeeded", result_manifest_path=str(result_path))
    recovered = replayed(tmp_path, [worker])
    coverage = recovered[2]
    reviewed = next(row for row in coverage["surfaces"] if row["label"] == "API boundary")
    task = next(row for row in coverage["deferred"] if row["reason"] == "Check boundary")
    assert task["surfaceIds"] == [reviewed["id"]]


@pytest.mark.parametrize(
    ("recorded", "retry", "archived"),
    [(True, True, True), (True, False, False), (False, True, False), (False, False, True)],
)
def test_stopped_receipt_ownership_requires_a_matching_checkpoint(
    workbench_db, publication_scan, stopped_coverage, recorded, retry, archived
):
    scan = publication_scan()
    result = scan.add_worker(canonical=True)
    output = result.parent
    worker_id = output.parent.name
    ref = "artifacts/evidence.txt"
    shared = scan.scan_dir / ref
    shared.parent.mkdir(parents=True, exist_ok=True)
    shared.write_text("Shared evidence\n")
    surface = review_surface("review", "Reviewed route", "no_issue_found", receipts=[ref])
    surface["provenance"] = {"scanReceiptRefs": [ref]}
    draft = saved_draft(scan.scan_id, complete=True, surfaces=[surface])
    draft["coverage"]["completeness"] = "complete"
    result.write_text(json.dumps(draft))
    if recorded:
        write_checkpoint(result.parent / "checkpoints", draft)
    local = result.parent / ref
    local.parent.mkdir(parents=True, exist_ok=True)
    local.write_text("Local evidence\n")
    if archived:
        archive = output.parent / "attempts" / "attempt-01"
        archive.parent.mkdir()
        output.rename(archive)
        output.mkdir()
        result = archive / "result.json"
        local = archive / ref
        with workbench_db:
            workbench_db.execute(
                "UPDATE deep_scan_workers SET status = 'running', attempt = 2, result_manifest_path = NULL WHERE id = ?",
                (worker_id,),
            )
    original = result.read_bytes()
    for name in ("scan-manifest.json", "findings.json", "coverage.json"):
        (scan.scan_dir / name).unlink()
    coverage = stopped_coverage(scan, retry)
    assert len(coverage["surfaces"]) == 1
    refs = coverage["surfaces"][0]["receiptRefs"]
    selected = shared if recorded else local
    assert refs == [selected.relative_to(scan.scan_dir).as_posix()]
    assert (scan.scan_dir / refs[0]).read_text() == (
        "Shared evidence\n" if recorded else "Local evidence\n"
    )
    assert result.read_bytes() == original


# Golden candidate hashes from the accepted JavaScript worker projection.
@pytest.mark.parametrize(
    ("candidate", "digest"),
    [
        ("candidate-\ud800", "48869f14875acce6da9a25e25db38d5a211fca5b07a2ac85d95dbeb7fbfad817"),
        pytest.param(
            "candidate-\udfff",
            "48869f14875acce6da9a25e25db38d5a211fca5b07a2ac85d95dbeb7fbfad817",
            id="lone-low",
        ),
        (
            "candidate-\ud83d\ude00",
            "a562be8af2b220690ce013d3fdce2d1db00a5cd0fffb191389023b836c65d43c",
        ),
        ("candidate-é", "e58295b9114eb779fb2c91d375fe1c103056bfe760954a8fbf7954a84c2cbb6a"),
        ("candidate-\\ud800", "f6d3552df9eaff1e1ce7185aa6efb48eff97d5a74a39a44c5a4b7ff55fbe43c4"),
        (
            "candidate-A\ud800B\udfffZ",
            "d80ce56ca1e18843faee20969b09a04c1f32969a104b9ccf050f0a345eeb3912",
        ),
    ],
)
def test_saved_candidate_projection_matches_javascript_utf8(tmp_path, candidate, digest):
    from workbench_validation import javascript_utf8

    assert hashlib.sha256(javascript_utf8(candidate)).hexdigest() == digest
    surface = review_surface("review", "Reviewed route", "no_issue_found", candidate_id=candidate)
    draft = saved_draft("identity-scan", complete=True, surfaces=[surface])
    worker = save_worker(tmp_path, "reviewer", [], draft)
    worker["status"] = "succeeded"
    worker["result_manifest_path"] = str(tmp_path / "reviewer" / "result.json")
    result = replayed(tmp_path, [worker])
    surface = result[2]["surfaces"][0]
    assert surface["candidateId"] == f"reviewer-attempt-1-candidate-{digest}"
    assert surface["provenance"]["candidateId"] == json.loads(json.dumps(candidate))


@pytest.mark.parametrize(("outcome", "changed_checkout"), [("failed", True), ("canceled", False)])
def test_legacy_file_scope_preserves_shared_receipts_when_stopped(
    workbench_api, workbench_db, publication_scan, outcome, changed_checkout
):
    scope = "subdir/extract.py"
    scan = publication_scan(paths=[scope])
    db = workbench_api["_WORKBENCH_DB_CONTEXT"]
    registered = db.require_scan(workbench_db, scan.scan_id)
    assert db.requested_finding_scope(registered) == [(scope, True)]
    legacy_path = (
        Path(__file__).parents[1] / "mcp-app/tests/fixtures/legacy-scoped-worker-receipts.json"
    )
    legacy = json.loads(legacy_path.read_text())
    for draft in legacy.values():
        draft["scanId"] = scan.scan_id
        draft["findings"][0]["locations"][0]["path"] = scope
    legacy["checkpoint"]["findings"][1]["locations"][0]["path"] = f"{scope}/generated"
    result = scan.add_worker(canonical=True)
    result.write_text(json.dumps(legacy["result"]))
    checkpoint = write_checkpoint(
        result.parent / "checkpoints", legacy["checkpoint"], mtime_ns=1_000_000_000
    )
    os.utime(result, ns=(2_000_000_000, 2_000_000_000))
    ref = "artifacts/evidence.txt"
    shared, local = scan.scan_dir / ref, result.parent / ref
    for path, contents in ((shared, "Shared evidence\n"), (local, "Unrelated local evidence\n")):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)
    original = {path: path.read_bytes() for path in (result, checkpoint, shared, local)}
    if changed_checkout:
        target = Path(registered["target_path"]) / scope
        target.unlink()
        target.mkdir()
    for name in ("scan-manifest.json", "findings.json", "coverage.json"):
        (scan.scan_dir / name).unlink()
    saved = workbench_api["saved_results"]
    args = Namespace(
        scan_id=scan.scan_id,
        claim_token=None,
        thread_id=None,
        cost_json=None,
        message="Synthetic stopped review.",
        coordinator_generation=None,
    )
    (saved.fail_scan if outcome == "failed" else saved.cancel_scan)(db, workbench_db, args)
    coverage = read_review_state(workbench_db, scan.scan_dir)
    assert len(coverage["surfaces"]) == 1
    assert coverage["surfaces"][0]["receiptRefs"] == [ref]
    assert (
        scan.scan_dir / coverage["surfaces"][0]["receiptRefs"][0]
    ).read_text() == "Shared evidence\n"
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["status"] == outcome
    assert "filePaths" not in manifest["scan"]["scope"]
    assert "filePaths" not in coverage
    published = (scan.scan_dir / "scan-manifest.json").read_bytes()
    saved.preserve_scan_results(db, workbench_db, args)
    assert (scan.scan_dir / "scan-manifest.json").read_bytes() == published
    assert {path: path.read_bytes() for path in original} == original


@pytest.mark.parametrize(
    ("scope", "excluded"),
    [("subdir", None), ("subdir/extract.py", None), (".", "vendor"), ("subdir", "subdir/vendor")],
)
def test_scoped_worker_acceptance_matches_selected_legacy_checkpoint(
    workbench_api, workbench_db, publication_scan, scope, excluded
):
    scan = publication_scan(paths=[scope] if scope != "." else None)
    db = workbench_api["_WORKBENCH_DB_CONTEXT"]
    registered = db.require_scan(workbench_db, scan.scan_id)
    fixture = (
        Path(__file__).parents[1] / "mcp-app/tests/fixtures/legacy-scoped-worker-receipts.json"
    )
    legacy = json.loads(fixture.read_text())
    for draft in legacy.values():
        draft["scanId"] = scan.scan_id
        draft["findings"][0]["locations"][0]["path"] = "subdir/extract.py"
    if excluded:
        recipe = json.loads(registered["recipe_json"])
        recipe["excludePaths"] = [excluded]
        registered = {**dict(registered), "recipe_json": json.dumps(recipe)}
        legacy["checkpoint"]["findings"][1]["locations"][0]["path"] = f"{excluded}/generated.py"
    elif scope.endswith(".py"):
        legacy["checkpoint"]["findings"][1]["locations"][0]["path"] = f"{scope}/generated"

    result = scan.add_worker()
    result.write_text(json.dumps(legacy["result"]))
    checkpoints = result.parent / "checkpoints"
    head = write_checkpoint(checkpoints, legacy["checkpoint"])
    (result.parent / "checkpoint-head.json").write_text(json.dumps({"checkpoint": head.name}))
    worker = db.deep_scan.require_deep_scan_worker(workbench_db, result.parent.name)
    db.deep_scan.validate_accepted_checkpoint(registered, worker)

    accepted = write_checkpoint(checkpoints, legacy["result"])
    ref = "artifacts/evidence.txt"
    for root in (scan.scan_dir, result.parent):
        (root / ref).parent.mkdir(exist_ok=True)
        (root / ref).write_text("shared" if root == scan.scan_dir else "local")
    coverage = {}
    workbench_api["saved_results"].retain_unmerged_budget_coverage(
        registered,
        scan.scan_dir,
        coverage,
        {
            **dict(worker),
            "accepted_result_path": str(accepted),
            "accepted_result_sha256": accepted.stem,
        },
        db.requested_finding_scope(registered),
    )
    assert coverage["surfaces"][0]["receiptRefs"] == [ref]

    changed = copy.deepcopy(legacy["result"])
    changed["coverage"]["surfaces"][0]["provenance"]["scanReceiptRefs"] = []
    result.write_text(json.dumps(changed))
    with pytest.raises(SystemExit, match="does not match its current checkpoint head"):
        db.deep_scan.validate_accepted_checkpoint(registered, worker)

    changed = copy.deepcopy(legacy["result"])
    changed["findings"][0]["locations"][0]["startLine"] = True
    result.write_text(json.dumps(changed))
    with pytest.raises(SystemExit, match="does not match its current checkpoint head"):
        db.deep_scan.validate_accepted_checkpoint(registered, worker)
