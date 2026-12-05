"""Resolve competing root candidate outcomes from canonical, pending, and legacy checkpoint evidence."""

from __future__ import annotations

import copy
import hashlib
import json
import os

import pytest
from publication_fixtures import date_parent, interrupt_retry
from workbench_test_support import (
    interrupt_publication,
    read_review_state,
    review_surface,
    saved_draft,
    select_checkpoint,
    sort_checkpoint_entries,
    write_checkpoint,
    write_frozen_source,
    write_result_draft,
)


def canonical_disposition(scan, disposition, complete_marker):
    findings = copy.deepcopy(scan.findings)
    if disposition == "rejected":
        findings = []
    else:
        field = "provenance" if disposition == "provenance-reported" else "extensions"
        findings[0].setdefault(field, {})["candidateId"] = "candidate-review"
    coverage = {
        **scan.coverage,
        "surfaces": [
            review_surface(
                "reviewed-surface",
                "Reviewed surface",
                disposition.removeprefix("provenance-"),
                candidate_id="candidate-review",
            )
        ],
        "deferred": [],
    }
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())
    if complete_marker:
        manifest["scan"]["complete"] = True
    for name, document in (
        ("scan-manifest.json", manifest),
        ("findings.json", {"findings": findings}),
        ("coverage.json", coverage),
    ):
        path = scan.scan_dir / name
        path.write_text(json.dumps(document))
        os.utime(path, ns=(200, 200))


def pending_review(scan):
    return saved_draft(
        scan.scan_id,
        deferred=[{"candidateId": "candidate-review", "reason": "Validation is pending."}],
    )


def interrupt_stop(scan, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(
            scan.api["saved_results"], "_write_prepared_scan_finalization", interrupt_publication
        )
        scan.fail()
    assert scan.scan_row()["retained_source_digests_json"]
    assert scan.scan_row()["seal_manifest_digest"] is None


def has_pending(coverage):
    return any(row.get("candidateId") == "candidate-review" for row in coverage["deferred"])


def review_after_retry(scan):
    assert not scan.preserve()["resultsRecoveryNeeded"]
    coverage = read_review_state(scan.connection, scan.scan_dir)
    manifest_path = scan.scan_dir / "scan-manifest.json"
    before = manifest_path.read_bytes()
    assert not scan.recover()["resultsRecoveryNeeded"]
    assert read_review_state(scan.connection, scan.scan_dir) == coverage
    assert manifest_path.read_bytes() == before
    return coverage


@pytest.mark.parametrize(
    "disposition,complete_marker,pending_time,flow",
    [
        ("reported", False, 200, "stop"),
        ("reported", True, 200, "complete"),
        ("rejected", False, 200, "prepare"),
        ("rejected", True, 200, "stop"),
        ("provenance-reported", False, 200, "complete"),
        ("provenance-reported", True, 200, "stop"),
        ("rejected", False, 199, "stop"),
        ("reported", True, 201, "stop"),
        ("rejected", False, 201, "complete"),
    ],
)
def test_canonical_candidate_resolution_keeps_legacy_checkpoint_authority(
    publication_scan, monkeypatch, disposition, complete_marker, pending_time, flow
):
    scan = publication_scan(mode="standard")
    pending = pending_review(scan)
    checkpoint = write_checkpoint(scan.scan_dir / "checkpoints", pending, mtime_ns=pending_time)
    canonical_disposition(scan, disposition, complete_marker)
    if flow == "stop":
        interrupt_stop(scan, monkeypatch)
        late = {**scan.coverage, "deferred": pending["coverage"]["deferred"]}
        (scan.scan_dir / "coverage.json").write_text(json.dumps(late))
        coverage = review_after_retry(scan)
    else:
        scan.complete(prepare_only=flow == "prepare")
        coverage = read_review_state(scan.connection, scan.scan_dir)
    assert "completeness" not in coverage
    assert has_pending(coverage) == (pending_time > 200)
    assert any(
        row.get("candidateId") == "candidate-review"
        and row["disposition"] == disposition.removeprefix("provenance-")
        for row in coverage["surfaces"]
    )
    assert json.loads(checkpoint.read_text()) == pending


@pytest.mark.parametrize("disposition", ["rejected", "provenance-reported"])
def test_accepted_pending_root_tie_survives_canonical_disposition(publication_scan, disposition):
    scan = publication_scan(mode="standard")
    checkpoint = write_checkpoint(scan.scan_dir / "checkpoints", pending_review(scan), mtime_ns=100)
    select_checkpoint(scan.scan_dir, checkpoint, mtime_ns=200)
    scan.api["saved_results"]._capture_saved_source(
        scan.scan_dir, "checkpoint-head.json", scan.scan_id
    )
    canonical_disposition(scan, disposition, True)
    scan.fail()
    assert has_pending(review_after_retry(scan))


@pytest.mark.parametrize(
    "disposition,pending_time",
    [
        ("rejected", 99),
        ("rejected", 100),
        ("reported", 100),
        ("provenance-reported", 100),
        ("reported", 101),
    ],
)
def test_restored_root_observation_keeps_tied_pending_payload(
    publication_scan, monkeypatch, disposition, pending_time
):
    scan = publication_scan(mode="standard")
    canonical_disposition(scan, disposition, True)
    saved = scan.api["saved_results"]
    _, terminal = saved._read_saved_parent_result(scan.scan_dir, scan.scan_id)
    date_parent(scan, 0)
    checkpoint = write_checkpoint(scan.scan_dir / "checkpoints", terminal, mtime_ns=50)
    for observed in (100, 300, 100):
        select_checkpoint(scan.scan_dir, checkpoint, mtime_ns=observed)
        saved._capture_saved_source(scan.scan_dir, "checkpoint-head.json", scan.scan_id)
    write_checkpoint(scan.scan_dir / "checkpoints", pending_review(scan), mtime_ns=pending_time)
    interrupt_stop(scan, monkeypatch)
    assert has_pending(review_after_retry(scan)) == (pending_time >= 100)


@pytest.mark.parametrize(
    "root_complete,complete_worker_last,disposition,flow",
    [
        (True, False, "reported", "stop"),
        (True, True, "rejected", "recover"),
        (False, True, "rejected", "recover"),
        (False, False, "reported", "stop"),
        (None, False, "rejected", "stop"),
        (None, True, "reported", "recover"),
    ],
)
def test_root_outcome_uses_its_own_completion_marker(
    publication_scan, monkeypatch, root_complete, complete_worker_last, disposition, flow
):
    scan = publication_scan()
    canonical_disposition(scan, disposition, True)
    _, root = scan.api["saved_results"]._read_saved_parent_result(scan.scan_dir, scan.scan_id)
    if root_complete is None:
        root.pop("complete")
    else:
        root["complete"] = root_complete
    (scan.scan_dir / "findings.json").write_text('{"findings":[]}')
    (scan.scan_dir / "coverage.json").write_text(json.dumps(scan.coverage))
    date_parent(scan, 0)
    # Workers registered together have equal creation times and are read in ID order.
    first, last = sorted((scan.add_worker(), scan.add_worker()))
    write_result_draft(
        first, saved_draft(scan.scan_id, complete=not complete_worker_last), mtime_ns=100
    )
    write_result_draft(last, saved_draft(scan.scan_id, complete=complete_worker_last), mtime_ns=100)
    if flow == "recover":
        scan.fail()
    selected = write_checkpoint(scan.scan_dir / "checkpoints", root, mtime_ns=100)
    select_checkpoint(scan.scan_dir, selected, mtime_ns=200)
    pending = write_checkpoint(scan.scan_dir / "checkpoints", pending_review(scan), mtime_ns=200)
    original = {p: p.read_bytes() for p in (first, last, selected, pending)}
    if flow == "recover":
        interrupt_retry(monkeypatch, scan, scan.recover)
    else:
        interrupt_stop(scan, monkeypatch)
    assert has_pending(review_after_retry(scan)) is (root_complete is False)
    assert all(p.read_bytes() == contents for p, contents in original.items())


def conflicting_outcomes(scan):
    finding = copy.deepcopy(scan.findings[0])
    finding["extensions"] = {"candidateId": "candidate-review"}
    reported = saved_draft(scan.scan_id, complete=True, findings=[finding])
    rejected = saved_draft(
        scan.scan_id,
        complete=True,
        surfaces=[
            review_surface(
                "reviewed-surface", "Reviewed surface", "rejected", candidate_id="candidate-review"
            )
        ],
    )
    return reported, rejected


def legacy_checkpoint(scan, draft, observed, times, *, accepted=True):
    draft = {**draft, "coverage": {**scan.coverage, **draft["coverage"]}}
    checkpoint = write_frozen_source(scan.scan_dir / "checkpoints", draft, mtime_ns=observed)
    times[checkpoint] = observed
    if accepted:
        head = write_frozen_source(
            scan.scan_dir / "checkpoint-heads",
            {"checkpoint": checkpoint.name, "observedAtNs": str(observed)},
        )
        times[head] = observed
    return checkpoint


def store_stopped_scan(scan, times, *, wrapped, recorded_heads=True):
    sources = {p.relative_to(scan.scan_dir).as_posix(): p.stem for p in times}
    retained = sources
    if wrapped:
        retained = {
            "sources": sources,
            "sourceTimes": {p.relative_to(scan.scan_dir).as_posix(): t for p, t in times.items()},
        }
    with scan.connection:
        scan.connection.execute(
            "UPDATE scans SET status = 'failed', completed_at = ?, retained_source_digests_json = ?, "
            "retained_checkpoint_heads_json = ? WHERE id = ?",
            (scan.timestamp, json.dumps(retained), "{}" if recorded_heads else None, scan.scan_id),
        )


@pytest.mark.parametrize(
    "mode,wrapped,recorded_heads,reverse_roots,reverse_listing,later",
    [
        ("standard", False, False, True, False, "pending"),
        ("standard", True, True, False, True, "rejected"),
        ("deep", True, False, True, True, "pending"),
        ("deep", False, True, False, False, "rejected"),
    ],
)
def test_legacy_tied_root_parent_preserves_accepted_pending_evidence(
    publication_scan,
    monkeypatch,
    mode,
    wrapped,
    recorded_heads,
    reverse_roots,
    reverse_listing,
    later,
):
    scan = publication_scan(mode=mode)
    reported, rejected = conflicting_outcomes(scan)
    pending = {**pending_review(scan), "complete": True}
    times = {}
    legacy_checkpoint(scan, reported, 100, times)
    roots = [("rejected", rejected), ("pending", pending)]
    if reverse_roots:
        roots.reverse()
    checkpoints = {name: legacy_checkpoint(scan, draft, 500, times) for name, draft in roots}
    store_stopped_scan(scan, times, wrapped=wrapped, recorded_heads=recorded_heads)
    sort_checkpoint_entries(monkeypatch, reverse=reverse_listing)
    interrupt_retry(monkeypatch, scan, scan.preserve)
    assert scan.preserve()["findingCount"] == 1
    assert scan.manifest()["preservedCheckpointHeads"] == {}
    assert has_pending(read_review_state(scan.connection, scan.scan_dir))
    # Explicit recovery upgrades a flat legacy map with the original observation times.
    assert scan.recover()["findingCount"] == 1
    assert has_pending(review_after_retry(scan))
    (ordering,) = list((scan.scan_dir / "source-order").glob("*.json"))
    for path, observed in times.items():
        key = path.relative_to(scan.scan_dir).as_posix()
        assert json.loads(ordering.read_text())["sources"][key] == {
            "digest": path.stem,
            "observedAtNs": str(observed),
        }
    select_checkpoint(scan.scan_dir, checkpoints[later], mtime_ns=600)
    assert scan.recover()["findingCount"] == int(later == "pending")
    assert has_pending(review_after_retry(scan)) is (later == "pending")
    assert all(hashlib.sha256(p.read_bytes()).hexdigest() == p.stem for p in times)


@pytest.mark.parametrize(
    "accepted_time,pending_id,accepted_first,wrapped,flow",
    [
        (99, None, False, False, "preserve"),
        (99, "pending-review", True, True, "recover"),
        (100, None, True, False, "recover"),
        (100, None, False, True, "preserve"),
        (100, "candidate-review", False, False, "recover"),
        (100, "pending-review", True, True, "preserve"),
        (100, "pending-review", False, False, "recover"),
        (101, "candidate-review", True, True, "preserve"),
    ],
)
def test_legacy_pending_ties_aggregate_accepted_provenance(
    publication_scan, monkeypatch, accepted_time, pending_id, accepted_first, wrapped, flow
):
    scan = publication_scan(mode="standard")
    reported, rejected = conflicting_outcomes(scan)
    pending = {"candidateId": "candidate-review", "reason": "Accepted pending review."}
    if pending_id:
        pending["id"] = pending_id
    independent = {"id": "independent-review", "reason": "Another task remains."}
    unobserved = {**pending, "reason": "Unobserved pending details."}
    times = {}
    legacy_checkpoint(scan, reported, 50, times)
    legacy_checkpoint(scan, saved_draft(scan.scan_id, deferred=[pending]), accepted_time, times)
    legacy_checkpoint(scan, rejected, 100, times)
    legacy_checkpoint(scan, saved_draft(scan.scan_id, deferred=[independent]), 200, times)
    raw = legacy_checkpoint(
        scan, saved_draft(scan.scan_id, deferred=[unobserved]), 100, times, accepted=False
    )
    store_stopped_scan(scan, times, wrapped=wrapped)
    sort_checkpoint_entries(
        monkeypatch, key=lambda name: name == raw.name, reverse=not accepted_first
    )
    interrupt_retry(monkeypatch, scan, scan.preserve if flow == "preserve" else scan.recover)
    expected = accepted_time >= 100
    assert scan.preserve()["findingCount"] == int(expected)
    assert scan.recover()["findingCount"] == int(expected)
    coverage = review_after_retry(scan)
    assert has_pending(coverage) == expected
    if expected:
        assert pending["reason"] in {row["reason"] for row in coverage["deferred"]}
    assert independent["id"] in {row["id"] for row in coverage["deferred"]}
    assert all(hashlib.sha256(p.read_bytes()).hexdigest() == p.stem for p in times)
