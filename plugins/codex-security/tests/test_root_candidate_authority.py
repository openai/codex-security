"""Resolve competing root candidate outcomes from canonical, pending, and legacy checkpoint evidence."""

from __future__ import annotations

import copy
import hashlib
import json
import os

import pytest
from workbench_test_support import (
    read_review_state,
    review_surface,
    saved_draft,
    select_checkpoint,
    sort_checkpoint_entries,
    write_checkpoint,
    write_result_draft,
    write_selected_checkpoint,
)

# isort: split
import workbench_saved_results as saved


def rejected_candidate(scan):
    return saved_draft(
        scan.scan_id,
        complete=True,
        surfaces=[
            review_surface(
                "reviewed-surface", "Reviewed surface", "rejected", candidate_id="candidate-review"
            )
        ],
    )


def retain_legacy_observations(scan, captures, *, wrapped, heads):
    sources = {path: digest for path, (digest, _) in captures.items()}
    if wrapped:
        sources = {
            "sources": sources,
            "sourceTimes": {path: observed for path, (_, observed) in captures.items()},
        }
    scan.seed_failed_publication(sources, heads=heads)
    return {path: (scan.scan_dir / path).read_bytes() for path in captures}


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


@pytest.mark.parametrize("disposition", ["reported", "rejected", "provenance-reported"])
@pytest.mark.parametrize("complete_marker", [False, True], ids=["legacy-terminal", "terminal"])
@pytest.mark.parametrize("pending_time", [100, 200, 300], ids=["older", "tied", "newer"])
@pytest.mark.parametrize("flow", ["complete", "prepare", "stop", "interrupted-stop"])
def test_canonical_candidate_resolution_keeps_legacy_checkpoint_authority(
    workbench_db,
    publication_scan,
    monkeypatch,
    disposition,
    complete_marker,
    pending_time,
    flow,
):
    scan = publication_scan(mode="standard")
    pending = saved_draft(
        scan.scan_id,
        deferred=[{"candidateId": "candidate-review", "reason": "Validation is pending."}],
    )
    checkpoint = write_checkpoint(scan.scan_dir / "checkpoints", pending, mtime_ns=pending_time)
    canonical_disposition(scan, disposition, complete_marker)
    original = checkpoint.read_bytes()
    if flow in {"complete", "prepare"}:
        prepared_coverage = []
        completed = scan.complete(prepare_only=flow == "prepare")
        assert completed["progress"]["status"] == ("running" if flow == "prepare" else "complete")
    else:
        with monkeypatch.context() as patch:
            prepared_coverage = scan.observe_publication(
                patch,
                lambda prepared: prepared.coverage,
                interrupt="Synthetic candidate publication interruption"
                if flow == "interrupted-stop"
                else None,
            )
            scan.fail()
        if flow == "interrupted-stop":
            row = scan.scan_row()
            assert row["retained_source_digests_json"]
            assert row["seal_manifest_digest"] is None
            # A retry must make the same choice from frozen sources, even after a
            # later file-authored draft reopens this candidate.
            late = {**scan.coverage, "deferred": pending["coverage"]["deferred"]}
            (scan.scan_dir / "coverage.json").write_text(json.dumps(late))
        scan.preserve()
    coverage = read_review_state(workbench_db, scan.scan_dir)
    assert "completeness" not in coverage
    for document in [coverage, *prepared_coverage]:
        assert any(
            row.get("candidateId") == "candidate-review" for row in document["deferred"]
        ) is (pending_time > 200)
        assert any(
            row.get("candidateId") == "candidate-review"
            and row["disposition"] == disposition.removeprefix("provenance-")
            for row in document["surfaces"]
        )
    if flow in {"stop", "interrupted-stop"}:
        before = (scan.scan_dir / "scan-manifest.json").read_bytes()
        recovered = scan.recover()
        assert not recovered["resultsRecoveryNeeded"]
        assert (scan.scan_dir / "scan-manifest.json").read_bytes() == before
        assert read_review_state(workbench_db, scan.scan_dir) == coverage
    assert checkpoint.read_bytes() == original


@pytest.mark.parametrize("disposition", ["reported", "rejected", "provenance-reported"])
def test_accepted_pending_root_tie_survives_canonical_disposition(
    workbench_db, publication_scan, disposition
):
    scan = publication_scan(mode="standard")
    pending = saved_draft(
        scan.scan_id,
        deferred=[{"candidateId": "candidate-review", "reason": "Accepted pending review."}],
    )
    write_selected_checkpoint(scan.scan_dir, pending, mtime_ns=100, head_mtime_ns=200)
    scan.capture_source(scan.scan_dir / "checkpoint-head.json")
    canonical_disposition(scan, disposition, True)
    scan.fail()
    coverage = read_review_state(workbench_db, scan.scan_dir)
    assert "completeness" not in coverage
    assert any(row.get("candidateId") == "candidate-review" for row in coverage["deferred"])
    scan.recover()
    assert read_review_state(workbench_db, scan.scan_dir) == coverage


@pytest.mark.parametrize("disposition", ["reported", "rejected", "provenance-reported"])
@pytest.mark.parametrize("pending_time", [99, 100, 101], ids=["older", "tied", "newer"])
@pytest.mark.parametrize("interrupted", [False, True])
def test_restored_root_observation_keeps_tied_pending_payload(
    workbench_db,
    publication_scan,
    monkeypatch,
    disposition,
    pending_time,
    interrupted,
):
    scan = publication_scan(mode="standard")
    canonical_disposition(scan, disposition, True)
    _, terminal = saved._read_saved_parent_result(scan.scan_dir, scan.scan_id)
    for name in ("scan-manifest.json", "findings.json", "coverage.json"):
        os.utime(scan.scan_dir / name, ns=(0, 0))
    checkpoint = write_checkpoint(scan.scan_dir / "checkpoints", terminal, mtime_ns=50)
    for observed in (100, 300, 100):
        select_checkpoint(scan.scan_dir, checkpoint, mtime_ns=observed)
        scan.capture_source(scan.scan_dir / "checkpoint-head.json")
    pending = saved_draft(
        scan.scan_id,
        deferred=[{"candidateId": "candidate-review", "reason": "Review remains pending."}],
    )
    write_checkpoint(scan.scan_dir / "checkpoints", pending, mtime_ns=pending_time)
    with monkeypatch.context() as patch:
        prepared_coverage = scan.observe_publication(
            patch,
            lambda prepared: prepared.coverage,
            interrupt="Synthetic restored-observation publication interruption"
            if interrupted
            else None,
        )
        scan.fail()
    scan.preserve()
    coverage = read_review_state(workbench_db, scan.scan_dir)
    assert len(prepared_coverage) == 1
    for document in [coverage, *prepared_coverage]:
        assert any(
            row.get("candidateId") == "candidate-review" for row in document["deferred"]
        ) is (pending_time >= 100)
    scan.recover()
    assert read_review_state(workbench_db, scan.scan_dir) == coverage


@pytest.mark.parametrize(
    "root_complete", [False, True, None], ids=["partial", "terminal", "legacy"]
)
@pytest.mark.parametrize(
    "complete_worker_last", [False, True], ids=["partial-last", "complete-last"]
)
@pytest.mark.parametrize("disposition", ["reported", "rejected"])
@pytest.mark.parametrize("flow", ["stop", "recover"])
@pytest.mark.parametrize("interrupted", [False, True])
def test_root_outcome_uses_its_own_completion_marker(
    workbench_db,
    publication_scan,
    monkeypatch,
    root_complete,
    complete_worker_last,
    disposition,
    flow,
    interrupted,
):
    scan = publication_scan()
    canonical_disposition(scan, disposition, True)
    _, root_draft = saved._read_saved_parent_result(scan.scan_dir, scan.scan_id)
    if root_complete is None:
        root_draft.pop("complete")
    else:
        root_draft["complete"] = root_complete
    for name, document in (
        ("findings.json", {"findings": []}),
        ("coverage.json", scan.coverage),
    ):
        (scan.scan_dir / name).write_text(json.dumps(document))
    for name in ("scan-manifest.json", "findings.json", "coverage.json"):
        os.utime(scan.scan_dir / name, ns=(0, 0))

    results = sorted(
        [scan.add_worker(), scan.add_worker()],
        key=lambda path: path.parent.name,
    )
    # Registration timestamps are equal, so IDs determine both arrival orders.
    for result, worker_complete in zip(results, [not complete_worker_last, complete_worker_last]):
        write_result_draft(
            result,
            saved_draft(
                scan.scan_id,
                complete=worker_complete,
            ),
            mtime_ns=100,
        )
    assert [
        row["result_manifest_path"]
        for row in workbench_db.execute(
            "SELECT result_manifest_path FROM deep_scan_workers "
            "WHERE scan_id = ? ORDER BY created_at, id",
            (scan.scan_id,),
        )
    ] == [str(result) for result in results]
    if flow == "recover":
        scan.fail()
    selected = write_selected_checkpoint(scan.scan_dir, root_draft, mtime_ns=100, head_mtime_ns=200)
    pending = scan.checkpoint(
        scan.scan_dir,
        deferred=[{"candidateId": "candidate-review", "reason": "Validation is pending."}],
        mtime_ns=200,
    )
    originals = {path: path.read_bytes() for path in [selected, pending, *results]}
    with monkeypatch.context() as patch:
        prepared_coverage = scan.observe_publication(
            patch,
            lambda prepared: prepared.coverage,
            interrupt="Synthetic mixed-source publication interruption" if interrupted else None,
        )
        if flow == "stop":
            scan.fail()
        elif interrupted:
            with pytest.raises(OSError, match="Synthetic mixed-source publication interruption"):
                scan.recover()
        else:
            scan.recover()
    published = scan.preserve()
    assert not published["resultsRecoveryNeeded"]
    coverage = read_review_state(workbench_db, scan.scan_dir)
    assert len(prepared_coverage) == 1
    for document in [coverage, *prepared_coverage]:
        assert any(
            row.get("candidateId") == "candidate-review" for row in document["deferred"]
        ) is (root_complete is False)
    manifest = (scan.scan_dir / "scan-manifest.json").read_bytes()
    scan.recover()
    assert read_review_state(workbench_db, scan.scan_dir) == coverage
    assert (scan.scan_dir / "scan-manifest.json").read_bytes() == manifest
    assert all(path.read_bytes() == contents for path, contents in originals.items())


@pytest.mark.parametrize("mode", ["standard", "deep"])
@pytest.mark.parametrize("wrapped", [False, True], ids=["flat", "wrapped"])
@pytest.mark.parametrize(
    "recorded_heads", [False, True], ids=["absent-selection", "empty-selection"]
)
@pytest.mark.parametrize("reverse_roots", [False, True])
@pytest.mark.parametrize("reverse_listing", [False, True])
@pytest.mark.parametrize("interrupted", [False, True])
@pytest.mark.parametrize("later_selection", ["rejected", "pending"])
def test_legacy_tied_root_parent_preserves_accepted_pending_evidence(
    workbench_db,
    publication_scan,
    monkeypatch,
    mode,
    wrapped,
    recorded_heads,
    reverse_roots,
    reverse_listing,
    interrupted,
    later_selection,
):
    scan = publication_scan(mode=mode)
    finding = copy.deepcopy(scan.findings[0])
    finding["extensions"] = {"candidateId": "candidate-review"}
    reported = saved_draft(scan.scan_id, complete=True, findings=[finding])
    rejected = rejected_candidate(scan)
    pending = saved_draft(
        scan.scan_id,
        complete=True,
        deferred=[{"candidateId": "candidate-review", "reason": "Validation remains pending."}],
    )
    roots = [("rejected", rejected), ("pending", pending)]
    if reverse_roots:
        roots.reverse()
    captures = {}
    checkpoints = {}
    head = scan.scan_dir / "checkpoint-head.json"
    for name, draft in [("reported", reported), *roots]:
        draft["coverage"] = {**scan.coverage, **draft["coverage"]}
        checkpoint = write_checkpoint(scan.scan_dir / "checkpoints", draft)
        observed = 100 if name == "reported" else 500
        os.utime(checkpoint, ns=(observed, observed))
        select_checkpoint(scan.scan_dir, checkpoint, mtime_ns=observed)
        captures.update(scan.capture_source(scan.scan_dir / "checkpoint-head.json"))
        checkpoints[name] = checkpoint
    head.unlink()
    originals = retain_legacy_observations(
        scan, captures, wrapped=wrapped, heads={} if recorded_heads else None
    )
    sort_checkpoint_entries(monkeypatch, reverse=reverse_listing)
    with monkeypatch.context() as patch:
        prepared_documents = scan.observe_publication(
            patch,
            lambda prepared: (prepared.findings, prepared.coverage),
            interrupt="Synthetic legacy-root publication interruption" if interrupted else None,
        )
        if interrupted:
            with pytest.raises(OSError, match="Synthetic legacy-root publication interruption"):
                scan.preserve()
        else:
            scan.preserve()
    published = scan.preserve()
    assert published["findingCount"] == 1
    assert not published["resultsRecoveryNeeded"]
    manifest_path = scan.scan_dir / "scan-manifest.json"
    manifest = manifest_path.read_bytes()
    assert json.loads(manifest)["scan"]["preservedCheckpointHeads"] == {}
    findings = json.loads((scan.scan_dir / "findings.json").read_text())
    coverage = read_review_state(workbench_db, scan.scan_dir)
    assert len(prepared_documents) == 1
    for current_findings, current_coverage in [(findings, coverage), *prepared_documents]:
        assert len(current_findings["findings"]) == 1
        assert any(
            row.get("candidateId") == "candidate-review" for row in current_coverage["deferred"]
        )
    replayed = scan.recover()
    assert replayed["findingCount"] == 1
    assert not replayed["resultsRecoveryNeeded"]
    before_sources = json.loads(manifest)["scan"]["preservedSources"]
    after_sources = json.loads(manifest_path.read_text())["scan"]["preservedSources"]
    assert before_sources.items() <= after_sources.items()
    added = after_sources.keys() - before_sources.keys()
    # Explicit recovery records ordering missing from flat legacy captures.
    assert len(added) == (0 if wrapped else 1)
    for relative in added:
        assert relative.startswith("source-order/")
        payload = (scan.scan_dir / relative).read_bytes()
        assert hashlib.sha256(payload).hexdigest() == after_sources[relative]
        assert json.loads(payload) == {
            "scanId": scan.scan_id,
            "sources": {
                path: {"digest": digest, "observedAtNs": str(observed)}
                for path, (digest, observed) in captures.items()
            },
        }
    assert json.loads((scan.scan_dir / "findings.json").read_text()) == findings
    assert read_review_state(workbench_db, scan.scan_dir) == coverage
    if wrapped:
        assert manifest_path.read_bytes() == manifest
    manifest = manifest_path.read_bytes()
    scan.recover()
    assert manifest_path.read_bytes() == manifest

    select_checkpoint(scan.scan_dir, checkpoints[later_selection], mtime_ns=600)
    recovered = scan.recover()
    assert recovered["findingCount"] == (0 if later_selection == "rejected" else 1)
    assert not recovered["resultsRecoveryNeeded"]
    coverage = read_review_state(workbench_db, scan.scan_dir)
    assert any(row.get("candidateId") == "candidate-review" for row in coverage["deferred"]) is (
        later_selection == "pending"
    )
    assert all(
        (scan.scan_dir / path).read_bytes() == contents for path, contents in originals.items()
    )


@pytest.mark.parametrize("wrapped", [False, True], ids=["flat", "wrapped"])
@pytest.mark.parametrize("flow", ["preserve", "recover"])
@pytest.mark.parametrize("accepted_first", [False, True])
@pytest.mark.parametrize("interrupted", [False, True])
@pytest.mark.parametrize("accepted_time", [99, 100, 101], ids=["older", "tied", "newer"])
@pytest.mark.parametrize("identity", ["candidate-only", "explicit", "alias"])
def test_legacy_pending_ties_aggregate_accepted_provenance(
    workbench_db,
    publication_scan,
    monkeypatch,
    wrapped,
    flow,
    accepted_first,
    interrupted,
    accepted_time,
    identity,
):
    scan = publication_scan(mode="standard")
    finding = copy.deepcopy(scan.findings[0])
    finding["extensions"] = {"candidateId": "candidate-review"}
    pending = {"candidateId": "candidate-review", "reason": "Accepted pending review."}
    if identity != "candidate-only":
        pending["id"] = "pending-review" if identity == "alias" else "candidate-review"
    unobserved = {**pending, "reason": "Unobserved pending details."}
    rejected = rejected_candidate(scan)
    observations = [
        (saved_draft(scan.scan_id, findings=[finding], complete=True), 50),
        (saved_draft(scan.scan_id, deferred=[pending]), accepted_time),
        (rejected, 100),
        (
            saved_draft(
                scan.scan_id,
                deferred=[{"id": "independent-review", "reason": "Another task remains."}],
            ),
            200,
        ),
    ]
    captures = {}
    head = scan.scan_dir / "checkpoint-head.json"
    for draft, observed in observations:
        draft["coverage"] = {**scan.coverage, **draft["coverage"]}
        write_selected_checkpoint(scan.scan_dir, draft, mtime_ns=observed, head_mtime_ns=observed)
        captures.update(scan.capture_source(scan.scan_dir / "checkpoint-head.json"))
    head.unlink()
    raw = saved_draft(scan.scan_id, deferred=[unobserved])
    raw["coverage"] = {**scan.coverage, **raw["coverage"]}
    unobserved_path = write_checkpoint(scan.scan_dir / "checkpoints", raw, mtime_ns=100)
    captures.update(scan.capture_source(unobserved_path))
    originals = retain_legacy_observations(scan, captures, wrapped=wrapped, heads={})
    sort_checkpoint_entries(
        monkeypatch, key=lambda name: (name == unobserved_path.name) == accepted_first
    )
    action = scan.preserve if flow == "preserve" else scan.recover
    with monkeypatch.context() as patch:
        prepared_documents = scan.observe_publication(
            patch,
            lambda prepared: (prepared.findings, prepared.coverage),
            interrupt="Synthetic tied-pending publication interruption" if interrupted else None,
        )
        if interrupted:
            with pytest.raises(OSError, match="Synthetic tied-pending publication interruption"):
                action()
        else:
            action()
    published = scan.preserve()
    retained_pending = accepted_time >= 100
    assert published["findingCount"] == int(retained_pending)
    assert not published["resultsRecoveryNeeded"]
    findings = json.loads((scan.scan_dir / "findings.json").read_text())
    coverage = read_review_state(workbench_db, scan.scan_dir)
    assert len(prepared_documents) == 1
    for current_findings, current_coverage in [(findings, coverage), *prepared_documents]:
        assert len(current_findings["findings"]) == int(retained_pending)
        candidate_rows = [
            row
            for row in current_coverage["deferred"]
            if row.get("candidateId") == "candidate-review"
        ]
        assert bool(candidate_rows) is retained_pending
        if retained_pending:
            assert pending["reason"] in {row["reason"] for row in candidate_rows}
        assert any(row["id"] == "independent-review" for row in current_coverage["deferred"])
    recovered = scan.recover()
    assert recovered["findingCount"] == int(retained_pending)
    assert not recovered["resultsRecoveryNeeded"]
    assert json.loads((scan.scan_dir / "findings.json").read_text()) == findings
    assert read_review_state(workbench_db, scan.scan_dir) == coverage
    manifest_path = scan.scan_dir / "scan-manifest.json"
    manifest = manifest_path.read_bytes()
    scan.recover()
    assert manifest_path.read_bytes() == manifest
    assert all(
        (scan.scan_dir / path).read_bytes() == contents for path, contents in originals.items()
    )
