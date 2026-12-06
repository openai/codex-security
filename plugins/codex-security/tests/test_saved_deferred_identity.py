"""Track deferred observations through ID collisions, worker revisions, and frozen source order."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest
from test_workbench_standard_deep_results import (
    accepted_standard_worker,
    deep_scan_fixture,
    write_saved_parent,
)
from workbench_test_support import (
    call_workbench,
    cancel_scan,
    fail_deep_scan,
    merge_interrupted,
    pending_review,
    preserve_scan_results,
    read_review_state,
    review_surface,
    run_workbench,
    saved_binding,
    saved_discovery_worker,
    saved_draft,
    scan_command,
    select_checkpoint,
    sort_checkpoint_entries,
    write_checkpoint,
    write_draft_checkpoint,
    write_frozen_source,
    write_result_draft,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import workbench_saved_results as saved_results
from finalize_scan_contract import _recover_unsealed_findings


@pytest.fixture
def started_scan(tmp_path):
    state, home, _, output, scan_id = deep_scan_fixture(tmp_path, workers=2, run=call_workbench)
    worker_id, result = accepted_standard_worker(state, home, output, scan_id, run=call_workbench)
    return state, home, output, scan_id, worker_id, result


def saved_finding(title, **fields):
    return {
        "ruleId": "fixture.review",
        "title": title,
        "summary": "Synthetic evidence.",
        "severity": {"level": "low"},
        "confidence": {"level": "high", "rationale": "Synthetic evidence."},
        "taxonomy": {"category": "other", "cwe": []},
        "locations": [{"path": "src/example.py", "startLine": 1}],
        "remediation": "Complete the review.",
        "provenance": {"source": "local_plugin"},
        **fields,
    }


def write_history(output: Path, drafts):
    return [
        write_checkpoint(output / "checkpoints", draft, mtime_ns=index * 100)
        for index, draft in enumerate(drafts, 1)
    ]


def save_worker(
    root: Path,
    worker_id: str,
    drafts: list[dict],
    result: dict | None,
    *,
    selected=None,
    result_time=1000,
):
    output = root / worker_id
    output.mkdir()
    checkpoints = write_history(output, drafts)
    if selected is not None:
        select_checkpoint(output, checkpoints[selected], mtime_ns=(selected + 1) * 100)
    if result is not None:
        write_result_draft(output / "result.json", result, mtime_ns=result_time)
    return saved_discovery_worker(output, worker_id)


def recover(
    root: Path, workers, frozen=None, *, preserve_reduction=False, stopped=True, exact_file=None
):
    binding = saved_binding("deep_repository")
    binding["target"].update(targetId="synthetic", displayName="test")
    return merge_interrupted(
        saved_results,
        root,
        "identity-scan",
        binding,
        workers,
        stopped=stopped and not preserve_reduction,
        frozen_source_digests=frozen,
        preserve_canonical_parent=preserve_reduction,
        current_contract=preserve_reduction,
        scan_mode="deep" if preserve_reduction else None,
        finding_scope=[(exact_file, True)] if exact_file else None,
    )


def replayed(root, workers, **options):
    originals = {path: path.read_bytes() for path in root.rglob("*.json")}
    documents = recover(root, workers, **options)
    replay = recover(
        root,
        workers,
        documents[0]["scan"]["preservedSources"],
        **options,
    )
    assert documents[1:] == replay[1:]
    assert all(path.read_bytes() == original for path, original in originals.items())
    return documents


def finalize_findings(root, documents, warnings=None):
    manifest, findings, _ = documents
    manifest["scan"].update(id="identity-scan", target={"targetId": "synthetic"})
    findings["scanId"] = "identity-scan"
    _recover_unsealed_findings(
        manifest,
        findings,
        Path(__file__).resolve().parents[1] / "schemas",
        root,
        [] if warnings is None else warnings,
    )
    return findings["findings"]


def test_repeated_colliding_variant_keeps_its_assigned_identity(tmp_path: Path):

    first = saved_finding(
        "First independent review",
        identity={"anchor": "shared-review"},
        summary="Synthetic evidence at the first location.",
    )
    second = {
        **first,
        "title": "Second independent review",
        "locations": [{"path": "src/example.py", "startLine": 2}],
    }
    revision = {
        **second,
        "title": "Revised second review",
        "severity": {"level": "high"},
    }
    reserved = {
        **first,
        "title": "Reserved independent review",
        "identity": {"anchor": "shared-review", "instance": "saved-2"},
        "locations": [{"path": "src/example.py", "startLine": 3}],
    }
    findings = [first, second, revision, reserved]
    write_saved_parent(tmp_path, saved_draft("identity-scan", findings=findings), 100)
    documents = recover(tmp_path, [])
    recovered = documents[1]["findings"]
    assert recovered[0]["identity"] != recovered[1]["identity"]
    assert recovered[1]["identity"] == recovered[2]["identity"]
    finalized = finalize_findings(tmp_path, documents)
    assert [row["title"] for row in finalized] == [
        "First independent review",
        "Revised second review",
        "Reserved independent review",
    ]
    assert documents[1]["findings"][1]["provenance"]["previousFindings"][0]["title"] == (
        "Second independent review"
    )


@pytest.mark.parametrize("retain_roles", [False, True])
def test_legacy_frozen_source_order_parent_context_remains_readable(tmp_path, retain_roles):
    pending = {"id": "review", "reason": "Check the caller"}
    draft = {
        "scanId": "identity-scan",
        "findings": [],
        "reviewState": {"deferred": [pending]},
        "complete": False,
    }
    checkpoint = write_frozen_source(tmp_path / "checkpoints", draft)
    relative = checkpoint.relative_to(tmp_path).as_posix()
    record = {
        "scanId": "identity-scan",
        "sources": {relative: {"digest": checkpoint.stem, "observedAtNs": "100"}},
    }
    if retain_roles:
        record["parentContext"] = {"canonical": relative}
    order = write_frozen_source(tmp_path / "source-order", record)
    frozen = {relative: checkpoint.stem, order.relative_to(tmp_path).as_posix(): order.stem}
    assert pending in recover(tmp_path, [], frozen)[2]["deferred"]


@pytest.mark.parametrize("field", ["disposition", "completeness"])
def test_malformed_coverage_does_not_interrupt_saved_evidence(tmp_path: Path, field: str):
    draft = saved_draft("identity-scan", deferred=[{"id": "review", "reason": "Review remains."}])
    if field == "disposition":
        draft["coverage"]["surfaces"] = [
            {"id": "review", "candidateId": "review", "disposition": ["rejected"]}
        ]
    else:
        draft["coverage"]["completeness"] = ["complete"]
    write_saved_parent(tmp_path, draft, 100)
    worker = save_worker(tmp_path, "reviewer", [], draft)
    result = recover(tmp_path, [worker])
    assert any(row["id"] == "review" for row in result[2]["deferred"])


def test_missing_parent_identity_is_identical_on_frozen_replay(tmp_path: Path):
    finding = saved_finding(
        "Synthetic review finding",
        summary="Retain the saved result.",
    )
    draft = saved_draft("identity-scan", findings=[finding])
    write_saved_parent(tmp_path, draft, 100)
    first = recover(tmp_path, [])
    for name in ("scan-manifest.json", "findings.json", "coverage.json"):
        (tmp_path / name).unlink()
    replay = recover(tmp_path, [], first[0]["scan"]["preservedSources"])
    assert len(first[1]["findings"]) == len(replay[1]["findings"]) == 1
    assert first[1]["findings"][0]["identity"] == replay[1]["findings"][0]["identity"]


@pytest.mark.parametrize(
    ("stopped", "saved_anchor", "expected"),
    [(True, "stable-anchor", "stable-anchor"), (False, 42, "synthetic-review-finding")],
)
def test_missing_parent_identity_reuses_established_checkpoint(
    tmp_path: Path, stopped, saved_anchor, expected
):

    finding = saved_finding(
        "Synthetic review finding",
        summary="Retain the saved result.",
    )
    write_draft_checkpoint(
        tmp_path,
        "identity-scan",
        complete=True,
        findings=[{**finding, "identity": {"anchor": saved_anchor}}],
        mtime_ns=100,
    )
    finding["locations"][0]["endLine"] = 1
    write_saved_parent(
        tmp_path, saved_draft("identity-scan", complete=True, findings=[finding]), 200
    )
    documents = recover(tmp_path, [], stopped=stopped)
    rows = finalize_findings(tmp_path, documents)
    assert [row["identity"] for row in rows] == [{"anchor": expected}]


@pytest.mark.parametrize(("artifacts", "outcome"), [(None, "failed"), ([], "canceled")])
def test_empty_artifact_envelope_remains_a_recoverable_draft(started_scan, artifacts, outcome):
    state, codex_home, scan_dir, scan_id, _, _ = started_scan
    write_saved_parent(
        scan_dir,
        saved_draft(scan_id, deferred=[{"id": "review", "reason": "Review remains."}]),
        100,
    )
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"]["artifacts"] = artifacts
    manifest_path.write_text(json.dumps(manifest))
    run_workbench(
        state,
        "save-scan-artifact",
        "--scan-id",
        scan_id,
        "--artifact-path",
        "artifacts/review.txt",
        input_text="Synthetic review receipt.",
        environment={"CODEX_HOME": str(codex_home)},
    )
    assert (scan_dir / "artifacts/review.txt").read_text() == "Synthetic review receipt."
    if outcome == "failed":
        fail_deep_scan(state, codex_home, scan_id)
    else:
        cancel_scan(
            state, scan_id, "standard-worker-thread", environment={"CODEX_HOME": str(codex_home)}
        )
    sealed = json.loads(manifest_path.read_text())
    assert sealed["scan"]["status"] == outcome
    assert sealed["scan"]["artifacts"]
    original = manifest_path.read_bytes()
    env = {"CODEX_HOME": str(codex_home)}
    if outcome == "failed":
        scan_command(state, "recover-scan-results", scan_id, environment=env)
    else:
        preserve_scan_results(state, scan_id, "standard-worker-thread", environment=env)
    assert manifest_path.read_bytes() == original


def test_stopped_deep_recovery_uses_host_mode_for_terminal_replacement(started_scan):
    state, codex_home, scan_dir, scan_id, _, _ = started_scan
    first = saved_finding(
        "First review",
        identity={"anchor": "first-review"},
        summary="Earlier synthetic evidence.",
        locations=[{"path": "app.py", "startLine": 1}],
    )
    write_saved_parent(scan_dir, saved_draft(scan_id, findings=[first], complete=True), 100)
    revised = {**first, "title": "Revised review", "summary": "Revised synthetic evidence."}
    del revised["identity"]
    write_draft_checkpoint(scan_dir, scan_id, findings=[revised], complete=True, mtime_ns=200)
    fail_deep_scan(state, codex_home, scan_id)
    findings_path = scan_dir / "findings.json"
    findings = json.loads(findings_path.read_text())["findings"]
    assert [(row["title"], row["identity"]) for row in findings] == [
        ("Revised review", {"anchor": "revised-review"})
    ]
    original = findings_path.read_bytes()
    run_workbench(
        state,
        "recover-scan-results",
        "--scan-id",
        scan_id,
        environment={"CODEX_HOME": str(codex_home)},
    )
    assert findings_path.read_bytes() == original


def test_torn_worker_closure_reuses_observed_legacy_identity(tmp_path):
    reason = "Unicode review: é \ud800"
    anonymous = {"reason": reason, "paths": ["src/example.py"]}
    identity = "deferred-observed-review"
    named = [{**anonymous, "id": identity}, {**anonymous, "id": identity + "-2"}]
    normalized = saved_draft("identity-scan", deferred=named)
    worker = save_worker(
        tmp_path,
        "reviewer",
        [
            saved_draft("identity-scan", deferred=[anonymous, anonymous]),
            normalized,
        ],
        normalized,
    )
    other = save_worker(
        tmp_path,
        "other",
        [],
        saved_draft("identity-scan", deferred=[{**anonymous, "id": "independent-review"}]),
    )
    output = tmp_path / "reviewer"
    checkpoint = write_draft_checkpoint(
        output,
        "identity-scan",
        deferred=named[1:],
        closures=[{"id": identity, "reason": "Review completed."}],
        complete=True,
        mtime_ns=1100,
    )
    select_checkpoint(output, checkpoint, mtime_ns=1200)
    coverage = replayed(tmp_path, [worker, other])[2]
    assert {row["id"] for row in coverage["deferred"]} == {
        "independent-review",
        "scan-stopped",
        "deferred-observed-review-2",
    }


def cancel_and_preserve(monkeypatch, state, codex_home, scan_dir, scan_id):
    """Retry publication from frozen sources after the initial write fails."""
    prepared_coverage = []

    def fail_publication(prepared, *, projection_warnings=None):
        prepared_coverage.append(prepared.coverage)
        raise OSError("injected publication failure")

    with monkeypatch.context() as patch:
        patch.setattr(saved_results, "_write_prepared_scan_finalization", fail_publication)
        call_workbench(
            state, "cancel-scan", "--scan-id", scan_id, environment={"CODEX_HOME": str(codex_home)}
        )
    assert len(prepared_coverage) == 1
    preserve_scan_results(
        state, scan_id, "standard-worker-thread", environment={"CODEX_HOME": str(codex_home)}
    )
    recovered = read_review_state(state, scan_dir)
    assert recovered == prepared_coverage[0]
    return recovered


@pytest.mark.parametrize("named_history", [False, True])
def test_distinct_raw_candidate_survives_another_workers_generic_closure(
    tmp_path: Path, named_history: bool
):
    first = {
        "reason": "Caller needs validation.",
        "paths": ["api.py"],
        "candidate": {"title": "First caller"},
    }
    second = {**first, "candidate": {"title": "Independent caller"}}
    first_id = "candidate-review"
    drafts = [
        saved_draft("identity-scan", deferred=[first]),
        saved_draft("identity-scan", deferred=[second]),
    ]
    if named_history:
        drafts.insert(0, saved_draft("identity-scan", deferred=[{**first, "id": first_id}]))
    rejected = saved_draft(
        "identity-scan",
        surfaces=[
            {
                "id": "rejection",
                "label": "First caller",
                "candidateId": first_id,
                "candidate": first["candidate"],
                "disposition": "rejected",
            }
        ],
    )
    worker = save_worker(tmp_path, "reviewer", drafts, rejected)
    other = saved_draft(
        "identity-scan",
        closures=[{"id": "generic-review", "reason": "Source review completed."}],
        complete=True,
    )
    closure_worker = save_worker(tmp_path, "other", [], other)
    pending = replayed(tmp_path, [worker, closure_worker])[2]["deferred"]
    assert {row["candidate"]["title"] for row in pending if "candidate" in row} == {
        "First caller",
        "Independent caller",
    }


def test_two_unmatched_raw_candidates_keep_distinct_stable_ids(tmp_path: Path):
    generic = {"reason": "Review remains.", "paths": ["api.py"]}
    generic_id = "generic-review"
    first = {**generic, "candidate": {"title": "First caller"}}
    second = {**generic, "candidate": {"title": "Second caller"}}
    closure = saved_draft(
        "identity-scan",
        closures=[{"id": generic_id, "reason": "Generic review completed."}],
        complete=True,
    )
    worker = save_worker(
        tmp_path,
        "reviewer",
        [
            saved_draft("identity-scan", deferred=[{**generic, "id": generic_id}]),
            closure,
            saved_draft("identity-scan", deferred=[first]),
            saved_draft("identity-scan", deferred=[second]),
        ],
        saved_draft("identity-scan"),
    )
    documents = replayed(tmp_path, [worker])
    pending = [row for row in documents[2]["deferred"] if "candidate" in row]
    assert {row["candidate"]["title"] for row in pending} == {"First caller", "Second caller"}
    assert len({row["id"] for row in pending}) == 2


def test_accepted_generic_update_keeps_its_id_in_frozen_recovery(tmp_path: Path):
    original = {"id": "source-review", "reason": "Review remains.", "paths": ["api.py"]}
    updated = {**original, "reason": "Review the remaining caller.", "paths": ["caller.py"]}
    initial = saved_draft("identity-scan", deferred=[original], complete=True)
    progress = saved_draft("identity-scan", deferred=[updated])
    worker = save_worker(
        tmp_path, "reviewer", [initial, progress], initial, selected=1, result_time=100
    )
    coverage = replayed(tmp_path, [worker])[2]
    assert [row for row in coverage["deferred"] if row["id"] != "scan-stopped"] == [updated]


def test_unsafe_deferred_update_keeps_the_earlier_valid_path(started_scan) -> None:
    state, codex_home, scan_dir, scan_id, _, result = started_scan
    original = {"id": "review", "reason": "Review remains.", "paths": ["app.py"]}
    write_draft_checkpoint(result.parent, scan_id, deferred=[original], mtime_ns=100)
    update = {**original, "paths": ["../outside.py"]}
    write_result_draft(result, saved_draft(scan_id, deferred=[update]), mtime_ns=200)

    fail_deep_scan(state, codex_home, scan_id, deep_status="failed")

    coverage = read_review_state(state, scan_dir)
    assert [row["paths"] for row in coverage["deferred"] if "paths" in row] == [["app.py"]]
    warnings = json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]["warnings"]
    assert any("expected a safe repository-relative POSIX path" in warning for warning in warnings)


def test_unnamed_changed_observation_stays_pending(tmp_path: Path):
    generic = {"reason": "Review remains.", "paths": ["api.py"], "notes": "Initial review."}
    identity = "source-review"
    closed = saved_draft(
        "identity-scan", closures=[{"id": identity, "reason": "Reviewed."}], complete=True
    )
    reopened = {**generic, "notes": "New evidence requires another review."}
    worker = save_worker(
        tmp_path,
        "reviewer",
        [
            saved_draft("identity-scan", deferred=[{**generic, "id": identity}]),
            closed,
            saved_draft("identity-scan", deferred=[reopened]),
        ],
        saved_draft("identity-scan"),
    )
    documents = recover(tmp_path, [worker])
    pending = [row for row in documents[2]["deferred"] if row.get("notes") == reopened["notes"]]
    assert len(pending) == 1 and pending[0]["id"] != identity


@pytest.mark.parametrize(
    ("layout", "payload_field", "raw_modified"),
    [
        ("parent", "candidate", 200),
        ("worker", "finding", 200),
        ("parent", "finding", 300),
        ("worker", "candidate", 300),
    ],
)
def test_new_work_survives_accepted_candidate_rejection(
    tmp_path: Path, payload_field: str, raw_modified: int, layout: str
):
    generic = {"reason": "Review remains.", "paths": ["api.py"], "surfaceIds": ["entry"]}
    candidate_id = "candidate-review"
    candidate = {
        **generic,
        "id": candidate_id,
        "notes": "Candidate review.",
        payload_field: {"title": "Caller validation."},
    }
    rejection = {
        "id": "candidate-result",
        "label": "Caller",
        "disposition": "rejected",
        "candidateId": candidate_id,
        payload_field: candidate[payload_field],
        "receiptRefs": [],
    }
    rejected = saved_draft("identity-scan", surfaces=[rejection], complete=True)
    reopened = {**generic, "notes": "Independent source review."}
    new_candidate = {
        **candidate,
        "id": "independent-caller",
        payload_field: {"title": "Another caller needs validation."},
    }
    raw = saved_draft(
        "identity-scan", deferred=[reopened, new_candidate], surfaces=[rejection], complete=True
    )
    drafts = [saved_draft("identity-scan", deferred=[candidate]), rejected, raw]
    if layout == "worker":
        output = tmp_path / "reviewer"
        workers = [save_worker(tmp_path, "reviewer", [], rejected, result_time=200)]
    else:
        workers = []
        output = tmp_path
        write_saved_parent(output, rejected, 200)
    checkpoints = write_history(output, drafts)
    os.utime(checkpoints[2], ns=(raw_modified, raw_modified))
    select_checkpoint(output, checkpoints[1], mtime_ns=200)
    result = replayed(tmp_path, workers)
    pending = [row for row in result[2]["deferred"] if row.get("id") != "scan-stopped"]
    assert new_candidate in pending
    pending.remove(new_candidate)
    assert len(pending) == 1
    assert {key: value for key, value in pending[0].items() if key != "id"} == reopened
    assert isinstance(pending[0]["id"], str)
    assert result[2]["surfaces"] == [rejection]


@pytest.mark.parametrize(
    ("candidate_identity", "outcome"),
    [
        ("id_only", "rejected"),
        ("alias", "rejected"),
        ("explicit", "unresolved"),
        ("alias", "other_worker"),
        ("id_only", "other_worker"),
    ],
)
def test_generic_surface_recovery_uses_resolved_candidate_identity(
    monkeypatch: pytest.MonkeyPatch,
    started_scan,
    candidate_identity: str,
    outcome: str,
):
    state, codex_home, scan_dir, scan_id, worker_id, result_path = started_scan
    candidate = {
        "id": "caller-review",
        "reason": "Caller needs validation.",
        "candidate": {"title": "Caller validation."},
        "surfaceIds": ["api"],
    }
    if candidate_identity != "id_only":
        candidate["candidateId"] = "caller-review"
    if candidate_identity == "alias":
        candidate["id"] = "pending-caller"
    generic = pending_review("generic-review", "Source review remains.", "api")
    pending_surface = review_surface("api", "API")
    rejection = {
        "id": "candidate-outcome",
        "label": "Caller review",
        "candidateId": "caller-review",
        "candidate": candidate["candidate"],
        "disposition": "rejected",
        "receiptRefs": [],
    }
    initial = saved_draft(scan_id, deferred=[candidate, generic], surfaces=[pending_surface])
    rejected_here = outcome == "rejected"
    accepted = saved_draft(
        scan_id,
        deferred=[generic] if rejected_here else [candidate, generic],
        surfaces=[pending_surface, rejection] if rejected_here else [pending_surface],
        complete=True,
    )
    closed = saved_draft(
        scan_id,
        surfaces=[{**pending_surface, "disposition": "no_issue_found"}],
        closures=[{"id": generic["id"], "reason": "Source review completed."}],
        complete=True,
    )
    if rejected_here:
        closed["coverage"]["surfaces"].append(rejection)
    checkpoints = write_history(result_path.parent, [initial, accepted, closed])
    write_result_draft(result_path, accepted, mtime_ns=200)
    # The terminal checkpoint survives a failed replacement of result.json.
    index = 2 if rejected_here else 1
    select_checkpoint(result_path.parent, checkpoints[index], mtime_ns=(index + 1) * 100)
    if outcome == "other_worker":
        other_worker_id, other_result = accepted_standard_worker(
            state, codex_home, scan_dir, scan_id, name="other-worker"
        )
        write_result_draft(
            other_result, saved_draft(scan_id, surfaces=[rejection], complete=True), mtime_ns=200
        )

    coverage = cancel_and_preserve(monkeypatch, state, codex_home, scan_dir, scan_id)
    (api,) = [
        row for row in coverage["surfaces"] if row.get("provenance", {}).get("sourceId") == "api"
    ]
    assert api["provenance"]["workerId"] == worker_id
    assert api["disposition"] == ("no_issue_found" if rejected_here else "needs_follow_up")
    pending = [row for row in coverage["deferred"] if row["reason"] == candidate["reason"]]
    if rejected_here:
        assert pending == []
        assert generic["reason"] not in [row["reason"] for row in coverage["deferred"]]
    else:
        (task,) = pending
        assert task["provenance"]["workerId"] == worker_id
        assert task["provenance"]["sourceId"] == candidate["id"]
        assert task["surfaceIds"] == [api["id"]]
        assert task["candidate"] == candidate["candidate"]
    if outcome != "unresolved":
        (decision,) = [row for row in coverage["surfaces"] if row["disposition"] == "rejected"]
        assert decision["provenance"]["workerId"] == (
            worker_id if rejected_here else other_worker_id
        )
        assert decision["provenance"]["candidateId"] == "caller-review"
        if outcome == "other_worker" and "candidateId" in candidate:
            assert decision["candidateId"] != task["candidateId"]


@pytest.mark.parametrize(
    ("payload_field", "explicit_ids", "close_first"),
    [
        ("candidate", False, False),
        ("finding", True, False),
        (None, True, True),
        (None, False, True),
    ],
)
def test_split_deferred_rows_keep_distinct_ids_in_frozen_recovery(
    monkeypatch: pytest.MonkeyPatch,
    started_scan,
    payload_field: str | None,
    explicit_ids: bool,
    close_first: bool,
):
    state, codex_home, scan_dir, scan_id, worker_id, result_path = started_scan
    combined = {
        "id": "combined-review",
        "reason": "Review remains.",
        "paths": ["a.py", "b.py"],
    }
    if payload_field:
        combined[payload_field] = {"title": "Caller validation."}
    split = [{**combined, "paths": [path]} for path in combined["paths"]]
    for index, row in enumerate(split):
        if explicit_ids:
            row["id"] = f"part-{index + 1}"
        else:
            row.pop("id")
    expected_ids = {row["id"] for row in split} if explicit_ids else None
    initial = saved_draft(scan_id, deferred=[combined])
    pending = saved_draft(scan_id, deferred=split)
    checkpoints = write_history(result_path.parent, [initial, pending])
    write_result_draft(result_path, initial, mtime_ns=100)
    select_checkpoint(result_path.parent, checkpoints[0], mtime_ns=100)
    if close_first:
        first_id = split[0]["id"] if explicit_ids else "saved-2840b3a91eed6478"
        terminal = saved_draft(
            scan_id,
            closures=[{"id": first_id, "reason": "First path reviewed."}],
            complete=True,
        )
        terminal_checkpoint = write_checkpoint(
            result_path.parent / "checkpoints", terminal, mtime_ns=300
        )
        select_checkpoint(result_path.parent, terminal_checkpoint, mtime_ns=300)
        if explicit_ids:
            expected_ids.remove(first_id)
    coverage = cancel_and_preserve(monkeypatch, state, codex_home, scan_dir, scan_id)
    retained = [row for row in coverage["deferred"] if row.get("paths") in [["a.py"], ["b.py"]]]
    assert len(retained) == (1 if close_first and explicit_ids else 2)
    assert len({row["id"] for row in retained}) == len(retained)
    if explicit_ids:
        assert {row["id"] for row in retained} == {
            f"{worker_id}/{identity}" for identity in expected_ids
        }
    assert all(
        row["id"] not in {combined["id"], f"{worker_id}/{combined['id']}"} for row in retained
    )
    assert all(row["workerId"] == worker_id for row in retained)
    if payload_field:
        assert all(row[payload_field] == combined[payload_field] for row in retained)


@pytest.mark.parametrize(
    ("layout", "observation"),
    [
        ("parent", "omitted-alias"),
        ("worker", "finding"),
        ("worker", "omitted-alias"),
        ("parent", "explicit-update"),
        ("worker", "explicit-update"),
    ],
)
def test_unnamed_observation_does_not_replace_saved_context(
    monkeypatch: pytest.MonkeyPatch,
    started_scan,
    layout: str,
    observation: str,
):
    state, codex_home, scan_dir, scan_id, worker_id, result_path = started_scan
    broad = {
        "id": "caller-review",
        "reason": "Review the caller paths.",
        "paths": ["app.py", "extra.py"],
        "notes": "Both caller paths require review.",
    }
    raw_row = {"reason": broad["reason"], "paths": ["app.py"]}
    if observation in {"candidate", "finding", "omitted-alias"}:
        field = "candidate" if observation == "omitted-alias" else observation
        broad[field] = {"title": "Caller validation.", "evidence": "Both callers."}
        raw_row[field] = {"title": "Caller validation."}
        if observation == "omitted-alias":
            broad["candidateId"] = "owned-candidate"
    expected = (
        {**broad, "paths": ["app.py"], "notes": "Only the remaining caller needs review."}
        if observation == "explicit-update"
        else broad
    )
    initial = saved_draft(scan_id, deferred=[broad])
    accepted = saved_draft(scan_id, deferred=[expected], complete=observation == "explicit-update")
    raw = saved_draft(scan_id, deferred=[raw_row])
    output = scan_dir if layout == "parent" else result_path.parent
    drafts = [initial, accepted, raw] if observation == "explicit-update" else [initial, raw]
    checkpoints = write_history(output, drafts)
    accepted_index = 1 if observation == "explicit-update" else 0
    observed = (accepted_index + 1) * 100
    if layout == "worker":
        write_result_draft(result_path, accepted, mtime_ns=observed)
    select_checkpoint(output, checkpoints[accepted_index], mtime_ns=observed)
    coverage = cancel_and_preserve(monkeypatch, state, codex_home, scan_dir, scan_id)
    if layout == "worker" and observation == "explicit-update":
        expected = {
            **expected,
            "id": f"{worker_id}-attempt-1-deferred-1",
            "provenance": {"workerId": worker_id, "attempt": 1, "sourceId": broad["id"]},
        }
    elif layout == "worker":
        expected = {**expected, "id": f"{worker_id}/{expected['id']}", "workerId": worker_id}
    expected_raw = {**raw_row, "workerId": worker_id} if layout == "worker" else raw_row
    pending = [row for row in coverage["deferred"] if row["id"] != "scan-stopped"]
    assert expected in pending
    if layout == "worker":
        assert all(
            row.get("workerId", row.get("provenance", {}).get("workerId")) == worker_id
            for row in pending
        )
    unnamed = [row for row in pending if row.get("id") != expected["id"]]
    assert len(unnamed) == 1
    assert {key: value for key, value in unnamed[0].items() if key != "id"} == expected_raw
    assert "candidateId" not in unnamed[0]


@pytest.mark.parametrize("close_summary", [False, True])
def test_legacy_summary_stays_pending_after_an_explicit_closure(
    tmp_path: Path, close_summary: bool
):
    summary = {"reason": "Review API callers.", "paths": ["api.py"]}
    detailed = [
        {**summary, "id": "caller-a", "notes": "First caller."},
        {**summary, "id": "caller-b", "notes": "Second caller."},
    ]
    generated = "saved-43220548a8699117"
    closure_id = generated if close_summary else "caller-a"
    worker = save_worker(
        tmp_path,
        "reviewer",
        [
            saved_draft("identity-scan", deferred=detailed),
            saved_draft("identity-scan", deferred=[summary]),
            saved_draft(
                "identity-scan", closures=[{"id": closure_id, "reason": "Reviewed."}], complete=True
            ),
        ],
        saved_draft("identity-scan"),
    )
    documents = replayed(tmp_path, [worker])
    pending = documents[2]["deferred"]
    assert detailed[1] in pending
    assert (detailed[0] in pending) is close_summary
    assert any(
        {key: value for key, value in row.items() if key != "id"} == summary for row in pending
    )


def test_worker_local_candidates_remain_distinct_on_frozen_recovery(tmp_path):
    finding = saved_finding(
        "First review",
        summary="Retain the saved result.",
        provenance={"source": "local_plugin", "candidateId": "candidate-1"},
    )
    draft = saved_draft("identity-scan", findings=[finding])
    workers = [save_worker(tmp_path, name, [], draft) for name in ("reviewer-a", "reviewer-b")]
    result = replayed(tmp_path, workers)
    rows = result[1]["findings"]
    assert len(rows) == 2
    assert {row["provenance"]["workerId"] for row in rows} == {"reviewer-a", "reviewer-b"}
    assert len({json.dumps(row["identity"], sort_keys=True) for row in rows}) == 2


@pytest.mark.parametrize("owned", [False, True], ids=["unowned-parent", "worker-revision"])
def test_published_anchor_stays_with_its_observation(tmp_path, saved_report, owned):
    parent = {**saved_report, "identity": {"anchor": "published"}}
    first = {
        **parent,
        "title": "First worker",
        "locations": [{"path": "src/one.py", "startLine": 2}],
    }
    second = {
        **parent,
        "title": "Second worker",
        "locations": [{"path": "src/two.py", "startLine": 3}],
    }
    if owned:
        parent["provenance"] = {**parent["provenance"], "workerId": "first", "candidateId": "one"}
        first["provenance"] = {**first["provenance"], "candidateId": "one"}
        first.pop("identity")
        second["provenance"] = {**second["provenance"], "candidateId": "two"}
    write_saved_parent(tmp_path, saved_draft("identity-scan", findings=[parent]), 100)
    workers = [
        save_worker(tmp_path, owner, [], saved_draft("identity-scan", findings=[row]))
        for owner, row in [("first", first), ("second", second)]
    ]
    rows = replayed(tmp_path, workers)[1]["findings"]
    assigned = {row["title"]: row["identity"] for row in rows}
    assert len(rows) == len(assigned) == (2 if owned else 3)
    assert assigned[first["title"] if owned else parent["title"]] == parent["identity"]
    assert len({json.dumps(identity, sort_keys=True) for identity in assigned.values()}) == len(
        rows
    )


@pytest.mark.parametrize("excluded_report", ["other", "selected", None])
def test_scoped_worker_revision_uses_its_report_identity(tmp_path, saved_report, excluded_report):
    path = "src/example.py"
    parent = {
        **saved_report,
        "identity": {"anchor": "shared"},
        "extensions": {"reportId": "selected"},
        "provenance": {**saved_report["provenance"], "workerId": "first", "candidateId": "shared"},
    }
    current = {
        **parent,
        "title": "Revised work",
        "locations": [{"path": path, "startLine": 2}],
        "provenance": {**saved_report["provenance"], "candidateId": "shared"},
    }
    excluded = {
        **current,
        "title": "Excluded work",
        "locations": [{"path": "elsewhere.py", "startLine": 1}],
        "extensions": {"reportId": excluded_report} if excluded_report else {},
    }
    write_saved_parent(tmp_path, saved_draft("identity-scan", findings=[parent]), 100)
    worker = save_worker(
        tmp_path,
        "first",
        [],
        saved_draft("identity-scan", findings=[current, excluded]),
    )
    rows = replayed(tmp_path, [worker], exact_file=path)[1]["findings"]
    titles = [row["title"] for row in rows]
    assert titles == (
        [current["title"]] if excluded_report == "other" else [parent["title"], current["title"]]
    )


@pytest.mark.cross_platform
def test_recovery_finalization_coalesces_repeated_authored_reports(tmp_path):

    first = saved_finding(
        "Existing report",
        provenance={"source": "local_plugin", "candidateId": "candidate-1"},
        identity={"anchor": "shared"},
        extensions={"reportId": "report-1"},
    )
    latest = {**first, "summary": "More evidence", "severity": {"level": "high"}}
    draft = saved_draft("identity-scan", findings=[first, latest, latest])
    worker = save_worker(tmp_path, "reviewer", [draft], draft)
    (row,) = finalize_findings(tmp_path, replayed(tmp_path, [worker]))
    assert row["identity"] == first["identity"]
    assert row["summary"] == "More evidence"


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("identifier", "saved_result"), [("reportId", False), ("ledgerRowId", True)]
)
def test_recovery_finalization_preserves_distinct_reports_at_a_revised_location(
    tmp_path, identifier, saved_result
):

    first = saved_finding(
        "Existing report",
        locations=[{"path": "src/example.py", "startLine": 2}],
        provenance={"source": "local_plugin", "candidateId": "candidate-1"},
        identity={"anchor": "shared"},
    )
    independent = {
        **first,
        "title": "Independent report",
        "locations": [{"path": "src/example.py", "startLine": 1}],
        "provenance": {"source": "local_plugin"},
        "extensions": {identifier: "report-2"},
    }
    revised = {
        **first,
        "locations": independent["locations"],
        "extensions": {identifier: "report-1"},
    }
    del revised["identity"]
    drafts = [
        saved_draft("identity-scan", findings=[first]),
        saved_draft("identity-scan", findings=[independent, revised]),
    ]
    worker = save_worker(tmp_path, "reviewer", drafts, drafts[-1] if saved_result else None)
    documents = replayed(tmp_path, [worker])
    assert len(documents[1]["findings"]) == 2
    rows = finalize_findings(tmp_path, documents)
    assert sorted(row["extensions"][identifier] for row in rows) == ["report-1", "report-2"]
    assert all(row["locations"] == independent["locations"] for row in rows)
    assert rows[0]["identity"] != rows[1]["identity"]
    existing = next(row for row in rows if row["extensions"][identifier] == "report-1")
    assert any(
        previous["locations"] == first["locations"]
        for previous in existing["provenance"]["previousFindings"]
    )


@pytest.mark.parametrize(
    ("metadata", "identifier"), [("extensions", "reportId"), ("provenance", "ledgerRowId")]
)
def test_worker_report_metadata_enrichment_matches_published_identity(
    tmp_path, metadata, identifier
):
    first = saved_finding(
        "Synthetic report",
        summary="Retain the saved result.",
        extensions={identifier: "report-1"},
    )
    second = {**first, metadata: {**first[metadata], "candidateId": "candidate-1"}}
    drafts = [saved_draft("identity-scan", findings=[value]) for value in (first, second)]
    worker = save_worker(tmp_path, "reviewer", drafts, drafts[1])
    result = replayed(tmp_path, [worker])
    assert len(result[1]["findings"]) == 1
    assert result[1]["findings"][0]["identity"] == {
        "anchor": "candidate-1",
        "instance": "report-1",
    }


@pytest.mark.parametrize("metadata", ["provenance", "extensions"])
def test_parent_represents_worker_versions_before_candidate_enrichment(tmp_path, metadata):
    first = saved_finding("Synthetic review")
    latest = {**first, metadata: {**first.get(metadata, {}), "candidateId": "candidate-1"}}
    reduced = {
        **latest,
        "summary": "Consolidated evidence.",
        "provenance": {
            **latest["provenance"],
            "sourceFindingIds": ["reviewer:0"],
            "sourceFindings": [{"id": "reviewer:0", "finding": latest}],
        },
    }
    parent = {**reduced, "identity": {"anchor": "candidate-1"}}
    write_saved_parent(
        tmp_path, saved_draft("identity-scan", findings=[parent], complete=True), 2000
    )
    worker = save_worker(
        tmp_path,
        "reviewer",
        [saved_draft("identity-scan", findings=[first])],
        saved_draft("identity-scan", findings=[latest], complete=True),
    )
    output = tmp_path / "reducer"
    output.mkdir()
    draft = {"scanId": "identity-scan", "complete": True, "findings": [reduced]}
    result = output / "result.json"
    write_result_draft(result, draft, mtime_ns=1500)
    write_checkpoint(output / "checkpoints", draft, mtime_ns=1500)
    reducer = {
        "id": "reducer",
        "kind": "dedup",
        "status": "succeeded",
        "completed_at": "2026-05-31T18:08:00Z",
        "artifact_dir": str(output),
        "result_manifest_path": str(result),
        "attempt": 1,
    }
    recovered = replayed(tmp_path, [worker, reducer])
    assert len(recovered[1]["findings"]) == 1
    assert recovered[1]["findings"][0]["summary"] == "Consolidated evidence."
    assert recovered[1]["findings"][0]["identity"] == {"anchor": "candidate-1"}


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("revised_identity", "reversed_rows", "preserve_reduction"),
    [
        ("explicit", True, False),
        ("explicit", False, True),
        ("implicit", True, True),
        ("implicit", False, False),
        ("anonymous", True, False),
        ("anonymous", False, True),
    ],
)
def test_worker_revision_keeps_assigned_sibling_on_frozen_recovery(
    tmp_path, reversed_rows, revised_identity, preserve_reduction
):
    first = saved_finding(
        "Synthetic first review",
        summary="Original first evidence.",
        identity={"anchor": "shared-review", "instance": "first"},
        provenance={"source": "local_plugin", "candidateId": "candidate-1"},
    )
    sibling = {
        **{key: value for key, value in first.items() if key != "identity"},
        "title": "Independent review",
        "summary": "Independent evidence remains active.",
    }
    if revised_identity == "anonymous":
        first.pop("identity")
    original, unchanged = (first, sibling) if revised_identity == "explicit" else (sibling, first)
    revised = {**original, "title": "Revised review", "summary": "Revised evidence."}
    rows = [first, sibling]
    latest_rows = [revised, sibling] if revised_identity == "explicit" else [first, revised]
    if reversed_rows:
        rows.reverse()
        latest_rows.reverse()
    initial = saved_draft("identity-scan", findings=rows)
    latest = saved_draft("identity-scan", findings=latest_rows, complete=True)
    # Selected latest checkpoint, interrupted before replacing result.json.
    worker = save_worker(
        tmp_path, "reviewer", [initial, latest], initial, selected=1, result_time=100
    )
    if preserve_reduction:
        parent = saved_draft("identity-scan", complete=True)
        parent["coverage"].update(
            mode="deep_repository",
            inventoryStrategy="repository",
            includePaths=["."],
            excludePaths=[],
        )
        write_saved_parent(tmp_path, parent, 2000)
    result = replayed(tmp_path, [worker], preserve_reduction=preserve_reduction)
    findings = result[1]["findings"]
    assert len(findings) == (3 if revised_identity == "anonymous" else 2)
    retained = next(row for row in findings if row["title"] == revised["title"])
    assert retained["summary"] == revised["summary"]
    if revised_identity == "explicit":
        assert retained["identity"] == first["identity"]
    assert any(row["summary"] == unchanged["summary"] for row in findings)
    if revised_identity == "anonymous":
        assert any(row["summary"] == original["summary"] for row in findings)
    else:
        assert any(
            row["summary"] == original["summary"]
            for row in retained["provenance"]["previousFindings"]
        )


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("identifier", "reversed_rows", "with_independent"),
    [
        ("reportId", True, True),
        ("ledgerRowId", False, True),
        ("reportId", False, False),
        ("ledgerRowId", True, False),
    ],
)
def test_claimed_report_does_not_resolve_an_independent_recovery_match(
    tmp_path, identifier, reversed_rows, with_independent
):

    first = saved_finding(
        "First independent report",
        extensions={identifier: "report-1"},
    )
    independent = {
        **{key: value for key, value in first.items() if key != "extensions"},
        "title": "Second independent report",
        "locations": [{"path": "src/example.py", "startLine": 2}],
        "provenance": {"source": "local_plugin", "candidateId": "candidate-2"},
    }
    latest = {
        **first,
        "title": "New report at second location",
        "locations": independent["locations"],
        "identity": {"anchor": "new-report"},
    }
    initial_rows = [first, independent] if with_independent else [first]
    latest_rows = [first, latest]
    if reversed_rows:
        initial_rows.reverse()
        latest_rows.reverse()
    initial = saved_draft("identity-scan", findings=initial_rows)
    terminal = saved_draft("identity-scan", findings=latest_rows, complete=True)
    worker = save_worker(
        tmp_path, "reviewer", [initial, terminal], initial, selected=0, result_time=100
    )
    warnings = []
    rows = finalize_findings(tmp_path, replayed(tmp_path, [worker]), warnings)
    assert sorted(row["title"] for row in rows) == sorted(
        row["title"] for row in [*initial_rows, latest]
    )
    assert warnings == []


@pytest.mark.parametrize("reverse_checkpoints", [False, True])
def test_latest_eligible_worker_revision_survives_out_of_scope_result(
    tmp_path, monkeypatch, reverse_checkpoints
):
    first = saved_finding(
        "Synthetic review",
        summary="Older assessment 0",
        confidence={"level": "high", "rationale": "Synthetic fixture."},
        remediation="Complete review.",
        provenance={"source": "local_plugin", "candidateId": "candidate-1"},
        identity={"anchor": "stable"},
    )
    latest = {
        **first,
        "summary": "Confirmed newer high severity assessment",
        "severity": {"level": "high"},
    }
    excluded = {
        **latest,
        "summary": "Excluded revision",
        "locations": [{"path": "unselected/example.py", "startLine": 1}],
    }
    worker = save_worker(
        tmp_path,
        "reviewer",
        [saved_draft("identity-scan", findings=[row]) for row in (first, latest)],
        saved_draft("identity-scan", findings=[excluded]),
    )
    sort_checkpoint_entries(monkeypatch, reverse=reverse_checkpoints)
    binding = saved_binding("scoped_path")
    binding["target"]["targetId"] = "synthetic"
    binding["scope"]["includePaths"] = ["src"]
    frozen = None
    original = None
    for _ in range(2):
        warnings = []
        documents = saved_results.merge_saved_results(
            tmp_path,
            "identity-scan",
            binding,
            [worker],
            warnings,
            stopped=True,
            reason="Synthetic interruption",
            frozen_source_digests=frozen,
        )
        assert documents is not None
        findings = documents[1]["findings"]
        assert len(findings) == 1
        assert findings[0]["summary"] == latest["summary"]
        assert findings[0]["severity"] == latest["severity"]
        assert any(
            row["summary"] == first["summary"]
            for row in findings[0]["provenance"]["previousFindings"]
        )
        assert warnings == ["Skipped out-of-scope finding from reviewer/result.json."]
        assert "completeness" not in documents[2]
        if original is not None:
            assert documents == original
        original = documents
        frozen = documents[0]["scan"]["preservedSources"]


@pytest.fixture
def saved_report():
    return saved_finding("First review", summary="Retain the saved result.")
