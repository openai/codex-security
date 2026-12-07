"""Replay frozen checkpoint selections across late changes, tied timestamps, and explicit recovery."""

from __future__ import annotations

import copy
import json
import os
import sys
import uuid
from pathlib import Path

import pytest
from test_workbench_standard_deep_results import (
    accepted_standard_worker,
    deep_scan_fixture,
    write_saved_parent,
)
from workbench_test_support import (
    archive_finding,
    empty_target_scan,
    fail_deep_scan,
    get_scan,
    merge_interrupted,
    pending_review,
    preserve_scan_results,
    read_review_state,
    replay_saved_results,
    review_surface,
    run_workbench,
    saved_binding,
    saved_discovery_worker,
    saved_draft,
    scan_command,
    select_checkpoint,
    write_checkpoint,
    write_completed_contract,
    write_deep_contract,
    write_draft_checkpoint,
    write_frozen_source,
    write_result_draft,
    write_selected_checkpoint,
)
from workbench_test_support import review_drafts as drafts

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import finalize_scan_contract
import workbench_saved_results as saved


def source_layout(root, layout):
    if layout == "parent":
        return root, []
    output = root / "worker" / "output"
    output.mkdir(parents=True)
    if layout == "archived":
        return output.parent / "attempts" / "attempt-01", [
            saved_discovery_worker(output, attempt=2)
        ]
    return output, [saved_discovery_worker(output)]


def replayed(root, scan_id, binding, workers=(), *, stopped=True):
    sources = {path: path.read_bytes() for path in root.rglob("*.json")}
    first = merge_interrupted(saved, root, scan_id, binding, workers, stopped=stopped)
    replay = replay_saved_results(saved, first, root, scan_id, binding, workers, stopped=stopped)
    repeated = replay_saved_results(saved, replay, root, scan_id, binding, workers, stopped=stopped)
    assert first[1:] == replay[1:] == repeated[1:]
    assert all(path.read_bytes() == content for path, content in sources.items())
    return first


@pytest.mark.parametrize(
    ("selection", "has_result"), [("same", True), ("reopened", False), ("reopened", True)]
)
def test_late_head_changes_require_explicit_recovery(
    tmp_path: Path, selection: str, has_result: bool
) -> None:
    state, codex_home, _, scan_dir, scan_id = deep_scan_fixture(tmp_path)
    worker_id, result = accepted_standard_worker(state, codex_home, scan_dir, scan_id)
    pending, closed = drafts(scan_id)
    reopened = write_checkpoint(result.parent / "checkpoints", pending)
    completed = write_checkpoint(result.parent / "checkpoints", closed)
    os.utime(reopened, ns=(100, 100))
    os.utime(completed, ns=(150, 150))
    if has_result:
        write_result_draft(result, pending, mtime_ns=100)
    else:
        result.unlink()
    select_checkpoint(result.parent, completed, mtime_ns=200)
    environment = {"CODEX_HOME": str(codex_home)}
    fail_deep_scan(state, codex_home, scan_id, deep_status="failed")
    manifest_path = scan_dir / "scan-manifest.json"
    first_manifest = manifest_path.read_bytes()
    frozen = json.loads(first_manifest)["scan"]["preservedSources"]
    assert any("/checkpoint-heads/" in path for path in frozen)
    assert not any(path.endswith("checkpoint-head.json") for path in frozen)
    assert not any(
        row["id"] in {"review", f"{worker_id}/review"}
        or row.get("provenance", {}).get("sourceId") == "review"
        for row in read_review_state(state, scan_dir)["deferred"]
    )
    assert get_scan(state, scan_id)["scan"]["resultsRecoveryNeeded"] is False

    select_checkpoint(
        result.parent, reopened if selection == "reopened" else completed, mtime_ns=300
    )
    snapshots = list((result.parent / "checkpoint-heads").iterdir())
    assert get_scan(state, scan_id)["scan"]["resultsRecoveryNeeded"] is True
    assert list((result.parent / "checkpoint-heads").iterdir()) == snapshots
    preserve_scan_results(state, scan_id, "standard-worker-thread", environment=environment)
    assert manifest_path.read_bytes() == first_manifest
    recovered = scan_command(state, "recover-scan-results", scan_id, environment=environment)
    assert recovered["scan"]["resultsRecoveryNeeded"] is False
    coverage = read_review_state(state, scan_dir)
    expected = {"id": "review", "reason": "Review remains."}
    if has_result:
        expected.update(
            id=f"{worker_id}-attempt-1-deferred-1",
            provenance={"workerId": worker_id, "attempt": 1, "sourceId": "review"},
        )
    else:
        expected.update(id=f"{worker_id}/review", workerId=worker_id)
    assert (expected in coverage["deferred"]) is (selection == "reopened")
    published = manifest_path.read_bytes()
    scan_command(state, "recover-scan-results", scan_id, environment=environment)
    assert manifest_path.read_bytes() == published
    assert get_scan(state, scan_id)["scan"]["resultsRecoveryNeeded"] is False


@pytest.fixture
def checkpoint_scan():
    scan_id = "head-observation"
    pending, closed = drafts(scan_id)
    binding = saved_binding("deep_repository", repository="synthetic")
    return scan_id, pending, closed, binding


def test_frozen_parent_replay_ignores_nonreference_ancestry(tmp_path, checkpoint_scan):
    scan_id, pending, _, binding = checkpoint_scan
    older = saved_draft(scan_id, complete=False)
    older["previousParentCheckpoints"] = []
    older["coverage"]["openQuestions"] = [{"question": "Earlier parent question."}]
    checkpoint = write_checkpoint(tmp_path / "checkpoints", older, mtime_ns=100)
    pending["previousParentCheckpoints"] = [checkpoint.relative_to(tmp_path).as_posix(), []]
    write_checkpoint(tmp_path / "checkpoints", pending, mtime_ns=200)
    originals = {path: path.read_bytes() for path in (tmp_path / "checkpoints").iterdir()}
    warnings = []
    first = merge_interrupted(saved, tmp_path, scan_id, binding, [], warnings)
    assert warnings == []
    assert {path.relative_to(tmp_path).as_posix() for path in originals} <= first[0]["scan"][
        "preservedSources"
    ].keys()
    replay = replay_saved_results(saved, first, tmp_path, scan_id, binding)
    repeated = replay_saved_results(saved, replay, tmp_path, scan_id, binding)
    for result in (first, replay, repeated):
        assert pending["coverage"]["deferred"][0] in result[2]["deferred"]
    assert replay[2] == repeated[2]
    assert replay[0]["scan"]["complete"] is True
    assert replay[2]["openQuestions"] == older["coverage"]["openQuestions"]
    assert all(path.read_bytes() == original for path, original in originals.items())


@pytest.mark.parametrize("has_canonical", [False, True])
def test_recovery_keeps_one_surface_with_optional_empty_receipts(
    tmp_path: Path, checkpoint_scan, has_canonical: bool
) -> None:
    scan_id, _, _, binding = checkpoint_scan
    surface = {"id": "api", "label": "API", "disposition": "needs_follow_up"}
    draft = saved_draft(scan_id, surfaces=[surface])
    write_selected_checkpoint(tmp_path, draft, head_mtime_ns=50)
    if has_canonical:
        canonical = copy.deepcopy(draft)
        canonical["coverage"]["surfaces"][0]["receiptRefs"] = []
        write_saved_parent(tmp_path, canonical, 100)
    result = replayed(tmp_path, scan_id, binding)
    assert result[2]["surfaces"] == [{**surface, "receiptRefs": []}]


@pytest.mark.parametrize(("mode", "retain_pending"), [("repository", False), ("branch_diff", True)])
def test_file_authored_resolution_can_leave_manifest_unchanged(
    tmp_path: Path, checkpoint_scan, mode: str, retain_pending: bool
) -> None:
    scan_id, _, _, binding = checkpoint_scan
    binding["coverageMode"] = mode
    if mode == "branch_diff":
        binding["allowedTargetKinds"] = ["git_diff"]
        binding["target"] = {
            "kind": "git_diff",
            "repository": "synthetic",
            "baseRevision": "a" * 40,
            "headRevision": "b" * 40,
        }
    independent = {"id": "file-review", "reason": "Independent review remains."}
    pending = saved_draft(
        scan_id, deferred=[{"candidateId": "candidate", "reason": "Review remains."}, independent]
    )
    write_checkpoint(tmp_path / "checkpoints", pending, mtime_ns=200)
    completed = saved_draft(
        scan_id,
        deferred=[independent] if retain_pending else [],
        surfaces=[
            {
                "id": "candidate",
                "candidateId": "candidate",
                "label": "Candidate",
                "disposition": "rejected",
            }
        ],
        complete=True,
    )
    write_saved_parent(tmp_path, completed, 300)
    manifest = tmp_path / "scan-manifest.json"
    os.utime(manifest, ns=(100, 100))
    warnings = []
    result = saved.merge_saved_results(
        tmp_path, scan_id, binding, [], warnings, stopped=False, reason=""
    )
    # Headless file-authored documents replace their older checkpoint coverage.

    assert result[2]["deferred"] == ([independent] if retain_pending else [])
    assert warnings == []


@pytest.mark.parametrize("update", [{"reason": ""}, {"paths": [1]}, {"reason": "Updated review."}])
def test_file_authored_deferred_update_preserves_valid_checkpoint_evidence(
    tmp_path: Path, checkpoint_scan, update: dict
) -> None:
    scan_id, pending, _, binding = checkpoint_scan
    pending["complete"] = False
    write_checkpoint(tmp_path / "checkpoints", pending, mtime_ns=100)
    current = copy.deepcopy(pending)
    current["coverage"]["deferred"][0].update(update)
    write_saved_parent(tmp_path, current, 200)
    warnings: list[str] = []
    _, _, coverage = merge_interrupted(saved, tmp_path, scan_id, binding, [], warnings)
    finalize_scan_contract._recover_unsealed_coverage(
        coverage,
        Path(saved.__file__).resolve().parent.parent / "schemas",
        tmp_path,
        warnings,
        [],
    )
    expected = "Updated review." if update.get("reason") == "Updated review." else "Review remains."
    assert [row["reason"] for row in coverage["deferred"] if row["id"] != "scan-stopped"] == [
        expected
    ]


@pytest.mark.parametrize(
    ("layout", "anonymous", "linked"),
    [
        ("parent", True, True),
        ("worker", True, False),
        ("worker", False, True),
        ("archived", True, True),
    ],
)
def test_recovery_preserves_accepted_generic_surface_closeout(
    tmp_path: Path, checkpoint_scan, layout: str, anonymous: bool, linked: bool
) -> None:
    scan_id, _, _, binding = checkpoint_scan
    directory, workers = source_layout(tmp_path, layout)
    surface = {"id": "api", "label": "API", "disposition": "needs_follow_up"}
    task = {"id": "review", "reason": "Review remains."}
    if linked:
        task["surfaceIds"] = ["api"]
    pending = saved_draft(scan_id, surfaces=[surface], deferred=[task])
    legacy = copy.deepcopy(pending)
    if anonymous:
        legacy["coverage"]["surfaces"][0].pop("id")
    write_checkpoint(directory / "checkpoints", legacy, mtime_ns=100)
    # A prior writer returned the assigned surface ID, but its checkpoint was anonymous.
    published = copy.deepcopy(pending)
    published["coverage"]["surfaces"][0]["receiptRefs"] = []
    if layout == "parent":
        write_saved_parent(directory, published, 150)
    else:
        result = directory / "result.json"
        write_result_draft(result, published, mtime_ns=150)
    closed_surface = {**surface, "disposition": "no_issue_found", "receiptRefs": []}
    closed = saved_draft(
        scan_id,
        surfaces=[closed_surface],
        closures=[{"id": "review", "reason": "Review completed."}],
        complete=True,
    )
    write_selected_checkpoint(directory, closed, mtime_ns=200, head_mtime_ns=300)
    result = replayed(tmp_path, scan_id, binding, workers)
    assert result[2]["surfaces"] == [closed_surface]
    assert result[2]["deferred"] == [{"id": "scan-stopped", "reason": "interrupted"}]


@pytest.mark.parametrize(
    ("identity", "complete", "closure"),
    [(["review"], False, True), ({"name": "review"}, True, False)],
)
def test_malformed_parent_deferred_id_reaches_existing_recovery_diagnostics(
    tmp_path: Path, checkpoint_scan, identity, complete: bool, closure: bool
) -> None:
    scan_id, pending, _, binding = checkpoint_scan
    pending["complete"] = False
    write_checkpoint(tmp_path / "checkpoints", pending, mtime_ns=100)
    current = copy.deepcopy(pending)
    current["complete"] = complete
    current["coverage"]["deferred"][0]["id"] = identity
    if closure:
        current["coverage"]["resolvedDeferred"] = [
            {"id": "finished", "reason": "Independent review completed."}
        ]
    write_saved_parent(tmp_path, current, 200)
    result = replayed(tmp_path, scan_id, binding)
    coverage = result[2]
    assert current["coverage"]["deferred"][0] in coverage["deferred"]
    warnings: list[str] = []
    finalize_scan_contract._recover_unsealed_coverage(
        coverage,
        Path(saved.__file__).resolve().parent.parent / "schemas",
        tmp_path,
        warnings,
        [],
    )
    assert warnings
    assert all(isinstance(row["id"], str) for row in coverage["deferred"])


@pytest.mark.parametrize(
    ("layout", "rewrite"), [("parent", True), ("worker", False), ("archived", True)]
)
def test_recovery_preserves_distinct_legacy_tasks_with_one_id(
    tmp_path: Path, checkpoint_scan, layout: str, rewrite: bool
) -> None:
    scan_id, _, _, binding = checkpoint_scan
    directory, workers = source_layout(tmp_path, layout)
    tasks = [
        {"id": "review", "reason": "Review API.", "paths": ["api.py"]},
        {"id": "review", "reason": "Review worker.", "paths": ["worker.py"]},
    ]
    legacy = saved_draft(scan_id, deferred=tasks)
    write_checkpoint(directory / "checkpoints", legacy, mtime_ns=100)
    if rewrite:
        rewritten = saved_draft(scan_id, deferred=tasks[:1])
        write_checkpoint(directory / "checkpoints", rewritten, mtime_ns=150)
    closed = saved_draft(
        scan_id, closures=[{"id": "review", "reason": "API reviewed."}], complete=True
    )
    write_selected_checkpoint(directory, closed, mtime_ns=200, head_mtime_ns=300)
    result = replayed(tmp_path, scan_id, binding, workers)
    retained = [row for row in result[2]["deferred"] if row["id"] != "scan-stopped"]
    assert [{key: value for key, value in row.items() if key != "id"} for row in retained] == [
        {key: value for key, value in row.items() if key != "id"} for row in tasks
    ]
    assert not result[2].get("resolvedDeferred")


@pytest.mark.parametrize(
    ("layout", "alias", "outcome", "rewrite"),
    [
        ("parent", "id", "reported", False),
        ("worker", "candidateId", "reported", True),
        ("archived", "id", "rejected", True),
        ("parent", "candidateId", "rejected", True),
        ("worker", "id", "rejected", False),
        ("archived", "candidateId", "reported", False),
    ],
)
def test_recovery_keeps_generic_work_that_collides_with_candidate_aliases(
    tmp_path: Path, checkpoint_scan, layout: str, alias: str, outcome: str, rewrite: bool
) -> None:
    scan_id, _, _, binding = checkpoint_scan
    binding["target"]["targetId"] = "synthetic-target"
    directory, workers = source_layout(tmp_path, layout)
    candidate = {
        "id": "candidate-task",
        "candidateId": "candidate-a",
        "reason": "Review candidate.",
    }
    generic = pending_review(
        candidate[alias], "Independent generic review remains.", "generic-surface"
    )
    other = pending_review("other-review", "Other review.", "generic-surface")
    surface = {"id": "generic-surface", "label": "Generic review", "disposition": "needs_follow_up"}
    pending = saved_draft(scan_id, deferred=[generic, candidate, other], surfaces=[surface])
    write_checkpoint(directory / "checkpoints", pending, mtime_ns=100)
    if rewrite:
        write_draft_checkpoint(directory, scan_id, deferred=[candidate, other], mtime_ns=150)
    terminal = saved_draft(
        scan_id,
        closures=[{"id": "other-review", "reason": "Other review completed."}],
        surfaces=[
            {**surface, "disposition": "no_issue_found"},
            {
                "id": "candidate-surface",
                "candidateId": "candidate-a",
                "label": "Candidate",
                "disposition": outcome,
            },
        ],
        complete=True,
    )
    if outcome == "reported":
        finding = archive_finding("app.py")
        finding.setdefault("extensions", {})["candidateId"] = "candidate-a"
        terminal["findings"] = [finding]
    write_selected_checkpoint(directory, terminal, mtime_ns=200, head_mtime_ns=300)
    result = replayed(tmp_path, scan_id, binding, workers)
    pending_surfaces = [
        row
        for row in result[2]["surfaces"]
        if row["label"] == "Generic review" and row["disposition"] == "needs_follow_up"
    ]
    assert len(pending_surfaces) == 1
    assert [row for row in result[2]["deferred"] if row["id"] != "scan-stopped"] == [
        {**generic, "surfaceIds": [pending_surfaces[0]["id"]]}
    ]
    assert any(
        row.get("candidateId") == "candidate-a" and row["disposition"] == outcome
        for row in result[2]["surfaces"]
    )
    assert bool(result[1]["findings"]) is (outcome == "reported")


@pytest.mark.parametrize(
    ("layout", "evidence"),
    [
        ("worker", "malformed"),
        ("worker", "valid"),
        ("result", "missing"),
        ("result", "valid"),
        ("result", "unrelated"),
        ("archived", "unrelated"),
        ("archived", "valid"),
    ],
)
def test_reported_surface_requires_its_own_valid_candidate_finding(
    tmp_path: Path, checkpoint_scan, layout: str, evidence: str
) -> None:
    scan_id, _, _, binding = checkpoint_scan
    binding["target"]["targetId"] = "synthetic-target"
    directory, workers = source_layout(tmp_path, layout)
    pending = saved_draft(
        scan_id,
        deferred=[{"id": "candidate-task", "candidateId": "candidate-a", "reason": "Review."}],
    )
    write_checkpoint(directory / "checkpoints", pending, mtime_ns=100)
    terminal = saved_draft(
        scan_id,
        complete=True,
        surfaces=[
            {
                "id": "candidate-surface",
                "candidateId": "candidate-a",
                "label": "Candidate review",
                "disposition": "reported",
            }
        ],
    )
    if layout == "result":
        terminal["coverage"]["deferred"] = copy.deepcopy(pending["coverage"]["deferred"])
    if evidence != "missing":
        finding = archive_finding("app.py")
        finding.setdefault("extensions", {})["candidateId"] = (
            "candidate-b" if evidence == "unrelated" else "candidate-a"
        )
        if evidence == "malformed":
            finding.pop("title")
        terminal["findings"] = [finding]
    completed = write_checkpoint(directory / "checkpoints", terminal, mtime_ns=200)
    if layout == "result":
        result = directory / "result.json"
        write_result_draft(result, terminal, mtime_ns=300)
    else:
        select_checkpoint(directory, completed, mtime_ns=300)
    result = replayed(tmp_path, scan_id, binding, workers)
    pending_candidates = {
        row.get("candidateId") for row in result[2]["deferred"] if isinstance(row, dict)
    }
    assert ("candidate-a" in pending_candidates) is (evidence != "valid")
    assert bool(result[1]["findings"]) is (evidence != "missing")


@pytest.mark.parametrize(
    ("command", "complete"),
    [
        ("complete-scan", False),
        ("prepare-scan-completion", False),
        ("complete-scan", None),
        ("prepare-scan-completion", True),
    ],
)
def test_completion_checks_selected_parent_checkpoint(
    tmp_path: Path, command: str, complete: bool | None
) -> None:
    state, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    write_completed_contract(scan_dir, scan_id, target, relative_path="app.py")
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"]["complete"] = complete is False
    manifest["scan"]["scope"]["limitations"] = ["The dependency boundary is still unreviewed."]
    manifest["scan"]["threatModel"] = {"summary": "The earlier threat model."}
    manifest_path.write_text(json.dumps(manifest))
    coverage = read_review_state(state, scan_dir)
    if complete is False:
        coverage.update(deferred=[{"id": "review", "reason": "Review reopened."}])
    draft = {
        "scanId": scan_id,
        "findings": json.loads((scan_dir / "findings.json").read_text())["findings"],
        "coverage": coverage,
        "scope": {"limitations": ["Only static analysis was performed."]},
        "threatModel": {"summary": "The reviewed threat model."},
    }
    if complete is not None:
        draft["complete"] = complete
    artifacts = ("scan-manifest.json", "findings.json", "coverage.json")
    for name in artifacts:
        os.utime(scan_dir / name, ns=(100, 100))
    write_selected_checkpoint(scan_dir, draft, mtime_ns=200, head_mtime_ns=300)
    original = {
        name: (scan_dir / name).read_bytes() for name in (*artifacts, "checkpoint-head.json")
    }
    checkpoint_files = {
        path.relative_to(scan_dir)
        for directory in ("checkpoints", "checkpoint-heads")
        for path in (scan_dir / directory).glob("*.json")
    }

    result = scan_command(state, command, scan_id, check=False)

    scan = get_scan(state, scan_id)["scan"]
    if complete is False:
        assert result["returncode"] != 0
        assert "The latest saved scan draft is incomplete" in result["stderr"]
        assert scan["progress"]["status"] == "running"
        assert {name: (scan_dir / name).read_bytes() for name in original} == original
        assert (scan_dir / "checkpoint-head.json").stat().st_mtime_ns == 300
        assert {
            path.relative_to(scan_dir)
            for directory in ("checkpoints", "checkpoint-heads")
            for path in (scan_dir / directory).glob("*.json")
        } == checkpoint_files
    else:
        assert result["returncode"] == 0, result["stderr"]
        assert scan["progress"]["status"] == (
            "complete" if command == "complete-scan" else "running"
        )
        completed = json.loads(manifest_path.read_text())["scan"]
        assert completed.get("complete", True) is True
        assert completed["artifacts"]
        assert completed["scope"] == {**manifest["scan"]["scope"], **draft["scope"]}
        assert completed["threatModel"] == draft["threatModel"]
        assert completed["target"] == manifest["scan"]["target"]


@pytest.mark.parametrize(
    ("stopped", "complete"), [(True, False), (True, True), (False, None), (False, False)]
)
def test_selected_parent_retains_semantic_context_through_frozen_recovery(
    tmp_path: Path, checkpoint_scan, stopped: bool, complete: bool | None
) -> None:
    scan_id, _, closed, binding = checkpoint_scan
    closed["complete"] = complete is False
    write_saved_parent(tmp_path, closed, 100)
    manifest_path = tmp_path / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"].update(
        target=binding["target"],
        scope={**binding["scope"], "limitations": ["The earlier limitation."]},
        threatModel={"summary": "The earlier threat model."},
    )
    manifest_path.write_text(json.dumps(manifest))
    pending = {"id": "review", "reason": "Review reopened."}
    selected = saved_draft(
        scan_id, complete=complete, deferred=[pending] if complete is False else []
    )
    if complete is None:
        selected.pop("complete")
    selected["scope"] = {
        "includePaths": ["stale-path"],
        "excludePaths": ["stale-exclusion"],
        "limitations": ["Only static analysis was performed."],
    }
    selected["threatModel"] = {
        "summary": "The reviewed threat model.",
        "assumptions": ["The caller controls request fields."],
    }
    for name in ("scan-manifest.json", "findings.json", "coverage.json"):
        os.utime(tmp_path / name, ns=(100, 100))
    write_selected_checkpoint(tmp_path, selected, mtime_ns=200, head_mtime_ns=300)
    first = merge_interrupted(saved, tmp_path, scan_id, binding, stopped=stopped)
    replay = replay_saved_results(saved, first, tmp_path, scan_id, binding, stopped=stopped)
    repeated = replay_saved_results(saved, replay, tmp_path, scan_id, binding, stopped=stopped)
    for result in (first, replay, repeated):
        scan = result[0]["scan"]
        assert scan.get("complete", True) is (complete is not False)
        assert (pending in result[2]["deferred"]) is (complete is False)
        assert scan["threatModel"] == selected["threatModel"]
        assert scan["scope"] == {**selected["scope"], **binding["scope"]}
        assert scan["target"] == binding["target"]


@pytest.mark.parametrize("layout", ["parent", "worker", "archived"])
def test_frozen_observations_survive_live_head_changes(
    tmp_path: Path, checkpoint_scan, layout: str
) -> None:
    scan_id, pending, closed, binding = checkpoint_scan
    directory, workers = source_layout(tmp_path, layout)
    completed = write_checkpoint(directory / "checkpoints", closed)
    reopened = write_checkpoint(directory / "checkpoints", pending)
    os.utime(completed, ns=(100, 100))
    os.utime(reopened, ns=(200, 200))
    select_checkpoint(directory, completed, mtime_ns=300)

    def merge(frozen=None):
        return merge_interrupted(
            saved, tmp_path, scan_id, binding, workers, frozen_source_digests=frozen
        )

    first = merge()
    frozen = first[0]["scan"]["preservedSources"]
    snapshot = next(path for path in frozen if "/checkpoint-heads/" in f"/{path}")
    assert pending["coverage"]["deferred"][0] not in first[2]["deferred"]
    for checkpoint in (reopened, completed):
        select_checkpoint(directory, checkpoint, mtime_ns=400)
        replay = merge(frozen)
        assert replay[2] == first[2]
    legacy = {
        path: digest
        for path, digest in frozen.items()
        if path != snapshot and not path.startswith("source-order/")
    }
    assert pending["coverage"]["deferred"][0] in merge(legacy)[2]["deferred"]
    observation = json.loads((tmp_path / snapshot).read_text())
    observation["observedAtNs"] = str(int(observation["observedAtNs"]) + 1)
    (tmp_path / snapshot).write_text(json.dumps(observation))
    with pytest.raises(
        saved.ContractError, match="Frozen stopped-scan checkpoint set is incomplete"
    ):
        merge(frozen)


def test_multiple_parent_observations_keep_latest_selection_and_pending_ties(
    tmp_path: Path, checkpoint_scan
) -> None:
    scan_id, pending, closed, binding = checkpoint_scan
    completed = write_checkpoint(tmp_path / "checkpoints", closed)
    reopened = write_checkpoint(tmp_path / "checkpoints", pending)
    os.utime(completed, ns=(100, 100))
    os.utime(reopened, ns=(200, 200))
    for checkpoint, observed in ((completed, 300), (reopened, 400), (completed, 500)):
        select_checkpoint(tmp_path, checkpoint, mtime_ns=observed)
        saved._capture_saved_source(tmp_path, "checkpoint-head.json", scan_id)
    first = merge_interrupted(saved, tmp_path, scan_id, binding)
    assert pending["coverage"]["deferred"][0] not in first[2]["deferred"]
    select_checkpoint(tmp_path, reopened, mtime_ns=500)
    tied = merge_interrupted(saved, tmp_path, scan_id, binding)
    assert pending["coverage"]["deferred"][0] in tied[2]["deferred"]
    replay = replay_saved_results(saved, tied, tmp_path, scan_id, binding, [], stopped=True)
    assert replay[2] == tied[2]


def test_head_snapshot_reads_content_and_time_from_one_descriptor(
    tmp_path: Path, checkpoint_scan, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_id, pending, closed, _ = checkpoint_scan
    completed = write_checkpoint(tmp_path / "checkpoints", closed)
    reopened = write_checkpoint(tmp_path / "checkpoints", pending)
    observed = 1_700_000_000_000_000_001
    select_checkpoint(tmp_path, completed, mtime_ns=observed)
    replacement = tmp_path / "replacement.json"
    replacement.write_text(json.dumps({"checkpoint": reopened.name}))
    os.utime(replacement, ns=(observed + 1, observed + 1))
    open_file = finalize_scan_contract.open_scan_local_file_descriptor

    def replace_after_open(scan_dir, relative, context):
        descriptor = open_file(scan_dir, relative, context)
        if relative == "checkpoint-head.json":
            replacement.replace(scan_dir / relative)
        return descriptor

    monkeypatch.setattr(
        finalize_scan_contract, "open_scan_local_file_descriptor", replace_after_open
    )
    captured = saved._capture_saved_source(tmp_path, "checkpoint-head.json", scan_id)
    snapshot = next(path for path in captured if path.startswith("checkpoint-heads/"))
    assert json.loads((tmp_path / snapshot).read_text()) == {
        "checkpoint": completed.name,
        "observedAtNs": str(observed),
    }


def test_legacy_live_head_sources_convert_their_recorded_observation(
    tmp_path: Path, checkpoint_scan
) -> None:
    scan_id, pending, closed, binding = checkpoint_scan
    checkpoint = write_frozen_source(tmp_path / "checkpoints", closed, mtime_ns=100)
    select_checkpoint(tmp_path, checkpoint, mtime_ns=200)
    paths = [checkpoint.relative_to(tmp_path).as_posix(), "checkpoint-head.json"]
    frozen = {
        paths[0]: checkpoint.stem,
        paths[1]: "7caf276f510c03e730dc67db981d9b885721b4a18858a2d1e734b485b64325da",
    }
    first = merge_interrupted(saved, tmp_path, scan_id, binding, frozen_source_digests=frozen)
    assert first is not None
    assert pending["coverage"]["deferred"][0] not in first[2]["deferred"]
    published = first[0]["scan"]["preservedSources"]
    assert "checkpoint-head.json" not in published
    assert published[paths[0]] == frozen[paths[0]]
    assert (
        saved._read_saved_result(tmp_path, "checkpoint-head.json", scan_id)[1]
        == frozen["checkpoint-head.json"]
    )
    snapshot = next(path for path in published if path.startswith("checkpoint-heads/"))
    assert json.loads((tmp_path / snapshot).read_text()) == {
        "checkpoint": checkpoint.name,
        "observedAtNs": "200",
    }
    select_checkpoint(tmp_path, checkpoint, mtime_ns=300)
    with pytest.raises(
        saved.ContractError, match="Frozen stopped-scan checkpoint set is incomplete"
    ):
        merge_interrupted(saved, tmp_path, scan_id, binding, frozen_source_digests=frozen)
    replayed = replay_saved_results(saved, first, tmp_path, scan_id, binding, [], stopped=True)
    assert replayed[2] == first[2]


@pytest.mark.parametrize(
    ("destination", "head_time"),
    [
        ("findings.json", 200),
        ("findings.json", 50),
        ("findings.json", 100),
        ("scan-manifest.json", 200),
    ],
)
def test_parent_head_selection_matches_frozen_publication_retry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    head_time: int,
    destination: str,
) -> None:

    from workbench_test_support import call_workbench

    state, codex_home, target, scan_dir, scan_id = deep_scan_fixture(tmp_path)
    worker_id, worker_result = accepted_standard_worker(state, codex_home, scan_dir, scan_id)
    worker = json.loads(worker_result.read_text())
    child_work = {"id": "child-review", "reason": "Worker review remains."}
    worker["coverage"].update(deferred=[child_work])
    worker_result.write_text(json.dumps(worker))

    contract = tmp_path / "contract"
    contract.mkdir()
    initial = write_deep_contract(contract, scan_id, target, relative_path="app.py")
    _, findings, _ = finalize_scan_contract.finalize_scan(contract)
    (finding,) = findings["findings"]
    finding["provenance"]["workerId"] = worker_id
    finding["extensions"] = {"candidateId": "candidate-review"}
    initial["findings"]["findings"] = [finding]
    initial["manifest"] = {
        "scan": {
            "target": initial["manifest"]["scan"]["target"],
            "scope": initial["manifest"]["scan"]["scope"],
            "complete": False,
        }
    }
    parent_work = {"id": "parent-review", "reason": "Parent review remains."}
    reported = review_surface(
        "candidate-surface", "Candidate review", "reported", candidate_id="candidate-review"
    )
    initial["coverage"].update(surfaces=[reported], deferred=[parent_work])
    staged_dir = scan_dir / "drafts"
    staged_dir.mkdir()
    staged = staged_dir / f"{uuid.uuid4()}.json"
    staged.write_text(json.dumps(initial))
    write_args = ("write-scan-draft", "--scan-id", scan_id, "--draft-path", str(staged))
    run_workbench(state, *write_args, environment={"CODEX_HOME": str(codex_home)})
    original_head = json.loads((scan_dir / "checkpoint-head.json").read_text())
    original_checkpoint = scan_dir / "checkpoints" / original_head["checkpoint"]
    os.utime(original_checkpoint, ns=(100, 100))
    for filename in ("findings.json", "scan-manifest.json"):
        os.utime(scan_dir / filename, ns=(100, 100))
    select_checkpoint(scan_dir, original_checkpoint, mtime_ns=100)

    terminal = copy.deepcopy(initial)
    terminal["manifest"]["scan"].pop("complete")
    terminal["findings"]["findings"] = []
    rejected = {**reported, "disposition": "rejected", "finding": finding}
    terminal["coverage"].update(deferred=[], surfaces=[rejected])
    staged.write_text(json.dumps(terminal))
    write_bytes = saved.write_scan_local_bytes

    def fail_canonical_write(root, relative, contents):
        if relative == destination:
            raise OSError("injected canonical write failure")
        write_bytes(root, relative, contents)

    with monkeypatch.context() as patch:
        patch.setattr(saved, "write_scan_local_bytes", fail_canonical_write)
        with pytest.raises(OSError, match="injected canonical write failure"):
            call_workbench(state, *write_args, environment={"CODEX_HOME": str(codex_home)})
    terminal_head = json.loads((scan_dir / "checkpoint-head.json").read_text())
    terminal_checkpoint = scan_dir / "checkpoints" / terminal_head["checkpoint"]
    assert terminal_checkpoint != original_checkpoint
    os.utime(terminal_checkpoint, ns=(head_time, head_time))
    select_checkpoint(scan_dir, terminal_checkpoint, mtime_ns=head_time)
    assert read_review_state(state, scan_dir) == initial["coverage"]

    first = []

    def fail_publication(prepared, *, projection_warnings=None):
        first.append(copy.deepcopy((prepared.findings, prepared.coverage)))
        raise OSError("injected stopped publication failure")

    with monkeypatch.context() as patch:
        patch.setattr(saved, "_write_prepared_scan_finalization", fail_publication)
        call_workbench(
            state, "cancel-scan", "--scan-id", scan_id, environment={"CODEX_HOME": str(codex_home)}
        )
    assert len(first) == 1
    preserve_scan_results(
        state, scan_id, "standard-worker-thread", environment={"CODEX_HOME": str(codex_home)}
    )
    replay = (
        json.loads((scan_dir / "findings.json").read_text()),
        read_review_state(state, scan_dir),
    )
    projected_child_work = {
        **child_work,
        "id": f"{worker_id}-attempt-1-deferred-1",
        "provenance": {"workerId": worker_id, "attempt": 1, "sourceId": child_work["id"]},
    }
    findings, coverage = replay
    assert findings["findings"] == first[0][0]["findings"]
    assert coverage == first[0][1]
    assert [row for row in coverage["deferred"] if row["reason"] == child_work["reason"]] == [
        projected_child_work
    ]
    assert (parent_work in coverage["deferred"]) is (head_time <= 100)
    if head_time <= 100:
        (retained,) = findings["findings"]
        for field in ("findingId", "occurrenceId", "fingerprints", "identity", "provenance"):
            assert retained[field] == finding[field]
    else:
        assert findings["findings"] == []
        assert any(
            row.get("disposition") == "rejected" and row.get("candidateId") == "candidate-review"
            for row in coverage["surfaces"]
        )


def test_worker_result_tracks_selected_coverage_within_its_attempt(tmp_path, checkpoint_scan):
    scan_id, _, _, binding = checkpoint_scan
    existing = review_surface("existing", "Existing", "no_issue_found")
    before = review_surface("api", "API")
    after = {**before, "disposition": "no_issue_found"}
    added = review_surface("new", "Newly reviewed", "no_issue_found")
    excluded = {"id": "excluded", "pattern": "vendor/**", "reason": "Awaiting review."}
    result = saved_draft(scan_id, surfaces=[existing, before], complete=True)
    result["coverage"].update(
        openQuestions=[{"question": "Is the API review complete?"}], explicitExclusions=[excluded]
    )
    selected = saved_draft(scan_id, surfaces=[existing, after, added], complete=True)
    selected["coverage"].update(
        openQuestions=[{"question": "Should we review dependencies?"}],
        explicitExclusions=[
            {**excluded, "reason": "Reviewed dependency scope."},
            {"id": "docs", "pattern": "docs/**", "reason": "No code."},
        ],
    )
    output = tmp_path / "worker"
    output.mkdir()
    archived = output / "attempts" / "attempt-1"
    stale = saved_draft(
        scan_id, surfaces=[review_surface("api", "Previous attempt")], complete=True
    )
    write_selected_checkpoint(archived, stale, mtime_ns=200, head_mtime_ns=500)
    workers = [saved_discovery_worker(output, attempt=2)]
    write_result_draft(output / "result.json", result, mtime_ns=200)
    write_draft_checkpoint(
        output,
        scan_id,
        complete=True,
        surfaces=[review_surface("other", "Unselected")],
        mtime_ns=600,
    )

    def review():
        return replayed(tmp_path, scan_id, binding, workers)[2]

    def expect(draft):
        actual = review()
        expected = draft["coverage"]
        assert actual["surfaces"] == expected["surfaces"]
        assert actual.get("openQuestions", []) == expected.get("openQuestions", [])
        assert actual["explicitExclusions"] == expected["explicitExclusions"]

    expect(result)
    checkpoint = write_checkpoint(output / "checkpoints", selected, mtime_ns=100)
    select_checkpoint(output, checkpoint, mtime_ns=100)
    expect(result)
    select_checkpoint(output, checkpoint, mtime_ns=200)
    expect(selected)
    select_checkpoint(output, checkpoint, mtime_ns=250)
    expect(selected)
    partial = saved_draft(scan_id, surfaces=[after], complete=False)
    write_selected_checkpoint(output, partial, mtime_ns=200, head_mtime_ns=300)
    assert review()["openQuestions"] == selected["coverage"]["openQuestions"]
    completed = saved_draft(scan_id, surfaces=[after], complete=True)
    write_selected_checkpoint(output, completed, mtime_ns=200, head_mtime_ns=400)
    expect(completed)


def test_generic_worker_closeout_preserves_receipt_owners(tmp_path, checkpoint_scan):
    scan_id, _, _, binding = checkpoint_scan
    output = tmp_path / "artifacts/deep_discovery/workers/worker/output"
    archived = output.parent / "attempts/attempt-01"
    historical = ["artifacts/common/shared.txt", "artifacts/worker.txt", "artifacts/earlier.txt"]
    current = ["artifacts/common/shared.txt", "artifacts/worker.txt", "artifacts/new.txt"]
    receipts = [
        (tmp_path / historical[0], "Earlier shared"),
        (archived / historical[1], "Earlier worker"),
        (archived / historical[2], "Earlier separate"),
        (output / current[0], "Current shared"),
        (output / current[1], "Current worker"),
        (output / current[2], "Current separate"),
    ]
    for path, text in receipts:
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(text)
    pending = saved_draft(
        scan_id,
        surfaces=[review_surface("api", "API", receipts=historical)],
        deferred=[pending_review("review", "Review remains.", "api")],
    )
    write_checkpoint(archived / "checkpoints", pending, mtime_ns=100)
    write_result_draft(archived / "result.json", pending, mtime_ns=100)
    closed = saved_draft(
        scan_id,
        surfaces=[review_surface("api", "API", "no_issue_found", receipts=current)],
        closures=[{"id": "review", "reason": "Review completed."}],
        complete=True,
    )
    write_selected_checkpoint(output, closed, mtime_ns=200, head_mtime_ns=300)
    write_result_draft(output / "result.json", closed, mtime_ns=200)
    worker = saved_discovery_worker(output, "worker", 2)
    worker.update(status="succeeded", result_manifest_path=str(output / "result.json"))
    coverage = replayed(tmp_path, scan_id, binding, [worker])[2]
    (surface,) = coverage["surfaces"]
    assert (surface["label"], surface["disposition"]) == ("API", "no_issue_found")
    assert {ref: (tmp_path / ref).read_text() for ref in surface["receiptRefs"]} == {
        path.relative_to(tmp_path).as_posix(): text for path, text in receipts
    }


@pytest.mark.parametrize(
    ("complete", "abandoned_time"), [(False, 300), (False, 200), (True, 300), (True, 100)]
)
def test_accepted_head_survives_superseded_terminal_timestamps(
    tmp_path: Path, complete: bool, abandoned_time: int
) -> None:
    scan_id = "accepted-publication"
    write_completed_contract(
        tmp_path, scan_id, tmp_path, target_kind="git_revision", target_revision="head"
    )
    manifest = json.loads((tmp_path / "scan-manifest.json").read_text())
    binding = saved_binding("deep_repository")
    binding["target"] = manifest["scan"]["target"]
    findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
    findings.append(copy.deepcopy(findings[0]))
    findings[1]["identity"]["anchor"] = "second-accepted-finding"
    findings[1]["title"] = "Second accepted finding"
    accepted = saved_draft(
        scan_id,
        complete=complete,
        findings=findings,
    )
    checkpoints = tmp_path / "checkpoints"
    raw = write_checkpoint(
        checkpoints,
        {
            **accepted,
            "publication": {"previousCheckpoint": None, "previousInputCheckpoint": None},
        },
    )
    projected = {
        **accepted,
        "scope": binding["scope"],
        "coverage": {
            **accepted["coverage"],
            "mode": "deep_repository",
            "inventoryStrategy": "repository",
            "includePaths": ["."],
            "excludePaths": [],
        },
    }
    head = write_checkpoint(checkpoints, projected)
    abandoned = write_checkpoint(
        checkpoints,
        {
            **saved_draft(scan_id, complete=True),
            "publication": {"previousCheckpoint": None, "previousInputCheckpoint": None},
        },
    )
    write_saved_parent(tmp_path, projected, 200)
    manifest["scan"]["complete"] = complete
    (tmp_path / "scan-manifest.json").write_text(json.dumps(manifest))
    selection = tmp_path / "checkpoint-head.json"
    selection.write_text(json.dumps({"checkpoint": head.name, "inputCheckpoint": raw.name}))
    for file in (
        raw,
        head,
        selection,
        tmp_path / "scan-manifest.json",
        tmp_path / "findings.json",
        tmp_path / "coverage.json",
    ):
        os.utime(file, ns=(200, 200))
    os.utime(abandoned, ns=(abandoned_time, abandoned_time))
    original = {path: path.read_bytes() for path in (raw, head, abandoned)}
    warnings: list[str] = []
    result = merge_interrupted(saved, tmp_path, scan_id, binding, [], warnings, scan_mode="deep")
    assert result is not None
    assert [row["title"] for row in result[1]["findings"]] == [row["title"] for row in findings]
    assert warnings == []
    replay = merge_interrupted(
        saved,
        tmp_path,
        scan_id,
        binding,
        [],
        warnings,
        scan_mode="deep",
        frozen_source_digests=result[0]["scan"]["preservedSources"],
    )
    assert replay[1] == result[1]
    assert warnings == []
    assert all(path.read_bytes() == content for path, content in original.items())


@pytest.mark.parametrize("scan_id", ["legacy-tied-head", "frozen-worker-heads"])
def test_legacy_tied_worker_heads_keep_pending_work_on_replay(tmp_path: Path, scan_id: str) -> None:
    pending, closed = drafts(scan_id)
    binding = saved_binding("deep_repository", repository="synthetic")
    output = tmp_path / "worker"
    frozen = {}
    for draft in (pending, closed):
        checkpoint = write_frozen_source(output / "checkpoints", draft, mtime_ns=100)
        head = write_frozen_source(
            output / "checkpoint-heads", {"checkpoint": checkpoint.name, "observedAtNs": "500"}
        )
        for path in (checkpoint, head):
            frozen[path.relative_to(tmp_path).as_posix()] = path.stem
    workers = [saved_discovery_worker(output, "worker", 1)]
    first = merge_interrupted(
        saved, tmp_path, scan_id, binding, workers, frozen_source_digests=frozen
    )
    replay = replay_saved_results(saved, first, tmp_path, scan_id, binding, workers, stopped=True)
    repeated = merge_interrupted(
        saved,
        tmp_path,
        scan_id,
        binding,
        workers,
        frozen_source_digests=replay[0]["scan"]["preservedSources"],
        checkpoint_heads=replay[0]["scan"]["preservedCheckpointHeads"],
    )
    for documents in (first, replay, repeated):
        assert pending["coverage"]["deferred"][0] in documents[2]["deferred"]
        assert not documents[2].get("resolvedDeferred")
