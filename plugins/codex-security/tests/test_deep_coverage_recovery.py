"""Reconcile worker coverage with parent findings, deferred tasks, and their supporting receipts on replay."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
from contextlib import nullcontext
from pathlib import Path

import pytest
from test_workbench_standard_deep_results import write_saved_parent
from workbench_test_support import (
    archive_finding,
    merge_interrupted,
    pending_review,
    review_surface,
    saved_binding,
    saved_discovery_worker,
    saved_draft,
    select_checkpoint,
    write_checkpoint,
    write_completed_contract,
    write_draft_checkpoint,
    write_result_draft,
    write_selected_checkpoint,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import finalize_scan_contract as finalizer
import workbench_saved_results as saved


def worker(root: Path, name: str, draft: dict, *, accepted=False):
    output = root / "artifacts" / "deep_discovery" / "workers" / name / "output"
    (output / "artifacts").mkdir(parents=True)
    (output / "artifacts/review.md").write_text(f"{name} source review\n")
    write_result_draft(output / "result.json", draft, mtime_ns=100)
    source = saved_discovery_worker(output, name, 1)
    if accepted:
        source.update(status="succeeded", result_manifest_path=str(output / "result.json"))
    return source


def selected_checkpoint(output, draft):
    write_selected_checkpoint(output, draft, mtime_ns=300, head_mtime_ns=400)


def publication_binding(scan_id, *, status="interrupted"):
    binding = saved_binding("deep_repository", repository="synthetic", status=status)
    binding["target"].update(revision="a" * 40, targetId="synthetic", displayName="Synthetic")
    return {
        **binding,
        "scanId": scan_id,
        "startedAt": "2026-01-01T00:00:00Z",
        "completedAt": "2026-01-01T00:01:00Z",
        "producer": {"name": "codex-security", "version": "0.0.0"},
    }


def merge_review(root, workers, warnings, *, project=False, frozen=None):
    """Return the stopped review before the finalizer normalizes its coverage."""
    return merge_interrupted(
        saved,
        root,
        "coverage-scan",
        saved_binding("deep_repository", repository="synthetic"),
        workers,
        warnings,
        project_worker_coverage=project,
        frozen_source_digests=frozen,
    )


def recover_coverage(root, coverage, warnings):
    finalizer._recover_unsealed_coverage(
        coverage, Path(saved.__file__).resolve().parent.parent / "schemas", root, warnings, []
    )


def recover(root, workers, *, project=False, frozen=None, warnings=None):
    expected_warnings = warnings is not None
    warnings = [] if warnings is None else warnings
    result = merge_review(root, workers, warnings, project=project, frozen=frozen)
    assert result is not None
    finalizer._normalize_unsealed_open_questions(result[2])
    recover_coverage(root, result[2], warnings)
    if not expected_warnings:
        assert not warnings
    return result


def replayed(root, workers, *, project=False, warnings=None):
    """Rebuild from the selected source digests, checking evidence bytes on disk."""
    originals = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
    documents = recover(root, workers, project=project, warnings=warnings)
    replay = recover(
        root,
        workers,
        project=project,
        frozen=documents[0]["scan"]["preservedSources"],
        warnings=None if warnings is None else [],
    )
    assert replay[1:] == documents[1:]
    assert {path: path.read_bytes() for path in originals} == originals
    return documents


def test_worker_projection_retains_independent_links_despite_identical_labels(tmp_path):
    workers = []
    for name in ("first", "second"):
        draft = saved_draft(
            "coverage-scan",
            complete=False,
            surfaces=[
                review_surface(
                    "api",
                    "API",
                    "no_issue_found",
                    receipts=["artifacts/review.md"],
                )
            ],
            deferred=[pending_review("review", "Review remains.", "api")],
        )
        workers.append(worker(tmp_path, name, draft))
    coverage = replayed(tmp_path, workers, project=True)[2]
    assert {row["id"] for row in coverage["surfaces"]} == {"first/api", "second/api"}
    for name in ("first", "second"):
        surface = next(row for row in coverage["surfaces"] if row["workerId"] == name)
        task = next(row for row in coverage["deferred"] if row.get("workerId") == name)
        assert task["surfaceIds"] == [surface["id"]]
        assert surface["disposition"] == "no_issue_found"
        assert (tmp_path / surface["receiptRefs"][0]).read_text() == f"{name} source review\n"


def test_partial_root_rejections_close_worker_local_candidates_independently(tmp_path):
    workers = []
    for name in ("first", "second"):
        task = {"id": "review", "candidateId": "local", "reason": f"Review {name}."}
        source = worker(
            tmp_path,
            name,
            saved_draft("coverage-scan", complete=True, deferred=[task]),
            accepted=True,
        )
        workers.append(source)

    for name, observed, pending in [("first", 200, ["Review second."]), ("second", 300, [])]:
        rejection = {
            "id": name,
            "label": f"Reviewed {name}.",
            "candidateId": "local",
            "disposition": "rejected",
            "provenance": {"workerId": name, "attempt": 1, "candidateId": "local"},
        }
        checkpoint = write_draft_checkpoint(tmp_path, "coverage-scan", surfaces=[rejection])
        select_checkpoint(tmp_path, checkpoint, mtime_ns=observed)
        documents = replayed(tmp_path, workers, project=True)
        assert [
            row["reason"] for row in documents[2]["deferred"] if row["id"] != "scan-stopped"
        ] == pending


def test_accepted_attempt_reconciles_legacy_parent_worker_projection(tmp_path):
    surface = review_surface(
        "api", "Worker review", "no_issue_found", receipts=["artifacts/review.md"]
    )
    task = pending_review("review", "Review remains.", "api")
    source = worker(
        tmp_path,
        "first",
        saved_draft("coverage-scan", complete=True, surfaces=[surface], deferred=[task]),
        accepted=True,
    )
    write_saved_parent(
        tmp_path,
        saved_draft(
            "coverage-scan",
            complete=True,
            surfaces=[
                {
                    **surface,
                    "id": "first/api",
                    "workerId": "first",
                    "receiptRefs": [
                        "artifacts/deep_discovery/workers/first/output/artifacts/review.md"
                    ],
                }
            ],
            deferred=[
                {**task, "id": "first/review", "workerId": "first", "surfaceIds": ["first/api"]}
            ],
        ),
        200,
    )
    documents = replayed(tmp_path, [source], project=True)
    surfaces = documents[2]["surfaces"]
    tasks = [row for row in documents[2]["deferred"] if row["id"] != "scan-stopped"]
    assert len(surfaces) == len(tasks) == 1
    assert surfaces[0]["provenance"] == {"workerId": "first", "attempt": 1, "sourceId": "api"}
    assert tasks[0]["provenance"] == {"workerId": "first", "attempt": 1, "sourceId": "review"}
    assert tasks[0]["surfaceIds"] == [surfaces[0]["id"]]
    assert (tmp_path / surfaces[0]["receiptRefs"][0]).read_text() == "first source review\n"


def test_partial_parent_without_arrays_retains_closed_worker_surface_and_frozen_replay(tmp_path):
    surface = review_surface("api", "API")
    pending = saved_draft(
        "coverage-scan",
        surfaces=[surface],
        deferred=[pending_review("review", "Review remains.", "api")],
    )
    closed = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[{**surface, "disposition": "no_issue_found"}],
        closures=[{"id": "review", "reason": "Review completed."}],
    )
    source = worker(tmp_path, "first", closed)
    output = Path(source["artifact_dir"])
    for modified, draft in [(100, pending), (200, closed)]:
        checkpoint = write_checkpoint(output / "checkpoints", draft, mtime_ns=modified)
    select_checkpoint(output, checkpoint, mtime_ns=200)
    os.utime(output / "result.json", ns=(200, 200))
    parent = saved_draft("coverage-scan")
    parent["coverage"] = {
        "mode": "deep_repository",
        "inventoryStrategy": "repository",
        "includePaths": ["."],
        "excludePaths": [],
    }
    write_saved_parent(tmp_path, parent, 300)
    coverage = replayed(tmp_path, [source], project=True)[2]
    assert coverage["surfaces"] == [
        {
            **surface,
            "id": "first/api",
            "workerId": "first",
            "disposition": "no_issue_found",
        }
    ]
    assert [row["id"] for row in coverage["deferred"]] == ["scan-stopped"]


def test_finding_only_reducer_preserves_earlier_partial_root_coverage(tmp_path):
    scan_id = "coverage-scan"
    surface = review_surface("route", "Route", "no_issue_found")
    question = {"question": "Which routes are public?"}
    earlier = saved_draft(scan_id, surfaces=[surface])
    earlier["coverage"]["openQuestions"] = [question]
    for observed, draft in [(100_000, earlier), (200_000, saved_draft(scan_id))]:
        write_selected_checkpoint(tmp_path, draft, head_mtime_ns=observed)
        saved._capture_saved_source(tmp_path, "checkpoint-head.json", scan_id)

    finding = archive_finding("src/extract.py")
    result = {"scanId": scan_id, "findings": [finding]}
    reducer = worker(tmp_path, "reducer", result)
    output = Path(reducer["artifact_dir"])
    write_checkpoint(output / "checkpoints", result)
    os.utime(output / "result.json", ns=(300_000, 300_000))
    reducer.update(
        kind="dedup",
        status="succeeded",
        completed_at="2026-01-01T00:00:00Z",
        result_manifest_path=str(output / "result.json"),
    )

    _, findings, coverage = recover(tmp_path, [reducer])
    assert {row["title"] for row in findings["findings"]} == {finding["title"]}
    assert (coverage["surfaces"], coverage.get("openQuestions", [])) == ([surface], [question])


@pytest.mark.parametrize("parent_has_worker_metadata", [False, True])
def test_worker_links_follow_final_ids_without_redirecting_parent_links(
    tmp_path, parent_has_worker_metadata
):
    surface = {"id": "api", "label": "Worker review", "disposition": "needs_follow_up"}
    source = worker(
        tmp_path,
        "first",
        saved_draft(
            "coverage-scan",
            complete=True,
            surfaces=[surface],
            deferred=[pending_review("review", "Review worker.", "api")],
        ),
    )
    parent_id = "first/api"
    parent_metadata = {"workerId": "first"} if parent_has_worker_metadata else {}
    write_saved_parent(
        tmp_path,
        saved_draft(
            "coverage-scan",
            complete=True,
            surfaces=[{**surface, "id": parent_id, "label": "Parent review", **parent_metadata}],
            deferred=[
                {
                    "id": "parent-review",
                    "reason": "Review parent.",
                    "surfaceIds": [parent_id],
                    **parent_metadata,
                }
            ],
        ),
        200,
    )
    documents = replayed(tmp_path, [source], project=True)
    surfaces = {row["label"]: row for row in documents[2]["surfaces"]}
    tasks = {row["id"]: row for row in documents[2]["deferred"]}
    assert surfaces["Parent review"]["id"] == parent_id
    assert surfaces["Worker review"]["id"] == "first/api-2"
    assert tasks["first/review"]["surfaceIds"] == [surfaces["Worker review"]["id"]]
    assert tasks["parent-review"]["surfaceIds"] == [parent_id]


def test_aggregate_copies_reconcile_once_and_later_worker_closure_removes_pending_work(tmp_path):
    surface = review_surface("api", "API", receipts=["artifacts/./review.md"])
    receipt = "artifacts/deep_discovery/workers/first/output/artifacts/review.md"
    task = pending_review("review", "Review remains.", "api")
    draft = saved_draft("coverage-scan", complete=True, surfaces=[surface], deferred=[task])
    source = worker(tmp_path, "first", draft)
    parent = copy.deepcopy(draft)
    parent["coverage"]["surfaces"] = [{**surface, "id": "first/api", "workerId": "first"}]
    parent["coverage"]["surfaces"][0]["receiptRefs"] = [receipt]
    parent["coverage"]["deferred"] = [
        {**task, "id": "first/review", "surfaceIds": ["first/api"], "workerId": "first"}
    ]
    write_saved_parent(tmp_path, parent, 200)
    initial = recover(tmp_path, [source])[2]
    assert [row["id"] for row in initial["surfaces"]] == ["first/api"]
    assert [row["id"] for row in initial["deferred"]] == ["first/review", "scan-stopped"]
    output = Path(source["artifact_dir"])
    closed = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[{**surface, "disposition": "no_issue_found"}],
        closures=[{"id": "review", "reason": "Review completed."}],
    )
    selected_checkpoint(output, closed)
    documents = replayed(tmp_path, [source])
    result = documents[2]
    assert [row["id"] for row in result["deferred"]] == ["scan-stopped"]
    assert result["surfaces"] == [
        {
            **surface,
            "id": "first/api",
            "workerId": "first",
            "disposition": "no_issue_found",
            "receiptRefs": [receipt],
        }
    ]


@pytest.mark.parametrize(
    ("old_label", "selected_parent", "complete_worker"),
    [
        ("Older review", True, True),
        ("Earlier review", False, True),
        ("Older review", False, False),
    ],
)
def test_parent_surface_fallback_uses_current_snapshot(
    tmp_path, old_label, selected_parent, complete_worker
):
    current_surface = review_surface("api", "Current review", receipts=["artifacts/new.md"])
    current = saved_draft("coverage-scan", complete=complete_worker, surfaces=[current_surface])
    source = worker(tmp_path, "first", current)
    output = Path(source["artifact_dir"])
    older = copy.deepcopy(current)
    older["coverage"]["surfaces"][0].update(label=old_label, receiptRefs=["artifacts/old.md"])
    for name, draft, modified in [("old", older, 50), ("new", current, 100)]:
        (output / "artifacts" / f"{name}.md").write_text(f"{name} evidence\n")
        write_checkpoint(output / "checkpoints", draft, mtime_ns=modified)
        parent = copy.deepcopy(draft)
        parent["coverage"]["surfaces"][0].update(
            id="first/api",
            workerId="first",
            receiptRefs=[f"{output.relative_to(tmp_path).as_posix()}/artifacts/{name}.md"],
        )
        parent["coverage"]["deferred"] = [
            pending_review("parent-review", "Review remains.", "first/api")
        ]
        parent_path = write_checkpoint(tmp_path / "checkpoints", parent, mtime_ns=modified + 100)
    if selected_parent:
        select_checkpoint(tmp_path, parent_path, mtime_ns=250)
    else:
        write_saved_parent(tmp_path, parent, 200)
    finding = archive_finding("src/extract.py")
    finding["provenance"].update(workerId="first", candidateId="api")
    selected = write_draft_checkpoint(
        output, "coverage-scan", complete=complete_worker, findings=[finding], mtime_ns=300
    )
    select_checkpoint(output, selected, mtime_ns=400)

    documents = replayed(tmp_path, [source])
    assert len(documents[1]["findings"]) == 1
    assert len(documents[2]["surfaces"]) == (1 if complete_worker else 2)
    surface = next(row for row in documents[2]["surfaces"] if row["label"] == "Current review")
    assert (tmp_path / surface["receiptRefs"][0]).read_text() == "new evidence\n"
    task = next(row for row in documents[2]["deferred"] if row["id"] == "parent-review")
    assert task["surfaceIds"] == [surface["id"]]


@pytest.mark.parametrize("mode", ["fallback", "worker-replacement", "no-task"])
def test_fallback_receipts_take_precedence_over_historical_repairs(tmp_path, mode):
    current_name, historical_name = "review.md", "Review.md"
    surface = review_surface(
        "api", "Current review", "no_issue_found", receipts=[f"artifacts/{current_name}"]
    )
    writer = {
        **surface,
        "id": "writer",
        "label": "Other review",
        "receiptRefs": ["artifacts/other.md"],
    }
    draft = saved_draft("coverage-scan", complete=True, surfaces=[surface, writer])
    source = worker(tmp_path, "first", draft)
    output = Path(source["artifact_dir"])
    prefix = output.relative_to(tmp_path).as_posix() + "/artifacts/"
    for name in [current_name, historical_name, "other.md", "replacement.md"]:
        (output / "artifacts" / name).write_text(f"{name} evidence\n")
    older = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[
            {**writer, "receiptRefs": [f"artifacts/{historical_name}", "artifacts/missing.md"]}
        ],
    )
    write_checkpoint(output / "checkpoints", older, mtime_ns=50)
    parent = copy.deepcopy(draft)
    for row in parent["coverage"]["surfaces"]:
        row.update(
            id=f"first/{row['id']}",
            workerId="first",
            receiptRefs=[prefix + ref.rsplit("/", 1)[1] for ref in row["receiptRefs"]],
        )
    parent["coverage"]["deferred"] = (
        []
        if mode == "no-task"
        else [pending_review("parent-review", "Review remains.", "first/api")]
    )
    write_saved_parent(tmp_path, parent, 200)
    selected_surfaces = [writer]
    if mode == "worker-replacement":
        selected_surfaces.append({**surface, "receiptRefs": ["artifacts/replacement.md"]})
    selected = write_draft_checkpoint(
        output, "coverage-scan", complete=True, surfaces=selected_surfaces, mtime_ns=300
    )
    select_checkpoint(output, selected, mtime_ns=400)
    warnings = []
    result = replayed(tmp_path, [source], warnings=warnings)
    rows = {row["id"]: row for row in result[2]["surfaces"]}
    expected = {prefix + "other.md"}
    if mode != "fallback":
        expected.add(prefix + historical_name)
    assert set(rows["first/writer"]["receiptRefs"]) == expected
    if mode != "no-task":
        assert rows["first/api"]["disposition"] == "no_issue_found"
        name = current_name if mode == "fallback" else "replacement.md"
        assert rows["first/api"]["receiptRefs"] == [prefix + name]
    else:
        assert "first/api" not in rows
    assert any("missing.md" in warning for warning in warnings)


@pytest.mark.parametrize(
    ("anonymous_first", "restore_id", "update_head"),
    [
        (True, False, False),
        (False, True, False),
        (True, True, True),
    ],
)
def test_parent_links_distinguish_a_candidate_from_the_surface_named_after_it(
    tmp_path, anonymous_first, restore_id, update_head
):
    anonymous = {"candidateId": "api", "label": "Anonymous", "disposition": "needs_follow_up"}
    explicit = {"id": "api", "label": "Explicit", "disposition": "needs_follow_up"}
    surfaces = [anonymous, explicit] if anonymous_first else [explicit, anonymous]
    draft = saved_draft("coverage-scan", complete=True, surfaces=surfaces)
    source = worker(tmp_path, "first", draft)
    output = Path(source["artifact_dir"])
    index = surfaces.index(anonymous)
    if restore_id:
        earlier = copy.deepcopy(draft)
        earlier["coverage"]["surfaces"][index]["id"] = "restored"
        write_checkpoint(output / "checkpoints", earlier, mtime_ns=50)
    parent = copy.deepcopy(draft)
    for position, row in enumerate(parent["coverage"]["surfaces"]):
        row.update(id=f"first/{row.get('id', position)}", workerId="first")
    parent["coverage"]["deferred"] = [
        pending_review("anonymous", "Review anonymous.", f"first/{index}"),
        pending_review("explicit", "Review explicit.", "first/api"),
    ]
    write_saved_parent(tmp_path, parent, 200)
    if update_head:
        explicit["label"] = "Updated explicit"
        selected_checkpoint(output, draft)
    coverage = replayed(tmp_path, [source])[2]
    ids = {row["label"]: row["id"] for row in coverage["surfaces"]}
    assert len(coverage["surfaces"]) == len(set(ids.values())) == 2
    if restore_id:
        assert ids["Anonymous"] == "first/restored"
    tasks = {row["id"]: row for row in coverage["deferred"]}
    assert tasks["anonymous"]["surfaceIds"] == [ids["Anonymous"]]
    assert tasks["explicit"]["surfaceIds"] == [ids[explicit["label"]]]
    assert "workerId" not in tasks["explicit"]


@pytest.mark.parametrize("owner", ["parent", "worker", "both", "anonymous-worker"])
def test_a_pending_link_retains_an_omitted_surface_despite_a_parent_collision(tmp_path, owner):
    surface = review_surface("api", "Worker", receipts=["artifacts/review.md"])
    local = pending_review("review", "Check API.", "api")
    if owner == "anonymous-worker":
        del surface["id"], local["id"]
        local["surfaceIds"] = ["0"]
    identity = "first/" + surface.get("id", "0")
    tasks = [] if owner == "parent" else [local]
    draft = saved_draft("coverage-scan", complete=True, surfaces=[surface], deferred=tasks)
    source = worker(tmp_path, "first", draft)
    receipt = "artifacts/deep_discovery/workers/first/output/artifacts/review.md"
    projected = {**surface, "id": identity, "workerId": "first", "receiptRefs": [receipt]}
    copied = [
        {
            **task,
            "id": "first/" + task.get("id", "0"),
            "surfaceIds": [identity],
            "workerId": "first",
        }
        for task in tasks
    ]
    if owner in {"parent", "both"}:
        copied.append(pending_review("parent-review", "Needs parent.", identity))
    parent = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[projected, review_surface(identity, "Independent")],
        deferred=copied,
    )
    write_saved_parent(tmp_path, parent, 200)
    if owner in {"both", "worker"}:
        local["reason"] = "Updated review."
    selected_checkpoint(
        Path(source["artifact_dir"]), saved_draft("coverage-scan", complete=True, deferred=tasks)
    )

    coverage = replayed(tmp_path, [source])[2]
    rows = {row["label"]: row for row in coverage["surfaces"]}
    assert rows["Independent"]["id"] == identity
    assert rows["Worker"]["id"] == identity + "-2"
    assert rows["Worker"]["receiptRefs"] == [receipt]
    pending = [row for row in coverage["deferred"] if row["id"] != "scan-stopped"]
    assert len(pending) == len(copied)
    for row in pending:
        assert row["surfaceIds"] == [identity + "-2"]
        if row["id"] == "parent-review":
            assert "workerId" not in row
        else:
            assert row["workerId"] == "first"
            assert row["reason"] == local["reason"]


def test_parent_link_follows_updated_terminal_checkpoint(tmp_path):
    surface = {"label": "Worker review", "disposition": "needs_follow_up"}
    draft = saved_draft("coverage-scan", complete=True, surfaces=[surface])
    source = worker(tmp_path, "first", draft)
    output = Path(source["artifact_dir"])
    older = copy.deepcopy(draft)
    older["coverage"]["surfaces"][0]["id"] = "restored"
    write_checkpoint(output / "checkpoints", older, mtime_ns=50)
    selected = copy.deepcopy(older)
    selected["coverage"]["surfaces"][0]["notes"] = "Updated review."
    selected_checkpoint(output, selected)
    parent = copy.deepcopy(draft)
    parent["coverage"]["surfaces"][0].update(id="first/0", workerId="first")
    parent["coverage"]["deferred"] = [pending_review("parent-review", "Review remains.", "first/0")]
    parent["coverage"]["surfaces"].append(
        {**surface, "id": "first/restored", "label": "Parent review", "workerId": "first"}
    )
    parent["coverage"]["deferred"].append(
        {
            "id": "unrelated-review",
            "reason": "Review parent evidence.",
            "surfaceIds": ["first/restored"],
            "workerId": "first",
        }
    )
    write_saved_parent(tmp_path, parent, 200)
    coverage = replayed(tmp_path, [source])[2]
    assert len(coverage["surfaces"]) == 2
    retained = next(row for row in coverage["surfaces"] if row["label"] == "Worker review")
    assert retained["notes"] == "Updated review."
    assert retained["id"] == "first/restored-2"
    task = next(row for row in coverage["deferred"] if row["id"] == "parent-review")
    assert task["surfaceIds"] == [retained["id"]]
    other = next(row for row in coverage["deferred"] if row["id"] == "unrelated-review")
    assert other["surfaceIds"] == ["first/restored"]


def test_parent_link_recovery_leaves_malformed_collection_for_existing_finalizer(tmp_path):
    draft = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[{"id": "api", "label": "API", "disposition": "needs_follow_up"}],
    )
    source = worker(tmp_path, "first", draft)
    parent = copy.deepcopy(draft)
    parent["coverage"]["surfaces"][0].update(id="first/api", workerId="first")
    parent["coverage"]["deferred"] = [
        pending_review("parent-review", "Review remains.", "first/api")
    ]
    write_checkpoint(tmp_path / "checkpoints", parent, mtime_ns=150)
    parent["coverage"]["surfaces"] = {"malformed": True}
    write_saved_parent(tmp_path, parent, 200)
    output = Path(source["artifact_dir"])
    selected = write_draft_checkpoint(output, "coverage-scan", complete=True, mtime_ns=300)
    select_checkpoint(output, selected, mtime_ns=400)

    result = merge_review(tmp_path, [source], [])

    assert result is not None
    assert result[2]["surfaces"] == {"malformed": True}
    assert any(row["id"] == "parent-review" for row in result[2]["deferred"])


def test_parent_only_task_remaps_anonymous_surface_links_once(tmp_path):
    draft = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[
            {"candidateId": "1", "label": "API", "disposition": "needs_follow_up"},
            {"label": "Other", "disposition": "needs_follow_up"},
        ],
    )
    source = worker(tmp_path, "first", draft)
    parent = copy.deepcopy(draft)
    parent["coverage"]["surfaces"][0].update(id="first/0", workerId="first")
    parent["coverage"]["surfaces"][1].update(id="first/1", workerId="first")
    parent["coverage"]["deferred"] = [
        {"id": "parent-review", "reason": "Review remains.", "surfaceIds": ["first/0", "first/1"]}
    ]
    write_saved_parent(tmp_path, parent, 200)
    coverage = replayed(tmp_path, [source])[2]
    surfaces = {row["label"]: row["id"] for row in coverage["surfaces"]}
    task = next(row for row in coverage["deferred"] if row["id"] == "parent-review")
    assert task["surfaceIds"] == [surfaces["API"], surfaces["Other"]]
    assert surfaces["API"] != surfaces["Other"]


@pytest.mark.parametrize("repair_only", [False, True])
def test_parent_link_follows_replaced_anonymous_surface(tmp_path, repair_only):
    surface = {
        "label": "API",
        "disposition": "no_issue_found" if repair_only else "needs_follow_up",
        "receiptRefs": ["artifacts/missing.md"] if repair_only else [],
    }
    draft = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[surface],
        deferred=[] if repair_only else [pending_review("review", "Review remains.", "restored")],
    )
    source = worker(tmp_path, "first", draft)
    output = Path(source["artifact_dir"])
    older = copy.deepcopy(draft)
    older["coverage"]["surfaces"][0]["id"] = "restored"
    write_checkpoint(output / "checkpoints", older, mtime_ns=50)
    parent = copy.deepcopy(draft)
    parent["coverage"]["surfaces"][0].update(
        id="first/0",
        workerId="first",
        receiptRefs=[
            f"{output.relative_to(tmp_path).as_posix()}/{ref}" for ref in surface["receiptRefs"]
        ],
    )
    parent["coverage"]["deferred"] = [
        pending_review("parent-review", "Parent review remains.", "first/0")
    ]
    write_saved_parent(tmp_path, parent, 200)
    replacement = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[
            {
                **surface,
                "id": "restored",
                "disposition": "no_issue_found",
                "receiptRefs": ["artifacts/review.md"],
            }
        ],
        closures=[] if repair_only else [{"id": "review", "reason": "Worker review completed."}],
    )
    write_selected_checkpoint(output, replacement, mtime_ns=300, head_mtime_ns=400)
    originals = {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
    frozen = None
    for _ in range(2):
        warnings = []
        result = merge_review(tmp_path, [source], warnings, project=True, frozen=frozen)
        assert result is not None
        frozen = result[0]["scan"]["preservedSources"]
        coverage = result[2]
        assert [row["id"] for row in coverage["surfaces"]] == ["first/restored"]
        task = next(row for row in coverage["deferred"] if row["id"] == "parent-review")
        assert task["surfaceIds"] == ["first/restored"]
        assert (tmp_path / coverage["surfaces"][0]["receiptRefs"][0]).read_text() == (
            "first source review\n"
        )
    assert all(path.read_bytes() == contents for path, contents in originals.items())


def test_parent_only_task_links_to_surface_with_retained_finding_history(tmp_path):
    template = tmp_path / "template"
    template.mkdir()
    write_completed_contract(template, "coverage-scan", tmp_path, target_kind="git_revision")
    finding = json.loads((template / "findings.json").read_text())["findings"][0]
    finding["provenance"].update(workerId="first", candidateId="review")
    draft = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[{"candidateId": "review", "label": "API", "disposition": "rejected"}],
    )
    source = worker(tmp_path, "first", draft)
    parent = copy.deepcopy(draft)
    parent["findings"] = [finding]
    parent["coverage"]["surfaces"][0].update(id="first/0", workerId="first")
    parent["coverage"]["deferred"] = [pending_review("parent-review", "Review remains.", "first/0")]
    write_saved_parent(tmp_path, parent, 200)
    manifest = tmp_path / "scan-manifest.json"
    parent_manifest = json.loads((template / "scan-manifest.json").read_text())
    parent_manifest["scan"].update(
        complete=True,
        status="interrupted",
        artifacts=[
            {
                "path": name,
                "mediaType": "application/json",
                "sha256": hashlib.sha256((tmp_path / name).read_bytes()).hexdigest(),
            }
            for name in ("findings.json", "coverage.json")
        ],
    )
    manifest.write_text(json.dumps(parent_manifest))
    result = recover(tmp_path, [source])
    surface = result[2]["surfaces"][0]
    task = next(row for row in result[2]["deferred"] if row["id"] == "parent-review")
    assert len(surface["previousFindings"]) == 1
    assert task["surfaceIds"] == [surface["id"]]


@pytest.mark.parametrize("worker_metadata", ["first", {"hint": "first"}])
def test_parent_evidence_is_retained_without_matching_saved_worker_source(
    tmp_path, worker_metadata
):
    parent = saved_draft(
        "coverage-scan",
        deferred=[{"id": "first/review", "workerId": worker_metadata, "reason": "Review remains."}],
    )
    write_saved_parent(tmp_path, parent, 100)
    result = recover(tmp_path, [])[2]
    assert result["deferred"][0] == parent["coverage"]["deferred"][0]


@pytest.mark.parametrize("project", [False, True])
def test_aggregate_questions_trim_strings_and_keep_opaque_links(tmp_path, project):
    extension = {
        "id": "q",
        "question": "Which deployments?",
        "surfaceIds": ["opaque"],
        "receiptRefs": ["outside"],
    }
    draft = saved_draft("coverage-scan", complete=True)
    draft["coverage"]["openQuestions"] = [" Is this enabled? ", extension]
    source = worker(tmp_path, "first", draft)
    expected = [
        {"question": "Is this enabled?", "workerId": "first"},
        {**extension, "workerId": "first"},
    ]
    draft["coverage"]["openQuestions"] = expected
    write_saved_parent(tmp_path, draft, 200)
    assert replayed(tmp_path, [source], project=project)[2]["openQuestions"] == expected


def test_distinct_anonymous_checkpoint_tasks_survive_reconciliation_before_projection(tmp_path):
    output = tmp_path / "artifacts/deep_discovery/workers/first/output"
    output.mkdir(parents=True)
    for index, reason in enumerate(["Review authentication.", "Review authorization."], 1):
        checkpoint = write_draft_checkpoint(
            output,
            "coverage-scan",
            deferred=[{"reason": reason}],
            complete=False,
            mtime_ns=index * 100,
        )
    select_checkpoint(output, checkpoint, mtime_ns=250)
    source = saved_discovery_worker(output, "first", 1)
    documents = replayed(tmp_path, [source], project=True)
    tasks = [row for row in documents[2]["deferred"] if row.get("workerId") == "first"]
    assert {row["reason"] for row in tasks} == {
        "Review authentication.",
        "Review authorization.",
    }
    assert len({row["id"] for row in tasks}) == 2
    assert all(row["id"].startswith("first/saved-") for row in tasks)


def test_legacy_duplicate_tasks_match_the_accepted_aggregate_and_keep_distinct_output_ids(tmp_path):
    tasks = [
        {"id": "review", "reason": "Review authentication."},
        {"id": "review", "reason": "Review authorization."},
        {"id": "review-2", "reason": "Review routing."},
    ]
    draft = saved_draft("coverage-scan", deferred=tasks, complete=True)
    source = worker(tmp_path, "first", draft)
    parent = copy.deepcopy(draft)
    parent["coverage"]["deferred"] = [
        {**row, "workerId": "first", "id": identity}
        for row, identity in zip(
            tasks, ["first/review", "first/review-3", "first/review-2"], strict=True
        )
    ]
    write_saved_parent(tmp_path, parent, 200)
    documents = replayed(tmp_path, [source])
    retained = [row for row in documents[2]["deferred"] if row.get("workerId") == "first"]
    assert retained == parent["coverage"]["deferred"]


@pytest.mark.parametrize(
    ("receipt", "exclusion_id"),
    [
        ("artifacts/review.md", {}),
        ("artifacts/./review.md", {"id": 7}),
        ("artifacts//review.md", {"id": "external"}),
    ],
)
def test_projection_normalizes_surface_receipts_without_rewriting_extension_metadata(
    tmp_path, receipt, exclusion_id
):
    draft = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[review_surface("api", "API", "no_issue_found", receipts=[receipt])],
        deferred=[
            {
                "id": "review",
                "reason": "Review another route.",
                "surfaceIds": ["api"],
                "receiptRefs": {"external": "opaque metadata"},
            }
        ],
    )
    draft["coverage"]["explicitExclusions"] = [
        {
            **exclusion_id,
            "pattern": "vendor/**",
            "reason": "External code.",
            "receiptRefs": ["opaque/missing.md"],
            "surfaceIds": ["opaque-id"],
        }
    ]
    source = worker(tmp_path, "first", draft)
    parent = copy.deepcopy(draft)
    for field in ("surfaces", "explicitExclusions", "deferred"):
        for index, row in enumerate(parent["coverage"][field]):
            row["workerId"] = "first"
            identity = row["id"] if isinstance(row.get("id"), str) else str(index)
            row["id"] = f"first/{identity}"
    parent["coverage"]["surfaces"][0]["receiptRefs"] = [
        "artifacts/deep_discovery/workers/first/output/artifacts/review.md"
    ]
    parent["coverage"]["deferred"][0]["surfaceIds"] = ["first/api"]
    write_saved_parent(tmp_path, parent, 200)
    coverage = recover(tmp_path, [source])[2]
    assert len(coverage["surfaces"]) == 1
    assert (
        coverage["surfaces"][0]["receiptRefs"] == parent["coverage"]["surfaces"][0]["receiptRefs"]
    )
    assert len(coverage["explicitExclusions"]) == 1
    exclusion = coverage["explicitExclusions"][0]
    expected = parent["coverage"]["explicitExclusions"][0]
    if isinstance(exclusion_id.get("id"), str):
        assert exclusion == expected
    else:
        assert {key: value for key, value in exclusion.items() if key != "id"} == {
            key: value for key, value in expected.items() if key != "id"
        }
    task = next(row for row in coverage["deferred"] if row["id"] == "first/review")
    assert task["receiptRefs"] == {"external": "opaque metadata"}
    assert task["surfaceIds"] == ["first/api"]
    assert json.loads((Path(source["artifact_dir"]) / "result.json").read_text()) == draft


@pytest.mark.parametrize("prior", ["reported", "pending"])
@pytest.mark.parametrize("earlier_name", ["Review.txt", "review.txt"])
def test_anonymous_worker_receipt_precedes_another_workers_rejection(tmp_path, earlier_name, prior):
    example = Path(__file__).resolve().parents[1] / "examples/completed-scan/findings.json"
    finding = json.loads(example.read_text())["findings"][0]
    finding["extensions"] = {"candidateId": "review"}
    task = {"candidateId": "review", "reason": "Review is pending."}
    records = {"findings": [finding]} if prior == "reported" else {"deferred": [task]}
    earlier_ref = f"artifacts/{earlier_name}"
    ref = "artifacts/review.txt"
    early = {"label": "Review", "disposition": "no_issue_found", "receiptRefs": [earlier_ref]}
    rejection = {**early, "candidateId": "review", "disposition": "rejected", "receiptRefs": [ref]}
    first = worker(tmp_path, "first", saved_draft("coverage-scan", complete=True, surfaces=[early]))
    second = worker(tmp_path, "second", saved_draft("coverage-scan", complete=True, **records))
    for source in (first, second):
        result = Path(source["artifact_dir"]) / "result.json"
        source.update(status="succeeded", result_manifest_path=str(result))
    for receipt in (earlier_ref, ref):
        (tmp_path / receipt).write_text("Synthetic review.")
    output = Path(second["artifact_dir"])
    checkpoint = write_draft_checkpoint(
        output, "coverage-scan", complete=True, surfaces=[rejection]
    )
    select_checkpoint(output, checkpoint, mtime_ns=200)

    _, findings, coverage = recover(tmp_path, [first, second], project=True, warnings=[])
    collision = earlier_ref != ref
    assert len(findings["findings"]) == int(collision and prior == "reported")
    candidates = [row.get("provenance", {}).get("candidateId") for row in coverage["deferred"]]
    assert ("review" in candidates) == (collision and prior == "pending")
    dispositions = [row["disposition"] for row in coverage["surfaces"]]
    assert dispositions == ["no_issue_found", "needs_follow_up" if collision else "rejected"]


@pytest.mark.parametrize("split_surfaces", [False, True])
def test_stopped_publication_recovers_unrepaired_failed_worker_receipt_collisions(
    tmp_path, split_surfaces
):
    finding = archive_finding("app.py")
    binding = publication_binding("coverage-scan")
    root = tmp_path
    good = saved_draft(
        "coverage-scan",
        complete=True,
        findings=[finding],
        surfaces=[review_surface("reviewed", "Reviewed surface", "reported")],
    )
    accepted = worker(root, "accepted", good)
    accepted["status"] = "succeeded"
    failed_rows = [
        review_surface("reader", "Reader", "no_issue_found", receipts=["artifacts/review.md"]),
        review_surface("writer", "Writer", "no_issue_found", receipts=["artifacts/Review.md"]),
    ]
    if not split_surfaces:
        failed_rows[0]["receiptRefs"].extend(failed_rows.pop()["receiptRefs"])
    failed = worker(
        root, "failed", saved_draft("coverage-scan", complete=False, surfaces=failed_rows)
    )
    failed["status"] = "failed"
    (Path(failed["artifact_dir"]) / "artifacts/Review.md").write_text(
        "Other saved source review.\n"
    )
    parent = copy.deepcopy(good)
    parent["coverage"]["surfaces"][0].update(id="accepted/reviewed", workerId="accepted")
    write_saved_parent(root, parent, 300)
    originals = {p: p.read_bytes() for p in (root / "artifacts").rglob("*") if p.is_file()}
    warnings = []
    recovered = merge_interrupted(
        saved, root, "coverage-scan", binding, [accepted, failed], warnings
    )
    assert recovered is not None
    prepared = finalizer._prepare_scan_finalization(
        root,
        completion_binding=binding,
        recover_unsealed=True,
        expected_coverage_mode="deep_repository",
        draft_documents=recovered,
    )
    _, published_findings, published_coverage = finalizer._write_prepared_scan_finalization(
        prepared
    )
    assert len(published_findings["findings"]) == 1
    assert published_findings["findings"][0]["title"] == finding["title"]
    assert "completeness" not in published_coverage
    failed_surfaces = [
        row for row in published_coverage["surfaces"] if row.get("workerId") == "failed"
    ]
    assert any(row["disposition"] == "needs_follow_up" for row in failed_surfaces)
    assert any("duplicate artifact path" in warning for warning in prepared.warnings)
    assert (root / "report.md").is_file()
    manifest = json.loads((root / "scan-manifest.json").read_text())
    assert manifest["scan"]["status"] == "interrupted"
    assert manifest["scan"]["artifacts"]
    assert all(path.read_bytes() == contents for path, contents in originals.items())


@pytest.mark.cross_platform
@pytest.mark.parametrize("probe", ["directory", "regular", "inaccessible"])
def test_windows_receipt_access_denied_requires_proof_of_a_nonregular_file(
    tmp_path, monkeypatch, probe
):
    backend = finalizer._windows_scan_local_files()
    denied = backend.WindowsScanLocalFileError(5, "Access is denied.")

    def deny_read(*args, **kwargs):
        raise denied

    def inspect_leaf(path):
        if probe == "directory":
            raise backend.WindowsScanLocalNonRegularFileError(22, "expected a regular file")
        if probe == "inaccessible":
            raise backend.WindowsScanLocalFileError(32, "sharing violation")
        return True

    monkeypatch.setattr(finalizer.os, "supports_dir_fd", set())
    monkeypatch.setattr(finalizer, "_is_windows", lambda: True)
    monkeypatch.setattr(
        backend, "_locked_parent", lambda *args, **kwargs: nullcontext((tmp_path, "receipt"))
    )
    monkeypatch.setattr(backend, "_create_file", deny_read)
    monkeypatch.setattr(backend, "_validate_existing_output", inspect_leaf)
    with pytest.raises(finalizer.ContractError) as failure:
        finalizer._require_scan_local_file(tmp_path, "receipt", "Saved coverage receipt")
    assert not isinstance(failure.value, finalizer.MissingScanLocalFileError)
    assert isinstance(failure.value, finalizer.NonRegularScanLocalFileError) == (
        probe == "directory"
    )
    if probe != "directory":
        assert failure.value.__cause__.errno == 5


@pytest.mark.parametrize(
    ("historical", "case_variant", "reverse"),
    [("missing", False, False), ("directory", False, False)]
    + [
        (kind, True, reverse)
        for kind in ("missing", "directory", "symlink", "unreadable")
        for reverse in (False, True)
    ],
)
def test_historical_receipt_repair_preserves_valid_evidence(
    tmp_path, historical, case_variant, reverse
):
    old_ref = "artifacts/review.md" if case_variant else "artifacts/old.md"
    refs = [old_ref, "artifacts/Review.md"]
    if reverse:
        refs.reverse()
    surface = {"id": "api", "label": "API", "disposition": "no_issue_found"}
    old = saved_draft("coverage-scan", complete=True, surfaces=[{**surface, "receiptRefs": refs}])
    source = worker(tmp_path, "first", old)
    output = Path(source["artifact_dir"])
    (output / "artifacts/review.md").unlink()
    (output / "artifacts/Review.md").write_text("Retained historical evidence.\n")
    if case_variant and (output / old_ref).exists():
        pytest.skip("This regression requires case-sensitive receipt paths.")
    if historical == "directory":
        (output / old_ref).mkdir()
    elif historical == "symlink":
        (output / old_ref).symlink_to("Review.md")
    elif historical == "unreadable":
        if os.name == "nt" or os.geteuid() == 0:
            pytest.skip("This regression requires POSIX file permissions.")
        (output / old_ref).write_text("Temporarily inaccessible historical evidence.\n")
        (output / old_ref).chmod(0)
    (output / "artifacts/replacement.md").write_text("Current review evidence.\n")
    prefix = output.relative_to(tmp_path).as_posix() + "/"
    parent = copy.deepcopy(old)
    parent["coverage"]["surfaces"] = [
        {
            **surface,
            "id": "first/api",
            "workerId": "first",
            "receiptRefs": [prefix + ref for ref in refs],
        }
    ]
    write_saved_parent(tmp_path, parent, 200)
    current = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[{**surface, "receiptRefs": ["artifacts/replacement.md"]}],
    )
    write_checkpoint(output / "checkpoints", current, mtime_ns=300)
    warnings = []
    documents = recover(tmp_path, [source], warnings=warnings)
    (row,) = documents[2]["surfaces"]
    retained = row["receiptRefs"]
    if (historical == "directory" and not case_variant) or historical == "unreadable":
        assert row["disposition"] == "needs_follow_up"
        assert prefix + "artifacts/Review.md" in retained
        assert prefix + old_ref not in retained
        assert not any("Replaced invalid saved coverage receipt" in warning for warning in warnings)
        return
    assert row["disposition"] == "no_issue_found"
    assert set(retained) == {prefix + "artifacts/Review.md", prefix + "artifacts/replacement.md"}
    assert any("Replaced invalid saved coverage receipt" in warning for warning in warnings)


@pytest.mark.parametrize(("projected_parent", "reverse"), [(True, False), (False, True)])
def test_superseded_surface_cannot_reserve_historical_receipt(tmp_path, projected_parent, reverse):
    reader = review_surface("reader", "Reader", receipts=["artifacts/review.md"])
    writer = review_surface("writer", "Writer", "no_issue_found", receipts=["artifacts/Review.md"])
    task = pending_review("review-reader", "Review reader.", "reader")
    surfaces = [writer, reader] if reverse else [reader, writer]
    old = saved_draft("coverage-scan", complete=True, surfaces=surfaces, deferred=[task])
    source = worker(tmp_path, "first", old)
    output = Path(source["artifact_dir"])
    if (output / "artifacts/Review.md").exists():
        pytest.skip("This regression requires case-sensitive receipt paths.")
    (output / "artifacts/Review.md").write_text("Superseded writer evidence.\n")
    archive = output.parent / "attempts/attempt-01"
    archive.parent.mkdir()
    output.rename(archive)
    (output / "artifacts").mkdir(parents=True)
    (output / "artifacts/replacement.md").write_text("Completed reader evidence.\n")
    current = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[
            {**reader, "disposition": "no_issue_found", "receiptRefs": ["artifacts/replacement.md"]}
        ],
        closures=[{"id": "review-reader", "reason": "Reader review complete."}],
    )
    write_result_draft(output / "result.json", current, mtime_ns=300)
    prefix = archive.relative_to(tmp_path).as_posix() + "/"
    if projected_parent:
        parent = copy.deepcopy(old)
        parent["coverage"]["surfaces"] = [
            {
                **row,
                "id": "first/" + row["id"],
                "workerId": "first",
                "receiptRefs": [prefix + ref for ref in row["receiptRefs"]],
            }
            for row in surfaces
        ]
        parent["coverage"]["deferred"] = [
            {
                **task,
                "id": "first/review-reader",
                "workerId": "first",
                "surfaceIds": ["first/reader"],
            }
        ]
        write_saved_parent(tmp_path, parent, 200)
    originals = {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
    warnings = []
    documents = merge_review(tmp_path, [source], warnings, project=not projected_parent)
    assert documents is not None
    retained = documents[2]["surfaces"]
    assert [row["id"] for row in retained] == ["first/reader"]
    assert set(retained[0]["receiptRefs"]) == {
        prefix + "artifacts/review.md",
        output.relative_to(tmp_path).as_posix() + "/artifacts/replacement.md",
    }
    assert prefix + "artifacts/review.md" in finalizer._supplementary_artifact_refs(
        documents[0]["scan"], documents[2]
    )
    assert not warnings
    assert all(path.read_bytes() == contents for path, contents in originals.items())


def test_receipt_repair_cannot_restore_superseded_omitted_surface(tmp_path):
    source = worker(tmp_path, "first", saved_draft("coverage-scan", complete=True))
    output = Path(source["artifact_dir"])
    for timestamp, name in [(50, "missing.md"), (75, "review.md")]:
        write_draft_checkpoint(
            output,
            "coverage-scan",
            surfaces=[
                review_surface("api", name, "no_issue_found", receipts=[f"artifacts/{name}"])
            ],
            mtime_ns=timestamp,
        )
    assert replayed(tmp_path, [source], project=True, warnings=[])[2]["surfaces"] == []


def selected_worker(root, accepted, historical=None):
    source = worker(root, "first", accepted)
    output = Path(source["artifact_dir"])
    if historical is not None:
        write_checkpoint(output / "checkpoints", historical, mtime_ns=100)
    write_selected_checkpoint(output, accepted, mtime_ns=200, head_mtime_ns=250)
    os.utime(output / "result.json", ns=(300, 300))
    return source, output


def test_closeout_selects_current_receipt_spellings_before_historical_repairs(tmp_path):
    task = {"id": "review", "reason": "Check both paths.", "surfaceIds": ["reader", "writer"]}
    reader = review_surface("reader", "Reader", receipts=["artifacts/review.md"])
    writer = review_surface("writer", "Writer", receipts=["artifacts/Review.md"])
    older = saved_draft("coverage-scan", complete=True, surfaces=[reader, writer], deferred=[task])
    current = saved_draft(
        "coverage-scan",
        complete=True,
        closures=[{"id": "review", "reason": "Done."}],
        surfaces=[
            {**reader, "disposition": "no_issue_found", "receiptRefs": ["artifacts/new.md"]},
            {**writer, "disposition": "no_issue_found"},
        ],
    )
    source, output = selected_worker(tmp_path, current, older)
    for name in ("Review.md", "new.md"):
        (output / "artifacts" / name).write_text(name)
    warnings = []
    coverage = replayed(tmp_path, [source], project=True, warnings=warnings)[2]
    prefix = output.relative_to(tmp_path).as_posix() + "/artifacts/"
    assert {row["label"]: row["receiptRefs"] for row in coverage["surfaces"]} == {
        "Reader": [prefix + "new.md"],
        "Writer": [prefix + "Review.md"],
    }
    assert any("duplicate artifact path" in warning for warning in warnings)
    assert [row["id"] for row in coverage["deferred"]] == ["scan-stopped"]


@pytest.mark.parametrize(
    ("accepted_exists", "other", "archived"),
    [
        (False, "different.md", False),
        (True, "Accepted.md", False),
        (True, "different.md", True),
    ],
)
def test_accepted_metadata_and_receipts_win_over_unselected_observation(
    tmp_path, accepted_exists, other, archived
):
    original = review_surface(
        "api", "Archived review", "no_issue_found", receipts=["artifacts/missing.md"]
    )
    earlier = saved_draft("coverage-scan", complete=True, surfaces=[original])
    accepted = {
        **original,
        "label": "Accepted review",
        "notes": "Verified",
        "receiptRefs": ["artifacts/accepted.md"],
    }
    current = saved_draft("coverage-scan", complete=True, surfaces=[accepted])
    source, output = selected_worker(tmp_path, current, None if archived else earlier)
    if archived:
        source["attempt"] = 2
        archive = output.parent / "attempts/attempt-01"
        archive.mkdir(parents=True)
        write_result_draft(archive / "result.json", earlier, mtime_ns=100)
    if accepted_exists:
        (output / "artifacts/accepted.md").write_text("Accepted")
    (output / "artifacts" / other).write_text("Unselected")
    write_draft_checkpoint(
        output,
        "coverage-scan",
        surfaces=[
            {
                **original,
                "label": "Unselected",
                "notes": "Unverified",
                "receiptRefs": [f"artifacts/{other}"],
            }
        ],
        mtime_ns=400,
    )
    (surface,) = replayed(tmp_path, [source], project=True, warnings=[])[2]["surfaces"]
    assert surface["label"] == "Accepted review"
    assert surface["notes"] == "Verified"
    if accepted_exists:
        assert surface["disposition"] == "no_issue_found"
        assert surface["receiptRefs"] == [
            output.relative_to(tmp_path).as_posix() + "/artifacts/accepted.md"
        ]
    else:
        assert surface["disposition"] == "needs_follow_up"
        assert surface["receiptRefs"] == []


def test_non_emitted_repair_cannot_reserve_another_surfaces_receipt(tmp_path):
    def surface(identity, names):
        return review_surface(
            identity, identity, "no_issue_found", receipts=[f"artifacts/{name}" for name in names]
        )

    accepted = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[surface("reader", ["reader.md"]), surface("writer", ["writer.md"])],
    )
    history = saved_draft(
        "coverage-scan", complete=True, surfaces=[surface("writer", ["Review.md", "missing.md"])]
    )
    source, output = selected_worker(tmp_path, accepted, history)
    for name in ["reader.md", "writer.md", "review.md", "Review.md"]:
        (output / "artifacts" / name).write_text(f"Evidence from {name}.")
    write_draft_checkpoint(
        output, "coverage-scan", surfaces=[surface("reader", ["review.md"])], mtime_ns=400
    )
    warnings = []
    documents = replayed(tmp_path, [source], warnings=warnings, project=True)
    surfaces = {row["id"]: row for row in documents[2]["surfaces"]}
    prefix = output.relative_to(tmp_path).as_posix() + "/artifacts/"
    assert surfaces["first/reader"]["receiptRefs"] == [prefix + "reader.md"]
    assert set(surfaces["first/writer"]["receiptRefs"]) == {
        prefix + "writer.md",
        prefix + "Review.md",
    }
    assert warnings and all("missing.md" in warning for warning in warnings)


@pytest.mark.parametrize(
    ("fields", "recoverable"),
    [
        ({"label": "Selected"}, True),
        ({"label": "Selected", "candidateId": "selected"}, True),
        ({"label": "Selected", "id": ""}, True),
        ({"id": "duplicate", "label": "Selected"}, True),
        ({"label": "Selected", "disposition": "unverified"}, True),
        ({"label": "Selected", "receiptRefs": ["artifacts/review.md", 7]}, True),
        ({"id": "bad", "label": 7}, False),
        ({"id": "bad"}, False),
    ],
)
def test_only_recoverable_surfaces_reserve_receipt_spellings(tmp_path, fields, recoverable):
    selected = {"disposition": "no_issue_found", "receiptRefs": ["artifacts/review.md"], **fields}
    writer = review_surface("writer", "Writer", "no_issue_found", receipts=["artifacts/current.md"])
    current = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[review_surface("duplicate", "Independent"), selected, writer],
    )
    history = saved_draft(
        "coverage-scan",
        complete=True,
        surfaces=[{**writer, "receiptRefs": ["artifacts/Review.md", "artifacts/missing.md"]}],
    )
    source, output = selected_worker(tmp_path, current, history)
    for name in ("Review.md", "current.md"):
        (output / "artifacts" / name).write_text(name)
    warnings = []
    coverage = replayed(tmp_path, [source], project=True, warnings=warnings)[2]
    rows = {row["label"]: row for row in coverage["surfaces"]}
    prefix = output.relative_to(tmp_path).as_posix() + "/artifacts/"
    if recoverable:
        assert rows["Selected"]["receiptRefs"] == [prefix + "review.md"]
        assert rows["Writer"]["receiptRefs"] == [prefix + "current.md"]
        if "disposition" not in fields and "receiptRefs" not in fields:
            assert rows["Selected"]["disposition"] == "no_issue_found"
    else:
        assert set(rows) == {"Independent", "Writer"}
        assert any("Skipped malformed coverage surface" in warning for warning in warnings)
        assert set(rows["Writer"]["receiptRefs"]) == {prefix + "Review.md", prefix + "current.md"}


def test_reducer_relinks_its_deferred_task_when_reusing_a_worker_result(tmp_path):
    upstream = {"id": "route", "label": "Upstream", "disposition": "no_issue_found"}
    previous = {**upstream, "id": "upstream/route", "workerId": "upstream"}
    published = {**previous, "id": "local/upstream/route", "workerId": "local"}
    task = pending_review("review", "Pending review", published["id"])
    first = worker(tmp_path, "upstream", saved_draft("coverage-scan", surfaces=[upstream]))
    local = worker(
        tmp_path,
        "local",
        saved_draft(
            "coverage-scan", complete=True, surfaces=[previous, published], deferred=[task]
        ),
    )
    result = str(Path(local["artifact_dir"]) / "result.json")
    local.update(status="succeeded", result_manifest_path=result)
    reducer = worker(tmp_path, "reducer", saved_draft("coverage-scan"))
    reducer.update(kind="dedup", status="succeeded", completed_at="", result_manifest_path=result)
    workers = [first, local, reducer]
    coverage = replayed(tmp_path, workers, project=True)[2]
    reducer_task = next(row for row in coverage["deferred"] if row["id"] == task["id"])
    (surface_id,) = reducer_task["surfaceIds"]
    surface = next(row for row in coverage["surfaces"] if row["id"] == surface_id)
    assert surface["workerId"] == previous["workerId"]
    assert surface["provenance"]["workerId"] == local["id"]
    assert surface["provenance"]["sourceId"] == previous["id"]


@pytest.mark.parametrize(
    ("invalid_model", "with_fallback"),
    [
        ({}, False),
        ({"summary": "Review", "assets": [42]}, True),
        pytest.param({"summary": "\ud800"}, False, id="lone-surrogate"),
    ],
)
def test_invalid_optional_context_does_not_block_findings_or_frozen_replay(
    tmp_path, invalid_model, with_fallback
):
    scan_id = "00000000-0000-4000-8000-000000000001"
    draft = saved_draft(scan_id, findings=[archive_finding("fixture.py")])
    draft["threatModel"] = invalid_model
    sources = [worker(tmp_path, "invalid-context", draft)]
    fallback = {"summary": "A valid saved worker context.", "assets": ["Synthetic records"]}
    if with_fallback:
        valid = saved_draft(scan_id)
        valid["threatModel"] = fallback
        sources.append(worker(tmp_path, "valid-context", valid))
    paths = [Path(worker["artifact_dir"]) / "result.json" for worker in sources]
    originals = [path.read_bytes() for path in paths]
    binding = publication_binding(scan_id, status="completed")
    frozen = None
    invalid_source = paths[0].relative_to(tmp_path).as_posix()
    for prior in (None, invalid_source):
        warnings = []
        selected = [prior] if prior else []
        documents = merge_interrupted(
            saved,
            tmp_path,
            scan_id,
            binding,
            sources,
            warnings,
            project_worker_coverage=True,
            frozen_source_digests=frozen,
            frozen_model_source=prior,
            selected_model_source=selected,
        )
        assert documents is not None
        frozen = documents[0]["scan"]["preservedSources"]
        documents[0]["scan"].pop("complete", None)
        prepared = finalizer._prepare_scan_finalization(
            tmp_path,
            expected_coverage_mode="deep_repository",
            completion_binding=binding,
            recover_unsealed=True,
            draft_documents=documents,
        )
        (finding,) = prepared.findings["findings"]
        assert finding["provenance"]["workerId"] == "invalid-context"
        assert any(
            f"Skipped malformed saved threat model {invalid_source}:" in warning
            for warning in warnings
        )
        if with_fallback:
            assert prepared.manifest["scan"]["threatModel"] == {**fallback, "origin": "recovered"}
            assert selected == ["artifacts/deep_discovery/workers/valid-context/output/result.json"]
        else:
            assert "threatModel" not in prepared.manifest["scan"]
            assert selected == []
    assert [path.read_bytes() for path in paths] == originals
