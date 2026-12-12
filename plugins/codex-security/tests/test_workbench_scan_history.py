"""Exercise history updates and reruns against the original checkout, scope, and revisions."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import uuid
from argparse import Namespace
from contextlib import closing
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from test_workbench_completion_binding import _diff_draft
from test_workbench_db import HEAD_CHANGED_WARNING, commit_source_fixture
from test_workbench_deep_scan import begin_target_scan
from test_workbench_prompt_only_scan import start_prompt_only_scan
from test_workbench_scan_history_queries import add_scan
from workbench_test_support import (
    SCRIPT,
    add_detached_worktree,
    archive_registration_args,
    call_workbench,
    close_finding,
    create_workspace,
    fail_scan,
    get_scan,
    git_in,
    initialize_git_repository,
    mark_deep_coordinator_succeeded,
    register_scan,
    resume_deep_scan,
    run_workbench,
    save_workspace,
    scan_command,
    scan_cost,
    set_triage,
    source_plugin_version,
    stable_target_id,
    write_completed_contract,
)

sys.path.insert(0, str(SCRIPT.parent))
from finalize_scan_contract import finalize_scan


def test_renaming_preserves_scan_results_and_history_order_across_upgrade(tmp_path):
    state, repo = empty_history_paths(tmp_path)
    root = tmp_path / "results"
    older = create_cli_scan(state, root, repo)
    newer = create_cli_scan(state, root, repo)
    scan = older["scanId"]
    before = get_scan(state, scan)["scan"]
    original = run_workbench(state, "list-scans")["scans"]
    assert [r["scanId"] for r in original] == [newer["scanId"], scan]
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute("ALTER TABLE scans DROP COLUMN name")
        db.execute("DELETE FROM schema_migrations WHERE version=42")
    rename = partial(scan_command, state, "rename-scan", scan)
    assert rename("--name=  Release audit  ") == {"scanId": scan, "name": "Release audit"}
    failed = rename("--name=  ", check=False)
    assert failed["returncode"] and "Scan name cannot be empty" in failed["stderr"]
    assert get_scan(state, scan)["scan"] == {**before, "name": "Release audit"}
    assert get_scan(state, scan[:8], "--progress-only") == {
        "scan": {"progress": before["progress"]}
    }
    assert run_workbench(state, "list-scans")["scans"] == [
        original[0],
        {**original[1], "name": "Release audit"},
    ]


def test_scan_history_search_casefolds_displayed_fields(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    repository = tmp_path / "Straße"
    (repository / "Ä").mkdir(parents=True)
    (repository / "Ä" / "source.py").write_text("pass\n")
    scan = start_prompt_only_scan(
        state_dir,
        repository,
        tmp_path / "scans",
        extra_args=("--scope=Ä", "--target-summary=Überblick"),
    )["scan"]
    name = "Évaluation Größe Проверка"
    run_workbench(state_dir, "rename-scan", "--scan-id", scan["scanId"], f"--name={name}")
    for query in ("STRASSE", "ä", "ÜBERBLICK", "évaluation GRÖSSE проверка"):
        listed = call_workbench(state_dir, "list-scans", "--query", query)["scans"]
        assert [(item["scanId"], item["name"]) for item in listed] == [(scan["scanId"], name)]
    assert run_workbench(state_dir, "list-scans", "--query", "unrelated")["scans"] == []


def empty_history_paths(tmp_path: Path) -> tuple[Path, Path]:
    repository = tmp_path / "repository"
    repository.mkdir()
    return tmp_path / "state", repository


def mark_incomplete_coverage(scan_dir: Path, path: str = "src/extract.py") -> None:
    coverage_path = scan_dir / "coverage.json"
    coverage = json.loads(coverage_path.read_text())
    coverage["surfaces"][0]["disposition"] = "needs_follow_up"
    coverage["deferred"] = [
        {"id": "unreviewed-path", "reason": "Review incomplete", "paths": [path]}
    ]
    coverage_path.write_text(json.dumps(coverage))


def linked_checkouts(tmp_path: Path) -> tuple[Path, Path, str]:
    repository = tmp_path / "repository"
    linked = tmp_path / "linked"
    revision = initialize_git_repository(repository)
    add_detached_worktree(repository, linked)
    return repository, linked, revision


def clear_scan_generation(state: Path, scan: dict[str, Any]) -> None:
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        connection.execute(
            "UPDATE scans SET repository_generation = NULL WHERE id = ?", (scan["scanId"],)
        )


def compare_scan_pair(
    state_dir: Path,
    before: dict[str, Any],
    after: dict[str, Any],
    *arguments: str,
) -> dict[str, Any]:
    return call_workbench(
        state_dir,
        "compare-scans",
        "--before-scan-id",
        before["scanId"],
        "--after-scan-id",
        after["scanId"],
        *arguments,
    )


def save_scan_matches(
    state_dir: Path,
    before: dict[str, Any],
    after: dict[str, Any],
    *matches: dict[str, Any],
    uncertain: tuple[dict[str, Any], ...] = (),
) -> dict[str, Any]:
    return call_workbench(
        state_dir,
        "save-scan-comparison",
        "--before-scan-id",
        before["scanId"],
        "--after-scan-id",
        after["scanId"],
        "--matches-json",
        json.dumps({"matches": matches, "uncertain": uncertain}),
    )


def confirmed_match(
    before: str | list[str], after: str | list[str], reason: str = "Same root cause."
) -> dict[str, Any]:
    return {
        "beforeOccurrenceIds": before if isinstance(before, list) else [before],
        "afterOccurrenceIds": after if isinstance(after, list) else [after],
        "confidence": "high",
        "reason": reason,
    }


def create_cli_scan(
    state_dir: Path,
    root: Path,
    repository: Path,
    *,
    complete: bool = True,
    follow_up: bool = False,
    inline_review: bool = False,
    prepare_first: bool = False,
    deferred_path: str = "src/extract.py",
    inventory_count: int | None = None,
    extra_anchors: tuple[str, ...] = (),
    finding: bool = True,
    identity_anchor: str = "archive-entry-write-without-containment",
    identity_instance: str | None = None,
    locations: list[dict[str, Any]] | None = None,
    mode: str = "standard",
    parent_scan_id: str | None = None,
    paths: list[str] | None = None,
    cost: dict[str, Any] | None = None,
    target: dict[str, Any] | None = None,
    target_revision: str | None = None,
    current_timestamps: bool = False,
    surface: str = "cli",
    mock: bool = False,
    run=call_workbench,
) -> dict[str, Any]:
    scan_dir = root / str(uuid.uuid4())
    scan_dir.mkdir(mode=0o700, parents=True)
    recipe = {
        "config": {"model": "gpt-5.6-sol", "model_reasoning_effort": "high"},
        "mode": mode,
        "repository": str(repository.resolve()),
        "target": target or {"kind": "paths" if paths else "repository", "paths": paths or []},
    }
    if mock:
        recipe["mock"] = True
        if locations is None:
            locations = [{"path": "mock/extract.ts", "startLine": 1, "role": "sink"}]
    arguments = [
        "register-cli-scan",
        "--scan-dir",
        str(scan_dir),
        "--repository",
        str(repository),
        "--registration-json-stdin",
    ]
    if parent_scan_id is not None:
        arguments.extend(("--parent-scan-id", parent_scan_id))
    launched = run(
        state_dir,
        *arguments,
        input_text=json.dumps({"recipe": recipe, "surface": surface, "packageVersion": "1.2.3"}),
    )
    if not complete:
        return launched
    if mode == "deep":
        resume_deep_scan(state_dir, launched["scanId"], "thread-scan-history")
        mark_deep_coordinator_succeeded(state_dir, launched["scanId"], scan_dir)

    coverage_mode = (
        "scoped_path" if paths else "deep_repository" if mode == "deep" else "repository"
    )
    snapshot_digest = None
    if target_revision is not None:
        with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
            snapshot_digest = connection.execute(
                "SELECT target_snapshot_digest FROM scans WHERE id = ?", (launched["scanId"],)
            ).fetchone()[0]
    docs = write_completed_contract(
        scan_dir,
        launched["scanId"],
        repository,
        identity_anchor=identity_anchor,
        include_paths=paths,
        coverage_mode=coverage_mode,
        inventory_strategy="scoped_path" if paths else "repository",
        target_kind="git_revision" if target_revision is not None else "directory_snapshot",
        target_revision=target_revision,
        snapshot_digest=snapshot_digest,
    )
    if current_timestamps:
        path = scan_dir / "scan-manifest.json"
        manifest = docs["manifest"]
        manifest["scan"].update(
            startedAt=launched["lifecycle"]["startedAt"],
            completedAt=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        )
        path.write_text(json.dumps(manifest))
    if not finding or extra_anchors or identity_instance is not None or locations is not None:
        findings_path = scan_dir / "findings.json"
        findings = docs["findings"]
        if locations is not None:
            findings["findings"][0]["locations"] = locations
        if identity_instance is not None:
            findings["findings"][0]["identity"]["instance"] = identity_instance
        if not finding:
            findings["findings"] = []
        else:
            for index, anchor in enumerate(extra_anchors, start=1):
                additional = copy.deepcopy(findings["findings"][0])
                additional["identity"]["anchor"] = anchor
                additional["title"] += f" ({index})"
                findings["findings"].append(additional)
        findings_path.write_text(json.dumps(findings))
    if follow_up:
        mark_incomplete_coverage(scan_dir, deferred_path)
    if inline_review:
        manifest_path = scan_dir / "scan-manifest.json"
        manifest = json.loads(manifest_path.read_text())
        coverage_path = scan_dir / manifest["scan"].pop("coverageRef")
        manifest["scan"]["reviewState"] = json.loads(coverage_path.read_text())
        manifest["scan"]["mode"] = coverage_mode
        manifest_path.write_text(json.dumps(manifest))
        coverage_path.unlink()
    else:
        finalize_scan(scan_dir)
    completion = ["complete-scan", "--scan-id", launched["scanId"]]
    if inventory_count is not None:
        (scan_dir / "scoped-source-input.receipt.json").write_text(
            json.dumps(
                {
                    "scanId": launched["scanId"],
                    "repository": str(repository),
                    "count": inventory_count,
                }
            )
        )
    if prepare_first:
        run(state_dir, "prepare-scan-completion", "--scan-id", launched["scanId"])
    if cost is not None:
        completion.extend(("--cost-json", json.dumps(cost)))
    run(state_dir, *completion)
    return launched


@pytest.mark.parametrize(
    ("inline_review", "prepare_first"), [(False, False), (True, False), (True, True)]
)
@pytest.mark.parametrize("follow_up", [False, True])
def test_get_scan_projects_only_verified_deferred_review(
    tmp_path: Path, inline_review: bool, prepare_first: bool, follow_up: bool
) -> None:
    state_dir, repository = empty_history_paths(tmp_path)
    scan = create_cli_scan(
        state_dir,
        tmp_path / "results",
        repository,
        inline_review=inline_review,
        prepare_first=prepare_first,
        follow_up=follow_up,
    )
    scan_id = scan["scanId"]
    scan_dir = Path(scan["scanDir"])
    before = get_scan(state_dir, scan_id)["scan"]
    expected = [{"reason": "Review incomplete", "paths": ["src/extract.py"]}] if follow_up else []
    result = get_scan(state_dir, scan_id, "--include-coverage-details")["scan"]
    assert result["coverage"] == {**before["coverage"], "deferredReview": expected}
    assert "deferredReview" not in before["coverage"]

    if inline_review:
        manifest = json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]
        checkpoint = next(
            path for path in manifest["preservedSources"] if path.startswith("checkpoints/")
        )
        path = scan_dir / checkpoint
        document = json.loads(path.read_text())
        document["reviewState"]["deferred"] = [
            {"id": "changed", "reason": "Changed after completion", "paths": ["src/changed.py"]}
        ]
        path.write_text(json.dumps(document))
        changed_input = get_scan(state_dir, scan_id, "--include-coverage-details")["scan"]
        assert changed_input["coverage"] == result["coverage"]
        manifest_path = scan_dir / "scan-manifest.json"
        manifest_path.write_bytes(manifest_path.read_bytes() + b"\n")
    else:
        (scan_dir / "coverage.json").unlink()
    after = get_scan(state_dir, scan_id, "--include-coverage-details")["scan"]
    assert "deferredReview" not in after.get("coverage", {})
    assert after["progress"]["status"] == "complete"
    assert after["findings"] == before["findings"]


def test_export_recovers_deferred_count_only_from_the_matching_saved_review(tmp_path: Path):
    state, repo = empty_history_paths(tmp_path)
    scan = create_cli_scan(state, tmp_path / "results", repo, inline_review=True, follow_up=True)
    scan_id = scan["scanId"]
    path = Path(scan["scanDir"]) / "scan-manifest.json"
    manifest = json.loads(path.read_bytes())
    del manifest["scan"]["review"]["deferredCount"]
    sealed = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    path.write_bytes(sealed)
    digest = "sha256:" + hashlib.sha256(sealed).hexdigest()
    export = partial(call_workbench, state, "export-findings", "--scan-id", scan_id)
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute("UPDATE scans SET seal_manifest_digest = ? WHERE id = ?", (digest, scan_id))
        db.commit()
        assert "savedDeferredCount" not in export("--validate-only")["scan"]
        assert "deferredCount" not in export("--format", "json")["export"]
        db.execute(
            "UPDATE scans SET finalized_review_json = json_set(finalized_review_json, "
            "'$.manifestDigest', ?) WHERE id = ?",
            (digest, scan_id),
        )
    assert export("--validate-only")["scan"]["savedDeferredCount"] == 1
    for fmt in ("json", "csv", "sarif"):
        result = export("--format", fmt)["export"]
        assert result["deferredCount"] == 1
    run = json.loads(Path(result["path"]).read_bytes())["runs"][0]
    notes = run["invocations"][0]["toolExecutionNotifications"]
    assert [note["message"]["text"] for note in notes] == ["Deferred review items: 1"]
    assert path.read_bytes() == sealed


def test_get_scan_uses_pinned_count_when_review_details_are_unavailable(tmp_path: Path) -> None:
    state, repo = empty_history_paths(tmp_path)
    scan = create_cli_scan(state, tmp_path / "results", repo, inline_review=True, follow_up=True)
    scan_id = scan["scanId"]
    path = Path(scan["scanDir"]) / "scan-manifest.json"
    manifest = json.loads(path.read_text())
    # Simulate a producer that sealed the inline count before workbench completion.
    manifest["scan"]["review"]["deferredCount"] = 1
    path.write_text(json.dumps(manifest))
    digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute(
            "UPDATE scans SET seal_manifest_digest = ?, finalized_review_json = NULL WHERE id = ?",
            (digest, scan_id),
        )
    coverage = get_scan(state, scan_id)["scan"]["coverage"]
    assert "deferredCount" not in coverage
    detailed = get_scan(state, scan_id, "--include-coverage-details")["scan"]
    assert detailed["coverage"] == {**coverage, "deferredCount": 1}

    path.write_bytes(path.read_bytes() + b"\n")
    changed = get_scan(state, scan_id, "--include-coverage-details")["scan"]
    assert "coverage" not in changed

    manifest["scan"]["review"]["deferredCount"] = 2
    path.write_text(json.dumps(manifest))
    unpinned = legacy_scan_coverage(state, scan, "--include-coverage-details")
    assert "deferredCount" not in unpinned.get("coverage", {})


def test_get_scan_excludes_deferred_records_discarded_at_completion(tmp_path: Path) -> None:
    state_dir, repository = empty_history_paths(tmp_path)
    scan = create_cli_scan(
        state_dir,
        tmp_path / "results",
        repository,
        inline_review=True,
        follow_up=True,
        deferred_path="../outside.py",
    )
    result = get_scan(state_dir, scan["scanId"], "--include-coverage-details")["scan"]
    assert result["progress"]["status"] == "complete"
    assert any("deferred coverage item" in warning for warning in result["warnings"])
    assert result["coverage"]["deferredReview"] == []


def test_get_scan_preserves_findings_with_malformed_legacy_checkpoint_metadata(
    tmp_path: Path,
) -> None:
    state_dir, repository = empty_history_paths(tmp_path)
    scan = create_cli_scan(
        state_dir, tmp_path / "results", repository, inline_review=True, follow_up=True
    )
    scan_id = scan["scanId"]
    manifest_path = Path(scan["scanDir"]) / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"]["preservedCheckpointHeads"] = None
    manifest_path.write_text(json.dumps(manifest))
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        connection.execute(
            "UPDATE scans SET seal_manifest_digest = NULL, finalized_review_json = NULL WHERE id = ?",
            (scan_id,),
        )
    before = get_scan(state_dir, scan_id)["scan"]
    result = get_scan(state_dir, scan_id, "--include-coverage-details")["scan"]
    assert result["progress"]["status"] == "complete"
    assert result["findings"] == before["findings"]
    assert "deferredReview" not in result["coverage"]


@pytest.mark.parametrize("inventory_count", [None, 1, 2])
def test_get_scan_uses_count_provenance_from_completion(
    tmp_path: Path, inventory_count: int | None
) -> None:
    state_dir, repository = empty_history_paths(tmp_path)
    source = repository / "src"
    source.mkdir()
    (source / "extract.py").touch()
    scan = create_cli_scan(
        state_dir, tmp_path / "results", repository, paths=["src"], inventory_count=inventory_count
    )
    scan_id = scan["scanId"]
    before = get_scan(state_dir, scan_id)["scan"]
    assert before["progress"]["coverage"]["filesTotal"] == inventory_count
    assert "sourceFileCountEstimated" not in before

    def assert_estimated() -> None:
        result = get_scan(state_dir, scan_id, "--include-coverage-details")["scan"]
        assert result["progress"]["coverage"] == before["progress"]["coverage"]
        if inventory_count is None:
            assert "sourceFileCountEstimated" not in result
        else:
            assert result["sourceFileCountEstimated"] is False

    assert_estimated()
    receipt = Path(scan["scanDir"]) / "scoped-source-input.receipt.json"
    for count in (1, 2):
        receipt.write_text(
            json.dumps({"scanId": scan_id, "repository": str(repository), "count": count})
        )
        assert_estimated()
    receipt.unlink()
    assert_estimated()


@pytest.mark.parametrize("name", ["findings", "coverage", "scan-manifest"])
def test_pinned_coverage_only_depends_on_intact_manifest_and_coverage(tmp_path, name):
    state, repo = empty_history_paths(tmp_path)
    scan = create_cli_scan(state, tmp_path / "results", repo)
    initial = get_scan(state, scan["scanId"])["scan"]
    assert initial["coverage"]["includePaths"] == ["."]
    assert len(initial["findings"]) == 1
    path = Path(scan["scanDir"]) / f"{name}.json"
    path.write_bytes(path.read_bytes() + b"\n")
    for removed in (False, True):
        if removed:
            path.unlink()
        read = get_scan(state, scan["scanId"])["scan"]
        assert read["progress"]["status"] == "complete"
        assert read["findings"] == initial["findings"]
        if name == "findings":
            assert read["coverage"] == initial["coverage"]
        else:
            assert "coverage" not in read


def legacy_scan_coverage(state, scan, *options):
    directory = Path(scan["scanDir"])

    def artifacts():
        return {path: path.read_bytes() for path in directory.rglob("*") if path.is_file()}

    before = artifacts()
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute("UPDATE scans SET seal_manifest_digest=NULL WHERE id=?", (scan["scanId"],))
    read = get_scan(state, scan["scanId"], *options)["scan"]
    assert artifacts() == before
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        assert db.execute(
            "SELECT seal_manifest_digest FROM scans WHERE id=?", (scan["scanId"],)
        ).fetchone() == (None,)
    return read


@pytest.mark.parametrize("finding", [False, True])
def test_get_scan_reads_legacy_sealed_history_coverage_without_writes(tmp_path, finding):
    state, repo = empty_history_paths(tmp_path)
    scan = create_cli_scan(
        state, tmp_path / "results", repo, finding=finding, follow_up=not finding
    )
    assert legacy_scan_coverage(state, scan)["coverage"] == {
        "mode": "repository",
        "includePaths": ["."],
        "excludePaths": [],
        "explicitExclusions": [],
    }
    detailed = legacy_scan_coverage(state, scan, "--include-coverage-details")
    assert detailed["coverage"]["deferredReview"] == (
        [] if finding else [{"reason": "Review incomplete", "paths": ["src/extract.py"]}]
    )


@pytest.mark.parametrize(
    "corruption",
    ["coverage", "findings", "missing-coverage", "missing-manifest", "unsealed", "owner", "mode"],
)
def test_get_scan_rejects_unverifiable_legacy_sealed_history_coverage(
    tmp_path: Path, corruption: str
) -> None:
    state_dir, repository = empty_history_paths(tmp_path)
    scan = create_cli_scan(state_dir, tmp_path / "results", repository, finding=False)
    scan_dir = Path(scan["scanDir"])
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    if corruption in {"coverage", "findings"}:
        path = scan_dir / f"{corruption}.json"
        path.write_bytes(path.read_bytes() + b"\n")
    elif corruption.startswith("missing-"):
        (
            scan_dir
            / ("coverage.json" if corruption == "missing-coverage" else "scan-manifest.json")
        ).unlink()
    elif corruption == "unsealed":
        del manifest["scan"]["artifacts"]
        manifest_path.write_text(json.dumps(manifest))
    elif corruption == "owner":
        manifest["scan"]["target"]["targetId"] = "unrelated-target"
        manifest_path.write_text(json.dumps(manifest))
    else:
        coverage_path = scan_dir / "coverage.json"
        coverage = json.loads(coverage_path.read_text())
        coverage["mode"] = "deep_repository"
        coverage_path.write_text(json.dumps(coverage))
        for artifact in manifest["scan"]["artifacts"]:
            if artifact["path"] == "coverage.json":
                artifact["sha256"] = hashlib.sha256(coverage_path.read_bytes()).hexdigest()
        manifest_path.write_text(json.dumps(manifest))
    assert "coverage" not in legacy_scan_coverage(state_dir, scan)


def test_cli_scan_lifecycle_persists_recipes_lineage_and_filtered_history(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    repository = tmp_path / "repository"
    (repository / "src").mkdir(parents=True)
    (repository / "tests").mkdir()
    root = tmp_path / "results"
    first = create_cli_scan(state_dir, root, repository, surface="sdk", run=run_workbench)
    rerun = create_cli_scan(
        state_dir,
        root,
        repository,
        run=run_workbench,
        parent_scan_id=first["scanId"],
        paths=["src", "tests"],
        finding=False,
    )
    failed = create_cli_scan(state_dir, root, repository, complete=False)
    initial = get_scan(state_dir, failed["scanId"])["scan"]
    assert initial["threadIds"] == initial["executionThreadIds"] == []
    thread = scan_command(state_dir, "set-scan-thread", failed["scanId"], "--thread-id", "thread-1")
    assert thread == {"scanId": failed["scanId"], "threadId": "thread-1"}
    detail = get_scan(state_dir, failed["scanId"])["scan"]
    assert detail["continuationThreadId"] == "thread-1"
    assert detail["threadIds"] == detail["executionThreadIds"] == ["thread-1"]
    fail_scan(state_dir, failed["scanId"], "interrupted")
    stopped = get_scan(state_dir, failed["scanId"])["scan"]
    for scan in (initial, stopped):
        assert scan["model"] == "gpt-5.6-sol"
        assert scan["reasoningEffort"] == "high"

    assert str(uuid.UUID(first["scanId"])) == first["scanId"]
    assert first["targetId"] == stable_target_id(repository)
    assert first["scanDir"].startswith(str(root))
    detail = get_scan(state_dir, rerun["scanId"])
    assert detail["parentScanId"] == first["scanId"]
    assert detail["recipe"]["target"]["paths"] == ["src", "tests"]
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        assert connection.execute(
            "SELECT parent_scan_id FROM scans WHERE id = ?", (rerun["scanId"],)
        ).fetchone() == (first["scanId"],)
        snapshots = {
            scan_id: json.loads(snapshot)
            for scan_id, snapshot in connection.execute(
                "SELECT scan_id, snapshot FROM scan_lifecycles"
            )
        }
    assert scan_command(state_dir, "get-scan-recipe", first["scanId"])["recipe"]["config"] == {
        "model": "gpt-5.6-sol",
        "model_reasoning_effort": "high",
    }

    other = tmp_path / "other"
    other.mkdir()
    create_cli_scan(state_dir, tmp_path / "other-results", other)
    history = run_workbench(
        state_dir, "list-scans", "--repository", str(repository), "--scan-root", str(root)
    )
    assert {scan["scanId"] for scan in history["scans"]} == {
        first["scanId"],
        rerun["scanId"],
        failed["scanId"],
    }
    by_id = {row["scanId"]: row for row in history["scans"]}
    for launch, surface, status, has_findings in (
        (first, "sdk", "completed", True),
        (rerun, "cli", "completed", False),
        (failed, "cli", "failed", None),
    ):
        row = by_id[launch["scanId"]]
        assert launch["lifecycle"] == {
            "scanId": launch["scanId"],
            "startedAt": row["startedAt"],
            "mode": "standard",
            "status": "running",
            "finishedAt": None,
            "hasReportableFindings": None,
            "surface": surface,
            "packageVersion": "1.2.3",
            "pluginVersion": source_plugin_version(),
            "mock": False,
        }
        assert row["completedAt"]
        assert row["lifecycle"] == {
            **launch["lifecycle"],
            "status": status,
            "finishedAt": row["completedAt"],
            "hasReportableFindings": has_findings,
        }
        snapshot = snapshots[launch["scanId"]]
        assert snapshot == row["lifecycle"]
        assert snapshot["hasReportableFindings"] is has_findings
        assert snapshot["mock"] is False
    assert detail["scan"]["lifecycle"] == by_id[rerun["scanId"]]["lifecycle"]
    assert any(scan["progress"]["status"] == "failed" for scan in history["scans"])
    assert all(scan["recipeAvailable"] for scan in history["scans"])
    assert len(run_workbench(state_dir, "list-scans", "--repository", str(other))["scans"]) == 1


def test_get_scan_includes_desktop_deep_worker_threads_without_continuation(tmp_path: Path) -> None:
    state_dir, codex_home = tmp_path / "state", tmp_path / "codex-home"
    repository, other_repository = tmp_path / "repository", tmp_path / "other-repository"
    repository.mkdir()
    other_repository.mkdir()
    scan = begin_target_scan(
        state_dir, codex_home, repository, tmp_path / "results", thread_id="desktop-owner"
    )["deepScan"]
    other = begin_target_scan(
        state_dir,
        codex_home,
        other_repository,
        tmp_path / "results",
        thread_id="other-owner",
        confirmed_concurrent_scans=(scan["scanId"],),
    )["deepScan"]
    workers = [
        (scan["scanId"], "setup", "succeeded", "setup-worker"),
        (scan["scanId"], "discovery", "failed", "failed-worker"),
        (scan["scanId"], "discovery", "canceled", "canceled-worker"),
        (scan["scanId"], "dedup", "running", "dedup-worker"),
        (scan["scanId"], "discovery", "running", "shared-worker"),
        (scan["scanId"], "discovery", "succeeded", "shared-worker"),
        (scan["scanId"], "discovery", "running", "desktop-workspace"),
        (scan["scanId"], "discovery", "queued", None),
        (other["scanId"], "discovery", "failed", "other-worker"),
    ]
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        connection.execute(
            "UPDATE workspaces SET thread_id = 'desktop-workspace' "
            "WHERE id = (SELECT workspace_id FROM scans WHERE id = ?)",
            (scan["scanId"],),
        )
        connection.executemany(
            """
            INSERT INTO deep_scan_workers (
                id, scan_id, kind, status, sdk_thread_id, prompt_path, artifact_dir,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    str(uuid.uuid4()),
                    scan_id,
                    kind,
                    status,
                    thread_id,
                    str(tmp_path / "prompt.md"),
                    str(tmp_path / "artifacts"),
                    scan["createdAt"],
                    scan["createdAt"],
                )
                for scan_id, kind, status, thread_id in workers
            ],
        )

    detail = get_scan(state_dir, scan["scanId"])["scan"]
    assert detail["continuationThreadId"] is None
    assert detail["threadIds"] == [
        "desktop-owner",
        "desktop-workspace",
        "canceled-worker",
        "dedup-worker",
        "failed-worker",
        "setup-worker",
        "shared-worker",
    ]
    assert detail["executionThreadIds"] == [
        "canceled-worker",
        "dedup-worker",
        "desktop-workspace",
        "failed-worker",
        "setup-worker",
        "shared-worker",
    ]

    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        connection.execute(
            "UPDATE scans SET continuation_thread_id = 'desktop-headless' WHERE id = ?",
            (scan["scanId"],),
        )
    continued = get_scan(state_dir, scan["scanId"])["scan"]
    assert continued["threadIds"] == ["desktop-headless", *detail["threadIds"]]
    assert continued["executionThreadIds"] == detail["executionThreadIds"]


def test_cli_scan_preserves_original_revision_when_head_moves(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    repository = tmp_path / "repository"
    readme = repository / "README.md"
    revision = commit_source_fixture(repository, b"source line\n" * 50)
    launched = create_cli_scan(state_dir, tmp_path / "results", repository, complete=False)
    scan_dir = Path(launched["scanDir"])
    write_completed_contract(
        scan_dir,
        launched["scanId"],
        repository,
        relative_path="README.md",
        target_kind="git_revision",
        target_revision=revision,
    )
    finalize_scan(scan_dir)

    readme.write_text("replacement source\n")
    git_in(repository, "add", "README.md")
    git_in(repository, "commit", "-qm", "Move HEAD")

    completed = scan_command(state_dir, "complete-scan", launched["scanId"])

    assert completed["scan"]["progress"]["status"] == "complete"
    assert completed["scan"]["targetRevision"] == revision
    assert completed["scan"]["warnings"] == [HEAD_CHANGED_WARNING]
    assert "41  source line" in completed["scan"]["findings"][0]["sourceExcerpt"]
    manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["target"]["revision"] == revision
    history = run_workbench(state_dir, "list-scans", "--repository", str(repository))
    assert history["scans"][0]["warnings"] == completed["scan"]["warnings"]


@pytest.mark.parametrize("context_reporting", ["bounded", "unknown_upper", "legacy"])
def test_cli_scan_history_persists_per_scan_cost(tmp_path: Path, context_reporting: str) -> None:
    state_dir, repository = empty_history_paths(tmp_path)
    cost = {
        **scan_cost("gpt-5.6-sol", input_tokens=1250, cached=200, output_tokens=30, usd=0.00488),
        "cacheWriteInputTokensReported": False,
        "pricing": {
            "source": "https://developers.openai.com/api/docs/pricing",
            "asOf": "2026-09-09" if context_reporting == "legacy" else "2026-09-14",
            "serviceTier": "standard",
            "context": "short",
            "usdPerMillionTokens": {"input": 4, "cacheRead": 0.4, "cacheWrite": 5, "output": 20},
        },
    }
    if context_reporting != "legacy":
        cost["estimatedUsdRange"] = {
            "min": 0.00488,
            "max": 0.01156 if context_reporting == "bounded" else None,
            "context": "unknown",
        }
    if context_reporting == "bounded":
        cost["pricing"]["longContextUsdPerMillionTokens"] = {
            "input": 8,
            "cacheRead": 0.8,
            "cacheWrite": 10,
            "output": 30,
        }
    scan = create_cli_scan(state_dir, tmp_path / "results", repository, cost=cost)

    listed = run_workbench(state_dir, "list-scans", "--repository", str(repository))
    assert listed["scans"][0]["cost"] == cost
    assert get_scan(state_dir, scan["scanId"])["scan"]["cost"] == cost
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        stored = connection.execute(
            "SELECT cost_json FROM scans WHERE id = ?", (scan["scanId"],)
        ).fetchone()
    assert stored is not None
    assert json.loads(stored[0]) == {"cost": cost, "usage": listed["scans"][0]["usage"]}
    assert listed["scans"][0]["usage"]["coverage"] == "unavailable"


def test_cli_scan_completion_persists_authoritative_cost_after_plugin_completion(
    tmp_path: Path,
) -> None:
    state_dir, repository = empty_history_paths(tmp_path)
    scan = create_cli_scan(state_dir, tmp_path / "results", repository)
    cost = scan_cost("gpt-5.6-sol", input_tokens=1250, cached=200, output_tokens=30, usd=0.00625)
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        connection.execute(
            "UPDATE scans SET cost_json = ? WHERE id = ?",
            (
                json.dumps(
                    {
                        "usage": {
                            "source": "codex_runtime",
                            "coverage": "complete",
                            "threadCount": 1,
                            "missingThreadCount": 0,
                            "inputTokens": 5_000,
                            "cachedInputTokens": 0,
                            "cacheWriteInputTokens": 0,
                            "outputTokens": 120,
                            "reasoningOutputTokens": 0,
                            "totalTokens": 5_120,
                        }
                    }
                ),
                scan["scanId"],
            ),
        )

    completed = scan_command(
        state_dir, "complete-scan", scan["scanId"], "--cost-json", json.dumps(cost)
    )

    assert completed["scan"]["cost"] == cost
    assert completed["scan"]["usage"]["inputTokens"] == 5_000
    assert get_scan(state_dir, scan["scanId"])["scan"]["cost"] == cost


def test_failed_cli_scan_history_persists_measured_cost(tmp_path):
    state, repo = empty_history_paths(tmp_path)
    scan_id = create_cli_scan(state, tmp_path / "results", repo, complete=False)["scanId"]
    fail = partial(fail_scan, state, scan_id, "Stopped after measured cost.", "--cost-json")
    rejected = fail("{}", check=False)
    assert rejected["returncode"] and "Scan cost" in rejected["stderr"]
    assert get_scan(state, scan_id)["scan"]["progress"]["status"] == "running"
    cost = scan_cost("gpt-5.6-terra", input_tokens=1250, cached=200, output_tokens=30, usd=0.003125)
    failed = fail(json.dumps(cost))["scan"]
    assert failed["cost"] == cost
    assert failed["progress"]["status"] == "failed"
    assert (
        run_workbench(state, "list-scans")["scans"][0]["cost"]
        == get_scan(state, scan_id)["scan"]["cost"]
        == cost
    )


def test_scan_completion_rejects_invalid_cost_without_overwriting_history(tmp_path: Path) -> None:
    state_dir, repository = empty_history_paths(tmp_path)
    scan = create_cli_scan(state_dir, tmp_path / "results", repository)
    invalid = [
        "null",
        "{}",
        "NaN",
        json.dumps(
            {
                "model": "gpt-5.6-sol",
                "inputTokens": 1,
                "cachedInputTokens": 2,
                "cacheWriteInputTokens": 0,
                "outputTokens": 1,
                "estimatedUsd": 0.01,
            }
        ),
        "x" * 8193,
    ]

    for value in invalid:
        rejected = scan_command(
            state_dir, "complete-scan", scan["scanId"], "--cost-json", value, check=False
        )
        assert rejected["returncode"] != 0
        assert "Scan cost" in rejected["stderr"]

    assert "cost" not in get_scan(state_dir, scan["scanId"])["scan"]


def test_scan_history_resolves_unique_prefixes_and_rejects_ambiguity(tmp_path):
    state, repo = empty_history_paths(tmp_path)
    before, after = [create_cli_scan(state, tmp_path / "results", repo)["scanId"] for _ in range(2)]
    short = before[:8]
    pair = ("--before-scan-id", short, "--after-scan-id", after[:8])
    calls = [
        partial(get_scan, state, short),
        partial(scan_command, state, "get-scan-recipe", short),
        partial(run_workbench, state, "compare-scans", *pair, "--include-matching-inputs"),
        partial(
            run_workbench,
            state,
            "save-scan-comparison",
            *pair,
            "--matches-json",
            '{"matches":[],"uncertain":[]}',
        ),
    ]
    detail, recipe, comparison, saved = (call() for call in calls)
    assert detail["scan"]["scanId"] == recipe["scanId"] == before
    for result in (comparison, saved):
        assert (result["beforeScanId"], result["afterScanId"]) == (before, after)
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        add_scan(db, f"{short}-ffff-4000-8000-000000000000", repo)
    for call in calls:
        rejected = call(check=False)
        assert rejected["returncode"]
        assert "matches multiple scans; use a longer prefix" in rejected["stderr"]
    assert get_scan(state, before)["scan"]["scanId"] == before


def test_reading_empty_history_leaves_state_uninitialized(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    initialized = tmp_path / "initialized"
    run_workbench(initialized, "database-info")
    for command, key in (
        ("list-scans", "scans"),
        ("list-repositories", "repositories"),
        ("list-global-findings", "findings"),
    ):
        args = (command, "--limit", "2", "--offset", "1")
        empty = run_workbench(state_dir, *args)
        assert empty == run_workbench(initialized, *args)
        assert empty == {
            key: [],
            "nextOffset": None,
            "limit": 2,
            "offset": 1,
            **(
                {"projectionAvailable": True} if command == "list-global-findings" else {"total": 0}
            ),
        }
    for target in (str(tmp_path), str(tmp_path / "missing" / "..")):
        args = ("list-global-findings", "--repository", target)
        assert run_workbench(state_dir, *args) == run_workbench(initialized, *args)
    for scan_id, message in (("short", "eight characters"), (str(uuid.uuid4()), "scan not found")):
        missing = get_scan(state_dir, scan_id, check=False)
        assert missing["returncode"] != 0 and message in missing["stderr"]
    assert not state_dir.exists()


def test_scan_list_shares_worktree_history_without_including_clones(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    repository = tmp_path / "repository"
    worktree = tmp_path / "worktree"
    clone = tmp_path / "clone"
    unrelated = tmp_path / "unrelated"
    initialize_git_repository(repository)
    initialize_git_repository(clone)
    initialize_git_repository(unrelated)
    add_detached_worktree(repository, worktree)
    for target, origin in (
        (repository, "https://user:token@GITHUB.com/example/project.git"),
        (clone, "git@github.com:example/project"),
        (unrelated, "https://github.com/example/unrelated"),
    ):
        git_in(target, "remote", "add", "origin", origin)

    root = tmp_path / "results"
    original_scan = create_cli_scan(state_dir, root / "original", repository, complete=False)
    worktree_scan = create_cli_scan(state_dir, root / "worktree", worktree, complete=False)
    clone_scan = create_cli_scan(state_dir, root / "clone", clone, complete=False)
    unrelated_scan = create_cli_scan(state_dir, root / "unrelated", unrelated, complete=False)

    for target in (repository, worktree):
        scans = run_workbench(state_dir, "list-scans", "--repository", str(target))["scans"]
        assert [scan["scanId"] for scan in scans] == [
            worktree_scan["scanId"],
            original_scan["scanId"],
        ]

    for target, expected in (
        (repository, original_scan),
        (worktree, worktree_scan),
        (clone, clone_scan),
    ):
        nested = target / "nested"
        nested.mkdir()
        local = run_workbench(
            state_dir, "list-scans", "--repository", str(nested), "--prefer-worktree"
        )
        assert local["scans"][0]["scanId"] == expected["scanId"]
        assert [scan["inCurrentWorktree"] for scan in local["scans"]] == (
            [True] if target == clone else [True, False]
        )

    for offset, expected in enumerate((worktree_scan, original_scan)):
        page = run_workbench(
            state_dir,
            "list-scans",
            "--repository",
            str(repository),
            "--limit",
            "1",
            "--offset",
            str(offset),
        )
        assert [scan["scanId"] for scan in page["scans"]] == [expected["scanId"]]
        assert page["nextOffset"] == (offset + 1 if offset < 1 else None)

    queried = run_workbench(
        state_dir, "list-scans", "--repository", str(repository), "--query", "clone"
    )["scans"]
    assert queried == []
    clone_history = run_workbench(state_dir, "list-scans", "--repository", str(clone))["scans"]
    assert [scan["scanId"] for scan in clone_history] == [clone_scan["scanId"]]

    scoped = run_workbench(
        state_dir,
        "list-scans",
        "--repository",
        str(repository),
        "--scan-root",
        str(root / "worktree"),
    )["scans"]
    assert [scan["scanId"] for scan in scoped] == [worktree_scan["scanId"]]
    other = run_workbench(state_dir, "list-scans", "--repository", str(unrelated))["scans"]
    assert [scan["scanId"] for scan in other] == [unrelated_scan["scanId"]]


def test_nested_finding_history_uses_saved_scope_before_worktree_root(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    revision = initialize_git_repository(repository)
    nested = repository / "src"
    nested.mkdir()
    state = tmp_path / "state"
    root_scan = create_cli_scan(state, tmp_path / "results", repository, target_revision=revision)
    findings = run_workbench(state, "list-global-findings", "--repository", str(nested))["findings"]
    assert [finding["scanId"] for finding in findings] == [root_scan["scanId"]]

    nested_scan = create_cli_scan(state, tmp_path / "results", nested, complete=False)
    assert (
        run_workbench(state, "list-global-findings", "--repository", str(nested))["findings"] == []
    )
    saved = run_workbench(state, "list-scans", "--repository", str(nested), "--prefer-worktree")
    assert [scan["scanId"] for scan in saved["scans"]] == [nested_scan["scanId"]]


def test_cli_scan_comparison_tracks_stable_findings_without_copying_triage(tmp_path: Path) -> None:
    state_dir, repository = empty_history_paths(tmp_path)
    root = tmp_path / "results"
    before = create_cli_scan(state_dir, root, repository)
    after = create_cli_scan(state_dir, root, repository, parent_scan_id=before["scanId"])
    fixed = create_cli_scan(state_dir, root, repository, finding=False)

    inputs = compare_scan_pair(state_dir, before, after, "--include-matching-inputs")[
        "matchingInputs"
    ]
    persisted = save_scan_matches(
        state_dir,
        before,
        after,
        confirmed_match(inputs["before"][0]["occurrenceId"], inputs["after"][0]["occurrenceId"]),
    )
    assert persisted["summary"]["persisting"] == 1
    occurrence = persisted["findings"][0]["beforeOccurrenceId"]
    set_triage(state_dir, occurrence, "closed", "--close-reason", "already_fixed")
    reopened = compare_scan_pair(state_dir, before, after)
    assert reopened["summary"]["reopened"] == 1
    assert reopened["findings"][0]["triage"] == {"closeReason": None, "status": "open"}

    resolved = compare_scan_pair(state_dir, after, fixed)
    assert resolved["summary"]["not_observed"] == 1
    after_occurrence = persisted["findings"][0]["afterOccurrenceId"]
    set_triage(state_dir, after_occurrence, "closed", "--close-reason", "already_fixed")
    assert compare_scan_pair(state_dir, after, fixed)["summary"]["resolved"] == 1
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        assert connection.execute("SELECT COUNT(*) FROM findings").fetchone() == (1,)
        assert connection.execute("SELECT COUNT(*) FROM finding_occurrences").fetchone() == (2,)


def finding_summary(state, scan):
    return call_workbench(state, "scan-finding-summary", "--scan-id", scan["scanId"])


@pytest.mark.parametrize(
    ("prior_path", "inventory", "expected"),
    [
        ("src/extract.py", "README.md", 0),
        ("src/extract.py", "src/control.py", 1),
        ("README.md", "README.md", 1),
        ("README.md", "./README.md", 1),
        ("./README.md", "README.md", 1),
        ("README.md", "src/../README.md", 0),
        ("src/excluded.py", "src/excluded.py", 0),
        ("README.md", None, 0),
    ],
)
def test_completion_summary_limits_absences_to_diff_inventory(
    tmp_path, prior_path, inventory, expected
):
    draft, diff = _diff_draft(tmp_path, "range")
    before = create_cli_scan(
        draft.state,
        tmp_path / "results",
        tmp_path / "target",
        target_revision=diff["headRevision"],
        # A diff can cover the sink without changing the primary control.
        locations=[
            {"path": "src/control.py", "startLine": 1, "role": "root_control"},
            {"path": prior_path, "startLine": 1, "role": "sink"},
        ],
    )
    draft.set_findings()
    coverage = draft.coverage()
    coverage["explicitExclusions"] = [{"pattern": "src/excluded.py", "reason": "Outside review."}]
    draft.write("coverage", coverage)
    path = draft.directory / "artifacts" / "02_discovery" / "in_scope_files.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    if inventory is not None:
        path.write_text(inventory + "\n")
    draft.run()
    if inventory is None:
        path.write_text(prior_path + "\n")
    after = {"scanId": draft.scan_id}
    summary = finding_summary(draft.state, after)
    assert summary["previousScanId"] == before["scanId"]
    assert summary["notObserved"] == expected
    assert compare_scan_pair(draft.state, before, after)["summary"]["not_observed"] == expected
    if inventory and not expected:
        path.write_text("src/control.py\n")
        assert finding_summary(draft.state, after)["notObserved"] == 0
        with pytest.raises(SystemExit, match="sealed artifact changed"):
            compare_scan_pair(draft.state, before, after)


def test_completion_summary_pins_comparison_and_open_inventory_to_selected_pair(tmp_path):
    state, repo = empty_history_paths(tmp_path)
    record = partial(create_cli_scan, state, tmp_path / "results")
    oldest = record(repo, identity_anchor="older")
    before = record(repo, identity_anchor="original", extra_anchors=("missed", "dismissed"))
    other = tmp_path / "other"
    other.mkdir()
    record(other)
    current = record(
        repo, identity_anchor="renamed", extra_anchors=("duplicate", "fresh", "dismissed")
    )
    inputs = compare_scan_pair(state, before, current, "--include-matching-inputs")[
        "matchingInputs"
    ]
    previous_ids = {r["identity"]["anchor"]: r["occurrenceId"] for r in inputs["before"]}
    current_ids = {r["identity"]["anchor"]: r["occurrenceId"] for r in inputs["after"]}
    save_scan_matches(
        state,
        before,
        current,
        confirmed_match(
            previous_ids["original"], [current_ids["renamed"], current_ids["duplicate"]]
        ),
    )
    close_finding(state, previous_ids["dismissed"], "false_positive", "Path is contained.")
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute(
            "UPDATE scans SET started_at='2000-01-01T00:00:00Z' WHERE id=?", (current["scanId"],)
        )
        db.execute(
            "UPDATE finding_occurrences SET severity='critical' WHERE id=?",
            (current_ids["duplicate"],),
        )

    expected = {
        "previousScanId": before["scanId"],
        "severities": {"critical": 1, "high": 1},
        "new": 1,
        "persisting": 1,
        "unknown": 0,
        "notObserved": 1,
    }
    assert finding_summary(state, oldest)["previousScanId"] is None
    assert finding_summary(state, current) == expected
    # A later completion links and dismisses the two unmatched identities.
    future = record(repo, identity_anchor="fresh")
    future_id = first_finding(state, future)["occurrenceId"]
    save_scan_matches(state, before, future, confirmed_match(previous_ids["missed"], future_id))
    close_finding(state, future_id, "false_positive", "Path is contained.")
    assert finding_summary(state, current) == expected
    assert finding_summary(state, future)["severities"] == {}
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        assert db.execute("SELECT COUNT(*) FROM scan_comparisons").fetchone() == (2,)


def test_completion_summary_distinguishes_skipped_matching_from_saved_empty_result(tmp_path):
    state, repo = empty_history_paths(tmp_path)
    record = partial(create_cli_scan, state, tmp_path / "results", repo)
    before, after = record(), record(identity_anchor="renamed")
    previous_id = first_finding(state, before)["occurrenceId"]
    current_id = first_finding(state, after)["occurrenceId"]
    summary = finding_summary(state, after)
    assert summary["severities"] == {"high": 1}
    assert summary["previousScanId"] is None
    assert summary["new"] == summary["notObserved"] == 0
    save_scan_matches(state, before, after)
    (Path(before["scanDir"]) / "findings.json").unlink()
    summary = finding_summary(state, after)
    assert summary["new"] == summary["notObserved"] == 1
    save_scan_matches(state, before, after, confirmed_match(previous_id, current_id))
    assert finding_summary(state, after)["persisting"] == 1
    empty = record(finding=False)
    assert finding_summary(state, empty)["notObserved"] == 1
    assert finding_summary(state, record(finding=False))["notObserved"] == 0


def test_completion_summary_considers_dismissed_occurrences_when_matching_was_skipped(tmp_path):
    state, repo = empty_history_paths(tmp_path)
    record = partial(create_cli_scan, state, tmp_path / "results", repo)
    record()
    stable = record()
    assert finding_summary(state, stable)["persisting"] == 1
    after = record(identity_anchor="renamed")
    current_id = first_finding(state, after)["occurrenceId"]
    close_finding(state, current_id, "false_positive", "Path is contained.")
    summary = finding_summary(state, after)
    assert summary["severities"] == {}
    assert summary["previousScanId"] is None
    assert summary["notObserved"] == 0


def test_unmatched_identities_require_a_comparison_unless_both_scans_are_mock(tmp_path):
    state, repo = empty_history_paths(tmp_path)
    record = partial(create_cli_scan, state, tmp_path / "results", repo)
    record()
    mock = record(identity_anchor="first", mock=True)
    assert finding_summary(state, mock)["previousScanId"] is None
    summary = finding_summary(state, record(identity_anchor="second", mock=True))
    assert summary["previousScanId"] == mock["scanId"]
    assert summary["new"] == summary["notObserved"] == 1
    assert finding_summary(state, record())["previousScanId"] is None


def history_with_mixed_timestamps(tmp_path, anchors):
    state, repo = empty_history_paths(tmp_path)
    scans = sorted(
        (create_cli_scan(state, tmp_path / "results", repo, identity_anchor=a) for a in anchors),
        key=lambda scan: scan["scanId"],
    )
    # The earliest instant has the greatest ID, so dropping microseconds reverses it.
    # All later starts are equal instants and must be ordered by increasing ID.
    scans.insert(0, scans.pop())
    starts = [
        "2026-08-01T01:00:00+01:00",
        "2026-08-01T00:00:00.000001Z",
        "2026-07-31t22:00:00.000001-02:00",
        "2026-08-01T03:00:00.000001+03:00",
    ]
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.executemany(
            "UPDATE scans SET started_at=? WHERE id=?",
            [(starts[i], scan["scanId"]) for i, scan in enumerate(scans)],
        )
    return state, repo, scans


def matching_plan(state, repo, *args):
    return call_workbench(state, "list-unmatched-scan-pairs", "--repository", str(repo), *args)


def first_finding(state, scan):
    return call_workbench(state, "get-scan", "--scan-id", scan["scanId"])["scan"]["findings"][0]


def test_occurrence_history_and_automatic_pairs_follow_start_instants_and_skip_cached_pairs(
    tmp_path,
):
    state, repo, scans = history_with_mixed_timestamps(tmp_path, ["recurring"] * 3)
    early, middle, late = (scan["scanId"] for scan in scans)
    for scan in scans:
        finding = first_finding(state, scan)
        assert finding["knownSince"] == "2026-08-01T01:00:00+01:00"
        assert finding["knownScanIds"] == [early, late]

    initial = matching_plan(state, repo)
    first, second = initial["batches"]
    assert all(batch["saveIfMissing"] is True for batch in initial["batches"])
    assert initial["repository"] == str(repo.resolve())
    assert (initial["scanCount"], initial["skippedPairs"], initial["unavailableScans"]) == (3, 0, 0)
    assert first["afterScanId"] == middle
    assert [s["scanId"] for s in first["beforeScans"]] == [early]
    assert second["afterScanId"] == late
    assert [s["scanId"] for s in second["beforeScans"]] == [early, middle]
    assert second["beforeScans"][0]["findings"][0]["rootCause"]["summary"]

    save_scan_matches(state, scans[1], scans[0])
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute("UPDATE finding_occurrences SET details_json='{}' WHERE scan_id=?", (early,))
    cached = {**initial, "batches": [second], "skippedPairs": 1}
    assert matching_plan(state, repo) == cached
    save_scan_matches(state, scans[0], scans[1])
    assert matching_plan(state, repo) == cached
    assert matching_plan(state, repo, "--force") == {
        **initial,
        "batches": [{**batch, "saveIfMissing": False} for batch in initial["batches"]],
    }


def test_scan_comparison_requires_saved_matches_and_remains_read_only(tmp_path: Path) -> None:
    state_dir, repository = empty_history_paths(tmp_path)
    root = tmp_path / "results"
    before = create_cli_scan(state_dir, root, repository)
    after = create_cli_scan(state_dir, root, repository)
    database = state_dir / "workbench.sqlite3"

    with pytest.raises(SystemExit, match="Run 'codex-security scans compare BEFORE AFTER' first"):
        compare_scan_pair(state_dir, before, after, "--require-matches")
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT COUNT(*) FROM scan_comparisons").fetchone() == (0,)
        assert connection.execute("SELECT COUNT(*) FROM scan_comparison_matches").fetchone() == (0,)
        known_since = connection.execute(
            "SELECT started_at FROM scans WHERE id = ?", (before["scanId"],)
        ).fetchone()[0]

    before_finding, after_finding = (first_finding(state_dir, scan) for scan in (before, after))
    assert before_finding["findingId"] == after_finding["findingId"]
    for finding, other in ((before_finding, after_finding), (after_finding, before_finding)):
        assert [match["occurrenceId"] for match in finding["matches"]] == [other["occurrenceId"]]
        assert finding["knownSince"] == known_since
        assert finding["knownScanIds"] == [before["scanId"], after["scanId"]]

    save_scan_matches(state_dir, before, after)
    with sqlite3.connect(database) as connection:
        comparisons = connection.execute("SELECT * FROM scan_comparisons").fetchall()
        occurrences = connection.execute("SELECT * FROM finding_occurrences").fetchall()

    message = (
        f"These scans are in the wrong order. "
        f"Run 'codex-security scans compare {before['scanId']} {after['scanId']}'."
    )
    with pytest.raises(SystemExit, match=message):
        compare_scan_pair(state_dir, after, before, "--require-matches")

    compared = compare_scan_pair(state_dir, before, after, "--require-matches")
    assert compared["summary"]["persisting"] == 1
    assert compared["summary"]["new"] == compared["summary"]["resolved"] == 0
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT * FROM scan_comparisons").fetchall() == comparisons
        assert connection.execute("SELECT * FROM finding_occurrences").fetchall() == occurrences


def test_cross_mode_evidence_requires_the_same_instance_and_first_displayed_control(tmp_path):
    state, repo = empty_history_paths(tmp_path)
    record = partial(create_cli_scan, state, tmp_path / "results", repo)
    witness = {"role": "source", "path": "request.py", "startLine": 2}
    primary = {"role": "expected_control", "path": "extract.py", "startLine": 41}
    secondary = {"role": "concrete_implementation", "path": "preview.py", "startLine": 66}
    before = record(identity_instance="entry", locations=[witness, primary, secondary])
    same = [{**witness, "path": "upload.py"}, {**primary, "role": "concrete_implementation"}]
    for instance, locations, matches in [
        ("entry", same, True),
        ("other", same, False),
        (None, same, False),
        ("entry", [witness, secondary, primary], False),
    ]:
        after = record(
            mode="deep",
            identity_anchor="unchecked-write",
            identity_instance=instance,
            locations=locations,
        )
        inputs = compare_scan_pair(state, before, after, "--include-matching-inputs")[
            "matchingInputs"
        ]
        if matches:
            assert inputs["crossModeOccurrenceIds"] == [
                inputs[side][0]["occurrenceId"] for side in ("before", "after")
            ]
        else:
            assert "crossModeOccurrenceIds" not in inputs


def test_scan_comparison_keeps_changed_content_and_ambiguous_locations_for_semantic_matching(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    repository = tmp_path / "repository"
    repository.mkdir()
    (repository / "extract.py").write_text("original\n")
    root = tmp_path / "results"
    original = create_cli_scan(state_dir, root, repository)
    (repository / "extract.py").write_text("changed\n")
    changed = create_cli_scan(
        state_dir, root, repository, mode="deep", identity_anchor="renamed-archive-entry-write"
    )
    compared = compare_scan_pair(state_dir, original, changed, "--include-matching-inputs")
    assert "crossModeOccurrenceIds" not in compared["matchingInputs"]
    assert compared["summary"]["new"] == 1
    assert compared["summary"]["not_observed"] == 1

    siblings = create_cli_scan(
        state_dir,
        root,
        repository,
        identity_anchor="sibling-archive-entry-write",
        extra_anchors=("second-sibling-archive-entry-write",),
    )
    ambiguous = compare_scan_pair(state_dir, changed, siblings, "--include-matching-inputs")
    assert "crossModeOccurrenceIds" not in ambiguous["matchingInputs"]
    assert ambiguous["summary"]["new"] == 2
    assert ambiguous["summary"]["not_observed"] == 1


def test_automatic_matching_keeps_unavailable_history_without_future_links(tmp_path: Path) -> None:
    state_dir, repository = empty_history_paths(tmp_path)
    earlier, unavailable, current, future = (
        create_cli_scan(
            state_dir, tmp_path / "results", repository, identity_anchor=f"archive-check-{index}"
        )
        for index in range(4)
    )
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        connection.executemany(
            "UPDATE scans SET started_at = ? WHERE id = ?",
            [
                ("2026-01-01T00:00:00Z", earlier["scanId"]),
                ("2026-01-01T03:00:00+02:00", unavailable["scanId"]),
                ("2026-01-01T02:00:00Z", current["scanId"]),
                ("2026-01-01T00:30:00-03:00", future["scanId"]),
            ],
        )
    findings = [first_finding(state_dir, scan) for scan in (unavailable, current, future)]
    for before, after, before_finding, after_finding in (
        (unavailable, current, findings[0], findings[1]),
        (current, future, findings[1], findings[2]),
    ):
        save_scan_matches(
            state_dir,
            before,
            after,
            confirmed_match(before_finding["occurrenceId"], after_finding["occurrenceId"]),
        )
    shutil.rmtree(unavailable["scanDir"])

    pending = matching_plan(state_dir, repository)
    assert (pending["scanCount"], pending["unavailableScans"], pending["skippedPairs"]) == (4, 1, 1)
    assert [batch["afterScanId"] for batch in pending["batches"]] == [
        current["scanId"],
        future["scanId"],
    ]
    assert [scan["scanId"] for scan in pending["batches"][0]["beforeScans"]] == [earlier["scanId"]]
    assert pending["batches"][0]["knownFindingGroups"] == [
        sorted(finding["findingId"] for finding in findings[:2])
    ]
    assert pending["batches"][1]["knownFindingGroups"] == [
        sorted(finding["findingId"] for finding in findings)
    ]

    forced = run_workbench(
        state_dir, "list-unmatched-scan-pairs", "--repository", str(repository), "--force"
    )
    assert (forced["scanCount"], forced["unavailableScans"], forced["skippedPairs"]) == (4, 1, 0)
    assert [batch["afterScanId"] for batch in forced["batches"]] == [
        current["scanId"],
        future["scanId"],
    ]
    prior = forced["batches"][-1]["beforeScans"]
    assert [row["scanId"] for row in prior] == [earlier["scanId"], current["scanId"]]
    assert all("knownFindingGroups" not in batch for batch in forced["batches"])


def test_semantic_scan_comparison_caches_matches_and_exposes_related_findings(
    tmp_path: Path,
) -> None:
    state_dir, repository = empty_history_paths(tmp_path)
    root = tmp_path / "results"
    before = create_cli_scan(state_dir, root, repository)
    after = create_cli_scan(
        state_dir,
        root,
        repository,
        identity_anchor="archive-extraction-missing-destination-containment",
    )
    with sqlite3.connect(state_dir / "workbench.sqlite3") as db:
        db.execute("UPDATE finding_occurrences SET details_json='{}'")
    compare_scan_pair(state_dir, before, after)
    with sqlite3.connect(state_dir / "workbench.sqlite3") as db:
        assert db.execute(
            "SELECT COUNT(*) FROM finding_occurrences WHERE details_json='{}'"
        ).fetchone() == (2,)
    baseline = compare_scan_pair(
        state_dir, before, after, "--include-matching-inputs", "if-missing"
    )
    assert baseline["matchingCached"] is False
    assert baseline["summary"]["new"] == 1
    assert baseline["summary"]["not_observed"] == 1
    unmatched = first_finding(state_dir, before)
    assert "knownSince" not in unmatched
    assert "knownScanIds" not in unmatched
    previous = baseline["matchingInputs"]["before"][0]
    current = baseline["matchingInputs"]["after"][0]
    assert previous["codeEvidence"][0]["code"] == "destination.write_bytes(entry.read())"
    assert current["rootCause"]["summary"]
    sealed_findings = Path(after["scanDir"]) / "findings.json"
    sealed_manifest = Path(after["scanDir"]) / "scan-manifest.json"
    original_findings = sealed_findings.read_bytes()
    original_manifest = sealed_manifest.read_bytes()

    saved = save_scan_matches(
        state_dir,
        before,
        after,
        confirmed_match(
            previous["occurrenceId"],
            current["occurrenceId"],
            "Both describe the same missing archive containment control.",
        ),
    )
    assert saved["summary"] == {
        "new": 0,
        "persisting": 1,
        "resolved": 0,
        "not_observed": 0,
        "reopened": 0,
        "unknown": 0,
    }
    assert saved["findings"][0]["beforeOccurrenceId"] == previous["occurrenceId"]
    assert saved["findings"][0]["afterOccurrenceId"] == current["occurrenceId"]
    assert "archive containment" in saved["findings"][0]["matchReason"]
    assert "matchingInputs" not in saved
    assert sealed_findings.read_bytes() == original_findings
    assert sealed_manifest.read_bytes() == original_manifest

    with sqlite3.connect(state_dir / "workbench.sqlite3") as db:
        db.execute("UPDATE finding_occurrences SET details_json='{}'")
    reused = compare_scan_pair(state_dir, before, after, "--include-matching-inputs", "if-missing")
    assert reused == {**saved, "matchingCached": True}
    with sqlite3.connect(state_dir / "workbench.sqlite3") as db:
        assert db.execute(
            "SELECT COUNT(*) FROM finding_occurrences WHERE details_json='{}'"
        ).fetchone() == (2,)

    cached = compare_scan_pair(state_dir, before, after, "--include-matching-inputs")
    assert cached["matchingCached"] is True
    assert cached["matchingInputs"]["before"][0] == previous

    before_finding = first_finding(state_dir, before)
    after_finding = first_finding(state_dir, after)
    assert before_finding["matches"] == [
        {
            "findingId": current["findingId"],
            "occurrenceId": current["occurrenceId"],
            "reason": "Both describe the same missing archive containment control.",
            "scanId": after["scanId"],
            "title": current["title"],
        }
    ]
    assert after_finding["matches"][0]["occurrenceId"] == previous["occurrenceId"]
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        known_since = connection.execute(
            "SELECT started_at FROM scans WHERE id = ?", (before["scanId"],)
        ).fetchone()[0]
    assert before_finding["knownSince"] == known_since
    assert after_finding["knownSince"] == known_since
    assert before_finding["knownScanIds"] == [before["scanId"], after["scanId"]]
    assert after_finding["knownScanIds"] == [before["scanId"], after["scanId"]]

    latest = create_cli_scan(state_dir, root, repository)
    latest_finding = compare_scan_pair(state_dir, after, latest, "--include-matching-inputs")[
        "matchingInputs"
    ]["after"][0]
    save_scan_matches(
        state_dir,
        after,
        latest,
        confirmed_match(current["occurrenceId"], latest_finding["occurrenceId"]),
    )
    for scan in (before, after, latest):
        finding = first_finding(state_dir, scan)
        assert finding["knownScanIds"] == [before["scanId"], latest["scanId"]]
        assert finding["knownSince"] == known_since

    save_scan_matches(
        state_dir,
        before,
        latest,
        confirmed_match(previous["occurrenceId"], latest_finding["occurrenceId"]),
    )
    latest_finding = first_finding(state_dir, latest)
    assert latest_finding["knownScanIds"] == [before["scanId"], latest["scanId"]]
    assert latest_finding["knownSince"] == known_since


def test_explicit_comparison_uses_chronological_matching_cutoff(tmp_path, monkeypatch):
    from workbench_target_state import RepositoryIdentityCache

    state, _, scans = history_with_mixed_timestamps(tmp_path, ["a", "b", "c", "d"])
    early, middle, after, future = scans
    left, shared, last = (first_finding(state, scan) for scan in [early, middle, future])
    save_scan_matches(
        state, early, middle, confirmed_match(left["occurrenceId"], shared["occurrenceId"])
    )
    save_scan_matches(
        state, middle, future, confirmed_match(shared["occurrenceId"], last["occurrenceId"])
    )
    expected = [sorted([left["findingId"], shared["findingId"]])]
    database = state / "workbench.sqlite3"
    with sqlite3.connect(database) as db:
        original = list(db.iterdump())
    for a, b in ((middle, after), (after, middle)):
        compared = compare_scan_pair(state, a, b, "--include-matching-inputs")
        assert (compared["beforeScanId"], compared["afterScanId"]) == (a["scanId"], b["scanId"])
        assert compared["matchingInputs"]["knownFindingGroups"] == expected

    with sqlite3.connect(database) as db:
        assert list(db.iterdump()) == original
        db.execute(
            "UPDATE scans SET target_id=NULL, target_path=? WHERE id=?",
            (str(tmp_path / "future-repository"), future["scanId"]),
        )
    for_row = RepositoryIdentityCache.for_row

    def lookup(cache, row):
        assert row["id"] != future["scanId"], "Future scans must not trigger repository discovery"
        return for_row(cache, row)

    monkeypatch.setattr(RepositoryIdentityCache, "for_row", lookup)
    compared = compare_scan_pair(state, middle, after, "--include-matching-inputs")
    assert compared["matchingInputs"]["knownFindingGroups"] == expected


def test_semantic_scan_comparison_supports_one_to_many_without_copying_triage(
    tmp_path: Path,
) -> None:
    state_dir, repository = empty_history_paths(tmp_path)
    root = tmp_path / "results"
    before = create_cli_scan(state_dir, root, repository)
    after = create_cli_scan(
        state_dir,
        root,
        repository,
        extra_anchors=("archive-extraction-second-reachable-write",),
    )
    inputs = compare_scan_pair(state_dir, before, after, "--include-matching-inputs")[
        "matchingInputs"
    ]
    previous = inputs["before"][0]
    current = inputs["after"]
    assert len(current) == 2
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        connection.executemany(
            "UPDATE finding_occurrences SET severity = ? WHERE id = ?",
            (("low", current[0]["occurrenceId"]), ("critical", current[1]["occurrenceId"])),
        )
    close_finding(
        state_dir,
        previous["occurrenceId"],
        "false_positive",
        "The reported paths are already contained.",
    )

    saved = save_scan_matches(
        state_dir,
        before,
        after,
        confirmed_match(
            previous["occurrenceId"],
            [finding["occurrenceId"] for finding in current],
            "A single containment fix closes both reported paths.",
        ),
    )
    assert saved["summary"]["persisting"] == 1
    assert saved["summary"]["new"] == 0
    assert saved["findings"][0]["severity"] == "critical"
    assert saved["findings"][0]["title"] == current[1]["title"]
    assert saved["findings"][0]["beforeOccurrenceId"] == previous["occurrenceId"]
    assert set(saved["findings"][0]["afterOccurrenceIds"]) == {
        finding["occurrenceId"] for finding in current
    }
    prior = first_finding(state_dir, before)
    assert len(prior["matches"]) == 2
    assert prior["triage"]["closeReason"] == "false_positive"
    assert prior["triage"]["status"] == "closed"
    later = get_scan(state_dir, after["scanId"])["scan"]["findings"]
    assert [finding["triage"]["status"] for finding in later] == ["open", "open"]


def test_only_distinct_scan_findings_can_be_saved_as_uncertain_matches(tmp_path):
    state, repo = empty_history_paths(tmp_path)
    record = partial(create_cli_scan, state, tmp_path / "results", repo)
    before, after = record(), record(identity_anchor="independent")
    previous = first_finding(state, before)["occurrenceId"]
    current = first_finding(state, after)["occurrenceId"]
    uncertain = {
        "beforeOccurrenceId": previous,
        "afterOccurrenceId": current,
        "reason": "Possibly independently reachable writes.",
    }
    save = partial(save_scan_matches, state, before, after)
    with pytest.raises(SystemExit, match="must identify distinct"):
        save(uncertain=(uncertain, uncertain))
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        assert db.execute("SELECT COUNT(*) FROM scan_comparisons").fetchone() == (0,)

    compared = save(uncertain=(uncertain,))
    assert compared["summary"]["unknown"] == 2
    assert compared["summary"]["persisting"] == 0
    assert [(f["status"], f["reason"]) for f in compared["findings"]] == [
        ("unknown", uncertain["reason"])
    ] * 2
    shown = first_finding(state, after)
    assert "matches" not in shown
    assert "knownSince" not in shown
    assert "knownScanIds" not in shown

    summary = finding_summary(state, after)
    assert summary["unknown"] == 1
    assert summary["new"] == summary["persisting"] == summary["notObserved"] == 0
    save_scan_matches(
        state,
        after,
        before,
        uncertain=({**uncertain, "beforeOccurrenceId": current, "afterOccurrenceId": previous},),
    )
    assert finding_summary(state, after) == summary


def test_replacing_reverse_comparison_removes_only_that_link_and_preserves_triage(tmp_path):
    state, repo = empty_history_paths(tmp_path)
    scans = [
        create_cli_scan(state, tmp_path / "results", repo, identity_anchor=f"root-{i}")
        for i in range(4)
    ]
    ids = [scan["scanId"] for scan in scans]
    occurrences = [first_finding(state, scan)["occurrenceId"] for scan in scans]

    def match(i, j):
        save_scan_matches(
            state, scans[i], scans[j], confirmed_match(occurrences[i], occurrences[j])
        )

    match(0, 1)
    match(1, 0)
    match(2, 3)
    close_finding(state, occurrences[0], "wont_fix", "Accepted synthetic risk.")
    paths = [
        Path(scan["scanDir"]) / name
        for scan in scans
        for name in ["scan-manifest.json", "findings.json", "coverage.json"]
    ]
    artifacts = [path.read_bytes() for path in paths]

    def retained_rows():
        with sqlite3.connect(state / "workbench.sqlite3") as db:
            return [
                db.execute(f"SELECT * FROM {table} ORDER BY 1,2").fetchall()
                for table in (
                    "scan_comparisons",
                    "scan_comparison_matches",
                    "finding_triage",
                    "finding_occurrences",
                )
            ]

    def clear_link(expected):
        pairs, links, triage, records = retained_rows()
        reverse = (ids[1], ids[0])
        forward = (ids[0], ids[1])
        saved = save_scan_matches(state, scans[0], scans[1])
        kept, remaining, saved_triage, saved_records = retained_rows()
        assert [pair for pair in kept if pair[:2] != forward] == [
            pair for pair in pairs if pair[:2] != reverse
        ]
        assert sum(pair[:2] == forward for pair in kept) == 1
        assert remaining == [link for link in links if link[:2] != reverse]
        assert saved_triage == triage
        assert saved_records == records
        details = run_workbench(state, "list-global-findings")["findings"]
        assert {frozenset(f["knownScanIds"]) for f in details} == expected
        assert [path.read_bytes() for path in paths] == artifacts
        return saved["summary"]

    summary = clear_link({frozenset([ids[0]]), frozenset([ids[1]]), frozenset(ids[2:])})
    assert summary["new"] == summary["not_observed"] == 1
    assert "matches" not in first_finding(state, scans[0])
    match(1, 0)
    match(0, 2)
    match(2, 1)
    clear_link({frozenset(ids)})


@pytest.mark.parametrize("same_origin", [True, False])
def test_explicit_clone_comparisons_require_a_shared_origin_with_or_without_birth_metadata(
    tmp_path, monkeypatch, same_origin
):
    import workbench_target_state as state_api

    repo, clone = tmp_path / "repository", tmp_path / "clone"
    revision = initialize_git_repository(repo)
    git_in(repo, "remote", "add", "origin", "https://user:token@GITHUB.com/example/project.git")
    git_in(tmp_path, "clone", "-q", str(repo), str(clone))
    name = "project" if same_origin else "other"
    git_in(clone, "remote", "set-url", "origin", f"git@github.com:example/{name}")
    state = tmp_path / "state"
    record = partial(create_cli_scan, state, tmp_path / "results", target_revision=revision)

    before, after = record(repo), record(clone)
    for target in (repo, clone):
        pending = matching_plan(state, target)
        assert pending["scanCount"] == 1 and pending["batches"] == []

    if same_origin:
        compared = compare_scan_pair(state, before, after, "--include-matching-inputs")
        assert compared["summary"]["new"] == compared["summary"]["not_observed"] == 1
        assert save_scan_matches(state, before, after)["summary"] == compared["summary"]
    else:
        for option in ("--include-matching-inputs", "--require-matches"):
            with pytest.raises(SystemExit, match="same repository target"):
                compare_scan_pair(state, before, after, option)
        with pytest.raises(SystemExit, match="same repository target"):
            save_scan_matches(state, before, after)

    birth = state_api._repository_birth_time_ns
    missing = set()
    monkeypatch.setattr(
        state_api,
        "_repository_birth_time_ns",
        lambda path, stat: None if Path(path).parent in missing else birth(path, stat),
    )
    for target in (repo, clone):
        missing.add(target)
        with sqlite3.connect(state / "workbench.sqlite3") as db:
            db.execute(
                "UPDATE scans SET repository_generation=NULL WHERE target_path=?", (str(target),)
            )
            db.execute(
                "UPDATE security_targets SET repository_identity=NULL WHERE current_path=?",
                (str(target),),
            )
        for left, right in [(before, after), (after, before)]:
            if same_origin:
                assert compare_scan_pair(state, left, right)["afterScanId"] == right["scanId"]
            else:
                with pytest.raises(SystemExit, match="same repository"):
                    compare_scan_pair(state, left, right)


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX executable fixture")
@pytest.mark.parametrize("legacy", [False, True], ids=["retained", "legacy"])
def test_history_ignores_git_from_saved_checkout_after_nested_reinitialization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, legacy: bool
) -> None:
    host_git = shutil.which("git")
    assert host_git is not None
    state, original, requested = (tmp_path / name for name in ("state", "original", "requested"))
    initialize_git_repository(original)
    initialize_git_repository(requested)
    saved = original / "surviving" / "component"
    saved.mkdir(parents=True)
    monkeypatch.chdir(requested)
    monkeypatch.setenv("CODEX_SECURITY_GIT", host_git)
    create_workspace(state, str(uuid.uuid4()), "--target-path", str(saved))
    current = create_cli_scan(state, tmp_path / "scans", requested, complete=False)

    if legacy:
        with sqlite3.connect(state / "workbench.sqlite3") as connection:
            updated = connection.execute(
                "UPDATE security_targets SET git_checkout_root = NULL "
                "WHERE current_path = ? AND repository_identity IS NOT NULL",
                (str(saved),),
            )
            assert updated.rowcount == 1

    (original / ".git").rename(tmp_path / "previous-metadata")
    subprocess.run([host_git, "init", "-q", str(saved)], check=True)
    # An unscanned target can be registered again after its Git generation changes.
    create_workspace(state, str(uuid.uuid4()), "--target-path", str(saved))
    executable = original / "git"
    executable.write_text('#!/bin/sh\nprintf ran > "$0.ran"\nexec "$WORKBENCH_HOST_GIT" "$@"\n')
    executable.chmod(0o700)
    monkeypatch.setenv("WORKBENCH_HOST_GIT", host_git)
    monkeypatch.setenv("PATH", str(original), prepend=os.pathsep)
    query = ("list-scans", "--repository", str(requested))
    pinned = run_workbench(state, *query)
    assert [scan["scanId"] for scan in pinned["scans"]] == [current["scanId"]]
    assert not (original / "git.ran").exists()

    monkeypatch.delenv("CODEX_SECURITY_GIT")
    listed = run_workbench(state, *query)
    assert not (original / "git.ran").exists()
    if not legacy:
        assert [scan["scanId"] for scan in listed["scans"]] == [current["scanId"]]


def test_linked_worktrees_share_history_with_pair_specific_cross_mode_evidence(tmp_path):
    state = tmp_path / "state"
    repo, linked, revision = linked_checkouts(tmp_path)
    record = partial(create_cli_scan, state, tmp_path / "results", target_revision=revision)
    standard = record(repo)
    deep = record(linked, mode="deep", identity_anchor="unchecked-extraction")
    later = record(repo, mode="deep", identity_anchor="untrusted-output")
    before_id, after_id, later_id = (
        first_finding(state, scan)["occurrenceId"] for scan in [standard, deep, later]
    )

    for target in (repo, linked):
        pending = matching_plan(state, target)
        assert pending["scanCount"] == 3
        first, second = pending["batches"]
        assert first["afterScanId"] == deep["scanId"]
        (standard_before,) = first["beforeScans"]
        assert standard_before["scanId"] == standard["scanId"]
        assert standard_before["findings"][0]["occurrenceId"] == before_id
        assert first["afterFindings"][0]["occurrenceId"] == after_id
        assert standard_before["crossModeOccurrenceIds"] == [before_id, after_id]
        assert second["afterScanId"] == later["scanId"]
        standard_before, deep_before = second["beforeScans"]
        assert second["afterFindings"][0]["occurrenceId"] == later_id
        assert standard_before["crossModeOccurrenceIds"] == [before_id, later_id]
        assert "crossModeOccurrenceIds" not in deep_before

    compared = compare_scan_pair(state, standard, deep, "--include-matching-inputs")
    assert compared["matchingInputs"]["crossModeOccurrenceIds"] == [before_id, after_id]
    assert compared["summary"]["new"] == compared["summary"]["not_observed"] == 1
    assert save_scan_matches(state, standard, deep)["summary"] == compared["summary"]
    saved = save_scan_matches(state, standard, deep, confirmed_match(before_id, after_id))
    assert saved["summary"]["persisting"] == 1


def test_missing_finding_stays_open_when_unobserved_or_out_of_scope(tmp_path):
    state, repo = empty_history_paths(tmp_path)
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    record = partial(create_cli_scan, state, tmp_path / "results", repo)
    original = record(paths=["src"])
    for options, expected in [
        ({}, "not_observed"),
        ({"paths": ["src"], "follow_up": True}, "not_observed"),
        ({"paths": ["tests"]}, "unknown"),
    ]:
        next_scan = record(finding=False, **options)
        (finding,) = compare_scan_pair(state, original, next_scan)["findings"]
        assert finding["status"] == expected
        page = call_workbench(state, "list-global-findings", "--limit", "1")
        assert page["nextOffset"] is None
        (retained,) = page["findings"]
        assert retained["scanId"] == original["scanId"]
        assert retained["status"] == "open"
        assert retained["confirmedInLatestScan"] is False
        (repository,) = call_workbench(state, "list-repositories")["repositories"]
        assert repository["openFindingsCount"] == 1

    record(paths=["src"])
    outside = record(paths=["tests"], finding=False)
    assert finding_summary(state, outside)["notObserved"] == 0


def test_cli_scan_reruns_reject_other_repository_parents(tmp_path: Path) -> None:
    state_dir, repository = empty_history_paths(tmp_path)
    parent = create_cli_scan(state_dir, tmp_path / "results", repository)
    other = tmp_path / "other"
    other.mkdir()
    scan_dir = tmp_path / "other-results"
    scan_dir.mkdir(mode=0o700)
    rejected = register_scan(
        state_dir, other, scan_dir, "--parent-scan-id", parent["scanId"], check=False
    )
    assert rejected["returncode"] != 0
    assert "same repository as its parent" in rejected["stderr"]


def test_cli_diff_launch_accepts_equal_refs_and_distinct_working_tree_base(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    repository = tmp_path / "repository"
    base = initialize_git_repository(repository)
    git_in(repository, "commit", "--allow-empty", "-qm", "head")
    head = subprocess.check_output(
        ["git", "-C", str(repository), "rev-parse", "HEAD"], text=True
    ).strip()

    for kind, base_revision in (("refs", head), ("working_tree", base)):
        launched = create_cli_scan(
            state_dir,
            tmp_path / kind,
            repository,
            complete=False,
            target={"kind": kind, "paths": [], "base": base_revision, "head": head},
        )
        with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
            assert connection.execute(
                "SELECT diff_target_kind, diff_base_revision, diff_head_revision "
                "FROM scans WHERE id = ?",
                (launched["scanId"],),
            ).fetchone() == (
                "range" if kind == "refs" else "working_tree",
                base_revision,
                head,
            )


def test_legacy_match_keeps_triage_through_checkout_removal(tmp_path):
    state = tmp_path / "state"
    repository = tmp_path / "repository"
    revision = initialize_git_repository(repository)
    record_scan = partial(create_cli_scan, state, tmp_path / "results", target_revision=revision)
    first = record_scan(repository, identity_anchor="synthetic-prior-anchor")
    second = record_scan(repository, identity_anchor="synthetic-current-anchor")
    clear_scan_generation(state, first)
    (batch,) = matching_plan(state, repository)["batches"]
    assert batch["afterScanId"] == second["scanId"]
    assert [r["scanId"] for r in batch["beforeScans"]] == [first["scanId"]]
    inputs = compare_scan_pair(state, first, second, "--include-matching-inputs")["matchingInputs"]
    prior = inputs["before"][0]["occurrenceId"]
    current = inputs["after"][0]["occurrenceId"]
    save_scan_matches(state, first, second, confirmed_match(prior, current))
    close_finding(
        state,
        prior,
        "false_positive",
        "The synthetic finding is already prevented by its checked guard.",
    )
    current = record_scan(repository, finding=False)
    feedback = run_workbench(state, "get-scan-feedback", "--scan-id", current["scanId"])
    assert len(feedback["falsePositives"]) == 1
    assert (
        feedback["falsePositives"][0]["reason"]
        == "The synthetic finding is already prevented by its checked guard."
    )

    def check():
        (row,) = call_workbench(state, "list-global-findings", "--repository", str(repository))[
            "findings"
        ]
        assert row["status"] == "closed"
        assert row["occurrenceCount"] == 2
        assert len(row["matchedFindingIds"]) == 2
        assert (
            call_workbench(state, "list-repositories")["repositories"][0]["openFindingsCount"] == 0
        )

    check()
    repository.rename(tmp_path / "archived-checkout")
    check()


def test_history_repair_uses_completion_horizon_for_focused_matching(tmp_path: Path) -> None:
    state = tmp_path / "state"
    repository = tmp_path / "repository"
    revision = initialize_git_repository(repository)
    record_scan = partial(create_cli_scan, state, tmp_path / "results", target_revision=revision)
    first = record_scan(repository, identity_anchor="synthetic-first-anchor")
    second = record_scan(repository, identity_anchor="synthetic-second-anchor")
    inputs = compare_scan_pair(state, first, second, "--include-matching-inputs")["matchingInputs"]
    save_scan_matches(
        state,
        first,
        second,
        confirmed_match(inputs["before"][0]["occurrenceId"], inputs["after"][0]["occurrenceId"]),
    )
    focused = record_scan(repository, identity_anchor="synthetic-focused-anchor")
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        connection.execute(
            "UPDATE scans SET started_at = '2026-01-01T00:00:00Z' WHERE id = ?",
            (focused["scanId"],),
        )
    pending = run_workbench(
        state,
        "list-unmatched-scan-pairs",
        "--repository",
        str(repository),
        "--after-scan-id",
        focused["scanId"],
    )
    assert len(pending["batches"]) == 1
    groups = pending["batches"][0].get("knownFindingGroups", [])
    assert groups == [sorted([inputs["before"][0]["findingId"], inputs["after"][0]["findingId"]])]


@pytest.mark.parametrize("reinitialize", [True, False])
def test_history_repair_rebinds_only_unscanned_workspace(tmp_path, reinitialize):
    state, repo = tmp_path / "state", tmp_path / "repo"
    initialize_git_repository(repo)
    workspace = create_workspace(state, str(uuid.uuid4()), "--target-path", str(repo))

    def identity():
        with sqlite3.connect(state / "workbench.sqlite3") as db:
            return db.execute(
                "SELECT id,repository_identity FROM security_targets WHERE current_path=?",
                (str(repo),),
            ).fetchone()

    target, old = identity()
    assert old is not None
    (repo / ".git").rename(tmp_path / "previous-git")
    revision = None
    if reinitialize:
        replacement = tmp_path / "replacement"
        revision = initialize_git_repository(replacement)
        (replacement / ".git").rename(repo / ".git")
    save_workspace(state, workspace["id"], str(repo), ".", "standard")
    new_target, new = identity()
    assert new_target == target
    if reinitialize:
        assert new is not None and new != old
    else:
        assert new is None
    create_cli_scan(state, tmp_path / "results", repo, target_revision=revision)


def test_history_repair_counts_only_each_worktrees_legacy_findings(tmp_path: Path) -> None:
    state = tmp_path / "state"
    repository, linked, revision = linked_checkouts(tmp_path)
    legacy = create_cli_scan(state, tmp_path / "results", repository, target_revision=revision)
    clear_scan_generation(state, legacy)
    create_cli_scan(state, tmp_path / "results", linked, target_revision=revision, finding=False)
    counts = {
        row["targetPath"]: row["openFindingsCount"]
        for row in run_workbench(state, "list-repositories")["repositories"]
    }
    assert (
        counts[str(repository)]
        == len(
            run_workbench(state, "list-global-findings", "--repository", str(repository))[
                "findings"
            ]
        )
        == 1
    )
    assert (
        counts[str(linked)]
        == len(
            run_workbench(state, "list-global-findings", "--repository", str(linked))["findings"]
        )
        == 0
    )


@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-07-01T00:00:00Z",
        "2026-07-01T00:00:00z",
        "2026-07-01t00:00:00z",
        "2026-07-01T00:00:00+00:00",
        "2026-06-30T19:00:00-05:00",
    ],
)
def test_history_timestamp_preserves_utc_completion_order(workbench_api, timestamp):
    target_state = sys.modules["workbench_target_state"]
    assert target_state._timestamp_ns(timestamp) == 1782864000000000000


@pytest.mark.parametrize(
    ("fraction", "birth"),
    [
        ("", 100000000),
        ("123456", 123456100),
        ("000000000", 0),
        ("0" * 4999, 0),
    ],
    ids=["tenths", "sub-microsecond", "sub-nanosecond", "long-fraction"],
)
def test_history_timestamp_preserves_fractional_order_and_ownership(workbench_api, fraction, birth):
    state = sys.modules["workbench_target_state"]
    earlier = f"1970-01-01T00:00:00.{fraction}1z"
    later = f"1970-01-01T01:00:00.{fraction}2+01:00"
    order = workbench_api["scan_history"]._scan_completion_order
    for field in ("started_at", "completed_at"):
        assert order({"id": "b", field: earlier}) < order({"id": "a", field: later})
    scan = {"started_at": earlier, "created_at": earlier}
    for common, objects, expected in [
        (birth, birth, True),
        (birth + 1, birth, False),
        (birth, birth + 1, False),
    ]:
        identity = state.GitRepositoryIdentity("repository", ".", "common", 1, 2, common, objects)
        assert state._repository_predates_history(identity, [scan]) is expected


@pytest.mark.parametrize(
    "timestamp",
    [
        None,
        "invalid",
        "2026-07-01T00:00:00",
        "2026-07-01.1+00:00",
        "1970-01-01T00:00:00.1Z\n",
        "1970-01-01T00:00:00.1234567+00:00\n",
        "1970-01-01T00:00:00.١23456Z",
    ],
)
def test_history_timestamp_keeps_unavailable_completion_order(workbench_api, timestamp):
    target_state = sys.modules["workbench_target_state"]
    assert target_state._timestamp_ns(timestamp) is None


def test_latest_confirmation_uses_all_saved_repository_buckets(tmp_path):
    state = tmp_path / "state"
    repo = tmp_path / "repository"
    revision = initialize_git_repository(repo)
    record = partial(create_cli_scan, state, tmp_path / "results", repo, target_revision=revision)
    before = record(identity_anchor="legacy")
    after = record(identity_anchor="current")
    pair = confirmed_match(
        first_finding(state, before)["occurrenceId"], first_finding(state, after)["occurrenceId"]
    )
    clear_scan_generation(state, before)
    record(finding=False)
    ids = {before["scanId"], after["scanId"]}

    def findings(*args):
        return call_workbench(state, "list-global-findings", *args)["findings"]

    rows = findings()
    assert {r["scanId"] for r in rows} == ids
    assert all(r["confirmedInLatestScan"] is False for r in rows)
    save_scan_matches(state, before, after, pair)
    for representative in (before, after):
        with sqlite3.connect(state / "workbench.sqlite3") as db:
            db.execute(
                "UPDATE finding_occurrences SET created_at=CASE WHEN scan_id=? "
                "THEN '2026-09-02T00:00:00Z' ELSE '2026-09-01T00:00:00Z' END",
                (representative["scanId"],),
            )
        for args in ((), ("--repository", str(repo))):
            (row,) = findings(*args)
            assert row["scanId"] == representative["scanId"]
            assert set(row["knownScanIds"]) == ids
            assert row["confirmedInLatestScan"] is False


@pytest.mark.parametrize(
    ("platform", "raw", "name"),
    [
        ("win32", b"path\r\n", "path"),
        ("win32", b"path\n", "path"),
        ("linux", b"path\r\n", "path\r"),
    ],
)
def test_git_line_protocol_preserves_literal_posix_carriage_return(
    workbench_api, tmp_path, monkeypatch, platform, raw, name
):
    decode = sys.modules["workbench_target_state"]._path_from_git_bytes
    monkeypatch.setattr(sys, "platform", platform)
    assert decode(raw, tmp_path) == tmp_path / name
    assert decode(b"path\n", tmp_path, strip_line_feed=False) == tmp_path / "path\n"


def test_history_lookup_uses_both_target_indexes_after_repair(tmp_path):
    state = tmp_path / "state"
    run_workbench(state, "database-info")
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute("DROP INDEX scans_by_target_path")
    run_workbench(state, "list-repositories")
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        plan = [
            r[3]
            for r in db.execute(
                "EXPLAIN QUERY PLAN SELECT target_device,target_inode,started_at,created_at FROM scans WHERE target_id=? OR target_path=?",
                ("target", "path"),
            )
        ]
        for key in ("target_id", "target_path"):
            assert any(f"{key}=?" in step for step in plan), plan


@pytest.mark.parametrize("mode", ("standard", "deep"))
def test_legacy_aliases_restore_mixed_plain_and_git_history(tmp_path: Path, mode: str) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    (repository / "README.md").write_text("fixture\n")
    state = tmp_path / "state"
    before = create_cli_scan(state, tmp_path / "results", repository, mode=mode)
    assert before["targetRevision"] == "unversioned"
    revision = initialize_git_repository(repository)
    after = create_cli_scan(
        state, tmp_path / "results", repository, mode=mode, target_revision=revision
    )
    assert compare_scan_pair(state, before, after)["afterScanId"] == after["scanId"]
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        connection.execute("UPDATE scans SET repository_generation = NULL")
        connection.execute("UPDATE security_targets SET repository_identity = NULL")
    current = create_cli_scan(
        state, tmp_path / "results", repository, mode=mode, target_revision=revision
    )
    assert compare_scan_pair(state, after, current)["afterScanId"] == current["scanId"]
    assert compare_scan_pair(state, before, current)["beforeScanId"] == before["scanId"]


@pytest.mark.parametrize("other_checkout", ("linked", "clone", "different-scope"))
def test_originless_linked_comparison_without_birth_timestamps(
    tmp_path, monkeypatch, other_checkout
):
    import workbench_target_state as target_state

    repository = tmp_path / "repository"
    revision = initialize_git_repository(repository)
    (repository / "src").mkdir()
    linked = tmp_path / "linked"
    if other_checkout == "clone":
        subprocess.run(["git", "clone", "-q", str(repository), str(linked)], check=True)
        git_in(linked, "remote", "remove", "origin")
    else:
        git_in(repository, "worktree", "add", "-q", "-b", "fixture-linked", str(linked))
    (linked / "src").mkdir(exist_ok=True)
    state = tmp_path / "state"
    before_target = repository / "src" if other_checkout == "different-scope" else repository
    before = create_cli_scan(state, tmp_path / "results", before_target, target_revision=revision)
    after = create_cli_scan(state, tmp_path / "results", linked, target_revision=revision)
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        connection.execute("UPDATE scans SET repository_generation = NULL")
        connection.execute("UPDATE security_targets SET repository_identity = NULL")
    monkeypatch.setattr(target_state, "_repository_birth_time_ns", lambda *_: None)
    if other_checkout != "linked":
        with pytest.raises(SystemExit, match="same repository"):
            compare_scan_pair(state, before, after)
        return
    inputs = compare_scan_pair(state, before, after, "--include-matching-inputs")["matchingInputs"]
    pair = confirmed_match(inputs["before"][0]["occurrenceId"], inputs["after"][0]["occurrenceId"])
    assert save_scan_matches(state, before, after, pair)["summary"]["persisting"] == 1


@pytest.mark.parametrize("scope", [".", "component"])
def test_repository_identity_preserves_directory_aliases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scope: str
) -> None:
    import workbench_target_state as target_state

    repository = tmp_path / "repository"
    initialize_git_repository(repository)
    (repository / "component").mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(repository, target_is_directory=True)
    selected = alias / scope
    actual_realpath = os.path.realpath

    def preserve_alias(path, *args, **kwargs):
        result = actual_realpath(path, *args, **kwargs)
        return str(selected) if str(path) == str(selected) else result

    # Case-insensitive filesystems can retain an alias's spelling. Keep real
    # directory identity and Git operations while controlling that spelling.
    monkeypatch.setattr(os.path, "realpath", preserve_alias)
    expected = target_state.repository_identity(repository / scope)
    assert expected is not None
    assert target_state.repository_identity(selected) == expected
    assert target_state.repository_relative_path(selected) == scope


def change_repository_metadata(
    monkeypatch: pytest.MonkeyPatch, repository: Path, change: str
) -> None:
    from types import SimpleNamespace

    import workbench_target_state as target_state

    original_stat = Path.stat
    original_statvfs = getattr(target_state.os, "statvfs", None)
    original_birth = target_state._repository_birth_time_ns
    objects = repository / ".git" / "objects"

    class ChangedMetadata:
        def __init__(self, metadata: Any, name: str) -> None:
            self.metadata, self.name = metadata, name

        def __getattr__(self, name: str) -> Any:
            value = getattr(self.metadata, name)
            return value + 1 if name == self.name else value

    def metadata(path: Path, *args: Any, **kwargs: Any) -> Any:
        result = original_stat(path, *args, **kwargs)
        if change in ("device", "legacy-device") and (
            path == repository or repository in path.parents
        ):
            return ChangedMetadata(result, "st_dev")
        if change == "inode" and path == objects:
            return ChangedMetadata(result, "st_ino")
        return result

    def filesystem(path: Path) -> Any:
        result = original_statvfs(path) if original_statvfs else SimpleNamespace(f_fsid=1)
        return (
            ChangedMetadata(result, "f_fsid")
            if change in ("filesystem", "common-filesystem")
            and Path(path) == (objects if change == "filesystem" else repository / ".git")
            else result
        )

    def birth(path: str, value: Any) -> int | None:
        result = original_birth(path, value)
        return (
            result + 1
            if result is not None and change == "birth" and Path(path) == objects
            else result
        )

    monkeypatch.setattr(Path, "stat", metadata)
    monkeypatch.setattr(target_state.os, "statvfs", filesystem, raising=False)
    monkeypatch.setattr(target_state, "_repository_birth_time_ns", birth)


@pytest.mark.parametrize(
    "change",
    (
        "device",
        "legacy-device",
        "stored-legacy-device",
        "foreign-strong-device",
        "filesystem",
        "common-filesystem",
        "inode",
        "birth",
    ),
)
def test_repository_history_distinguishes_linux_remount_from_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:

    import workbench_scan_history as history
    import workbench_target_state as target_state

    repository = tmp_path / "repository"
    revision = initialize_git_repository(repository)
    state = tmp_path / "state"
    scan = create_cli_scan(state, tmp_path / "results", repository, target_revision=revision)
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        connection.row_factory = sqlite3.Row
        if change == "legacy-device":
            connection.execute("UPDATE security_targets SET repository_identity=NULL")
            connection.execute("UPDATE scans SET repository_generation=NULL")
        if change == "stored-legacy-device":
            identity = target_state._repository_identity_details(repository)
            assert identity is not None
            connection.execute(
                "UPDATE security_targets SET repository_identity=?", (identity.legacy_value,)
            )
        before = dict(connection.execute("SELECT * FROM scans").fetchone())
        args = Namespace(
            repository=str(repository),
            scan_root=None,
            target_id=None,
            mode=None,
            status=None,
            query=None,
            limit=None,
            offset=0,
        )
        assert [row["scanId"] for row in history.list_scans(connection, args)["scans"]] == [
            scan["scanId"]
        ]
        change_repository_metadata(
            monkeypatch,
            repository,
            "device" if change in ("stored-legacy-device", "foreign-strong-device") else change,
        )
        if change == "foreign-strong-device":
            connection.execute(
                "UPDATE security_targets SET repository_identity=?",
                (
                    target_state._identity_digest(
                        "synthetic foreign binding", "repository_v3_sha256_"
                    ),
                ),
            )
        binding = connection.execute("SELECT repository_identity FROM security_targets").fetchone()[
            0
        ]
        changes = connection.total_changes
        preserved = (
            change in ("device", "legacy-device", "stored-legacy-device")
            and sys.platform == "linux"
            or change in ("filesystem", "common-filesystem")
            and sys.platform != "linux"
        )
        assert [row["scanId"] for row in history.list_scans(connection, args)["scans"]] == (
            [scan["scanId"]] if preserved else []
        )
        if preserved:
            assert (
                target_state.ensure_security_target(connection, str(repository))
                == before["target_id"]
            )
        else:
            with pytest.raises(SystemExit, match="no longer matches"):
                target_state.ensure_security_target(connection, str(repository))
        assert dict(connection.execute("SELECT * FROM scans").fetchone()) == before
        assert connection.total_changes == changes
        assert (
            connection.execute("SELECT repository_identity FROM security_targets").fetchone()[0]
            == binding
        )


@pytest.mark.parametrize("remounted_before_upgrade", (False, True))
@pytest.mark.parametrize("stored_binding", (False, True))
def test_repository_generation_upgrade_requires_the_original_v2_digest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    remounted_before_upgrade: bool,
    stored_binding: bool,
) -> None:
    import workbench_db as workbench
    import workbench_target_state as target_state

    repository = tmp_path / "repository"
    revision = initialize_git_repository(repository)
    state = tmp_path / "state"
    create_cli_scan(state, tmp_path / "results", repository, target_revision=revision)
    identity = target_state._repository_identity_details(repository)
    assert identity is not None
    previous = identity.previous_value or identity.value
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        connection.row_factory = sqlite3.Row
        connection.execute(
            "UPDATE security_targets SET repository_identity=?",
            (previous if stored_binding else None,),
        )
        connection.execute("UPDATE scans SET repository_generation=?", (previous,))
        connection.execute(
            "DELETE FROM schema_migrations WHERE name = ?",
            ("stabilize Linux repository generations",),
        )
        before = dict(connection.execute("SELECT * FROM scans").fetchone())
        if remounted_before_upgrade:
            change_repository_metadata(monkeypatch, repository, "device")
        workbench.apply_migrations(connection)
        expected = previous if remounted_before_upgrade else identity.value
        assert connection.execute("SELECT repository_identity FROM security_targets").fetchone()[
            0
        ] == (expected if stored_binding else None)
        assert dict(connection.execute("SELECT * FROM scans").fetchone()) == {
            **before,
            "repository_generation": expected,
        }
        if remounted_before_upgrade:
            with pytest.raises(SystemExit, match="no longer matches"):
                target_state.ensure_security_target(connection, str(repository))
        else:
            assert (
                target_state.ensure_security_target(connection, str(repository))
                == before["target_id"]
            )


@pytest.mark.parametrize("historical_scan", (False, True))
@pytest.mark.parametrize("binding", ("authenticated", "unmatched", "remounted"))
def test_repository_generation_migration_preserves_null_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, historical_scan: bool, binding: str
) -> None:
    import workbench_db as workbench
    import workbench_target_state as target_state

    repository = tmp_path / "repository"
    revision = initialize_git_repository(repository)
    state = tmp_path / "state"
    if historical_scan:
        create_cli_scan(state, tmp_path / "results", repository, target_revision=revision)
    else:
        state.mkdir()
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        connection.row_factory = sqlite3.Row
        workbench.apply_migrations(connection)
        target_id = target_state.ensure_security_target(connection, str(repository))
        identity = target_state._repository_identity_details(repository)
        assert identity is not None
        previous = identity.previous_value or identity.value
        if binding == "unmatched":
            previous = "repository_sha256_" + "0" * 64
        connection.execute("UPDATE security_targets SET repository_identity=?", (previous,))
        connection.execute("UPDATE scans SET repository_generation=NULL")
        connection.execute(
            "DELETE FROM schema_migrations WHERE name = ?",
            ("stabilize Linux repository generations",),
        )
        before = [dict(row) for row in connection.execute("SELECT * FROM scans")]
        if binding == "authenticated":
            scope = target_state.RepositoryIdentityCache(connection).scope(target_id)
            assert all(scope.contains(row) for row in before)
        if binding == "remounted":
            change_repository_metadata(monkeypatch, repository, "device")
        workbench.apply_migrations(connection)
        expected = identity.value if binding == "authenticated" else previous
        assert (
            connection.execute("SELECT repository_identity FROM security_targets").fetchone()[0]
            == expected
        )
        assert [dict(row) for row in connection.execute("SELECT * FROM scans")] == before
        assert (
            connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            == workbench.MIGRATIONS[-1][0]
        )
        # A completed migration, including an unverifiable binding, does not probe
        # local repositories again on a database reopen.
        with monkeypatch.context() as no_probes:

            def unexpected_probe(*args, **kwargs):
                raise AssertionError("A completed migration reprobed repository identity")

            no_probes.setattr(target_state, "_repository_identity_details", unexpected_probe)
            workbench.apply_migrations(connection)
        if binding == "authenticated":
            registration = target_state.register_security_target(connection, str(repository))
            assert registration.target_id == target_id
            assert registration.repository_generation == identity.value
            if sys.platform == "linux":
                change_repository_metadata(monkeypatch, repository, "device")
            scope = target_state.RepositoryIdentityCache(connection).scope(target_id)
            assert scope.available
            assert all(scope.contains(row) for row in before)
        elif historical_scan:
            with pytest.raises(SystemExit, match="no longer matches"):
                target_state.ensure_security_target(connection, str(repository))
        # Unscanned targets retain the existing registration rebind behavior.
        else:
            assert target_state.ensure_security_target(connection, str(repository)) == target_id


def test_repository_generation_migration_is_atomic_and_preserves_shared_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import workbench_db as workbench
    import workbench_target_state as target_state

    git = shutil.which("git")
    assert git is not None
    # Keep Git available when the linked checkout below is temporarily absent.
    monkeypatch.setenv("CODEX_SECURITY_GIT", str(Path(git).absolute()))
    repository, linked, revision = linked_checkouts(tmp_path)
    state = tmp_path / "state"
    first = create_cli_scan(state, tmp_path / "results", repository, target_revision=revision)
    second = create_cli_scan(state, tmp_path / "results", linked, target_revision=revision)
    legacy = create_cli_scan(state, tmp_path / "results", repository, target_revision=revision)
    identity = target_state._repository_identity_details(repository)
    assert identity is not None
    previous = identity.previous_value or identity.value
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("UPDATE security_targets SET repository_identity=?", (previous,))
        connection.execute("UPDATE scans SET repository_generation=?", (previous,))
        connection.execute(
            "UPDATE scans SET repository_generation=NULL WHERE id=?", (legacy["scanId"],)
        )
        connection.execute(
            "DELETE FROM schema_migrations WHERE name = ?",
            ("stabilize Linux repository generations",),
        )
        connection.commit()
        before = [dict(row) for row in connection.execute("SELECT * FROM scans ORDER BY id")]
        dump = list(connection.iterdump())
        target_updates = []

        def deny_generation_update(operation, table, column, *_):
            if (
                operation == sqlite3.SQLITE_UPDATE
                and table == "security_targets"
                and column == "repository_identity"
            ):
                target_updates.append(True)
            return (
                sqlite3.SQLITE_DENY
                if operation == sqlite3.SQLITE_UPDATE
                and table == "scans"
                and column == "repository_generation"
                else sqlite3.SQLITE_OK
            )

        # Only Linux converts the v2 format; other platforms still record the
        # semantic migration without changing their existing generations.
        if sys.platform == "linux":
            connection.set_authorizer(deny_generation_update)
            with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
                workbench.apply_migrations(connection)
            connection.set_authorizer(lambda *_: sqlite3.SQLITE_OK)
            assert target_updates
            assert list(connection.iterdump()) == dump
        # One authenticated checkout can update its shared generation even if a
        # linked checkout is temporarily absent; no NULL-generation scan is joined.
        linked.rename(tmp_path / "offline")
        workbench.apply_migrations(connection)
        assert {
            row[0] for row in connection.execute("SELECT repository_identity FROM security_targets")
        } == {identity.value}
        assert [dict(row) for row in connection.execute("SELECT * FROM scans ORDER BY id")] == [
            {
                **row,
                "repository_generation": None if row["id"] == legacy["scanId"] else identity.value,
            }
            for row in before
        ]
        scope = target_state.RepositoryIdentityCache(connection).scope_for_path(str(repository))
        assert all(
            scope.contains(
                connection.execute("SELECT * FROM scans WHERE id=?", (scan["scanId"],)).fetchone()
            )
            for scan in (first, second, legacy)
        )


@pytest.mark.parametrize("old_version", (41, 42))
def test_repository_generation_migration_keeps_released_null_history_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, old_version: int
) -> None:
    import workbench_db as workbench
    import workbench_schema as schema
    import workbench_target_state as target_state

    repository = tmp_path / "repository"
    revision = initialize_git_repository(repository)
    state = tmp_path / "state"
    scan = create_cli_scan(state, tmp_path / "results", repository, target_revision=revision)
    with (
        sqlite3.connect(state / "workbench.sqlite3") as source,
        sqlite3.connect(":memory:") as connection,
    ):
        source.row_factory = connection.row_factory = sqlite3.Row
        schema.apply_migrations(
            connection,
            tuple(item for item in schema.MIGRATIONS if item[0] <= old_version),
            workbench.now,
            lambda _: None,
        )
        for table in ("security_targets", "workspaces", "scans"):
            columns = [row["name"] for row in connection.execute(f"PRAGMA table_info({table})")]
            for row in source.execute(f"SELECT * FROM {table}"):
                connection.execute(
                    f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})",
                    tuple(row[name] for name in columns),
                )
        before = dict(connection.execute("SELECT * FROM scans").fetchone())
        workbench.apply_migrations(connection)
        after = dict(connection.execute("SELECT * FROM scans").fetchone())
        assert {name: after[name] for name in before} == before
        assert after["repository_generation"] is None
        assert after["completion_sequence"] == 1
        assert (
            connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            == workbench.MIGRATIONS[-1][0]
        )
        scope = target_state.RepositoryIdentityCache(connection).scope_for_path(str(repository))
        assert scope.available and scope.contains(after)
        assert after["id"] == scan["scanId"]


@pytest.mark.parametrize(
    "alias_binding", ("unsaved", "stale", "current", "legacy", "unbound-owner")
)
def test_repository_generation_returns_after_offline_migration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, alias_binding: str
) -> None:
    import workbench_db as workbench
    import workbench_target_state as target_state

    repository, linked, revision = linked_checkouts(tmp_path)
    state = tmp_path / "state"
    scan = create_cli_scan(state, tmp_path / "results", repository, target_revision=revision)
    if alias_binding == "legacy":
        create_cli_scan(state, tmp_path / "results", linked, target_revision=revision)
    identity = target_state._repository_identity_details(repository)
    assert identity is not None
    previous = identity.previous_value or identity.value
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        connection.row_factory = sqlite3.Row
        if alias_binding in ("stale", "current"):
            target_state.ensure_security_target(connection, str(linked))
        connection.execute(
            "UPDATE security_targets SET repository_identity=? WHERE current_path=?",
            (previous, str(repository)),
        )
        connection.execute("UPDATE scans SET repository_generation=?", (previous,))
        if alias_binding == "legacy":
            connection.execute(
                "UPDATE security_targets SET repository_identity=NULL WHERE current_path=?",
                (str(linked),),
            )
            connection.execute(
                "UPDATE scans SET repository_generation=NULL, target_device=NULL, target_inode=NULL WHERE target_path=?",
                (str(linked),),
            )
        elif alias_binding == "stale":
            connection.execute(
                "UPDATE security_targets SET repository_identity=? WHERE current_path=?",
                ("repository_sha256_" + "0" * 64, str(linked)),
            )
        if alias_binding == "unbound-owner":
            connection.execute(
                "UPDATE security_targets SET repository_identity=NULL WHERE current_path=?",
                (str(repository),),
            )
        connection.execute(
            "DELETE FROM schema_migrations WHERE name = ?",
            ("stabilize Linux repository generations",),
        )
        offline = tmp_path / "offline"
        repository.rename(offline)
        workbench.apply_migrations(connection)
        assert (
            connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            == workbench.MIGRATIONS[-1][0]
        )
        assert (
            connection.execute(
                "SELECT repository_generation FROM scans WHERE id=?", (scan["scanId"],)
            ).fetchone()[0]
            == previous
        )
        offline.rename(repository)
        workbench.apply_migrations(connection)
        saved = connection.execute("SELECT * FROM scans WHERE id=?", (scan["scanId"],)).fetchone()
        cache = target_state.RepositoryIdentityCache(connection)
        assert cache.scope_for_scan(saved).contains(saved)
        assert cache.scope_for_path(str(repository)).contains(saved)
        if alias_binding != "stale":
            assert cache.scope_for_path(str(linked)).contains(saved)
        with connection:
            registration = target_state.register_security_target(connection, str(linked))
        expected = previous if alias_binding == "legacy" else identity.value
        assert registration.repository_generation == expected
        new_scan = create_cli_scan(state, tmp_path / "results", linked, target_revision=revision)
        assert (
            connection.execute(
                "SELECT repository_generation FROM scans WHERE id=?", (new_scan["scanId"],)
            ).fetchone()[0]
            == expected
        )
        assert {
            row[0]
            for row in connection.execute(
                "SELECT repository_generation FROM scans WHERE repository_generation IS NOT NULL"
            )
        } == {expected}
        # An owner that can authenticate the complete binding converts all pending
        # scans together; a NULL-generation historical scan remains local.
        with connection:
            target_state.register_security_target(connection, str(repository))
        assert {
            row[0] for row in connection.execute("SELECT repository_identity FROM security_targets")
        } == (
            {identity.value, None}
            if alias_binding in ("legacy", "unbound-owner")
            else {identity.value}
        )
        assert {
            row[0] for row in connection.execute("SELECT repository_generation FROM scans")
        } == ({identity.value, None} if alias_binding == "legacy" else {identity.value})
        if sys.platform == "linux":
            change_repository_metadata(monkeypatch, repository, "device")
        updated = connection.execute("SELECT * FROM scans WHERE id=?", (scan["scanId"],)).fetchone()
        target_state.require_scan_checkout_owner(connection, updated)


@pytest.mark.cross_platform
def test_repository_history_respects_native_parent_traversal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import workbench_target_state as target_state

    repository = tmp_path / "repository"
    initialize_git_repository(repository)
    child = tmp_path / "child"
    child.mkdir()
    (tmp_path / "other").mkdir()
    state = tmp_path / "state"
    scan = create_cli_scan(state, tmp_path / "results", repository, complete=False)
    requested = str(child) + "/../other/../repository"
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        connection.row_factory = sqlite3.Row
        saved = connection.execute("SELECT * FROM scans WHERE id=?", (scan["scanId"],)).fetchone()
        assert (
            target_state.RepositoryIdentityCache(connection)
            .scope_for_path(requested)
            .contains(saved)
        )
        repository.rename(tmp_path / "offline")
        assert (
            target_state.RepositoryIdentityCache(connection)
            .scope_for_path(requested)
            .contains(saved)
        )
        child.rmdir()
        assert target_state.RepositoryIdentityCache(connection).scope_for_path(
            requested
        ).available == (os.name == "nt")
        assert (
            target_state.RepositoryIdentityCache(connection)
            .scope_for_path(str(repository))
            .contains(saved)
        )
        child.write_text("ordinary file", encoding="utf-8")
        assert target_state.RepositoryIdentityCache(connection).scope_for_path(
            requested
        ).available == (os.name == "nt")


def test_scan_list_honors_advertised_page_size(tmp_path, workbench_api, monkeypatch):
    state, repo = empty_history_paths(tmp_path)
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(state))
    scans = []
    with closing(workbench_api["connect"]()) as db:
        for i in range(21):
            output = tmp_path / f"scan-{i}"
            output.mkdir(mode=0o700)
            scan = workbench_api["register_cli_scan"](db, archive_registration_args(repo, output))
            scans.append(scan["scanId"])
    page = run_workbench(state, "list-scans", "--limit", "50")
    assert {s["scanId"] for s in page["scans"]} == set(scans)
    assert page["nextOffset"] is None
