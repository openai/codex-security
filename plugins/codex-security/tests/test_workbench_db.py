"""Exercise persisted workbench operations, including scan budgets, finding state, and patch identity."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from typing import Any

import pytest
import workbench_test_support
from workbench_test_support import (
    BUDGET_COST,
    RemediationRequest,
    begin_deep_scan,
    close_finding,
    create_saved_workspace,
    create_workspace,
    empty_target_paths,
    empty_target_scan,
    fail_scan,
    get_scan,
    git_head,
    git_in,
    initialize_git_repository,
    load_script,
    mark_deep_coordinator_succeeded,
    mark_handoff_delivered,
    read_review_state,
    register_scan,
    reject,
    repository_recipe,
    review_surface,
    run_workbench,
    save_commit_diff,
    save_workspace,
    scan_claim_command,
    scan_command,
    set_triage,
    stable_target_id,
    start_delivered_scan,
    start_saved_scan,
    start_scan_command,
    start_workspace_scan,
    update_progress,
    workspace_command,
    write_completed_contract,
    write_deep_contract,
    write_remediation_patch,
)

HEAD_CHANGED_WARNING = (
    "Repository HEAD changed while the scan was running; "
    "results were saved for the original revision."
)
WORKTREE_CHANGED_WARNING = (
    "Working-tree contents changed while the scan was running; "
    "results were saved for the original snapshot."
)
DIRECTORY_CHANGED_WARNING = (
    "Directory contents changed while the scan was running; "
    "results were saved for the original snapshot."
)
GIT_UNAVAILABLE_WARNING = (
    "The scanned Git repository became unavailable while the scan was running; "
    "results were saved for the original revision."
)
DEFERRED_REASON = "Validation was deferred because the scan reached its cost limit."
BUDGET_WARNING = "Scan stopped: estimated cost $0.00625 exceeded the $0.005 cost limit."


def budget_candidate(path: str = "app.py", **fields: Any) -> dict[str, Any]:
    return {
        "candidate_id": "candidate-1",
        "cwe_ids": ["CWE-89"],
        "locations": [{"path": path, "start_line": 1, "end_line": 1, "role": "sink"}],
        "summary": "User input reaches a SQL statement",
        "evidence": "request.args['value'] reaches execute() without parameter binding",
        **fields,
    }


def test_cli_registration_records_exclusions_with_an_unknown_file_count(tmp_path):
    state, target = empty_target_paths(tmp_path)
    (target / "examples").mkdir()
    (target / "examples/vulnerable.py").touch()
    (target / "app.py").touch()
    directory = tmp_path / "scan"
    directory.mkdir(mode=0o700)
    registered = register_scan(
        state,
        target,
        directory,
        recipe={**repository_recipe(target, "deep"), "excludePaths": ["examples"]},
    )
    assert registered["contract"]["scope"]["requiredExcludePaths"] == ["examples"]
    assert registered["scopeFileCount"] is None


def budget_scan_fixture(
    tmp_path: Path,
    *,
    candidates: list[dict[str, Any]] | None = None,
    source_name: str = "app.py",
    scoped: bool = False,
    terminal: str | None = "saturated",
) -> tuple[Path, Path, Path, str, Path]:
    state_dir, target = empty_target_paths(tmp_path)
    (target / source_name).write_text("value = request.args['value']\n")
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir(mode=0o700)
    registered = register_scan(
        state_dir,
        target,
        scan_dir,
        recipe={
            **repository_recipe(target, "deep", [source_name] if scoped else None),
            "maxCostUsd": 0.005,
        },
    )
    scan_id = str(registered["scanId"])
    begin_deep_scan(
        state_dir,
        "sdk-thread",
        "--scan-id",
        scan_id,
        environment={"CODEX_HOME": str(tmp_path / "codex-home")},
    )
    discovery = scan_dir / "artifacts" / "02_discovery"
    discovery.mkdir(parents=True, exist_ok=True)
    (discovery / "in_scope_files.txt").write_bytes(f"././{source_name}\r\n".encode())
    ledger = discovery / "candidate_ledger.jsonl"
    rows = [budget_candidate()] if candidates is None else candidates
    ledger.write_text("".join(f"{json.dumps(row)}\n" for row in rows))
    if terminal:
        mark_deep_coordinator_succeeded(state_dir, scan_id, scan_dir)
        if terminal != "saturated":
            with sqlite3.connect(state_dir / "workbench.sqlite3") as db:
                db.execute("UPDATE deep_scan_runs SET terminal_reason = ?", (terminal,))
    return state_dir, target, scan_dir, scan_id, ledger


def complete_budget_scan(
    state_dir, scan_id, cost=BUDGET_COST, *, warning=BUDGET_WARNING, check=True
):
    return scan_command(
        state_dir,
        "complete-budget-exhausted-scan",
        scan_id,
        "--cost-json",
        json.dumps(cost),
        "--message",
        warning,
        check=check,
    )


def test_running_scan_can_only_raise_its_cost_limit(tmp_path):
    state, _, _, scan_id, _ = budget_scan_fixture(tmp_path)
    update = partial(scan_command, state, "set-scan-cost-limit", scan_id, "--max-cost-usd")
    original = scan_command(state, "get-scan-recipe", scan_id)["recipe"]
    update("0.006")
    reject("exceed the current limit", update, "0.006")
    reject("exceed the current limit", update, "0.0055")
    for bad in ("0", "nan", "inf"):
        reject("positive finite", update, bad)
    saved = scan_command(state, "get-scan-recipe", scan_id)["recipe"]
    assert saved == {**original, "maxCostUsd": 0.006}
    measured = {**BUDGET_COST, "estimatedUsd": 0.006}
    reject(
        "has not exceeded its configured cost limit", complete_budget_scan, state, scan_id, measured
    )
    assert complete_budget_scan(state, scan_id)["scan"]["progress"]["status"] == "complete"
    reject("running CLI scan", update, "1")


def test_budget_exhaustion_defers_scoped_discovery_and_supporting_paths(tmp_path):
    warning = BUDGET_WARNING + "\n" + "Diagnostic detail.\n" * 150 + "Final diagnostic."
    path = "dir\u2028name.py"
    candidate = budget_candidate(path)
    candidate["locations"].insert(
        0, {"path": "shared/control.py", "start_line": 9, "end_line": 9, "role": "root_control"}
    )
    state_dir, target, scan_dir, scan_id, ledger = budget_scan_fixture(
        tmp_path, candidates=[candidate], scoped=True, terminal="capped", source_name=path
    )
    original_ledger = ledger.read_bytes()

    completed = complete_budget_scan(state_dir, scan_id, warning=warning)["scan"]

    assert completed["progress"]["status"] == "complete"
    assert completed["findings"] == []
    assert completed["cost"] == BUDGET_COST
    assert completed["warnings"] == [warning]
    assert get_scan(state_dir, scan_id)["scan"]["warnings"] == [warning]
    assert ledger.read_bytes() == original_ledger
    manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["target"]["displayName"] == target.name
    assert manifest["scan"]["target"]["targetId"] == stable_target_id(target)
    assert manifest["scan"]["artifacts"]
    assert warning in manifest["scan"]["scope"]["limitations"]
    coverage = read_review_state(state_dir, scan_dir)
    assert coverage["mode"] == coverage["inventoryStrategy"] == "scoped_path"
    assert coverage["includePaths"] == [path]
    [task] = coverage["deferred"]
    assert task["id"] == "candidate-1"
    assert task["paths"] == ["shared/control.py", path]
    assert "cost limit" in task["reason"]
    assert "User input reaches a SQL statement" in task["reason"]
    assert coverage["surfaces"][0]["disposition"] == "needs_follow_up"
    report = (scan_dir / "report.md").read_text()
    assert "No findings were reported." in report
    assert DEFERRED_REASON in report


def test_budget_exhaustion_preserves_reported_deferred_and_dismissed_candidates(tmp_path):
    candidates = [
        budget_candidate(),
        budget_candidate(candidate_id="published"),
        budget_candidate(candidate_id="waiting"),
        budget_candidate(candidate_id="dismissed", validation={"disposition": "suppressed"}),
    ]
    state, target, scan, scan_id, _ = budget_scan_fixture(tmp_path, candidates=candidates)
    docs = write_deep_contract(scan, scan_id, target, relative_path="app.py")
    prior = "The deployment configuration was unavailable."
    docs["manifest"]["scan"]["scope"]["limitations"] = [prior]
    docs["findings"]["findings"][0]["provenance"]["candidateId"] = "published"
    waiting = {"id": "missing-proof", "candidateId": "waiting", "reason": "Missing environment."}
    docs["coverage"]["deferred"].append(waiting)
    docs["coverage"]["surfaces"].append(
        review_surface("candidate-dismissed", "Already dismissed", "rejected")
    )
    manifest = scan / "scan-manifest.json"
    manifest.write_text(json.dumps(docs["manifest"]))
    (scan / "coverage.json").write_text(json.dumps(docs["coverage"]))
    (scan / "findings.json").write_text(json.dumps(docs["findings"]))

    completed = complete_budget_scan(state, scan_id)["scan"]
    [finding] = completed["findings"]
    assert "Unsafe archive extraction" in finding["title"]
    coverage = read_review_state(state, scan)
    existing, new = coverage["deferred"]
    assert existing == waiting
    assert new["id"] == "candidate-1"
    [saved] = [s for s in coverage["surfaces"] if s["id"] == "candidate-dismissed"]
    assert (saved["label"], saved["disposition"]) == ("Already dismissed", "rejected")
    assert json.loads(manifest.read_text())["scan"]["scope"]["limitations"] == [
        prior,
        DEFERRED_REASON,
    ]
    assert DEFERRED_REASON in (scan / "report.md").read_text()


def test_budget_exhaustion_prioritizes_deferred_and_terminal_candidate_decisions(tmp_path):
    cases = {
        "suppressed": ("suppressed", None, "rejected"),
        "ignored": ("reportable", "ignore", "rejected"),
        "inapplicable": ("not_applicable", "ignore", "not_applicable"),
        "pending-validation": ("deferred", "ignore", "needs_follow_up"),
        "pending-attack": ("suppressed", "deferred", "needs_follow_up"),
        "open-attack": ("not_applicable", "deferred", "needs_follow_up"),
        "unpublished": ("reportable", "reportable", "needs_follow_up"),
    }
    candidates = []
    for name, (validation, attack, _) in cases.items():
        candidate = budget_candidate(candidate_id=name, validation={"disposition": validation})
        if attack:
            candidate["attack_path"] = {"decision": attack}
        candidates.append(candidate)
    state, _, scan, scan_id, _ = budget_scan_fixture(tmp_path, candidates=candidates)
    assert complete_budget_scan(state, scan_id)["scan"]["findings"] == []
    coverage = read_review_state(state, scan)
    assert coverage["mode"] == "deep_repository"
    assert {s["id"]: s["disposition"] for s in coverage["surfaces"]} == {
        f"candidate-{name}": disposition for name, (_, _, disposition) in cases.items()
    }
    assert {r["id"] for r in coverage["deferred"]} == {
        "pending-validation",
        "pending-attack",
        "open-attack",
        "unpublished",
    }


@pytest.mark.parametrize(
    ("reason", "marker_added"),
    [
        (None, True),
        ("Validation was deferred because the scan reached its cost limit unexpectedly.", True),
        (DEFERRED_REASON, False),
        (
            "Validation was deferred because the scan reached its cost limit: existing proof gap.",
            False,
        ),
    ],
)
def test_budget_exhaustion_includes_one_trusted_reason_without_candidates(
    tmp_path, reason, marker_added
):
    state, target, scan, scan_id, _ = budget_scan_fixture(tmp_path, candidates=[])
    expected = []
    if reason is not None:
        docs = write_completed_contract(scan, scan_id, target, coverage_mode="deep_repository")
        expected.append({"id": "existing-proof-gap", "reason": reason, "paths": ["app.py"]})
        docs["coverage"]["deferred"] = expected
        docs["findings"]["findings"] = []
        for key in ("findings", "coverage"):
            (scan / f"{key}.json").write_text(json.dumps(docs[key]))
    if marker_added:
        expected.append({"id": "scan-cost-limit", "reason": DEFERRED_REASON})

    completed = complete_budget_scan(state, scan_id)["scan"]
    assert completed["progress"]["status"] == "complete"
    assert completed["findings"] == []
    assert read_review_state(state, scan)["deferred"] == expected
    assert "No findings were reported." in (scan / "report.md").read_text()


def test_budget_exhaustion_rejects_standard_scan(tmp_path):
    state, target = empty_target_paths(tmp_path)
    scan = tmp_path / "scan"
    scan.mkdir(mode=0o700)
    recipe = {**repository_recipe(target), "maxCostUsd": 0.005}
    registered = register_scan(state, target, scan, recipe=recipe)
    reject("Only a running CLI Deep Scan", complete_budget_scan, state, registered["scanId"])


def test_budget_completion_requires_safe_ledger_before_publication(tmp_path):
    state, _, scan, scan_id, ledger = budget_scan_fixture(tmp_path)
    finish = partial(complete_budget_scan, state, scan_id)
    valid = ledger.read_text()
    unsafe = "candidate location must be repository-relative"
    for candidate, error in [
        ({"candidate_id": "incomplete"}, "invalid candidate"),
        (budget_candidate(), "invalid candidate"),  # Duplicate ID from the valid first row.
        (budget_candidate("../outside.py", candidate_id="relative"), unsafe),
        (budget_candidate("C:/outside.py", candidate_id="drive"), unsafe),
        (
            budget_candidate("outside-scope.py", candidate_id="unknown"),
            "must include a location in its in-scope inventory",
        ),
    ]:
        ledger.write_text(valid + json.dumps(candidate) + "\n")
        reject(error, finish)
        assert not (scan / "findings.json").exists()
    ledger.write_text(valid)
    assert finish()["scan"]["progress"]["status"] == "complete"


def test_budget_exhaustion_rejects_symlink_candidate_ledger(tmp_path):
    state, _, _, scan_id, ledger = budget_scan_fixture(tmp_path)
    outside = tmp_path / "outside.jsonl"
    ledger.rename(outside)
    ledger.symlink_to(outside)
    rejected = complete_budget_scan(state, scan_id, check=False)
    assert rejected["returncode"] != 0
    assert "candidate ledger path" in rejected["stderr"].casefold()


def test_workbench_reopens_workspace_only_from_owning_thread(tmp_path):
    state, target = empty_target_paths(tmp_path)
    workspace = create_saved_workspace(state, target, thread_id="owner")
    reopen = partial(workspace_command, state, "get-workspace", workspace["id"], "--thread-id")
    assert reopen("owner")["id"] == workspace["id"]
    reject("workspace not found in this thread", reopen, "other")


@pytest.mark.parametrize("moved", [False, True])
def test_completion_warns_and_preserves_scanned_snapshot_after_directory_changes(tmp_path, moved):
    state, target = empty_target_paths(tmp_path)
    source = target / "app.py"
    source.write_text("version = 1\n")
    scan = start_delivered_scan(state, create_saved_workspace(state, target)["id"])
    scan_id, directory = scan["scanId"], Path(scan["scanDir"])
    digest = scan["contract"]["target"]["requiredSnapshotDigest"]
    write_completed_contract(directory, scan_id, target, relative_path="app.py")
    if moved:
        target.rename(tmp_path / "moved")
    else:
        source.write_text("version = 2\n")
        prepared = scan_command(state, "prepare-scan-completion", scan_id)
        assert prepared["targetWarnings"] == [DIRECTORY_CHANGED_WARNING]
        source.write_text("version = 1\n")

    completed = scan_command(state, "complete-scan", scan_id)
    result = completed["scan"]
    assert result["progress"]["status"] == "complete"
    assert (
        result["warnings"]
        == completed["targetWarnings"]
        == scan_command(state, "complete-scan", scan_id)["targetWarnings"]
        == get_scan(state, scan_id)["scan"]["warnings"]
    )
    [warning] = result["warnings"]
    if moved:
        assert "selected checkout is no longer accessible" in warning
        assert "results were saved" in warning
        assert result["remediationAvailable"] is False
    else:
        assert warning == DIRECTORY_CHANGED_WARNING
    assert result["findingCount"] == 1
    assert (directory / "report.md").is_file()
    manifest = json.loads((directory / "scan-manifest.json").read_text())
    assert manifest["scan"]["target"]["snapshotDigest"] == digest


def test_running_scan_tracks_its_model_and_monotonic_progress(tmp_path):
    state, target = empty_target_paths(tmp_path)
    workspace = create_saved_workspace(state, target)
    effort = "future_reasoning_effort_exampleAB"
    started = start_delivered_scan(
        state, workspace["id"], "--model", "gpt-5.6-sol", "--reasoning-effort", effort
    )
    scan_id = started["scanId"]
    [listed] = run_workbench(state, "list-scans")["scans"]
    for row in (started, listed):
        assert (row["model"], row["reasoningEffort"]) == ("gpt-5.6-sol", effort)
    update = partial(update_progress, state, scan_id)
    changed = update(
        "--phase",
        "validation",
        "--review-items-total",
        "10",
        "--review-items-completed",
        "6",
        "--model",
        "gpt-5.6-terra",
        "--reasoning-effort",
        effort + "-updated",
    )["scan"]
    assert changed["progress"]["updatedAt"] > started["progress"]["updatedAt"]
    preserved = update("--phase", "validation")["scan"]
    reject("earlier phase", update, "--phase", "discovery")
    reject("cannot decrease", update, "--review-items-completed", "5")
    reject("cannot exceed", update, "--review-items-completed", "11")
    reject("Only Deep Scan", update, "--deep-review-pass", "1")
    for row in (changed, preserved, get_scan(state, scan_id)["scan"]):
        assert (row["model"], row["reasoningEffort"]) == ("gpt-5.6-terra", effort + "-updated")
        assert row["progress"]["phase"] == "validation"
        assert row["progress"]["coverage"] == {
            "closedRows": 6,
            "filesTotal": None,
            "worklistRows": 10,
        }
    stopped = fail_scan(state, scan_id, "Stopped.")["scan"]
    assert stopped["progress"]["updatedAt"] > preserved["progress"]["updatedAt"]


def test_workbench_persists_progress_and_indexes_completed_findings(tmp_path):
    state, target = empty_target_paths(tmp_path)
    saved = create_saved_workspace(
        state, target, user_context="Pay attention to uploaded archives."
    )
    root = target / "scan-artifacts"
    reject(
        "scan artifact directory must be outside",
        start_scan_command,
        state,
        saved["id"],
        "--scan-root",
        str(root),
    )
    assert not root.exists()
    scan = start_scan_command(state, saved["id"])["results"]
    reject("already has a scan", save_workspace, state, saved["id"], str(target), ".", "standard")
    assert scan["userContext"] == "Pay attention to uploaded archives."
    directory = Path(scan["scanDir"])
    assert directory.is_relative_to(state / "scans")
    scan_id = scan["scanId"]
    assert scan["progress"]["phase"] == "preflight"
    assert scan["handoffStatus"] == "pending"
    assert scan["contract"]["target"]["targetId"] == stable_target_id(target)
    assert scan["contract"]["scope"]["requiredIncludePaths"] == ["."]
    assert scan["contract"]["scope"]["requiredExcludePaths"] == []
    token = str(uuid.uuid4())
    scan_claim_command(state, "claim-handoff-delivery", scan_id, token)
    mark_handoff_delivered(state, scan_id, token)
    update_progress(
        state,
        scan_id,
        "--phase",
        "validation",
        "--review-items-total",
        "31",
        "--review-items-completed",
        "22",
        "--reportable-findings-count",
        "1",
        "--claim-token",
        token,
    )
    progress = get_scan(state, scan_id)["scan"]["progress"]
    assert progress["coverage"] == {"closedRows": 22, "filesTotal": None, "worklistRows": 31}
    assert progress["candidates"] == {"reportable": 1}
    docs = write_completed_contract(directory, scan_id, target)
    (authored,) = docs["findings"]["findings"]
    scan_claim_command(state, "complete-scan", scan_id, token)
    reopened = workspace_command(state, "get-workspace", saved["id"])["results"]
    assert reopened["progress"]["status"] == "complete"
    assert reopened["artifacts"]["findings"] == str(directory / "findings.json")
    (finding,) = reopened["findings"]
    assert finding["findingId"].startswith("csf_")
    assert finding["occurrenceId"].startswith("occ_")
    for key in (
        "severity",
        "validation",
        "rootCause",
        "codeEvidence",
        "attackPath",
        "preventiveControls",
        "remediationTests",
    ):
        assert finding[key] == authored[key], key
    assert finding["evidenceExcerpt"] == authored["codeEvidence"][0]["code"]
    assert finding["locations"][0]["absolutePath"] == str(target / "src/extract.py")


def test_finding_details_survive_legacy_aliases_and_missing_backfill(tmp_path):
    state, target, scan_id, directory = empty_target_scan(tmp_path)
    write_completed_contract(directory, scan_id, target)
    (finding,) = scan_command(state, "complete-scan", scan_id)["scan"]["findings"]
    set_triage(state, finding["occurrenceId"], "closed", "--close-reason", "already_fixed")

    def read_legacy(details):
        with sqlite3.connect(state / "workbench.sqlite3") as db:
            db.execute("UPDATE finding_occurrences SET details_json=?", (details,))
        (recovered,) = get_scan(state, scan_id)["scan"]["findings"]
        assert recovered["title"] == finding["title"]
        assert recovered["triage"]["status"] == "closed"
        return recovered

    mixed = read_legacy(
        '{"rootCause":{"code":"write(data)"},"root_cause":{"evidence_refs":["archive-write"],"summary":"Legacy details."}}'
    )
    assert mixed["rootCause"] == {
        "code": "write(data)",
        "evidenceRefs": ["archive-write"],
        "summary": "Legacy details.",
    }
    assert read_legacy("{}")["attackPath"]["impact"]["level"] == "high"
    assert "attackPath" not in read_legacy('{"attackPath":{"likelihood":NaN}}')


def test_completed_findings_are_summarized_and_sorted_by_severity(tmp_path):
    state, target, scan_id, directory = empty_target_scan(tmp_path)
    document = write_completed_contract(directory, scan_id, target)["findings"]
    (template,) = document["findings"]
    document["findings"] = [
        {
            **template,
            "identity": {"anchor": anchor},
            "title": anchor,
            "severity": {"level": severity},
        }
        for anchor, severity in [
            ("trace", "informational"),
            ("minor", "low"),
            ("urgent", "high"),
            ("blocker", "critical"),
            ("other", "low"),
        ]
    ]
    (directory / "findings.json").write_text(json.dumps(document))
    completed = scan_command(state, "complete-scan", scan_id)["scan"]
    assert completed["severityCounts"] == {"critical": 1, "high": 1, "low": 2, "informational": 1}
    titles = [f["title"] for f in completed["findings"]]
    assert titles[:2] == ["blocker", "urgent"]
    assert set(titles[2:4]) == {"minor", "other"}
    assert titles[4:] == ["trace"]


@pytest.fixture
def git_autocrlf(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.autocrlf")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "true")


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("line_ending", "patch_name"),
    [(b"\n", "remediation.patch"), (b"\r\n", " remediation.patch")],
    ids=["lf", "crlf-leading-space"],
)
def test_reviewed_patch_matches_unversioned_checkout_bytes(
    workbench_api, tmp_path: Path, git_autocrlf, line_ending: bytes, patch_name: str
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    source = target / "source.txt"
    source.write_bytes(b"vulnerable" + line_ending)
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir(mode=0o700)
    revision, original, _device, inode = workbench_api["scan_target_identity"](target, None)
    assert revision == "unversioned"
    scan = {
        "target_path": str(target),
        "target_inode": inode,
        "target_revision": revision,
        "scan_dir": str(scan_dir),
    }
    patch = scan_dir / patch_name
    write_remediation_patch(patch, newline="\n")
    if patch_name.startswith(" "):
        (scan_dir / patch_name.strip()).write_text("different patch contents\n")
    remediation = {
        "base_revision": revision,
        "base_content_digest": original,
        "patch_digest": f"sha256:{hashlib.sha256(patch.read_bytes()).hexdigest()}",
    }
    assert workbench_api["require_scan_relative_file"](scan, patch_name) == patch_name
    git_in(target, "apply", "--no-index", str(patch))
    _, applied = workbench_api["remediation_checkout_snapshot"](scan)
    assert applied != original
    assert workbench_api["require_reviewed_patch_applied"](scan, remediation, patch_name) == applied
    assert workbench_api["remediation_checkout_snapshot"](scan)[1] == applied
    (target / "unrelated.txt").write_bytes(b"unrelated\n")
    with pytest.raises(SystemExit, match="changes outside the reviewed patch"):
        workbench_api["require_reviewed_patch_applied"](scan, remediation, patch_name)


def test_finding_decisions_and_remediation_claims_survive_retries(tmp_path, git_autocrlf):
    state, target = empty_target_paths(tmp_path)
    source = target / "source.txt"
    source.write_bytes(b"vulnerable\r\n")
    create_workspace(state, str(uuid.uuid4()), "--target-path", str(tmp_path / "missing-target"))
    scan_id, scan_dir = start_saved_scan(state, target, tmp_path / "scans")
    write_completed_contract(scan_dir, scan_id, target, relative_path=source.name)
    (finding,) = scan_command(state, "complete-scan", scan_id)["scan"]["findings"]
    occ = finding["occurrenceId"]
    assert finding["triage"] == {"status": "open"}
    assert finding["remediationState"] == {"state": "idle"}
    database = state / "workbench.sqlite3"
    triage = partial(set_triage, state, occ)
    close = partial(triage, "closed", "--close-reason", "already_fixed")
    note = "Patched before this scan completed."
    for _ in range(2):
        closed = close_finding(state, occ, "already_fixed", note)["scan"]["findings"][0]["triage"]
        assert (closed["status"], closed["closeReason"], closed["note"]) == (
            "closed",
            "already_fixed",
            note,
        )
    request = RemediationRequest(state, occ)
    generate, apply, resend, retry, recover, verify, finish = [str(uuid.uuid4()) for _ in range(7)]
    reject("Reopen this finding", request.start, generate)
    triage("open")
    with sqlite3.connect(database) as db:
        decisions = db.execute(
            "SELECT status,close_reason,note FROM finding_decisions WHERE occurrence_id=? ORDER BY created_at,rowid",
            (occ,),
        ).fetchall()
    assert decisions == [("closed", "already_fixed", note), ("open", None, None)]

    def operation(result):
        return result["scan"]["findings"][0]["remediationState"]

    def expire():
        with sqlite3.connect(database) as db:
            db.execute(
                "UPDATE finding_remediation_attempts SET pending_action_claimed_at='2000-01-01T00:00:00Z', "
                "pending_action_delivered_at=CASE WHEN pending_action_delivered_at IS NOT NULL THEN '2000-01-01T00:00:00Z' END "
                "WHERE request_id=?",
                (request.id,),
            )

    pending = operation(request.start(generate))
    assert (pending["state"], pending["pendingAction"], pending["actionClaimToken"]) == (
        "requested",
        "generate",
        generate,
    )
    reject("pending remediation operation", close)
    patch = scan_dir / " remediation.patch"
    write_remediation_patch(patch, newline="\n")
    other = scan_dir / "remediation.patch"
    other.write_text("different content\n")
    summary = "Contained archive extraction."
    source.write_bytes(b"changed before generation\r\n")
    reject("Working-tree contents changed", request.generate, generate, patch)
    source.write_bytes(b"vulnerable\r\n")
    generated = request.generate(generate, patch, "--summary", summary)
    saved = operation(generated)
    assert saved["state"] == "generated" and saved["pendingAction"] is None
    assert saved["summary"] == summary
    assert (saved["patchPath"], saved["patch"]) == (patch.name, patch.read_bytes().decode())
    assert saved["patchStats"] == {
        "additions": 1,
        "deletions": 1,
        "fileCount": 1,
        "previewTruncated": False,
    }
    selected = get_scan(state, scan_id, "--occurrence-id", f" {occ}\t")
    assert (
        selected["scan"]["findings"]
        == selected["workspace"]["results"]["findings"]
        == generated["scan"]["findings"]
    )

    source.write_bytes(b"changed before apply\r\n")
    reject("Working-tree contents changed", request.request_action, "2", "apply", apply)
    source.write_bytes(b"vulnerable\r\n")
    for _ in range(2):
        pending = operation(request.request_action("2", "apply", apply))
        assert (pending["version"], pending["pendingAction"], pending["actionClaimToken"]) == (
            3,
            "apply",
            apply,
        )
    reject("operation is already pending", request.request_action, "2", "apply", generate)
    reject("still owned by another panel", request.claim_resend, resend)
    expire()
    request.claim_resend(resend)
    assert operation(request.release_claim(apply))["actionClaimToken"] == resend
    assert operation(request.release_claim(resend))["actionClaimToken"] is None
    base = ("--base-revision", "unversioned")
    reject(
        "does not have an owned pending host request", request.update, resend, "3", "applied", *base
    )
    request.claim_resend(retry)
    assert operation(request.mark_delivered(retry))["actionDeliveredAt"]
    expire()
    reclaimed = operation(request.claim_resend(recover))
    assert reclaimed["actionClaimToken"] == recover and reclaimed["actionDeliveredAt"] is None
    request.mark_delivered(recover)
    acknowledge = partial(request.update, recover, "3", "applied", *base)
    reject(
        "cannot replace its reviewed patch path",
        acknowledge,
        "--patch-path",
        other.name,
        "--patch-digest",
        f"sha256:{hashlib.sha256(other.read_bytes()).hexdigest()}",
    )
    reject("checkout is unchanged", acknowledge)
    git_in(target, "apply", "--no-index", str(patch))
    applied_bytes = source.read_bytes()
    unrelated = target / "unrelated"
    unrelated.touch()
    reject("changes outside the reviewed patch", acknowledge)
    unrelated.unlink()
    assert operation(acknowledge("--patch-path", patch.name))["state"] == "applied"

    request.request_action("4", "verify", verify)
    verifying = operation(request.update(verify, "5", "verifying", *base))
    assert (verifying["state"], verifying["pendingAction"], verifying["actionClaimToken"]) == (
        "verifying",
        "verify",
        verify,
    )
    expire()
    request.claim_resend(finish)
    assert operation(request.update(finish, "6", "verifying", *base))["pendingAction"] == "verify"
    verified = operation(
        request.update(
            finish, "7", "verified", *base, "--verification-summary", "Regression tests passed."
        )
    )
    assert verified["state"] == "verified"
    source.write_text("changed after verification\n")
    reject("Working-tree contents changed", close)
    source.write_bytes(applied_bytes)
    close()
    reopened = triage("open")["scan"]["findings"][0]["triage"]
    assert reopened["status"] == "open" and reopened["closeReason"] is None


def test_filesystem_identity_reads_saved_windows_hex_and_legacy_integer_values():
    identity = load_script("filesystem_identity")
    with sqlite3.connect(":memory:") as db:
        db.execute("CREATE TABLE scan(value INTEGER)")
        for value, persisted in [
            (42, 42),
            ((1 << 63) - 1, (1 << 63) - 1),
            (1 << 63, "stat:8000000000000000"),
            ((1 << 64) - 1, "stat:ffffffffffffffff"),
            ((1 << 128) - 1, "stat:ffffffffffffffffffffffffffffffff"),
        ]:
            db.execute("DELETE FROM scan")
            db.execute(
                "INSERT INTO scan VALUES(?)", (identity.serialize_filesystem_identity(value),)
            )
            assert db.execute("SELECT value FROM scan").fetchone()[0] == persisted
            assert identity.stored_filesystem_identity_matches(persisted, value)
            assert not identity.stored_filesystem_identity_matches(persisted, value - 1)


def test_completed_scan_disables_remediation_after_checkout_revision_changes(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    revision = initialize_git_repository(target)
    saved = create_saved_workspace(state_dir, target)
    scan_id, scan_dir = start_workspace_scan(state_dir, str(saved["id"]), tmp_path / "scans")
    write_completed_contract(
        scan_dir,
        scan_id,
        target,
        relative_path="README.md",
        target_kind="git_revision",
        target_revision=revision,
    )
    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]
    assert completed["remediationAvailable"] is True

    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        changed = connection.execute(
            "UPDATE scans SET target_device = target_device + 1 WHERE id = ? AND target_device IS NOT NULL",
            (scan_id,),
        )
        assert changed.rowcount == 1
    remounted = get_scan(state_dir, scan_id)["scan"]
    assert remounted["remediationAvailable"] is True
    assert remounted["findings"][0]["locations"][0]["absolutePath"] == str(target / "README.md")

    (target / "README.md").write_text("new revision\n")
    git_in(target, "add", "README.md")
    git_in(target, "commit", "-qm", "Advance checkout")
    refreshed = get_scan(state_dir, scan_id)["scan"]

    assert refreshed["remediationAvailable"] is False
    assert "not at the revision that was scanned" in refreshed["remediationUnavailableReason"]


@pytest.mark.parametrize("replacement_kind", ["directory", "symlink"])
def test_completed_scan_disables_remediation_after_checkout_path_is_replaced(
    tmp_path: Path, *, replacement_kind: str
) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    (target / "source.txt").write_text("vulnerable\n")
    scan_id, scan_dir = start_saved_scan(state_dir, target, tmp_path / "scans")
    write_completed_contract(scan_dir, scan_id, target, relative_path="source.txt")
    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]
    occurrence_id = str(completed["findings"][0]["occurrenceId"])
    assert completed["remediationAvailable"] is True
    assert completed["findings"][0]["locations"][0]["absolutePath"] == str(target / "source.txt")
    original = target.rename(tmp_path / "original")
    if replacement_kind == "symlink":
        target.symlink_to(original, target_is_directory=True)
    else:
        shutil.copytree(original, target)

    refreshed = get_scan(state_dir, scan_id)["scan"]
    assert refreshed["remediationAvailable"] is False
    assert "checkout path was replaced" in refreshed["remediationUnavailableReason"]
    assert "absolutePath" not in refreshed["findings"][0]["locations"][0]
    reject(
        "checkout path was replaced",
        RemediationRequest(state_dir, occurrence_id).start,
        str(uuid.uuid4()),
    )


def test_finding_management_rejects_invalid_and_superseded_transitions(tmp_path):
    state, target, scan_id, directory = empty_target_scan(tmp_path)
    write_completed_contract(directory, scan_id, target)
    occ = scan_command(state, "complete-scan", scan_id)["scan"]["findings"][0]["occurrenceId"]
    close = partial(set_triage, state, occ, "closed")
    reject("Choose why", close)
    reject("Explain why", close, "--close-reason", "wont_fix")
    request = RemediationRequest(state, occ)
    token = str(uuid.uuid4())
    reject("remediation request not found", request.update, token, "1", "verified")
    request.start(token)
    reject("active remediation operation", RemediationRequest(state, occ).start, str(uuid.uuid4()))
    patch = directory / "remediation.patch"
    write_remediation_patch(patch)
    reject(
        "Patch digest does not match",
        request.update,
        token,
        "1",
        "generated",
        "--patch-path",
        patch.name,
        "--patch-digest",
        "sha256:" + "0" * 64,
    )
    request.generate(token, patch)
    reject("does not have an owned pending host request", request.update, token, "2", "generated")
    patch.write_text("tampered after review\n")
    (finding,) = get_scan(state, scan_id)["scan"]["findings"]
    assert finding["remediationState"]["patch"] is None
    reject("Patch digest does not match", request.request_action, "2", "apply", str(uuid.uuid4()))
    reject("changed. Refresh it", request.update, token, "1", "failed")

    write_remediation_patch(patch)
    next_request = RemediationRequest(state, occ)
    next_request.start(str(uuid.uuid4()))
    reject(
        "changed. Refresh it",
        request.update,
        token,
        "2",
        "applied",
        "--base-revision",
        "unversioned",
    )
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        assert db.execute(
            "SELECT state,version FROM finding_remediation_attempts WHERE request_id=?",
            (request.id,),
        ).fetchone() == ("superseded", 3)


def test_finding_remediation_rejects_apply_after_checkout_changes(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    repository = tmp_path / "repository"
    initialize_git_repository(repository)
    target = repository / "nested-target"
    target.mkdir()
    (target / "README.md").write_text("fixture\n")
    git_in(repository, "add", "nested-target/README.md")
    git_in(repository, "commit", "-qm", "add nested target")
    revision = git_head(repository)
    # Replaying the patch must preserve non-UTF-8 bytes in the nested Git pointer.
    nested_name = os.fsdecode(b"caf\xe9") if sys.platform == "linux" else "café"
    initialize_git_repository(target / nested_name)
    workspace_id = str(create_saved_workspace(state_dir, target)["id"])
    started = start_delivered_scan(
        state_dir,
        workspace_id,
        "--scan-root",
        str(tmp_path / "scans"),
    )
    scan_id = str(started["scanId"])
    scan_dir = Path(str(started["scanDir"]))
    write_completed_contract(
        scan_dir,
        scan_id,
        target,
        relative_path="README.md",
        target_kind="git_worktree",
        target_revision=revision,
        snapshot_digest=str(started["contract"]["target"]["requiredSnapshotDigest"]),
    )
    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]
    scan_dir = Path(str(completed["scanDir"]))
    occurrence_id = str(completed["findings"][0]["occurrenceId"])
    request = RemediationRequest(state_dir, occurrence_id)
    generation_token = str(uuid.uuid4())
    request.start(generation_token)
    patch_path = scan_dir / "remediation.patch"
    patch_path.write_text(
        "diff --git a/README.md b/README.md\n"
        "--- a/README.md\n"
        "+++ b/README.md\n"
        "@@ -1 +1 @@\n"
        "-fixture\n"
        "+fixed\n"
    )
    (target / "README.md").write_text("changed while generating\n")
    stale_generation = request.generate(generation_token, patch_path, check=False)
    assert "Working-tree contents changed" in str(stale_generation["stderr"])
    (target / "README.md").write_text("fixture\n")
    request.generate(generation_token, patch_path)
    (target / "README.md").write_text("changed after patch generation\n")
    stale_checkout = request.request_action("2", "apply", str(uuid.uuid4()), check=False)
    assert stale_checkout["returncode"] != 0
    assert "Working-tree contents changed" in str(stale_checkout["stderr"])
    (target / "README.md").write_text("fixture\n")
    apply_token = str(uuid.uuid4())
    request.request_action("2", "apply", apply_token)
    git_in(repository, "apply", "--directory=nested-target", str(patch_path))
    ignored = target / "ignored-cache"
    ignored.mkdir()
    with (repository / ".git" / "info" / "exclude").open("a") as exclude:
        exclude.write("ignored-cache/\n")
    ignored_entry = ignored / "runtime-entry"
    if hasattr(os, "mkfifo"):
        os.mkfifo(ignored_entry)
    else:
        ignored_entry.write_text("ignored runtime data\n")
    unrelated = target / "unrelated.txt"
    unrelated.write_text("not reviewed\n")
    extra_changes = request.update(
        apply_token, "3", "applied", "--base-revision", revision, check=False
    )
    assert "changes outside the reviewed patch" in str(extra_changes["stderr"])
    unrelated.unlink()
    applied = request.update(apply_token, "3", "applied", "--base-revision", revision)
    assert applied["scan"]["findings"][0]["remediationState"]["state"] == "applied"


def test_concurrent_callers_seal_one_scan(tmp_path):
    state, target, scan_id, directory = empty_target_scan(tmp_path)
    write_completed_contract(directory, scan_id, target)
    with ThreadPoolExecutor(max_workers=2) as pool:
        sealed = list(
            pool.map(
                lambda _: scan_command(state, "complete-scan", scan_id)["scan"],
                range(2),
            )
        )
    assert [s["progress"]["status"] for s in sealed] == ["complete", "complete"]
    manifest = (directory / "scan-manifest.json").read_bytes()
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        assert db.execute("SELECT id,seal_manifest_digest FROM scans").fetchall() == [
            (scan_id, "sha256:" + hashlib.sha256(manifest).hexdigest())
        ]
        assert db.execute("SELECT scan_id FROM finding_occurrences").fetchall() == [(scan_id,)]


def test_workbench_derives_git_branch_revision_and_detached_head(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    revision = initialize_git_repository(target)
    workspace_id = str(uuid.uuid4())
    created = create_workspace(state_dir, workspace_id, "--target-path", str(target))
    assert created["targetMetadata"] == {
        "branch": "main",
        "commitSubject": "Initial commit",
        "detachedHead": False,
        "hasHead": True,
        "isGit": True,
        "isWorktree": True,
        "revision": revision,
        "reviewChangesSupported": True,
        "shortRevision": revision[:7],
    }

    reject(
        "Choose which Git changes",
        save_workspace,
        state_dir,
        workspace_id,
        str(target),
        ".",
        "diff",
    )
    saved = save_commit_diff(state_dir, workspace_id, target, revision, summary="Latest commit")
    assert saved["mode"] == "diff"
    assert saved["targetSummary"] == "Latest commit"
    assert saved["diffTarget"]["kind"] == "commit"
    assert saved["diffTarget"]["headRevision"] == revision

    relabeled = save_commit_diff(state_dir, workspace_id, target, revision, summary="")
    assert relabeled["targetSummary"] == f"Commit {revision[:7]}"

    git_in(target, "checkout", "-q", "--detach", "HEAD")
    detached = workspace_command(state_dir, "get-workspace", workspace_id)
    assert detached["targetMetadata"]["branch"] is None
    assert detached["targetMetadata"]["detachedHead"] is True
    assert detached["targetMetadata"]["shortRevision"] == revision[:7]


def test_workbench_git_inspection_ignores_repository_environment(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    target_revision = initialize_git_repository(target)
    nested_target = target / "nested"
    nested_target.mkdir()
    foreign = tmp_path / "foreign"
    initialize_git_repository(foreign)
    git_in(foreign, "branch", "-M", "foreign")

    inspected = run_workbench(
        state_dir,
        "inspect-target",
        "--target-path",
        str(nested_target),
        environment={
            "GIT_CEILING_DIRECTORIES": str(target),
            "GIT_DIR": str(foreign / ".git"),
            "GIT_WORK_TREE": str(foreign),
        },
    )

    assert inspected["targetMetadata"]["branch"] == "main"
    assert inspected["targetMetadata"]["revision"] == target_revision
    assert inspected["displayName"] == "nested"
    assert inspected["targetPath"] == str(nested_target.resolve())
    assert inspected["targetMetadata"]["isWorktree"]
    assert inspected["targetMetadata"]["hasHead"]
    assert not inspected["targetMetadata"]["reviewChangesSupported"]
    assert not (state_dir / "workbench.sqlite3").exists()
    workspace = create_workspace(state_dir, str(uuid.uuid4()), "--target-path", str(nested_target))
    assert not workspace["setup"]["submitted"]
    reject(
        "repository root",
        save_commit_diff,
        state_dir,
        workspace["id"],
        nested_target,
        target_revision,
    )


@pytest.mark.parametrize("unborn", [True, False], ids=["unborn", "git-unavailable"])
def test_codebase_without_a_git_revision_can_be_scanned_as_a_directory(tmp_path, unborn):
    state, target = empty_target_paths(tmp_path)
    (target / "app.py").write_text("print('fixture')\n")
    environment = {}
    if unborn:
        git_in(target, "init", "-q")
    else:
        environment = {"PATH": str(tmp_path / "empty-bin")}
    inspected = run_workbench(
        state, "inspect-target", "--target-path", str(target), environment=environment
    )
    metadata = inspected["targetMetadata"]
    assert (metadata["isGit"], metadata["isWorktree"]) == (unborn, unborn)
    assert metadata["hasHead"] is metadata["reviewChangesSupported"] is False
    workspace = str(uuid.uuid4())
    draft = create_workspace(
        state, workspace, "--target-path", str(target), environment=environment
    )
    assert draft["setup"] == {"submitted": False}
    save = partial(save_workspace, state, workspace, str(target), ".", environment=environment)
    reject("non-bare Git worktree", save, "diff")
    assert save("standard")["setup"] == {"submitted": True}
    started = start_scan_command(state, workspace, environment=environment)["results"]
    assert started["targetRevision"] == "unversioned"
    assert started["contract"]["target"]["allowedKinds"] == ["directory_snapshot"]


@pytest.mark.parametrize("scope", [" component", "component ", "./ "])
def test_workbench_roundtrips_literal_target_and_scope(tmp_path: Path, scope: str) -> None:
    if os.name == "nt" and scope.endswith(" "):
        pytest.skip("Windows removes trailing spaces from directory names.")
    state_dir = tmp_path / "state"
    target = tmp_path / ("target" if os.name == "nt" else "target ")
    target.mkdir()
    if target.name.endswith(" "):
        (tmp_path / "target").mkdir()
    (target / scope).mkdir()
    if scope != scope.strip() and scope.strip() != "./":
        (target / scope.strip()).mkdir()
    inspected = run_workbench(state_dir, "inspect-target", "--target-path", str(target))
    workspace_id = str(uuid.uuid4())
    created = create_workspace(
        state_dir, workspace_id, "--target-path", inspected["targetPath"], "--scope", scope
    )
    assert created["targetPath"] == str(target)
    assert created["scope"] == scope
    saved = save_workspace(
        state_dir, workspace_id, created["targetPath"], created["scope"], "standard"
    )
    assert saved["targetPath"] == str(target)
    assert saved["scope"] == scope
    started = start_scan_command(state_dir, workspace_id, "--scan-root", str(tmp_path / "scans"))
    scan = get_scan(state_dir, started["results"]["scanId"])["scan"]
    assert scan["targetPath"] == str(target)
    assert scan["scope"] == scope
    assert scan["contract"]["scope"]["requiredIncludePaths"] == [scope]


def test_blank_workspace_paths_use_defaults_before_length_validation(tmp_path):
    blank = " \t\n" * 1400
    state, target = empty_target_paths(tmp_path)
    workspace_id = str(uuid.uuid4())
    created = create_workspace(state, workspace_id, "--target-path", blank, "--scope", blank)
    assert (created["targetPath"], created["scope"]) == (None, ".")
    assert save_workspace(state, workspace_id, str(target), blank, "standard")["scope"] == "."


def test_workspace_enforces_length_of_literal_paths(tmp_path):
    state = tmp_path / "state"
    create = partial(workspace_command, state, "create-workspace", str(uuid.uuid4()))
    reject("no longer than 4096", create, "--target-path", "src" + " " * 4094)
    scope = " " * 4093 + "src"
    reject("no longer than 4096", create, "--scope", " " + scope)
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        assert db.execute("SELECT id FROM workspaces").fetchall() == []
    assert create("--scope", scope)["scope"] == scope


def test_workbench_opens_invalid_target_for_correction(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    missing = tmp_path / "missing"
    workspace_id = str(uuid.uuid4())
    workspace = create_workspace(
        state_dir,
        workspace_id,
        "--target-path",
        str(missing),
        "--user-context",
        "Focus on authentication and uploaded archives.",
    )
    assert workspace["targetPath"] == str(missing)
    assert "targetMetadata" not in workspace
    assert workspace["setupValidation"]["valid"] is False
    assert "readable local directory" in workspace["setupValidation"]["error"]
    assert workspace["userContext"] == "Focus on authentication and uploaded archives."
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        connection.execute("DROP INDEX scans_by_target")
    run_workbench(state_dir, "get-workspace", "--workspace-id", workspace_id)
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        assert connection.execute(
            "SELECT target_id, target_path_unvalidated FROM workspaces WHERE id = ?",
            (workspace_id,),
        ).fetchone() == (None, 1)
        assert connection.execute("SELECT COUNT(*) FROM security_targets").fetchone() == (0,)

    missing.mkdir()
    invalid_scope = save_workspace(
        state_dir, workspace_id, str(missing), "missing-scope", "standard", check=False
    )
    assert invalid_scope["returncode"] != 0
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        assert connection.execute(
            "SELECT target_id, target_path_unvalidated FROM workspaces WHERE id = ?",
            (workspace_id,),
        ).fetchone() == (None, 1)

    saved = save_workspace(state_dir, workspace_id, str(missing), ".", "standard")
    assert saved["setupValidation"]["valid"] is True
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        assert connection.execute(
            "SELECT target_id, target_path_unvalidated FROM workspaces WHERE id = ?",
            (workspace_id,),
        ).fetchone() == (stable_target_id(missing), 0)


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX executable shim")
@pytest.mark.parametrize(
    ("relative", "legacy", "corrected"),
    [(False, False, False), (True, False, True), (True, True, False), (False, True, True)],
)
def test_rejected_workspace_cannot_supply_git_to_later_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relative: bool, legacy: bool, corrected: bool
) -> None:
    state = tmp_path / "state"
    requested, rejected = tmp_path / "requested", tmp_path / "rejected"
    initialize_git_repository(requested)
    initialize_git_repository(rejected)
    create_workspace(state, str(uuid.uuid4()), "--target-path", str(requested))
    monkeypatch.chdir(rejected)
    value = "." if relative else str(rejected / "missing")
    workspace_id = str(uuid.uuid4())
    workspace = create_workspace(state, workspace_id, "--target-path", value)
    assert workspace["targetPath"] == value
    assert workspace["setupValidation"]["valid"] is False

    if legacy:
        with sqlite3.connect(state / "workbench.sqlite3") as connection:
            connection.execute("UPDATE workspaces SET rejected_checkout_roots_json = NULL")
    (rejected / ".git").rename(tmp_path / "removed-git")
    monkeypatch.chdir(requested)
    if corrected:
        saved = save_workspace(state, workspace_id, str(requested), ".", "standard")
        assert saved["setupValidation"]["valid"] is True
    monkeypatch.delenv("CODEX_SECURITY_GIT", raising=False)
    trusted = tmp_path / "trusted"
    trusted.mkdir()
    host_git = shutil.which("git")
    assert host_git
    monkeypatch.setenv("WORKBENCH_HOST_GIT", host_git)
    monkeypatch.setenv("PATH", os.pathsep.join(map(str, (rejected, trusted))))
    for directory in (rejected, trusted):
        shim = directory / "git"
        shim.write_text('#!/bin/sh\nprintf invoked > "$0.ran"\nexec "$WORKBENCH_HOST_GIT" "$@"\n')
        shim.chmod(0o700)
    run_workbench(state, "list-scans", "--repository", str(requested))
    assert not (rejected / "git.ran").exists()
    assert (trusted / "git.ran").exists() is not legacy


def test_long_context_and_urls_survive_workspace_transitions(tmp_path):
    state, target = empty_target_paths(tmp_path)
    workspace = str(uuid.uuid4())
    original = "Repository: https://github.com/example/security-review\n" + "x" * 10000
    created = create_workspace(
        state, workspace, "--target-path", str(target), "--user-context", original
    )
    assert created["userContext"] == original
    assert workspace_command(state, "get-workspace", workspace)["userContext"] == original
    saved = "Updated guidance " + "y" * 10000
    save_workspace(state, workspace, str(target), ".", "standard", "--user-context", saved)
    started = start_delivered_scan(state, workspace)
    assert started["userContext"] == saved
    scan_id = started["scanId"]
    update = partial(scan_command, state, "update-scan-context", scan_id, "--workspace-id")
    url = "OAuth issuer: https://accounts.example.test/oauth/authorize"
    result = update(workspace, "--user-context", url)
    assert result["workspace"]["userContext"] == result["scan"]["userContext"] == url
    reject("selected workspace", update, str(uuid.uuid4()), "--user-context", "Wrong owner")
    fail_scan(state, scan_id, "Stopped.")
    reject("Only a running scan", update, workspace, "--user-context", "Too late")
    assert get_scan(state, scan_id)["scan"]["userContext"] == url


@pytest.mark.parametrize("is_git", [False, True])
def test_workbench_marks_invalid_initial_scope_for_correction(tmp_path: Path, is_git: bool) -> None:
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    if is_git:
        initialize_git_repository(target)
    else:
        target.mkdir()
    workspace = create_workspace(
        state_dir, str(uuid.uuid4()), "--target-path", str(target), "--scope", "missing"
    )
    assert workspace["targetMetadata"]["isGit"] is is_git
    assert workspace["scope"] == "missing"
    assert workspace["setupValidation"]["valid"] is False
    assert "existing directory" in workspace["setupValidation"]["error"]
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        assert connection.execute(
            "SELECT target_id, target_path_unvalidated FROM workspaces WHERE id = ?",
            (workspace["id"],),
        ).fetchone() == (stable_target_id(target), 0)


def inspect_commit_diff(
    state_dir: Path, target: Path, head: str, *, base: str | None = None, check: bool = True
) -> dict[str, object]:
    return run_workbench(
        state_dir,
        "inspect-setup",
        "--target-path",
        str(target),
        "--scope",
        ".",
        "--mode",
        "diff",
        "--diff-target-kind",
        "commit",
        *(["--diff-base-revision", base] if base is not None else []),
        "--diff-head-revision",
        head,
        check=check,
    )


def test_workbench_resolves_structured_diff_target(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    revision = initialize_git_repository(target)
    inspected = inspect_commit_diff(state_dir, target, "HEAD")
    assert inspected["diffTarget"]["kind"] == "commit"
    assert inspected["diffTarget"]["headRevision"] == revision
    assert inspected["diffTarget"]["baseRevision"]

    inspected_again = inspect_commit_diff(
        state_dir,
        target,
        inspected["diffTarget"]["headRevision"],
        base=inspected["diffTarget"]["baseRevision"],
    )
    assert inspected_again["diffTarget"] == inspected["diffTarget"]

    rejected = inspect_commit_diff(state_dir, target, revision, base=revision, check=False)
    assert rejected["returncode"] == 1
    assert "must match the selected commit's parent" in rejected["stderr"]


def select_working_tree(state, target, revision, *, confirm_digest=False):
    workspace = str(uuid.uuid4())
    args = ["--diff-target-kind", "working_tree", "--diff-base-revision", revision]
    selected = create_workspace(
        state, workspace, "--target-path", str(target), "--mode", "diff", *args
    )
    if confirm_digest:
        args.extend(
            [
                "--diff-head-revision",
                revision,
                "--diff-content-digest",
                selected["diffTarget"]["contentDigest"],
            ]
        )
    return save_workspace(state, workspace, str(target), ".", "diff", *args)


@pytest.mark.parametrize(
    ("commit", "error", "warning"),
    [
        (True, "HEAD changed", HEAD_CHANGED_WARNING),
        (False, "contents changed", WORKTREE_CHANGED_WARNING),
    ],
)
def test_working_tree_drift_blocks_start_but_preserves_an_already_running_scan(
    tmp_path, commit, error, warning
):
    state, target = tmp_path / "state", tmp_path / "target"
    revision = commit_source_fixture(target, b"committed source\n" * 50)
    (target / "README.md").write_text("scanned source\n" * 50)
    extra = target / "new-file.txt"
    original = "selected content\n"
    extra.write_text(original)
    workspace = select_working_tree(state, target, revision, confirm_digest=True)
    assert workspace["targetSummary"] == "Uncommitted changes"
    digest = workspace["diffTarget"]["contentDigest"]
    assert digest.startswith("codex-security-snapshot/v1:sha256:")

    def change():
        extra.write_text("changed content\n")
        if commit:
            git_in(target, "add", extra.name)
            git_in(target, "commit", "-qm", "Move HEAD")

    change()
    reject(error, start_scan_command, state, workspace["id"])
    if commit:
        git_in(target, "reset", "--mixed", revision)
    extra.write_text(original)
    scan_id, directory = start_workspace_scan(state, workspace["id"], tmp_path / "scans")
    write_completed_contract(
        directory,
        scan_id,
        target,
        relative_path="README.md",
        target_kind="git_diff",
        diff_base_revision=revision,
        diff_head_revision=revision,
        coverage_mode="repository",
    )
    change()
    completed = scan_command(state, "complete-scan", scan_id)["scan"]
    assert completed["warnings"] == [warning]
    (finding,) = completed["findings"]
    assert finding["locations"][0]["path"] == "README.md"
    assert "sourceExcerpt" not in finding
    scan = json.loads((directory / "scan-manifest.json").read_text())["scan"]
    assert (scan["target"]["headRevision"], scan["target"]["snapshotDigest"]) == (revision, digest)
    assert scan["scope"] == {"includePaths": ["."], "excludePaths": []}
    coverage = read_review_state(state, directory)
    assert (coverage["mode"], coverage["includePaths"], coverage["excludePaths"]) == (
        "working_tree",
        ["."],
        [],
    )


def test_legacy_nested_working_tree_scan_can_complete_after_missing_draft(tmp_path):
    state, target = tmp_path / "state", tmp_path / "repo"
    revision = initialize_git_repository(target)
    nested = target / "nested"
    nested.mkdir()
    workspace = select_working_tree(state, target, revision)
    scan_id, directory = start_workspace_scan(state, workspace["id"], tmp_path / "scans")
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        db.execute("UPDATE scans SET target_path=? WHERE id=?", (str(nested.resolve()), scan_id))
    reject("scan-manifest.json", scan_command, state, "complete-scan", scan_id)
    write_completed_contract(
        directory,
        scan_id,
        nested,
        target_kind="git_diff",
        diff_base_revision=revision,
        diff_head_revision=revision,
    )
    assert scan_command(state, "complete-scan", scan_id)["scan"]["progress"]["status"] == "complete"


def test_workbench_rejects_commit_with_missing_shallow_parent(tmp_path: Path) -> None:
    source = tmp_path / "source"
    initialize_git_repository(source)
    (source / "README.md").write_text("second commit\n")
    git_in(source, "add", "README.md")
    git_in(source, "commit", "-qm", "Second commit")
    shallow = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "-q", "--depth", "1", source.as_uri(), str(shallow)],
        check=True,
    )

    failed = inspect_commit_diff(tmp_path / "state", shallow, "HEAD", check=False)
    assert failed["returncode"] != 0
    assert "Commit parent does not resolve" in str(failed["stderr"])


def test_deep_scope_can_be_corrected_to_repository_root(tmp_path):
    state, target = empty_target_paths(tmp_path)
    (target / "src").mkdir()
    workspace = create_workspace(
        state, str(uuid.uuid4()), "--target-path", str(target), "--scope", "src", "--mode", "deep"
    )
    assert (workspace["mode"], workspace["scope"]) == ("deep", "src")
    assert not workspace["setupValidation"]["valid"]
    assert "repository-wide" in workspace["setupValidation"]["error"]
    save = partial(save_workspace, state, workspace["id"], str(target))
    reject("repository-wide", save, "src", "deep")
    corrected = save(str(target), "deep")
    assert (corrected["mode"], corrected["scope"]) == ("deep", ".")
    assert corrected["setupValidation"]["valid"]


def test_workspace_discards_stale_initial_diff_but_rejects_an_explicit_mode_conflict(tmp_path):
    state, target = empty_target_paths(tmp_path)
    diff = (
        "--diff-target-kind",
        "range",
        "--diff-base-revision",
        "base",
        "--diff-head-revision",
        "head",
        "--diff-content-digest",
        "digest",
    )
    initial = create_workspace(
        state, str(uuid.uuid4()), "--target-path", str(target), "--mode", "standard", *diff
    )
    assert initial["diffTarget"] is None
    save = partial(save_workspace, state, initial["id"], str(target), ".")
    reject("requires Review changes mode", save, "standard", *diff)
    reject("non-bare Git worktree", save, "diff")
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        assert (
            db.execute(
                "SELECT diff_target_kind,diff_base_revision,diff_head_revision,diff_content_digest FROM workspaces"
            ).fetchone()
            == (None,) * 4
        )


@pytest.mark.parametrize("summary", ["Authentication callback changes", None])
def test_started_diff_keeps_its_selected_label_or_uses_commit_when_missing(tmp_path, summary):
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    revision = initialize_git_repository(target)
    (target / "checkout-only.py").write_text("untracked = True\n")
    workspace_id = str(uuid.uuid4())
    create_workspace(state_dir, workspace_id)
    save_commit_diff(
        state_dir, workspace_id, target, revision, summary="Authentication callback changes"
    )
    if summary is None:
        with sqlite3.connect(state_dir / "workbench.sqlite3") as db:
            db.execute("UPDATE workspaces SET target_summary=NULL")
    started = start_scan_command(state_dir, workspace_id, "--scan-root", str(tmp_path / "scans"))
    assert started["results"]["diffTarget"]["headRevision"] == revision
    expected = summary or f"Commit {revision[:7]}"
    assert started["results"]["targetSummary"] == expected
    assert get_scan(state_dir, started["results"]["scanId"])["scan"]["targetSummary"] == expected


def test_workbench_target_inspection_requires_absolute_directory(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    reject(
        "absolute local directory",
        run_workbench,
        state_dir,
        "inspect-target",
        "--target-path",
        "relative-target",
    )


def test_workbench_refreshes_title_only_when_target_changes(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    original = tmp_path / "original"
    replacement = tmp_path / "replacement"
    original.mkdir()
    replacement.mkdir()
    workspace_id = str(uuid.uuid4())
    create_workspace(
        state_dir,
        workspace_id,
        "--target-path",
        str(original),
        "--target-title",
        "Friendly title",
        "--target-summary",
        "Original repository context.",
    )
    unchanged = save_workspace(state_dir, workspace_id, str(original), ".", "standard")
    assert unchanged["targetTitle"] == "Friendly title"
    assert unchanged["targetSummary"] == "Original repository context."
    changed = save_workspace(state_dir, workspace_id, str(replacement), ".", "standard")
    assert changed["targetTitle"] == "replacement"
    assert changed["targetSummary"] is None


def test_bare_repository_rejects_both_scan_modes(tmp_path):
    state, target = empty_target_paths(tmp_path)
    git_in(target, "init", "-q", "--bare")
    inspected = run_workbench(state, "inspect-target", "--target-path", str(target))
    assert inspected["targetMetadata"]["reviewChangesSupported"] is False
    workspace = str(uuid.uuid4())
    create_workspace(state, workspace)
    for mode in ("diff", "standard"):
        reject("checked-out worktree", save_workspace, state, workspace, str(target), ".", mode)


def test_saved_scope_requires_an_existing_directory_inside_target(tmp_path):
    state, target = empty_target_paths(tmp_path)
    (target / "file.py").touch()
    sub = target / "src"
    sub.mkdir()
    workspace = create_workspace(state, str(uuid.uuid4()))
    save = partial(save_workspace, state, workspace["id"], str(target))
    reject("existing directory", save, "missing", "standard")
    reject("existing directory", save, "file.py", "standard")
    reject("stay inside", save, "..", "standard")
    (target / "linked").symlink_to(tmp_path, target_is_directory=True)
    reject("stay inside", save, "linked", "standard")
    assert save(str(sub), "standard")["scope"] == "src"


@pytest.mark.cross_platform
def test_workbench_requires_posix_relative_scope_within_target(
    workbench_api, tmp_path: Path
) -> None:
    target = tmp_path.resolve() / "target"
    (target / "src/nested").mkdir(parents=True)
    require_scope = workbench_api["require_scope"]
    assert require_scope(str(target / "src/nested"), "standard", target) == "src/nested"
    assert require_scope(str(target), "deep", target) == "."
    assert require_scope("src/nested", "standard", target) == "src/nested"
    with pytest.raises(SystemExit, match="POSIX paths"):
        require_scope(r"src\nested", "standard", target)
    for scope in [str(target.parent), str(target / "src" / "..")]:
        with pytest.raises(SystemExit, match="stay inside"):
            require_scope(scope, "standard", target)
    with pytest.raises(SystemExit, match="repository-wide"):
        require_scope("src", "deep", target)


def test_workbench_tracks_review_pass_for_deep_scan_only(tmp_path: Path) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    saved = create_saved_workspace(state_dir, target, mode="deep")
    started = start_delivered_scan(state_dir, str(saved["id"]))
    scan_id = str(started["scanId"])
    assert started["progress"]["reviewPass"] is None

    update_progress(
        state_dir,
        scan_id,
        "--phase",
        "discovery",
        "--deep-review-pass",
        "2",
        "--review-items-total",
        "31",
        "--review-items-completed",
        "0",
    )
    updated = update_progress(state_dir, scan_id, "--review-items-completed", "22")
    assert updated["scan"]["progress"]["reviewPass"] == 2
    assert updated["scan"]["progress"]["coverage"] == {
        "closedRows": 22,
        "filesTotal": None,
        "worklistRows": 31,
    }


def test_removing_git_metadata_keeps_original_revision_and_warns(tmp_path):
    state, target = tmp_path / "state", tmp_path / "target"
    rev = initialize_git_repository(target)
    workspace = create_saved_workspace(state, target)
    scan_id, directory = start_workspace_scan(state, workspace["id"], tmp_path / "scans")
    write_completed_contract(
        directory, scan_id, target, target_kind="git_revision", target_revision=rev
    )
    (target / ".git").rename(tmp_path / "metadata")
    result = scan_command(state, "complete-scan", scan_id)
    assert result["scan"]["progress"]["status"] == "complete"
    assert result["scan"]["warnings"] == [GIT_UNAVAILABLE_WARNING]
    manifest = json.loads((directory / "scan-manifest.json").read_text())
    assert manifest["scan"]["target"]["revision"] == rev


def test_writeup_and_poc_projection_keeps_safe_artifacts_and_omits_escaped_source(
    tmp_path, monkeypatch, workbench_api
):
    state, target = empty_target_paths(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    source = outside / "extract.py"
    source.write_text("outside target\n" * 50)
    (target / "src").symlink_to(outside, target_is_directory=True)
    scan_id, scan_dir = start_saved_scan(state, target, tmp_path / "scans")
    findings = write_completed_contract(scan_dir, scan_id, target)["findings"]
    slug = "unsafe-archive-extraction"
    report_path = f"findings/{slug}/{slug}.md"
    findings["findings"][0]["writeup"] = {"reportPath": report_path}
    findings["findings"][0]["artifactPaths"] = ["../outside.txt"]
    (scan_dir / "findings.json").write_text(json.dumps(findings))

    report = scan_dir / report_path
    poc = report.parent / "poc"
    samples = poc / "fixtures" / "samples"
    samples.mkdir(parents=True)
    (poc / "scripts").mkdir()
    report.write_text("# Unsafe archive extraction\n")
    (poc / "README.md").write_text("Run the reproduction in a disposable directory.\n")
    (poc / "scripts" / "reproduce.py").write_text("print('reproduced')\n")
    for index in range(40):
        (samples / f"{index:02}.txt").write_text("../outside\n")
    (scan_dir.parent / "outside.txt").write_text("untrusted")
    (poc / "outside-link.txt").symlink_to(source)

    [finding] = scan_command(state, "complete-scan", scan_id)["scan"]["findings"]
    assert finding["locations"][0]["path"] == "src/extract.py"
    assert "absolutePath" not in finding["locations"][0]
    expected = [
        report_path,
        f"findings/{slug}/poc/README.md",
        f"findings/{slug}/poc/scripts/reproduce.py",
        *(f"findings/{slug}/poc/fixtures/samples/{index:02}.txt" for index in range(40)),
    ][:40]
    assert finding["artifactPaths"] == expected
    if os.name != "nt" and sys.platform != "darwin":
        # A supplemental file with a non-UTF-8 name cannot be served through JSON.
        (poc / os.fsdecode(b"caf\xe9.txt")).write_text("Supplemental fixture.\n")
        assert get_scan(state, scan_id)["scan"]["findings"][0]["artifactPaths"] == expected

    moved = report.parent.rename(outside / "review")
    report.parent.symlink_to(moved, target_is_directory=True)
    monkeypatch.setattr(os, "walk", lambda root: pytest.fail(f"Unexpected directory walk: {root}"))
    assert workbench_api["finding_artifact_paths"](scan_dir, findings["findings"][0]) == []


# The 2048-byte display limit cuts through the first multibyte character,
# making the displayed path the name of a different file in the same tree.
PATH_PREFIX = ("segment" + "a" * 178 + "/") * 11 + "x"


@pytest.mark.parametrize(
    "relative_path",
    [
        "README.md",
        pytest.param(
            PATH_PREFIX + "東京.md",
            marks=pytest.mark.skipif(
                sys.platform == "darwin", reason="macOS limits paths to 1024 bytes"
            ),
            id="path-over-2048-bytes",
        ),
    ],
)
def test_nested_source_excerpt_reads_the_scanned_git_revision_when_path_is_intact(
    tmp_path, relative_path
):
    state, repository = tmp_path / "state", tmp_path / "repo"
    initialize_git_repository(repository)
    (repository / "README.md").write_text("different root source\n" * 50)
    target = repository / "nested"
    source = target / relative_path
    source.parent.mkdir(parents=True)
    if relative_path != "README.md":
        (target / PATH_PREFIX).write_text("another file\n" * 50)
    source.write_text("".join(f"source line {n}\n" for n in range(1, 51)) + "x" * (1024 * 1024))
    git_in(repository, "-c", "core.longpaths=true", "add", ".")
    git_in(repository, "commit", "-qm", "Add source fixture")
    revision = git_head(repository)
    started = start_delivered_scan(state, create_saved_workspace(state, target)["id"])
    scan_id, directory = started["scanId"], Path(started["scanDir"])
    assert started["contract"]["target"]["allowedKinds"] == ["git_revision"]
    assert "requiredSnapshotDigest" not in started["contract"]["target"]
    documents = write_completed_contract(
        directory,
        scan_id,
        target,
        relative_path=relative_path,
        target_kind="git_revision",
        target_revision="wrong-revision",
    )
    # The preferred citation resolves to the same file, beyond its last line.
    documents["findings"]["findings"][0]["locations"].append(
        {"path": relative_path, "startLine": 99, "role": "root_control"}
    )
    (directory / "findings.json").write_text(json.dumps(documents["findings"]))
    completed = scan_command(state, "complete-scan", scan_id)
    assert completed["scan"]["progress"]["status"] == "complete"
    scanned = json.loads((directory / "scan-manifest.json").read_text())["scan"]["target"]
    assert scanned["revision"] == revision
    assert "snapshotDigest" not in scanned
    [raw] = json.loads((directory / "findings.json").read_text())["findings"]
    assert raw["locations"][0]["path"] == relative_path

    source.write_text("replacement source\n" * 50)
    git_in(target, "-c", "core.longpaths=true", "add", "--", relative_path)
    git_in(target, "commit", "-qm", "Replace source fixture")
    for result in [completed, get_scan(state, scan_id)]:
        [finding] = result["scan"]["findings"]
        projected = finding["locations"][0]["path"]
        if relative_path == "README.md":
            assert projected == relative_path
            assert finding["sourceExcerpt"] == "\n".join(
                f"{n}  source line {n}" for n in range(38, 48)
            )
        else:
            assert projected == PATH_PREFIX
            assert "sourceExcerpt" not in finding


def commit_source_fixture(target: Path, source: bytes) -> str:
    initialize_git_repository(target)
    (target / "README.md").write_bytes(source)
    # Stage the bytes verbatim so hosts that enable core.autocrlf keep the fixture line endings.
    git_in(target, "-c", "core.autocrlf=false", "add", "README.md")
    git_in(target, "commit", "-qm", "Add source fixture")
    return git_head(target)


@pytest.mark.parametrize(
    ("source", "expected", "last"),
    [
        (
            "one\r\ntwo\v\f\x1c\x1d\x1e\x85\u2028\u2029\rthree\nfour",
            "1  one\n2  two\v\f\x1c\x1d\x1e\x85\u2028\u2029\n3  three\n4  four",
            4,
        ),
        ("first\r\r\n", "1  first\n2  ", 2),
        ("\r\n", "1  ", 1),
        ("\ufeffone\r\n二😀".encode("utf-16-le"), "1  one\n2  二😀", 2),
        ("\ufeffone\r\n二😀".encode("utf-16-be"), "1  one\n2  二😀", 2),
        pytest.param("é" * 8_000 + "\nnearby\ncited", "2  nearby\n3  cited", 3, id="large-context"),
    ],
)
def test_source_excerpt_at_last_source_line(tmp_path, workbench_api, source, expected, last):
    target = tmp_path / "target"
    revision = commit_source_fixture(target, source.encode() if isinstance(source, str) else source)
    scan = {"target_revision": revision, "target_snapshot_digest": None, "diff_target_kind": None}
    excerpt = partial(workbench_api["finding_source_excerpt"], scan, target, scopes=["."])
    assert excerpt([{"path": "README.md", "startLine": last}]) == expected
    assert excerpt([{"path": "README.md", "startLine": last + 1}]) is None


def test_workbench_preserves_dirty_git_scan_after_worktree_changes(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    revision = initialize_git_repository(target)
    dirty_content = "fixture\nlocal change\n"
    (target / "README.md").write_text(dirty_content)
    saved = create_saved_workspace(state_dir, target)
    started = start_delivered_scan(state_dir, str(saved["id"]))
    scan_id = str(started["scanId"])
    contract = started["contract"]["target"]
    assert contract["allowedKinds"] == ["git_worktree"]
    snapshot_digest = str(started["contract"]["target"]["requiredSnapshotDigest"])

    write_completed_contract(
        Path(str(started["scanDir"])),
        scan_id,
        target,
        target_kind="git_worktree",
        target_revision=revision,
        snapshot_digest=snapshot_digest,
    )
    (target / "README.md").write_text(f"{dirty_content}changed during scan\n")
    completed = scan_command(state_dir, "complete-scan", scan_id)
    assert completed["scan"]["progress"]["status"] == "complete"
    assert completed["scan"]["warnings"] == [WORKTREE_CHANGED_WARNING]
    manifest = json.loads((Path(str(started["scanDir"])) / "scan-manifest.json").read_text())
    assert manifest["scan"]["target"]["revision"] == revision
    assert manifest["scan"]["target"]["snapshotDigest"] == snapshot_digest


def test_completion_regenerates_report_and_reopen_tracks_availability(tmp_path):
    state, target, scan_id, directory = empty_target_scan(tmp_path)
    write_completed_contract(directory, scan_id, target)
    html, markdown = directory / "report.html", directory / "report.md"
    html.write_text("stale")
    markdown.write_text("Untrusted draft report")
    result = scan_command(state, "complete-scan", scan_id)["scan"]
    assert result["reportAvailable"]
    assert not html.exists()
    assert result["findings"][0]["title"] in markdown.read_text()
    assert "Untrusted draft report" not in markdown.read_text()
    markdown.unlink()
    reopened = get_scan(state, scan_id)["scan"]
    assert not reopened["reportAvailable"]
    assert "markdownReport" not in reopened["artifacts"]


@pytest.mark.skipif(os.name != "posix", reason="changes permissions on an open patch")
def test_patch_digest_accepts_file_becoming_read_only(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "reviewed.patch"
    patch = b"reviewed content\n"
    path.write_bytes(patch)
    path.chmod(0o600)
    db = load_script("workbench_db")
    with db.open_scan_local_file(tmp_path, path.name) as source:
        read = source.read

        def read_and_protect(size):
            chunk = read(size)
            os.fchmod(source.fileno(), 0o400)
            return chunk

        monkeypatch.setattr(source, "read", read_and_protect)
        monkeypatch.setattr(db, "open_scan_local_file", lambda *_: source)
        db.require_matching_patch_digest(
            {"scan_dir": str(tmp_path)}, path.name, "sha256:" + hashlib.sha256(patch).hexdigest()
        )
    assert path.stat().st_mode & 0o777 == 0o400


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("suffix", "expected"),
    [
        ("a€".encode(), "a"),
        ("🧪".encode(), ""),
        ("€".encode(), "€"),
        ("€!".encode(), "€"),
        (b"a\xe2", "a�"),
        (b"\xffabc", "�ab"),
    ],
)
def test_patch_preview_utf8_boundary(tmp_path, workbench_api, suffix, expected):
    prefix = "x" * (workbench_api["remediation_state"].PATCH_PREVIEW_BYTES - 3)
    patch = prefix.encode() + suffix
    truncated = len(suffix) > 3
    (tmp_path / "remediation.patch").write_bytes(patch)
    digest = f"sha256:{hashlib.sha256(patch).hexdigest()}"
    preview, stats = workbench_api["patch_artifact_preview"](tmp_path, "remediation.patch", digest)
    assert stats["previewTruncated"] is truncated
    assert preview == prefix + expected + ("\n... patch preview truncated ..." if truncated else "")


@pytest.mark.cross_platform
def test_large_patch_preview_preserves_digest_checks(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], workbench_api
) -> None:
    namespace = workbench_api
    patch = b"diff --git a/src.ts b/src.ts\n+" + b"x" * (2 * 1024 * 1024) + b"\n"
    (tmp_path / "remediation.patch").write_bytes(patch)
    digest = f"sha256:{hashlib.sha256(patch).hexdigest()}"
    scan = {"scan_dir": str(tmp_path)}
    namespace["require_matching_patch_digest"](scan, "remediation.patch", digest)
    preview, stats = namespace["patch_artifact_preview"](tmp_path, "remediation.patch", digest)
    assert preview.startswith("diff --git a/src.ts b/src.ts\n+")
    assert preview.endswith("... patch preview truncated ...")
    assert stats["additions"] == 1
    assert stats["fileCount"] == 1
    assert stats["previewTruncated"] is True
    with pytest.raises(SystemExit) as mismatch:
        namespace["require_matching_patch_digest"](scan, "remediation.patch", f"sha256:{'0' * 64}")
    assert str(mismatch.value) == "Patch digest does not match the scan-local patch file."
    captured = capfd.readouterr()
    assert captured.out.removeprefix("\ufeff").strip(" \t\r\n") == ""
    assert captured.err.removeprefix("\ufeff") == ""


@pytest.mark.parametrize("operation", ["complete-scan", "complete-budget-exhausted-scan"])
@pytest.mark.parametrize("protocol", ["supported", "future-workflow", "future-selection"])
def test_completion_rejects_unknown_protocol_before_mutation(
    workbench_api, monkeypatch, tmp_path, operation, protocol
):
    script = str(workbench_api["__file__"])
    monkeypatch.setattr(workbench_test_support, "SCRIPT", script)
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "home"))
    state_dir, _, scan_dir, scan_id, _ = budget_scan_fixture(tmp_path)
    environment = {**os.environ, "CODEX_SECURITY_STATE_DIR": str(state_dir)}
    cost_args = ["--scan-id", scan_id, "--cost-json", json.dumps(BUDGET_COST)]
    if operation == "complete-scan":
        cut_program = """
import os, runpy, sys
script, *args = sys.argv[1:]
api = runpy.run_path(script, run_name="completion_version_test")
namespace = api["main"].__globals__
original = namespace["_write_prepared_scan_finalization"]
def after_seal(*args, **kwargs):
    original(*args, **kwargs)
    os._exit(86)
namespace["_write_prepared_scan_finalization"] = after_seal
sys.argv = [script, *args]
api["main"]()
"""
        cut = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                cut_program,
                script,
                "complete-budget-exhausted-scan",
                *cost_args,
                "--message",
                BUDGET_WARNING,
            ],
            env=environment,
            capture_output=True,
            text=True,
        )
        assert cut.returncode == 86, cut.stderr
        assert json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]["artifacts"]
    database = state_dir / "workbench.sqlite3"
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT status FROM scans").fetchone() == ("running",)
        if protocol == "future-workflow":
            connection.execute("UPDATE deep_scan_runs SET workflow_version = 'future/v99'")
        elif protocol == "future-selection":
            connection.execute(
                "UPDATE deep_scan_runs SET workflow_version = 'deep-security-scan/v2', "
                "finalization_input_json = ?",
                (json.dumps({"version": 99}),),
            )

    def snapshot():
        with sqlite3.connect(database) as connection:
            return list(connection.iterdump()), {
                str(path.relative_to(scan_dir)): path.read_bytes()
                for path in scan_dir.rglob("*")
                if path.is_file()
            }

    before = snapshot()
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            script,
            operation,
            *cost_args,
            *([] if operation == "complete-scan" else ["--message", BUDGET_WARNING]),
        ],
        env=environment,
        capture_output=True,
        text=True,
    )
    after = snapshot()
    if protocol == "supported":
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)["scan"]["progress"]["status"] == "complete"
        if operation == "complete-scan":
            assert after[1] == before[1]
    else:
        assert result.returncode != 0
        assert "unsupported" in result.stderr.lower()
        assert after == before


@pytest.mark.parametrize("legacy_digest", [False, True])
@pytest.mark.parametrize(
    "protocol", ["supported", "legacy-no-run", "future-workflow", "future-selection"]
)
def test_completed_replay_checks_protocol_before_cost_or_digest_writes(
    workbench_api, monkeypatch, tmp_path, protocol, legacy_digest
):
    monkeypatch.setattr(workbench_test_support, "SCRIPT", workbench_api["__file__"])
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "home"))
    state_dir, _, scan_dir, scan_id, _ = budget_scan_fixture(tmp_path)
    complete_budget_scan(state_dir, scan_id)
    database = state_dir / "workbench.sqlite3"
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT status FROM scans").fetchone() == ("complete",)
        if legacy_digest:
            connection.execute("UPDATE scans SET seal_manifest_digest = NULL")
        if protocol == "future-workflow":
            connection.execute("UPDATE deep_scan_runs SET workflow_version = 'future/v99'")
        elif protocol == "future-selection":
            connection.execute(
                "UPDATE deep_scan_runs SET workflow_version = 'deep-security-scan/v2', "
                "finalization_input_json = ?",
                (json.dumps({"version": 99}),),
            )
        elif protocol == "legacy-no-run":
            connection.execute("DELETE FROM deep_scan_runs")

    def snapshot():
        with sqlite3.connect(database) as connection:
            return list(connection.iterdump()), {
                str(path.relative_to(scan_dir)): path.read_bytes()
                for path in scan_dir.rglob("*")
                if path.is_file()
            }

    before = snapshot()
    cost = {**BUDGET_COST, "inputTokens": 1500, "estimatedUsd": 0.0075}
    result = run_workbench(
        state_dir,
        "complete-scan",
        "--scan-id",
        scan_id,
        "--cost-json",
        json.dumps(cost),
        check=not protocol.startswith("future-"),
    )
    after = snapshot()
    if protocol.startswith("future-"):
        assert after == before
        assert result["returncode"] != 0
        assert "unsupported" in result["stderr"].lower()
    else:
        assert result["scan"]["progress"]["status"] == "complete"
        assert result["scan"]["cost"] == cost
        assert after[1] == before[1]
        with sqlite3.connect(database) as connection:
            assert connection.execute("SELECT seal_manifest_digest FROM scans").fetchone()[0]


@pytest.mark.parametrize("terminal", [None, "saturated"])
@pytest.mark.parametrize("continuation", ["current", "pending", "claimed"])
def test_budget_completion_checks_continuation_before_draft_writes(
    workbench_api, monkeypatch, tmp_path, terminal, continuation
):
    monkeypatch.setattr(workbench_test_support, "SCRIPT", workbench_api["__file__"])
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "home"))
    state_dir, _, scan_dir, scan_id, _ = budget_scan_fixture(tmp_path, terminal=terminal)
    database = state_dir / "workbench.sqlite3"
    with sqlite3.connect(database) as connection:
        connection.execute("UPDATE deep_scan_runs SET workflow_version = 'deep-security-scan/v2'")
        if continuation != "current":
            connection.execute("UPDATE scans SET handoff_status = 'pending'")
    if continuation == "claimed":
        run_workbench(
            state_dir,
            "claim-handoff-delivery",
            "--scan-id",
            scan_id,
            "--claim-token",
            str(uuid.uuid4()),
        )

    def snapshot():
        with sqlite3.connect(database) as connection:
            return list(connection.iterdump()), {
                str(path.relative_to(scan_dir)): path.read_bytes()
                for path in scan_dir.rglob("*")
                if path.is_file()
            }

    before = snapshot()
    result = complete_budget_scan(state_dir, scan_id, check=continuation == "current")
    after = snapshot()
    if continuation == "current":
        assert result["scan"]["progress"]["status"] == "complete"
    else:
        assert after == before
        assert result["returncode"] != 0
        assert "owned by another continuation" in result["stderr"]


@pytest.mark.parametrize("workflow", ["deep-security-scan/v1", "deep-security-scan/v2"])
def test_budget_exhaustion_during_discovery_preserves_workflow_contract(
    tmp_path: Path, workflow: str
) -> None:
    state_dir, _, scan_dir, scan_id, ledger = budget_scan_fixture(tmp_path, terminal=None)
    original = ledger.read_bytes()
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        connection.execute(
            "UPDATE deep_scan_runs SET workflow_version = ? WHERE scan_id = ?", (workflow, scan_id)
        )
    result = complete_budget_scan(state_dir, scan_id, check=False)
    if workflow == "deep-security-scan/v1":
        assert result["returncode"] != 0
        assert "requires successfully completed Deep Scan discovery" in str(result["stderr"])
        assert (
            run_workbench(state_dir, "get-scan", "--scan-id", scan_id)["scan"]["progress"]["status"]
            == "running"
        )
    else:
        assert result["returncode"] == 0
        saved = run_workbench(state_dir, "get-scan", "--scan-id", scan_id)["scan"]
        assert saved["progress"]["status"] == "complete"
        assert saved["findings"] == []
        assert saved["cost"] == BUDGET_COST
        assert saved["warnings"] == [BUDGET_WARNING]
        coverage = read_review_state(state_dir, scan_dir)
        assert "completeness" not in coverage
        assert [item["id"] for item in coverage["deferred"]] == ["scan-cost-limit"]
    assert ledger.read_bytes() == original
