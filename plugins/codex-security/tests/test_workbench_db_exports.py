"""Export saved findings from stopped scans while retaining newer drafts across recovery."""

from __future__ import annotations

import copy
import csv
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import uuid
from contextlib import closing
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import pytest
from workbench_test_support import (
    SCRIPT,
    RemediationRequest,
    call_workbench,
    close_finding,
    create_saved_workspace,
    empty_target_paths,
    empty_target_scan,
    fail_scan,
    get_scan,
    initialize_git_repository,
    mark_deep_coordinator_succeeded,
    merge_interrupted,
    read_review_state,
    resume_deep_scan,
    run_workbench,
    saved_coverage,
    saved_draft,
    scan_command,
    start_saved_scan,
    start_scan_command,
    start_workspace_scan,
    update_progress,
    workbench_transaction,
    workspace_command,
    write_checkpoint,
    write_completed_contract,
)

sys.path.insert(0, str(SCRIPT.parent))
import workbench_saved_results as results
from finalize_scan_contract import write_sarif_projection


def call_scan(state, scan_id, command, *args):
    return call_workbench(state, command, "--scan-id", scan_id, *args)


def submit_draft(command, directory, documents, raw=None, *flags):
    staged = directory / "drafts" / "a.json"
    staged.parent.mkdir(exist_ok=True)
    staged.write_text(json.dumps(documents))
    args = ["--draft-path", str(staged)]
    if raw is not None:
        path = staged.with_suffix(".checkpoint.json")
        path.write_text(json.dumps(raw))
        args.extend(["--checkpoint-path", str(path)])
    return command("write-scan-draft", *args, *flags)


def file_contents(scan_dir):
    return {path: path.read_bytes() for path in scan_dir.rglob("*") if path.is_file()}


def export_csv(state_dir, scan_id):
    exported = scan_command(state_dir, "export-findings", scan_id, "--format", "csv")["export"]
    with Path(exported["path"]).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


@pytest.mark.cross_platform
def test_lead_citations_survive_publication_and_search(tmp_path):
    state, target, scan_id, directory = empty_target_scan(tmp_path)
    documents = write_completed_contract(directory, scan_id, target)
    finding = documents["findings"]["findings"][0]
    primary = {"report": "report.sarif", "run": 0, "result": 3, "ruleId": "CVE-2099-1234"}
    supporting = {**primary, "result": 5, "ruleId": "CVE-2099-5678"}
    finding["summary"] = "The reviewer also mentioned CVE-2099-12345."
    finding["provenance"].update(
        lead=primary, corroboratingLeads=[{**supporting, "severity": {"level": "low"}}]
    )
    (directory / "findings.json").write_text(json.dumps(documents["findings"]))
    scan_command(state, "complete-scan", scan_id)

    report = (directory / "report.md").read_text(encoding="utf-8")
    (saved,) = json.loads((directory / "findings.json").read_text(encoding="utf-8"))["findings"]
    assert saved["summary"] == finding["summary"]
    assert saved["provenance"] == finding["provenance"]
    (row,) = export_csv(state, scan_id)
    sarif = json.loads((directory / "exports/results.sarif").read_text(encoding="utf-8"))
    (result,) = sarif["runs"][0]["results"]
    assert result["properties"]["leads"] == [primary, supporting]
    for citation in (primary, supporting):
        rule = citation["ruleId"]
        assert rule in report.split()
        assert rule in row["summary"].replace(",", "").split()
        assert rule in result["message"]["text"].replace(",", "").split()
        scoped = call_scan(state, scan_id, "list-findings", "--query", rule.lower())
        assert scoped["findingsPage"]["total"] == 1
        (match,) = call_workbench(state, "list-global-findings", "--query", rule)["findings"]
        assert match["scanId"] == scan_id


def test_export_counts_deferred_items_from_separate_coverage(tmp_path: Path, workbench_api) -> None:
    state, target, scan_id, directory = empty_target_scan(tmp_path)
    documents = write_completed_contract(directory, scan_id, target)
    coverage = documents["coverage"]
    coverage["deferred"] = [
        {"id": "first", "reason": "Review the queue."},
        {"id": "second", "reason": "Review the worker."},
    ]
    (directory / "coverage.json").write_text(json.dumps(coverage))
    with workbench_transaction(state) as connection:
        connection.row_factory = sqlite3.Row
        scan = workbench_api["require_scan"](connection, scan_id)
        binding = workbench_api["workbench_completion_binding"](scan, workbench_api["now"]())
    workbench_api["finalize_scan"](directory, completion_binding=binding)
    scan_command(state, "complete-scan", scan_id)
    sealed = (directory / "scan-manifest.json").read_bytes()
    assert "coverageRef" in json.loads(sealed)["scan"]

    result = scan_command(state, "export-findings", scan_id, "--format", "json")
    assert result["export"]["deferredCount"] == 2
    assert (directory / "scan-manifest.json").read_bytes() == sealed


@pytest.mark.parametrize("termination", ["fail-scan", "cancel-scan"])
def test_stopped_scan_keeps_saved_findings_and_exports(tmp_path: Path, termination: str) -> None:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    write_completed_contract(scan_dir, scan_id, target)
    extra = (
        ("--message", "Stopped after recording a finding.") if termination == "fail-scan" else ()
    )
    scan_command(state_dir, termination, scan_id, *extra)

    stopped = get_scan(state_dir, scan_id)["scan"]
    expected_status = "failed" if termination == "fail-scan" else "canceled"
    assert stopped["progress"]["status"] == expected_status
    assert stopped["findingCount"] == 1
    assert stopped["findings"][0]["ruleId"] == "path-traversal.archive-extraction"
    assert stopped["reportAvailable"] is True
    assert (
        json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]["status"]
        == expected_status
    )

    for export_format in ("json", "csv", "sarif"):
        exported = scan_command(state_dir, "export-findings", scan_id, "--format", export_format)
        assert Path(str(exported["export"]["path"])).is_file()
        assert exported["scan"]["progress"]["status"] == expected_status
    sarif = json.loads((scan_dir / "exports" / "results.sarif").read_text())
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is False

    original = (scan_dir / "scan-manifest.json").read_bytes()
    (scan_dir / "scan-manifest.json").write_bytes(original + b" ")
    rejected = scan_command(state_dir, "export-findings", scan_id, "--format", "json", check=False)
    assert rejected["returncode"] != 0
    assert "sealed scan manifest changed" in str(rejected["stderr"])


def test_late_parent_draft_is_retained_without_mutating_frozen_stopped_seal(
    tmp_path: Path,
) -> None:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    documents = write_completed_contract(scan_dir, scan_id, target)
    fail_scan(state_dir, scan_id, "Stopped.")
    stopped = get_scan(state_dir, scan_id)["scan"]
    seal = (scan_dir / "scan-manifest.json").read_bytes()
    documents["findings"]["findings"][0]["identity"]["anchor"] = "late-independent-finding"

    documents["coverage"]["deferred"] = [
        {"id": "late-review", "reason": "This review completed after cancellation."}
    ]
    payload = {
        "scanId": scan_id,
        "complete": False,
        "findings": documents["findings"]["findings"],
        "coverage": documents["coverage"],
    }
    checkpoint_path = write_checkpoint(scan_dir / "checkpoints", payload)
    drafts = scan_dir / "drafts"
    drafts.mkdir()
    staged = drafts / f"{uuid.uuid4()}.json"
    staged.write_text(json.dumps(documents))
    rejected = scan_command(
        state_dir, "write-scan-draft", scan_id, "--draft-path", str(staged), check=False
    )
    assert rejected["returncode"] != 0
    assert "saved checkpoint" in str(rejected["stderr"])
    assert (scan_dir / "scan-manifest.json").read_bytes() == seal
    assert checkpoint_path.read_bytes() == json.dumps(payload).encode()
    recovered = scan_command(state_dir, "recover-scan-results", scan_id)["scan"]
    assert recovered["findingCount"] == 2
    coverage = read_review_state(state_dir, scan_dir)
    assert any(item.get("id") == "late-review" for item in coverage["deferred"])
    assert recovered["progress"]["status"] == "failed"
    assert recovered["progress"]["updatedAt"] > stopped["progress"]["updatedAt"]
    assert recovered["updatedAt"] > stopped["updatedAt"]
    assert (
        json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]["completedAt"]
        == json.loads(seal)["scan"]["completedAt"]
    )
    unchanged = get_scan(state_dir, scan_id)["scan"]
    assert unchanged["progress"]["updatedAt"] == recovered["progress"]["updatedAt"]
    assert unchanged["updatedAt"] == recovered["updatedAt"]


def test_stopped_clean_git_checkpoint_uses_revision_target(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    target = tmp_path / "target"
    revision = initialize_git_repository(target)
    saved = create_saved_workspace(state_dir, target)
    scan_id, scan_dir = start_workspace_scan(state_dir, str(saved["id"]), tmp_path / "scans")
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            "UPDATE scans SET target_snapshot_digest = NULL WHERE id = ?", (scan_id,)
        )
    checkpoint = saved_draft(
        scan_id, deferred=[{"id": "pending-review", "reason": "Review stopped early."}]
    )
    write_checkpoint(scan_dir / "checkpoints", checkpoint)

    fail_scan(state_dir, scan_id, "Stopped.")

    manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    assert manifest["scan"]["target"]["kind"] == "git_revision"
    assert manifest["scan"]["target"]["revision"] == revision
    assert "snapshotDigest" not in manifest["scan"]["target"]


@pytest.mark.parametrize(
    ("diff_kind", "coverage_mode", "expected"),
    [
        ("commit", "commit", "2ab84c7ee5060ed31d95f1cc930e4fe02e9a8069548ef5b12b3c99390d8db7d9"),
        (
            "range",
            "branch_diff",
            "ec7f6c71b9d3e4c2f778a018c93b045a587a86e5e7e9f4c0384e83f6dcef3a60",
        ),
    ],
)
def test_stopped_diff_checkpoint_uses_canonical_snapshot_digest(
    tmp_path, diff_kind, coverage_mode, expected
):
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    base_revision, head_revision = "base-revision", "head-revision"
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            """
            UPDATE scans
            SET mode = 'diff', diff_target_kind = ?, diff_base_revision = ?,
                diff_head_revision = ?, diff_content_digest = NULL,
                target_snapshot_digest = NULL
            WHERE id = ?
            """,
            (diff_kind, base_revision, head_revision, scan_id),
        )
    checkpoint = saved_draft(
        scan_id, deferred=[{"id": "pending-review", "reason": "Review stopped early."}]
    )
    write_checkpoint(scan_dir / "checkpoints", checkpoint)

    fail_scan(state_dir, scan_id, "Stopped.")

    target_contract = json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]["target"]
    assert target_contract["kind"] == "git_diff"
    assert target_contract["snapshotDigest"] == (f"codex-security-snapshot/v1:sha256:{expected}")
    assert read_review_state(state_dir, scan_dir)["mode"] == coverage_mode


def test_canceled_scan_ignores_late_results_before_the_handoff_is_delivered(tmp_path):
    state, target = empty_target_paths(tmp_path)
    workspace = create_saved_workspace(state, target)
    scan = start_scan_command(state, workspace["id"], "--scan-root", str(tmp_path / "scans"))[
        "results"
    ]
    scan_id, directory = scan["scanId"], Path(scan["scanDir"])
    write_completed_contract(directory, scan_id, target)
    command = partial(call_scan, state, scan_id)
    command("cancel-scan")
    stopped = command("get-scan")["scan"]
    assert stopped["progress"]["status"] == "canceled"
    assert stopped["findingCount"] == 1
    (late,) = json.loads((directory / "findings.json").read_bytes())["findings"]
    late["identity"]["anchor"] = "late-after-cancellation"
    write_checkpoint(directory / "checkpoints", saved_draft(scan_id, findings=[late]))
    before = file_contents(directory)
    refreshed = command("get-scan")["scan"]
    assert refreshed["findingCount"] == 1
    assert refreshed["findings"] == stopped["findings"]
    assert refreshed["updatedAt"] == stopped["updatedAt"]
    with pytest.raises(SystemExit, match="owned by another continuation"):
        command("preserve-scan-results")
    assert file_contents(directory) == before


def test_failed_findings_and_triage_stay_frozen_when_late_checkpoints_arrive(tmp_path):
    state, target, scan_id, directory = empty_target_scan(tmp_path)
    write_completed_contract(directory, scan_id, target)
    command = partial(call_scan, state, scan_id)
    command("fail-scan", "--message", "Stopped.")
    (original,) = command("get-scan")["scan"]["findings"]
    note = "Retain this review decision across checkpoint refreshes."
    close_finding(state, original["occurrenceId"], "wont_fix", note)
    stopped = command("get-scan")["scan"]
    (reviewed,) = stopped["findings"]
    assert reviewed["triage"]["status"] == "closed"
    assert reviewed["triage"]["note"] == note
    assert stopped["progress"]["status"] == "failed"

    (changed,) = json.loads((directory / "findings.json").read_bytes())["findings"]
    changed.update(title="Late title", summary="Late summary", remediation="Late fix")
    changed["severity"] = {"level": "critical", "rationale": "Late validation."}
    changed["locations"][0]["role"] = "root_control"
    changed["codeEvidence"].append({**changed["codeEvidence"][0], "id": "late-validation"})
    new = {**changed, "identity": {"anchor": "independent-late-finding"}}
    coverage = read_review_state(state, directory)
    for owner, findings in [(scan_id, [new, changed]), (str(uuid.uuid4()), [])]:
        write_checkpoint(
            directory / "checkpoints",
            {"scanId": owner, "complete": False, "findings": findings, "coverage": coverage},
        )
    before = file_contents(directory)
    with workbench_transaction(state) as db:
        digest = db.execute("SELECT seal_manifest_digest FROM scans").fetchone()
        db.execute(
            "CREATE TRIGGER frozen BEFORE INSERT ON finding_occurrences "
            "BEGIN SELECT RAISE(ABORT, 'reindexing frozen findings'); END"
        )
    for action in ("get-scan", "preserve-scan-results"):
        refreshed = command(action)["scan"]
        assert refreshed["findingCount"] == 1 and refreshed["reportAvailable"]
        assert refreshed["findings"] == stopped["findings"]
        assert refreshed["updatedAt"] == stopped["updatedAt"]
        assert refreshed["warnings"] == stopped["warnings"]
        assert file_contents(directory) == before
    with workbench_transaction(state) as db:
        assert db.execute("SELECT seal_manifest_digest FROM scans").fetchone() == digest
    (row,) = export_csv(state, scan_id)
    for field in ("title", "summary", "remediation"):
        assert row[field] == original[field]
    assert row["severity"] == original["severity"]["level"]
    assert (row["status"], row["close_reason"], row["note"]) == ("closed", "wont_fix", note)


@pytest.mark.parametrize("disposition", ["reported", "rejected", "provenance-reported"])
def test_final_candidate_disposition_supersedes_pending_checkpoint(
    tmp_path: Path, disposition: str
) -> None:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    write_completed_contract(scan_dir, scan_id, target)
    pending = saved_draft(
        scan_id, deferred=[{"candidateId": "candidate-x", "reason": "Validation is pending."}]
    )
    checkpoint = write_checkpoint(scan_dir / "checkpoints", pending)
    findings = json.loads((scan_dir / "findings.json").read_text())
    if disposition == "provenance-reported":
        findings["findings"][0]["provenance"]["candidateId"] = "candidate-x"
    elif disposition == "reported":
        findings["findings"][0]["extensions"] = {"candidateId": "candidate-x"}
    else:
        findings["findings"] = []
    (scan_dir / "findings.json").write_text(json.dumps(findings))
    coverage = read_review_state(state_dir, scan_dir)
    disposition = disposition.removeprefix("provenance-")
    coverage["surfaces"][0].update(
        candidateId="candidate-x", disposition=disposition, notes="Final source review disposition."
    )
    (scan_dir / "coverage.json").write_text(json.dumps(coverage))
    for path in (checkpoint, scan_dir / "coverage.json"):
        os.utime(path, ns=(200, 200))
    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]
    final_coverage = read_review_state(state_dir, scan_dir)
    assert completed["progress"]["status"] == "complete"

    assert not any(item.get("candidateId") == "candidate-x" for item in final_coverage["deferred"])
    assert any(
        item.get("candidateId") == "candidate-x" and item["disposition"] == disposition
        for item in final_coverage["surfaces"]
    )


def test_incomplete_parent_checkpoint_cannot_complete_scan(tmp_path: Path) -> None:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    write_completed_contract(scan_dir, scan_id, target)
    manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    manifest["scan"]["complete"] = False
    (scan_dir / "scan-manifest.json").write_text(json.dumps(manifest))
    rejected = scan_command(state_dir, "complete-scan", scan_id, check=False)
    assert rejected["returncode"] != 0
    assert "incomplete" in str(rejected["stderr"]).lower()
    assert get_scan(state_dir, scan_id)["scan"]["progress"]["status"] == "running"


@pytest.mark.parametrize(
    ("termination", "projection_failure_at"), [("fail-scan", "stop"), ("cancel-scan", "refresh")]
)
def test_model_only_draft_is_available_before_findings_and_survives_stop(
    tmp_path: Path, termination: str, projection_failure_at: str
) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    saved = create_saved_workspace(state_dir, target)
    scan_id, scan_dir = start_workspace_scan(state_dir, str(saved["id"]), tmp_path / "scans")
    update_progress(state_dir, scan_id, "--phase", "threat_model")
    documents = write_completed_contract(scan_dir, scan_id, target)
    model = {
        "format": "markdown",
        "content": "# Service Boundaries\n\nQueue producers and consumers.\n",
        "scope": {"includePaths": ["."]},
        "origin": "generated",
    }
    documents["manifest"]["scan"].update(threatModel=model, complete=False)
    documents["findings"]["findings"] = []
    documents["coverage"].update(surfaces=[])
    command = partial(call_scan, state_dir, scan_id)
    submit_draft(command, scan_dir, documents)
    active = command("get-scan")["scan"]
    assert active["progress"]["phase"] == "threat_model"
    workspace = workspace_command(state_dir, "get-workspace", str(saved["id"]))
    assert "threatModel" not in workspace["results"]
    assert workspace["results"]["threatModelAvailable"] is True
    assert active["threatModelAvailable"] is True
    assert "threatModel" not in active
    assert json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]["threatModel"] == model
    assert active["threatModelProvenance"]["provisional"] is True
    assert active["artifacts"]["threatModel"] == str(scan_dir / "threatmodel.md")
    assert (scan_dir / "threatmodel.md").read_text().startswith(model["content"])
    documents["coverage"]["deferred"] = [
        {"id": "pending-review", "reason": "A discovery review is pending."}
    ]
    submit_draft(command, scan_dir, documents)
    reviewing = command("get-scan")["scan"]
    assert reviewing["progress"]["phase"] == "discovery"
    before = (scan_dir / "scan-manifest.json").read_bytes()
    exported = command("export-findings", "--artifact", "threat-model")
    assert exported["export"] == {
        "artifact": "threat-model",
        "format": "md",
        "path": str(scan_dir / "exports" / "threatmodel.md"),
    }
    assert (scan_dir / "scan-manifest.json").read_bytes() == before
    document = scan_dir / "threatmodel.md"
    if projection_failure_at == "stop":
        document.unlink()
        document.mkdir()
    extra = ("--message", "Stopped after saving the model.") if termination == "fail-scan" else ()
    command(termination, *extra)
    stopped = command("get-scan")["scan"]
    assert "threatModel" not in stopped
    assert json.loads((scan_dir / "scan-manifest.json").read_text())["scan"]["threatModel"] == model
    assert stopped["threatModelProvenance"]["provisional"] is True
    assert stopped["findingCount"] == 0
    sealed = (scan_dir / "scan-manifest.json").read_bytes()
    if projection_failure_at == "refresh":
        assert stopped["warnings"] == []
        assert document.read_text().startswith(model["content"])
        document.unlink()
        document.mkdir()
        stopped = command("preserve-scan-results")["scan"]
    warnings = stopped["warnings"]
    assert len(warnings) == 1
    assert warnings[0].startswith("Automatic threat model save failed:")
    assert "threatModelPath" not in stopped
    assert "threatModel" not in stopped["artifacts"]
    assert command("get-scan")["scan"]["warnings"] == warnings
    assert command("preserve-scan-results")["scan"]["warnings"] == warnings
    assert (scan_dir / "scan-manifest.json").read_bytes() == sealed


def test_invalid_model_or_binding_keeps_history_available_for_semantic_repair(tmp_path):
    state, target = empty_target_paths(tmp_path)
    saved = create_saved_workspace(state, target)
    scan_id, directory = start_workspace_scan(state, saved["id"], tmp_path / "scans")
    command = partial(call_scan, state, scan_id)
    documents = write_completed_contract(directory, scan_id, target)
    model = {"summary": "Queue boundaries.", "assets": ["Stored messages"]}
    scan = documents["manifest"]["scan"]
    scan.update(threatModel=model, complete=False)
    manifest = directory / "scan-manifest.json"
    projected = directory / "threatmodel.md"
    for malformed in [
        None,
        {**scan, "target": None},
        {**scan, "threatModel": {**model, "assets": [{}]}},
        {**scan, "id": str(uuid.uuid4())},
        {**scan, "target": {**scan["target"], "targetId": "other-target"}},
        "missing",
    ]:
        if malformed == "missing":
            manifest.unlink()
            projected.write_text("# Earlier model\n")
        else:
            manifest.write_text(json.dumps({**documents["manifest"], "scan": malformed}))
        stored = file_contents(directory)
        active = command("get-scan")["scan"]
        workspace = call_workbench(state, "get-workspace", "--workspace-id", saved["id"])
        for result in (active, workspace["results"]):
            assert result["scanId"] == scan_id
            assert result["progress"]["status"] == "running"
            assert result["threatModelAvailable"] is False
            assert "threatModelProvenance" not in result
            assert "threatModelPath" not in result
            assert "threatModel" not in result["artifacts"]
        assert file_contents(directory) == stored
        assert submit_draft(command, directory, documents)["status"] == "draft_written"
        active = command("get-scan")["scan"]
        assert active["threatModelAvailable"] is True
        assert "threatModel" not in active
        assert json.loads(manifest.read_bytes())["scan"]["threatModel"] == model
        assert "Stored messages" in projected.read_text()


@pytest.mark.parametrize(("artifact", "format"), [("findings", "json"), ("threat-model", "md")])
def test_export_validation_checks_binding_without_writing_or_pinning_legacy_artifacts(
    tmp_path: Path, artifact: str, format: str
) -> None:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    write_completed_contract(scan_dir, scan_id, target)
    scan_command(state_dir, "complete-scan", scan_id)
    artifacts = file_contents(scan_dir)
    with workbench_transaction(state_dir) as connection:
        connection.execute("UPDATE scans SET seal_manifest_digest = NULL WHERE id = ?", (scan_id,))
    args = [
        "export-findings",
        "--scan-id",
        scan_id,
        "--artifact",
        artifact,
        "--format",
        format,
        "--validate-only",
    ]
    assert run_workbench(state_dir, *args) == {
        "scan": {"scanId": scan_id, "scanDir": str(scan_dir)}
    }
    assert file_contents(scan_dir) == artifacts
    with workbench_transaction(state_dir) as connection:
        assert connection.execute(
            "SELECT seal_manifest_digest FROM scans WHERE id = ?", (scan_id,)
        ).fetchone() == (None,)
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"]["id"] = "unrelated-scan"
    manifest_path.write_text(json.dumps(manifest))
    rejected = run_workbench(state_dir, *args, check=False)
    assert "scan.id must match the workbench scan ID" in rejected["stderr"]

    manifest_path.unlink()
    (scan_dir / "threatmodel.md").write_text("# Earlier model\n")
    (scan_dir / "policy-draft.json").write_text(
        json.dumps(
            {
                "documentType": "codex-security.policy-draft",
                "threatModel": {"summary": "A separate policy model."},
            }
        )
    )
    remaining = file_contents(scan_dir)
    for export_args in (args, args[:-1]):
        rejected = run_workbench(state_dir, *export_args, check=False)
        assert rejected["returncode"] != 0
        assert "scan-manifest.json" in rejected["stderr"]
    assert file_contents(scan_dir) == remaining


@pytest.mark.cross_platform
@pytest.mark.parametrize("problem", ["blocked_exports", "non_text_path", "unreadable_report"])
def test_inaccessible_artifacts_are_optional_in_get_scan(tmp_path, problem):
    state, target, scan_id, directory = empty_target_scan(tmp_path)
    write_completed_contract(directory, scan_id, target)
    scan_command(state, "complete-scan", scan_id)
    expected = get_scan(state, scan_id)["scan"]
    kind = "sarifReport" if problem == "blocked_exports" else "markdownReport"
    path = Path(expected["artifacts"].pop(kind))
    if problem == "non_text_path":
        with closing(sqlite3.connect(state / "workbench.sqlite3")) as db, db:
            db.execute(
                "UPDATE scan_artifacts SET path = ? WHERE scan_id = ? AND kind = ?",
                (b"report.md", scan_id, kind),
            )
    elif problem == "blocked_exports":
        shutil.rmtree(path.parent)
        path.parent.touch()
        csv = scan_command(state, "export-findings", scan_id, "--format", "csv", check=False)
        assert csv["returncode"] and "expected a regular directory" in csv["stderr"]
    elif os.name == "nt":
        subprocess.run(["icacls.exe", str(path), "/deny", "*S-1-1-0:(RD)"], check=True)
    elif os.geteuid() == 0:
        pytest.skip("root can read files without permission bits")
    else:
        path.chmod(0)
    expected["reportAvailable"] = "markdownReport" in expected["artifacts"]
    assert get_scan(state, scan_id)["scan"] == expected


@pytest.mark.cross_platform
def test_completed_findings_export_inside_scan_directory(tmp_path: Path) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    source = target / "src/extract.py"
    source.parent.mkdir()
    source.write_text("".join(f"line {line}\n" for line in range(1, 46)))
    scan_id, scan_dir = start_saved_scan(state_dir, target, tmp_path / "scans")
    manifest = write_completed_contract(scan_dir, scan_id, target)["manifest"]
    manifest_path = scan_dir / "scan-manifest.json"
    manifest["scan"]["threatModel"] = {"summary": "Original queue boundaries."}
    manifest_path.write_text(json.dumps(manifest))
    obsolete = scan_dir / "report.html"
    obsolete.write_text("stale")
    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]
    assert completed["progress"]["status"] == "complete"
    assert completed["threatModelAvailable"]
    assert completed["findingCount"] == 1
    assert completed["artifacts"]["markdownReport"] == str(scan_dir / "report.md")
    assert "Unsafe archive extraction" in (scan_dir / "report.md").read_text(encoding="utf-8")
    assert not obsolete.exists()
    assert completed["artifacts"]["sarifReport"] == str(scan_dir / "exports" / "results.sarif")
    sarif_path = scan_dir / "exports" / "results.sarif"
    sealed_sarif = sarif_path.read_bytes()
    assert len(json.loads(sealed_sarif)["runs"][0]["results"]) == 1
    source.write_text("".join(f"changed line {line}\n" for line in range(1, 46)))
    sarif_path.write_text("{}")

    sarif_exported = scan_command(state_dir, "export-findings", scan_id, "--format", "sarif")
    assert sarif_exported["export"] == {"format": "sarif", "path": str(sarif_path)}
    assert sarif_path.read_bytes() == sealed_sarif

    write_sarif_projection(scan_dir, source_root=target)
    source_sarif = sarif_path.read_bytes()
    assert b'"primaryLocationLineHash"' in source_sarif

    exported = scan_command(state_dir, "export-findings", scan_id, "--format", "csv")
    csv_path = scan_dir / "exports" / "findings.csv"
    assert exported["export"] == {"format": "csv", "path": str(csv_path)}
    assert csv_path.read_text().startswith("occurrence_id,finding_id,title,summary")

    json_exported = scan_command(state_dir, "export-findings", scan_id, "--format", "json")
    assert json_exported["export"] == {
        "format": "json",
        "path": str(scan_dir / "findings.json"),
    }

    assert sarif_path.read_bytes() == source_sarif

    def reject_export(error):
        rejected = scan_command(
            state_dir, "export-findings", scan_id, "--format", "json", check=False
        )
        assert rejected["returncode"] and error in rejected["stderr"]
        retained = get_scan(state_dir, scan_id)["scan"]
        assert retained["progress"]["status"] == "complete"
        assert retained["findings"][0]["summary"] == completed["findings"][0]["summary"]
        assert not retained["threatModelAvailable"]
        assert "threatModel" not in retained
        assert "threatModel" not in retained["artifacts"]
        assert sarif_path.read_bytes() == source_sarif

    sealed_manifest_bytes = manifest_path.read_bytes()
    mutated_manifest = json.loads(sealed_manifest_bytes)
    assert mutated_manifest["scan"]["artifacts"]
    mutated_manifest["scan"]["threatModel"] = {"summary": "Changed after completion."}
    manifest_path.write_text(json.dumps(mutated_manifest))
    repeated_completion = scan_command(state_dir, "complete-scan", scan_id, check=False)
    assert "sealed scan manifest changed after completion" in str(repeated_completion["stderr"])
    assert sarif_path.read_bytes() == source_sarif
    reject_export("sealed scan manifest changed after completion")
    manifest_path.write_bytes(sealed_manifest_bytes)
    findings_path = scan_dir / "findings.json"
    sealed_findings_bytes = findings_path.read_bytes()
    mutated_findings = json.loads(sealed_findings_bytes)
    mutated_findings["findings"][0]["summary"] = "Coordinated post-completion rewrite"
    mutated_findings_bytes = json.dumps(mutated_findings).encode()
    findings_path.write_bytes(mutated_findings_bytes)
    coordinated_manifest = json.loads(manifest_path.read_text())
    for artifact in coordinated_manifest["scan"]["artifacts"]:
        if artifact["path"] == "findings.json":
            artifact["sha256"] = hashlib.sha256(mutated_findings_bytes).hexdigest()
    manifest_path.write_text(json.dumps(coordinated_manifest))
    reject_export("sealed scan manifest changed after completion")
    manifest_path.write_bytes(sealed_manifest_bytes)
    findings_path.write_bytes(sealed_findings_bytes + b" ")
    reject_export("sealed artifact changed")


def test_deep_csv_uses_candidate_ids_from_the_validated_document(
    tmp_path, monkeypatch, workbench_api
):
    codex_home = tmp_path / "codex-home"
    state_dir, target = empty_target_paths(tmp_path)
    workspace = create_saved_workspace(
        state_dir, target, thread_id="thread-deep-export", mode="deep"
    )
    scan_id, scan_dir = start_workspace_scan(state_dir, workspace["id"], tmp_path / "scans")
    resume_deep_scan(
        state_dir, scan_id, "thread-deep-export", environment={"CODEX_HOME": str(codex_home)}
    )
    mark_deep_coordinator_succeeded(state_dir, scan_id, scan_dir)
    findings_document = write_completed_contract(
        scan_dir, scan_id, target, coverage_mode="deep_repository"
    )["findings"]
    findings_path = scan_dir / "findings.json"
    template = findings_document["findings"][0]
    cases = (
        ("candidate", {"candidateId": "DSS-145", "reportId": "DSS-999"}, "DSS-145"),
        ("ledger", {"ledgerRowId": "DSS-148"}, "DSS-148"),
        ("literal", {"candidateId": "\ufeff"}, "\ufeff"),
    )
    findings_document["findings"] = [
        {
            **template,
            "identity": {"anchor": name},
            "title": f"{name} extraction [DSS-999]",
            "extensions": extensions,
        }
        for name, extensions, _ in cases
    ]
    findings_path.write_text(json.dumps(findings_document))

    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]
    closed_occurrence = completed["findings"][0]["occurrenceId"]
    close_finding(state_dir, closed_occurrence, "wont_fix", "Accepted after review.")
    rows = export_csv(state_dir, scan_id)
    publication = workbench_api["publication"]
    finalize = publication.finalize_scan

    def replace_finalized_document(*args, **kwargs):
        result = finalize(*args, **kwargs)
        replacement = copy.deepcopy(result[1])
        for finding in replacement["findings"]:
            finding["extensions"] = {"candidateId": "DSS-replaced"}
            finding["title"] = "Replaced title"
        findings_path.write_text(json.dumps(replacement))
        return result

    (scan_dir / "exports/findings.csv").unlink()
    monkeypatch.setattr(publication, "finalize_scan", replace_finalized_document)
    with closing(sqlite3.connect(state_dir / "workbench.sqlite3")) as connection:
        connection.row_factory = sqlite3.Row
        exported = publication.export_findings(
            workbench_api["_WORKBENCH_PUBLICATION_CONTEXT"],
            connection,
            SimpleNamespace(scan_id=scan_id, format="csv"),
        )["export"]
    assert "DSS-replaced" in findings_path.read_text()
    with Path(exported["path"]).open(encoding="utf-8", newline="") as source:
        reader = csv.DictReader(source)
        assert list(reader) == rows
    assert reader.fieldnames == [
        "occurrence_id",
        "finding_id",
        "candidate_id",
        "title",
        "summary",
        "severity",
        "confidence",
        "status",
        "close_reason",
        "note",
        "remediation",
        "path",
        "start_line",
        "end_line",
    ]
    assert len(rows) == len(cases)
    assert {row["title"]: row["candidate_id"] for row in rows} == {
        f"{name} extraction [DSS-999]": candidate_id for name, _, candidate_id in cases
    }
    closed_rows = {
        row["occurrence_id"]: row["close_reason"] for row in rows if row["status"] == "closed"
    }
    assert closed_rows == {closed_occurrence: "wont_fix"}


@pytest.mark.cross_platform
def test_csv_export_escapes_newline_and_full_width_formula_prefixes(tmp_path: Path) -> None:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    findings_document = write_completed_contract(scan_dir, scan_id, target)["findings"]
    findings_path = scan_dir / "findings.json"
    finding = findings_document["findings"][0]
    finding["title"] = "\n=1+1"
    finding["summary"] = "＝1+1"
    finding["remediation"] = " \t＋1+1"
    findings_path.write_text(json.dumps(findings_document))

    scan_command(state_dir, "complete-scan", scan_id)
    (row,) = export_csv(state_dir, scan_id)

    assert row["title"] == "'\n=1+1"
    assert row["summary"] == "'＝1+1"
    assert row["remediation"] == "' \t＋1+1"


def test_completed_findings_are_returned_in_bounded_pages(tmp_path: Path) -> None:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    document = write_completed_contract(scan_dir, scan_id, target)["findings"]
    findings_path = scan_dir / "findings.json"
    scalars = {"impact": "high", "likelihood": "medium"}
    normalized = {"impact": {"level": "high"}, "likelihood": {"level": "medium"}}
    template = {**document["findings"][0], "attackPath": scalars}
    document["findings"] = [
        {
            **template,
            "identity": {"anchor": f"archive-entry-write-without-containment-{index:03d}"},
            "title": f"Unsafe archive extraction finding {index:03d}",
        }
        for index in range(75)
    ]
    document["findings"][-1]["severity"] = {"level": "low"}
    findings_path.write_text(json.dumps(document))
    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]
    assert completed["findingCount"] == 75
    assert completed["findingsTruncated"] is True
    assert len(completed["findings"]) == 20
    second_page = scan_command(
        state_dir, "list-findings", scan_id, "--offset", "20", "--limit", "50"
    )["findingsPage"]
    assert second_page["offset"] == 20
    assert second_page["nextOffset"] == 70
    assert second_page["total"] == 75
    assert len(second_page["findings"]) == 50
    last = scan_command(state_dir, "list-findings", scan_id, "--offset", "70")["findingsPage"]
    assert last["nextOffset"] is None
    assert len(last["findings"]) == 5
    assert last["findings"][-1]["severity"]["level"] == "low"
    pages = [*completed["findings"], *second_page["findings"], *last["findings"]]
    assert len({f["occurrenceId"] for f in pages}) == 75
    assert all(f["attackPath"] == normalized for f in pages)
    with workbench_transaction(state_dir) as db:
        rows = db.execute("SELECT details_json FROM finding_occurrences")
        assert [json.loads(row[0])["attackPath"] for row in rows] == [scalars] * 75
    assert [f["attackPath"] for f in json.loads(findings_path.read_bytes())["findings"]] == [
        scalars
    ] * 75

    off_prefix_occurrence_id = second_page["findings"][0]["occurrenceId"]
    selected = get_scan(state_dir, scan_id, "--occurrence-id", off_prefix_occurrence_id)["scan"]
    assert {row["occurrenceId"]: row["attackPath"] for row in selected["findings"]}[
        off_prefix_occurrence_id
    ] == normalized

    request = RemediationRequest(state_dir, off_prefix_occurrence_id)
    action_token = str(uuid.uuid4())
    request.start(action_token)
    patch = "--- /dev/null\n+++ b/contained.txt\n@@ -0,0 +1 @@\n+safe\n"
    generated = request.update(
        action_token,
        "1",
        "generated",
        "--patch-stdin",
        input_text=patch,
    )
    findings = {finding["occurrenceId"]: finding for finding in generated["scan"]["findings"]}
    remediation = findings[off_prefix_occurrence_id]["remediationState"]
    assert remediation["state"] == "generated"
    patch_path = scan_dir / remediation["patchPath"]
    assert patch_path.read_text(encoding="utf-8") == patch
    digest = hashlib.sha256(patch_path.read_bytes()).hexdigest()
    assert remediation["patchDigest"] == f"sha256:{digest}"
    assert generated["workspace"]["results"]["findings"] == completed["findings"]

    occurrence_id = last["findings"][-1]["occurrenceId"]
    dismissed = close_finding(state_dir, occurrence_id, "false_positive", "Already mitigated")
    triage = {row["occurrenceId"]: row["triage"] for row in dismissed["scan"]["findings"]}
    assert triage[occurrence_id]["note"] == "Already mitigated"
    assert dismissed["workspace"]["results"]["findings"] == completed["findings"]


def test_embedded_and_paged_findings_bound_large_stored_fields(tmp_path: Path) -> None:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    write_completed_contract(scan_dir, scan_id, target)
    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]
    occurrence_id = completed["findings"][0]["occurrenceId"]
    with workbench_transaction(state_dir) as connection:
        details = json.loads(
            connection.execute(
                "SELECT details_json FROM finding_occurrences WHERE id = ?", (occurrence_id,)
            ).fetchone()[0]
        )
        details["evidenceExcerpt"] = "x" * 8_001
        details["provenance"] = {"é" * 85: "first", "é" * 86: "second", "source": "scan"}
        details["attackPath"] = {"nested": {"value": "\n😀" * 300}}
        connection.execute(
            """
            UPDATE finding_occurrences
            SET details_json = ?, title = ?, summary = ?, remediation = ?,
                severity = ?, confidence = ?
            WHERE id = ?
            """,
            (
                json.dumps(details),
                "t" * 513,
                "s" * 2_001,
                "r" * 2_001,
                "v" * 129,
                "c" * 129,
                occurrence_id,
            ),
        )
        connection.execute(
            "UPDATE finding_locations SET relative_path = ?, role = ? WHERE occurrence_id = ?",
            ("p" * 4_097, "o" * 129, occurrence_id),
        )
    embedded = get_scan(state_dir, scan_id)["scan"]["findings"]
    paged = scan_command(state_dir, "list-findings", scan_id)["findingsPage"]["findings"]
    assert embedded == paged
    assert len(embedded) == 1
    finding = embedded[0]
    assert finding["attackPath"]["nested"]["value"]
    assert finding["provenance"] == {"é" * 85: "first", "source": "scan"}
    assert len(json.dumps(finding["attackPath"], separators=(",", ":")).encode()) <= 4_000
    assert len(finding["evidenceExcerpt"].encode()) <= 8_000
    assert len(finding["title"].encode()) <= 512
    assert len(finding["summary"].encode()) <= 2_000
    assert len(finding["remediation"].encode()) <= 2_000
    assert len(finding["severity"]["level"].encode()) <= 128
    assert len(finding["confidence"]["level"].encode()) <= 128
    assert len(finding["locations"][0]["path"].encode()) <= 2_048
    assert len(finding["locations"][0]["role"].encode()) <= 128
    assert len(finding["locations"][0]["absolutePath"].encode()) <= 4_096
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            "UPDATE finding_locations SET role = NULL WHERE occurrence_id = ?", (occurrence_id,)
        )
    roleless = get_scan(state_dir, scan_id)
    assert roleless["scan"]["findings"][0]["locations"][0]["role"] is None


def test_primary_location_prefers_root_control_in_bounded_and_csv_results(
    tmp_path: Path,
) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    for index in range(9):
        (target / f"support-{index}.py").write_text("support\n")
    (target / "root.py").write_text("vulnerable\n")
    scan_id, scan_dir = start_saved_scan(state_dir, target, tmp_path / "scans")
    document = write_completed_contract(scan_dir, scan_id, target)["findings"]
    findings_path = scan_dir / "findings.json"
    document["findings"][0]["locations"] = [
        {
            "path": f"support-{index}.py",
            "startLine": 1,
            "role": "supporting_evidence",
        }
        for index in range(9)
    ] + [{"path": "root.py", "startLine": 1, "role": "root_control"}]
    findings_path.write_text(json.dumps(document))

    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]
    assert len(completed["findings"][0]["locations"]) == 8
    assert completed["findings"][0]["locations"][0]["path"] == "root.py"
    (row,) = export_csv(state_dir, scan_id)
    assert row["path"] == "root.py"


@pytest.mark.cross_platform
def test_csv_export_preserves_a_sealed_export(tmp_path: Path, workbench_api) -> None:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    write_completed_contract(scan_dir, scan_id, target)
    with workbench_transaction(state_dir) as connection:
        connection.row_factory = sqlite3.Row
        scan = workbench_api["require_scan"](connection, scan_id)
        binding = workbench_api["workbench_completion_binding"](scan, workbench_api["now"]())
    manifest, _, _ = workbench_api["finalize_scan"](scan_dir, completion_binding=binding)
    csv_path = scan_dir / "exports" / "findings.csv"
    sealed_csv = b"original,sealed,export\n"
    csv_path.write_bytes(sealed_csv)
    manifest["scan"]["artifacts"].append(
        {
            "path": "exports/findings.csv",
            "sha256": hashlib.sha256(sealed_csv).hexdigest(),
            "mediaType": "text/csv",
        }
    )
    manifest_path = scan_dir / "scan-manifest.json"
    manifest_path.write_bytes(
        (json.dumps(manifest, allow_nan=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    run_workbench(state_dir, "complete-scan", "--scan-id", scan_id)
    sealed_manifest = manifest_path.read_bytes()

    rejected = scan_command(state_dir, "export-findings", scan_id, "--format", "csv", check=False)

    assert rejected["returncode"] != 0
    assert "CSV output path cannot overwrite a sealed scan artifact" in rejected["stderr"]
    assert csv_path.read_bytes() == sealed_csv
    assert manifest_path.read_bytes() == sealed_manifest
    exported = run_workbench(state_dir, "export-findings", "--scan-id", scan_id, "--format", "json")
    assert exported["export"]["path"] == str(scan_dir / "findings.json")


def test_csv_export_rejects_symlinked_exports_directory(tmp_path: Path) -> None:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    write_completed_contract(scan_dir, scan_id, target)
    scan_command(state_dir, "complete-scan", scan_id)
    outside = tmp_path / "outside"
    redirect_directory(scan_dir / "exports", outside)
    failed = scan_command(state_dir, "export-findings", scan_id, "--format", "csv", check=False)
    assert "expected a regular directory inside the scan directory" in str(failed["stderr"])
    assert not (outside / "findings.csv").exists()


def redirect_directory(path: Path, outside: Path):
    moved = path.rename(path.with_name(f"{path.name}.moved"))
    shutil.copytree(moved, outside)
    path.symlink_to(outside, target_is_directory=True)


@pytest.mark.parametrize("ancestor", [False, True])
@pytest.mark.parametrize("export", [False, True], ids=["complete", "export"])
def test_completion_and_export_reject_replaced_scan_directory(tmp_path, ancestor, export):
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    write_completed_contract(scan_dir, scan_id, target)
    if export:
        scan_command(state_dir, "complete-scan", scan_id)
    replaced = scan_dir.parent if ancestor else scan_dir
    redirect_directory(replaced, tmp_path / "outside")
    if export:
        failed = scan_command(state_dir, "export-findings", scan_id, "--format", "csv", check=False)
        assert not (scan_dir / "exports/findings.csv").exists()
    else:
        failed = scan_command(state_dir, "complete-scan", scan_id, check=False)
        assert not (scan_dir / "exports/results.sarif").exists()
    assert failed["returncode"] != 0
    assert "canonical non-symlink directory" in failed["stderr"]


def test_remediation_apply_rejects_replaced_scan_directory_ancestor(tmp_path: Path) -> None:
    state_dir, target, scan_id, scan_dir = empty_target_scan(tmp_path)
    write_completed_contract(scan_dir, scan_id, target)
    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]
    occurrence_id = str(completed["findings"][0]["occurrenceId"])
    request = RemediationRequest(state_dir, occurrence_id)
    generation_token = str(uuid.uuid4())
    request.start(generation_token)
    patch_path = scan_dir / "remediation.patch"
    patch_path.write_text("diff --git a/src/extract.py b/src/extract.py\n")
    request.generate(generation_token, patch_path)
    redirect_directory(scan_dir.parent, tmp_path / "replacement-parent")
    failed = request.request_action("2", "apply", str(uuid.uuid4()), check=False)
    assert "canonical non-symlink directory" in str(failed["stderr"])


def parent_draft(tmp_path, mode):
    state, target = empty_target_paths(tmp_path)
    workspace = create_saved_workspace(state, target, mode=mode)
    scan_id, directory = start_workspace_scan(state, workspace["id"], tmp_path / "scans")
    documents = write_completed_contract(
        directory,
        scan_id,
        target,
        coverage_mode="deep_repository" if mode == "deep" else "repository",
    )
    if mode == "deep":
        documents["manifest"]["scan"]["complete"] = False
    write = partial(submit_draft, partial(call_scan, state, scan_id), directory)
    return state, scan_id, directory, documents, write


@pytest.mark.parametrize("mode", ["standard", "deep"])
def test_interrupted_draft_retains_reconciled_ids_and_only_committed_writes_close_reviews(
    tmp_path, monkeypatch, mode
):
    state, scan_id, directory, documents, write = parent_draft(tmp_path, mode)
    documents["findings"]["findings"] = []
    candidates = [
        {"reason": "Caller requires validation.", "candidate": {"title": name}}
        for name in ("Main caller", "Other caller")
    ]
    raw = {"scanId": scan_id, "findings": [], "coverage": saved_coverage(deferred=candidates)}
    first = {"id": "review-a", **candidates[0]}
    other = {"id": "review-b", **candidates[1]}
    reviews = documents["coverage"]
    reviews.update(surfaces=[], deferred=[first, other])
    original = results.write_scan_local_bytes

    def interrupt_manifest(root, relative, contents):
        if relative == "scan-manifest.json":
            raise OSError("Interrupted manifest")
        original(root, relative, contents)

    with monkeypatch.context() as patch:
        patch.setattr(results, "write_scan_local_bytes", interrupt_manifest)
        with pytest.raises(OSError, match="Interrupted manifest"):
            write(documents, raw)
    head_path = directory / "checkpoint-head.json"
    head = json.loads(head_path.read_bytes())
    checkpoints = directory / "checkpoints"
    normalized = json.loads((checkpoints / head["checkpoint"]).read_bytes())
    assert normalized["scanId"] == scan_id
    assert normalized["reviewState"]["deferred"] == [first, other]
    if mode == "deep":
        archived = (checkpoints / head["inputCheckpoint"]).read_bytes()
        assert head["inputCheckpoint"] == hashlib.sha256(archived).hexdigest() + ".json"
        assert json.loads(archived) == {
            **raw,
            "publication": {"previousCheckpoint": None, "previousInputCheckpoint": None},
        }
    else:
        supplied = json.dumps(raw).encode()
        path = checkpoints / (hashlib.sha256(supplied).hexdigest() + ".json")
        assert path.read_bytes() == supplied
    saved = file_contents(checkpoints)

    rejected = {
        "id": "caller",
        "label": "Caller",
        "disposition": "rejected",
        "candidateId": "review-a",
        "candidate": first["candidate"],
    }
    reviews.update(surfaces=[rejected], deferred=[other])
    raw["coverage"].update(surfaces=[rejected], deferred=[])
    write(documents, raw)
    assert saved.items() <= file_contents(checkpoints).items()
    assert read_review_state(state, directory)["deferred"] == [other]

    pending = {"id": "stale-review", "reason": "A new caller remains."}
    reviews["deferred"].append(pending)
    raw["coverage"]["deferred"] = [pending]
    write(documents, raw)
    before = head_path.read_bytes(), file_contents(checkpoints)
    closed = [{"id": "stale-review", "reason": "Reviewed caller."}]
    raw["coverage"].update(resolvedDeferred=closed, deferred=[])
    with pytest.raises(SystemExit, match="scan_draft_conflict"):
        write(documents, raw, "--expected-draft-digest", "0" * 64)
    assert (head_path.read_bytes(), file_contents(checkpoints)) == before
    broken = copy.deepcopy(documents)
    broken["manifest"]["scan"]["target"] = None
    with pytest.raises(results.ContractError, match="target"):
        write(broken, raw)
    assert (head_path.read_bytes(), file_contents(checkpoints)) == before

    reviews.update(deferred=[other], resolvedDeferred=closed)
    write(documents, raw)
    accepted = read_review_state(state, directory)
    assert accepted["deferred"] == [other]
    assert accepted["resolvedDeferred"] == closed


def test_deep_draft_recovery_follows_interrupted_admissions_and_reselected_input(
    tmp_path, monkeypatch, workbench_api
):
    state, scan_id, directory, documents, write = parent_draft(tmp_path, "deep")
    findings = documents["findings"]["findings"]
    raw = {"scanId": scan_id, "findings": findings, "coverage": saved_coverage()}
    write(documents, raw)
    head_path = directory / "checkpoint-head.json"
    with workbench_transaction(state) as db:
        db.row_factory = sqlite3.Row
        scan = workbench_api["require_scan"](db, scan_id)
        binding = workbench_api["workbench_completion_binding"](scan, workbench_api["now"]())

    def check(expected):
        warnings = []
        recovered = merge_interrupted(
            results, directory, scan_id, binding, warnings=warnings, scan_mode="deep"
        )
        assert [r["summary"] for r in recovered[1]["findings"]] == [r["summary"] for r in expected]
        assert warnings == []
        replay = merge_interrupted(
            results,
            directory,
            scan_id,
            binding,
            scan_mode="deep",
            frozen_source_digests=recovered[0]["scan"]["preservedSources"],
        )
        assert replay[1:] == recovered[1:]
        for field in ("target", "scope", "preservedSources"):
            assert replay[0]["scan"][field] == recovered[0]["scan"][field]

    publish = results.write_scan_local_bytes

    def interrupt_projection(root, relative, contents):
        if relative.startswith("checkpoints/") and "publication" not in json.loads(contents):
            raise OSError("Interrupted projection")
        publish(root, relative, contents)

    for replacement in [[{**findings[0], "summary": "New evidence."}], []]:
        accepted = json.loads(head_path.read_bytes())
        updated = {**documents, "findings": {**documents["findings"], "findings": replacement}}
        with monkeypatch.context() as patch:
            patch.setattr(results, "write_scan_local_bytes", interrupt_projection)
            with pytest.raises(OSError, match="Interrupted projection"):
                write(updated, {**raw, "findings": replacement})
        assert json.loads(head_path.read_bytes()) == accepted
        check(replacement)

        write(documents, raw)
        replay = json.loads(head_path.read_bytes())
        assert replay["inputCheckpoint"] != accepted["inputCheckpoint"]
        assert replay["checkpoint"] == accepted["checkpoint"]
        check(findings)
