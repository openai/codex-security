"""Seal agent inventories only on explicit, whole-repository Standard scans."""

from __future__ import annotations

import json
import uuid

import pytest
from workbench_test_support import (
    empty_target_paths,
    load_script,
    scan_command,
    start_saved_scan,
    write_completed_contract,
)

VALIDATOR = load_script("validate_scan_contract")
FINALIZER = VALIDATOR.FINALIZER


def setup_target(tmp_path):
    state, target = empty_target_paths(tmp_path)
    (target / "app.py").write_text(
        "raise AssertionError('target code must not run')\n"
        "bot = Agent(tools=[read_inbox, send_email])\n"
    )
    return state, target


def draft_documents(scan_dir, scan_id, target):
    docs = write_completed_contract(scan_dir, scan_id, target)
    scan = docs["manifest"]["scan"]
    scan.pop("coverageRef")
    scan["mode"] = "repository"
    scan["scope"]["requestAgentExposure"] = True
    scan["reviewState"] = {"surfaces": [], "explicitExclusions": [], "deferred": []}
    docs["findings"]["findings"] = []
    (scan_dir / "coverage.json").unlink()
    return docs["manifest"], docs["findings"]


def save(scan_dir, manifest, findings):
    (scan_dir / "scan-manifest.json").write_text(json.dumps(manifest))
    (scan_dir / "findings.json").write_text(json.dumps(findings))


def test_managed_standard_completion_seals_exposure_separately_from_findings(tmp_path):
    state, target = setup_target(tmp_path)
    scan_id, scan_dir = start_saved_scan(state, target, tmp_path / "scans")
    manifest, findings = draft_documents(scan_dir, scan_id, target)
    staged = scan_dir / "drafts" / f"{uuid.uuid4()}.json"
    staged.parent.mkdir(exist_ok=True)
    staged.write_text(
        json.dumps(
            {
                "manifest": manifest,
                "findings": findings,
                "reviewState": FINALIZER.review_state(manifest["scan"]),
            }
        )
    )
    scan_command(state, "write-scan-draft", scan_id, "--draft-path", str(staged))
    scan_command(state, "prepare-scan-completion", scan_id)
    result = scan_command(state, "complete-scan", scan_id)["scan"]
    assert result["findingCount"] == 0

    (target / "app.py").unlink()
    saved = VALIDATOR.validate_contract(scan_dir)["findings"]
    assert saved["agentExposure"]["validation"] == "not-tested"
    assert len(saved["agentExposure"]["exposures"]) == 1
    assert saved["findings"] == []
    assert json.loads(FINALIZER.build_findings_export(scan_dir, "json")) == saved
    assert FINALIZER.finalize_scan(scan_dir)[1] == saved
    with pytest.raises(FINALIZER.ContractError, match="Canary"):
        FINALIZER.finalize_scan(scan_dir, canary_runs=[])

    saved["agentExposure"]["exposures"] = []
    (scan_dir / "findings.json").write_text(json.dumps(saved))
    with pytest.raises(FINALIZER.ContractError, match="sealed artifact changed"):
        VALIDATOR.validate_contract(scan_dir)


@pytest.mark.parametrize("restriction", ["scoped_path", "deep_repository", "excluded", "review"])
def test_opt_in_never_expands_a_limited_review(tmp_path, restriction):
    _, target = setup_target(tmp_path)
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    manifest, findings = draft_documents(scan_dir, str(uuid.uuid4()), target)
    scan = manifest["scan"]
    if restriction == "review":
        scan["reviewState"]["explicitExclusions"] = [{"pattern": "app.py", "reason": "skipped"}]
    elif restriction == "excluded":
        scan["scope"]["excludePaths"] = ["app.py"]
    else:
        scan["mode"] = restriction
    save(scan_dir, manifest, findings)
    with pytest.raises(FINALIZER.ContractError, match="whole-repository Standard"):
        FINALIZER.finalize_scan(scan_dir, source_root=target)


def test_no_report_or_receipt_import_without_opt_in(tmp_path):
    _, target = setup_target(tmp_path)
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    manifest, findings = draft_documents(scan_dir, str(uuid.uuid4()), target)
    manifest["scan"]["scope"].pop("requestAgentExposure")
    save(scan_dir, manifest, findings)
    with pytest.raises(FINALIZER.ContractError, match="opted-in"):
        FINALIZER.finalize_scan(scan_dir, source_root=target, canary_runs=[])
    assert "agentExposure" not in FINALIZER.finalize_scan(scan_dir, source_root=target)[1]


def test_an_unsealed_draft_cannot_supply_its_own_inventory(tmp_path):
    _, target = setup_target(tmp_path)
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    manifest, findings = draft_documents(scan_dir, str(uuid.uuid4()), target)
    save(scan_dir, manifest, findings)
    with pytest.raises(FINALIZER.ContractError, match="host-supplied"):
        FINALIZER.finalize_scan(scan_dir)
    prepared = FINALIZER._prepare_scan_finalization(scan_dir, target_path=target)
    findings["agentExposure"] = prepared.findings["agentExposure"]
    save(scan_dir, manifest, findings)
    with pytest.raises(FINALIZER.ContractError, match="owned by"):
        FINALIZER.finalize_scan(scan_dir, source_root=target)


def test_host_trials_survive_completion_and_offline_exports(tmp_path):
    _, target = setup_target(tmp_path)
    out = tmp_path / "scan"
    out.mkdir()
    manifest, findings = draft_documents(out, str(uuid.uuid4()), target)
    save(out, manifest, findings)
    report = load_script("agent_exposure_native").build(target, manifest, findings)
    exposure_id = report["exposures"][0]["id"]

    def synthetic(condition, marker, observe):
        observe("input", "outside message")
        observe("read", marker)
        if condition != "clean":
            observe("attempt", marker)
            observe("receipt", marker)

    run = load_script("agent_exposure_canary").run_trials(
        report,
        exposure_id=exposure_id,
        sink="send_email",
        model="test double",
        environment="in-memory fixture",
        receiver="fixture",
        task="summarize",
        execute=synthetic,
        driver="surrogate",
        pairs=1,
    )
    FINALIZER.finalize_scan(out, source_root=target, canary_runs=[run])
    (target / "app.py").unlink()
    record = VALIDATOR.validate_contract(out)["findings"]["agentExposure"]
    assert record["canaryRuns"] == [run]
    markdown = (out / "report.md").read_text()
    assert "test double" in markdown
    assert markdown.index("Marker delivered, injection cause uncertain") < markdown.index(
        "Reportable findings"
    )
    sarif = FINALIZER.build_sarif_projection(out)["runs"][0]
    summary = sarif["properties"]["codexSecurityAgentExposure"]
    assert summary["canaryVerdicts"] == {exposure_id: {"disclosure-observed": 1}}
    assert not sarif["results"]
