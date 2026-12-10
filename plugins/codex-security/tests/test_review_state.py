"""Reconstruct coverage from results that contain review state but have no separate coverage file."""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
from pathlib import Path

import pytest
from workbench_test_support import load_script

finalizer = load_script("finalize_scan_contract")
validator = load_script("validate_scan_contract")
history = load_script("workbench_scan_history")
workbench = load_script("workbench_db")
saved_results = load_script("workbench_saved_results")


@pytest.mark.parametrize("count", [0, 1, 2])
@pytest.mark.parametrize("prior_review", ["none", "head", "preserved"])
def test_results_without_coverage_file(
    tmp_path: Path, count: int, prior_review: str, capsys: pytest.CaptureFixture[str]
) -> None:
    scan_dir = (tmp_path / "scan").resolve()
    example = Path(__file__).resolve().parents[1] / "examples" / "legacy-completed-scan"
    shutil.copytree(example, scan_dir)
    manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    state = json.loads((scan_dir / "coverage.json").read_text())
    scan = manifest["scan"]
    for key in ("coverageRef", "artifacts", "sealedAt"):
        scan.pop(key)
    state["explicitExclusions"] = [{"pattern": "vendor", "reason": "External code"}]
    state["openQuestions"] = ["Which runtime controls apply?"]
    state["surfaces"] = [
        {
            "id": "rejected-candidate",
            "candidateId": "candidate-1",
            "label": "Authorization check",
            "disposition": "rejected",
            "receiptRefs": [],
            "notes": "The caller checks ownership before access.",
        }
    ]
    state["completeness"] = "partial"
    state["deferred"] = [
        {"id": f"task-{i}", "reason": "Check the background worker"} for i in range(count)
    ]
    scan["review"] = {"excludedPaths": [], "deferredCount": 99}
    preserved = {}
    if prior_review != "none":
        previous = {
            "scanId": scan["id"],
            "findings": [],
            "reviewState": {
                "deferred": [{"id": "prior-work", "reason": "Prior incomplete review"}]
            },
        }
        contents = finalizer._json_bytes(previous)
        name = hashlib.sha256(contents).hexdigest() + ".json"
        finalizer.write_scan_local_bytes(scan_dir, "checkpoints/" + name, contents)
        finalizer._write_scan_local_json(scan_dir, "checkpoint-head.json", {"checkpoint": name})
        state["resolvedDeferred"] = [{"id": "prior-work", "reason": "Review completed."}]
        if prior_review == "preserved":
            heads = {}
            sources = saved_results._capture_saved_source(
                scan_dir, "checkpoint-head.json", scan["id"], checkpoint_heads=heads
            )
            scan["preservedSources"] = {path: value[0] for path, value in sources.items()}
            scan["preservedCheckpointHeads"] = heads
        preserved = {
            path: (path.read_bytes(), path.stat().st_mtime_ns)
            for path in scan_dir.rglob("*.json")
            if path.name == "checkpoint-head.json" or path.parent.name.startswith("checkpoint")
        }
    scan["mode"] = state["mode"]
    scan["reviewState"] = state
    (scan_dir / "scan-manifest.json").write_text(json.dumps(manifest))
    (scan_dir / "coverage.json").unlink()

    finalizer.finalize_scan(scan_dir)
    result = validator.validate_contract(scan_dir)
    expected = {"excludedPaths": ["vendor"], "deferredCount": count}
    assert result["review"] == expected
    assert result["manifest"]["scan"]["review"] == expected
    assert "reviewState" not in result["manifest"]["scan"]
    assert "coverageRef" not in result["manifest"]["scan"]
    assert not (scan_dir / "coverage.json").exists()
    checkpoint_artifact = next(
        artifact
        for artifact in result["manifest"]["scan"]["artifacts"]
        if artifact["path"].startswith("artifacts/checkpoints/")
    )
    checkpoint_path = scan_dir / checkpoint_artifact["path"]
    checkpoint_bytes = checkpoint_path.read_bytes()
    assert hashlib.sha256(checkpoint_bytes).hexdigest() == checkpoint_artifact["sha256"]
    checkpoint = json.loads(checkpoint_bytes)
    assert checkpoint["reviewState"]["surfaces"][0]["candidateId"] == "candidate-1"
    assert checkpoint["reviewState"]["deferred"] == state["deferred"]
    assert checkpoint["reviewState"]["openQuestions"] == [
        {"question": "Which runtime controls apply?"}
    ]
    assert "coverage" not in checkpoint
    assert all(
        (path.read_bytes(), path.stat().st_mtime_ns) == value for path, value in preserved.items()
    )
    for key in ("preservedSources", "preservedCheckpointHeads"):
        assert result["manifest"]["scan"].get(key) == scan.get(key)
    report = (scan_dir / "report.md").read_text()
    assert "coverage.json" not in report
    assert "Reviewed Surfaces" not in report
    assert "Review status" not in report

    # Comparison respects exclusions without treating pending review as a failed scan.
    row = {"status": "complete", "target_id": "target"}
    summary_state = finalizer.review_state(result["manifest"]["scan"])
    assert not history.scan_covers_path(
        row, target_id="target", path="vendor/lib.py", coverage=summary_state
    )
    assert history.scan_covers_path(
        row, target_id="target", path="src/api.py", coverage=summary_state
    )
    before = (scan_dir / "scan-manifest.json").read_bytes()
    finalizer.finalize_scan(scan_dir)
    assert (scan_dir / "scan-manifest.json").read_bytes() == before
    assert (scan_dir / "report.md").read_text() == report
    run = finalizer.build_sarif_projection(scan_dir)["runs"][0]
    assert "Check the background worker" not in report
    assert "Check the background worker" not in json.dumps(run)
    exported = finalizer.build_findings_export(scan_dir, "json")
    assert exported == (scan_dir / "findings.json").read_bytes()
    diagnostics = capsys.readouterr().err
    if count:
        note = f"Deferred review items: {count}"
        assert note in diagnostics
        assert note in report
        invocation = run["invocations"][0]
        assert invocation["executionSuccessful"]
        assert {"level": "warning", "message": {"text": note}} in invocation[
            "toolExecutionNotifications"
        ]
    else:
        assert "Deferred review items" not in diagnostics
        assert "Deferred review items" not in report
        assert "Deferred review items" not in json.dumps(run)

    row = {
        "id": scan["id"],
        "scan_dir": str(scan_dir),
        "seal_manifest_digest": "sha256:" + hashlib.sha256(before).hexdigest(),
    }
    original_files = {
        path: (path.read_bytes(), path.stat().st_mtime_ns)
        for path in scan_dir.rglob("*")
        if path.is_file()
    }
    compared = workbench.coverage_for_comparison(row)
    assert compared["deferred"] == state["deferred"]
    assert original_files == {
        path: (path.read_bytes(), path.stat().st_mtime_ns)
        for path in scan_dir.rglob("*")
        if path.is_file()
    }

    old_manifest = copy.deepcopy(result["manifest"])
    old_manifest["scan"]["artifacts"].remove(checkpoint_artifact)
    old_bytes = finalizer._json_bytes(old_manifest)
    (scan_dir / "scan-manifest.json").write_bytes(old_bytes)
    row["seal_manifest_digest"] = "sha256:" + hashlib.sha256(old_bytes).hexdigest()
    old_coverage = workbench.coverage_for_comparison(row)
    assert "deferred" not in old_coverage

    (scan_dir / "scan-manifest.json").write_bytes(before)
    row["seal_manifest_digest"] = "sha256:" + hashlib.sha256(before).hexdigest()
    checkpoint_path.write_bytes(checkpoint_bytes + b" ")
    with pytest.raises(SystemExit, match="sealed artifact changed"):
        workbench.coverage_for_comparison(row)


def test_older_inline_reports_do_not_imply_zero_deferred_items(tmp_path: Path) -> None:
    example = Path(__file__).resolve().parents[1] / "examples" / "completed-scan"
    scan_dir = shutil.copytree(example, tmp_path / "scan")
    assert "deferredCount" not in validator.validate_contract(scan_dir)["review"]
    finalizer.finalize_scan(scan_dir)
    assert "deferredCount" not in validator.validate_contract(scan_dir)["review"]
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    for count in (-1, 1.5, True):
        manifest["scan"]["review"]["deferredCount"] = count
        manifest_path.write_text(json.dumps(manifest))
        with pytest.raises(validator.FINALIZER.ContractError, match="deferredCount"):
            validator.validate_contract(scan_dir)


def test_inline_scan_accepts_integral_decimal_counts_and_line_numbers(tmp_path: Path) -> None:
    example = Path(__file__).resolve().parents[1] / "examples" / "completed-scan"
    scan_dir = shutil.copytree(example, tmp_path / "scan")
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scan"]["review"]["deferredCount"] = 1.0
    findings_path = scan_dir / "findings.json"
    findings = json.loads(findings_path.read_text())
    finding = findings["findings"][0]
    location = finding["locations"][0]
    for field in ("startLine", "endLine"):
        location[field] = float(location[field])
    finding["codeEvidence"] = [
        {
            "id": "example",
            "label": "Example",
            "path": location["path"],
            "startLine": 41.0,
            "code": "read()",
            "explanation": "Read the input.",
        }
    ]
    finding["extensions"]["startLine"] = 1.0
    raw = json.dumps(findings).encode()
    findings_path.write_bytes(raw)
    manifest["scan"]["artifacts"][0]["sha256"] = hashlib.sha256(raw).hexdigest()
    manifest_path.write_text(json.dumps(manifest))

    validated = validator.validate_contract(scan_dir)
    assert type(validated["review"]["deferredCount"]) is int
    finding = validated["findings"]["findings"][0]
    assert type(finding["locations"][0]["startLine"]) is int
    assert type(finding["locations"][0]["endLine"]) is int
    assert type(finding["codeEvidence"][0]["startLine"]) is int
    assert type(finding["extensions"]["startLine"]) is float
    finalizer.finalize_scan(scan_dir)
    assert finalizer.build_findings_export(scan_dir, "json") == raw


def test_saved_worker_attempt_preserves_its_json_type(tmp_path: Path) -> None:
    review = {"workerId": "worker", "attempt": 1.0}
    (tmp_path / "coverage.json").write_text(json.dumps({"reviews": [review]}))
    coverage = finalizer._read_scan_local_json(tmp_path, "coverage.json", "coverage")
    assert type(coverage["reviews"][0]["attempt"]) is float
