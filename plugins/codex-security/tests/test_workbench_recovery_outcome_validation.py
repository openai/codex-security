"""Require evidence for rejection and closure decisions before recovered scans can be sealed."""

from __future__ import annotations

import copy
import json

import pytest
from workbench_test_support import (
    read_review_state,
    review_surface,
)


@pytest.mark.cross_platform
@pytest.mark.parametrize("mode", ["standard", "deep"])
def test_failed_scan_offers_recovery_when_only_markdown_is_missing(
    workbench_api, workbench_db, publication_scan, monkeypatch, mode
):
    scan = publication_scan(mode=mode)
    failed = scan.fail()
    assert failed["reportAvailable"] is True
    assert failed["resultsRecoveryNeeded"] is False
    report = scan.scan_dir / "report.md"
    expected = report.read_bytes()
    report.unlink()

    read_scan = workbench_api["scan_context"]

    def unexpected_projection(*args):
        pytest.fail("Reading scan status should not render the report.")

    with monkeypatch.context() as patch:
        patch.setattr("finalize_scan_contract._generate_report_projection", unexpected_projection)
        context = read_scan(workbench_db, scan.scan_id)["scan"]
        assert context["reportAvailable"] is False
        assert context["resultsRecoveryNeeded"] is True

    assert not report.exists()

    findings = scan.scan_dir / "findings.json"
    saved = findings.read_bytes()
    findings.unlink()
    assert read_scan(workbench_db, scan.scan_id)["scan"]["resultsRecoveryNeeded"] is False
    findings.write_bytes(saved + b"\n")
    assert read_scan(workbench_db, scan.scan_id)["scan"]["resultsRecoveryNeeded"] is False
    findings.write_bytes(saved)

    report.mkdir()
    assert read_scan(workbench_db, scan.scan_id)["scan"]["resultsRecoveryNeeded"] is False
    report.rmdir()

    recovered = scan.recover()
    assert recovered["reportAvailable"] is True
    assert recovered["resultsRecoveryNeeded"] is False
    assert report.read_bytes() == expected
    assert recovered["sealManifestDigest"] == failed["sealManifestDigest"]
    assert scan.scan_row()["status"] == "failed"


@pytest.mark.parametrize(
    ("label", "error"),
    [
        pytest.param(None, None, id="absent-rejection"),
        pytest.param("Reviewed candidate", None, id="valid-rejection"),
        pytest.param("Invalid \ud800", "well-formed Unicode", id="surrogate-label"),
        pytest.param("\u0085", "label: expected a non-empty string", id="nel-label"),
    ],
)
def test_stopped_scan_requires_valid_rejection_evidence_before_sealing(
    workbench_db, publication_scan, label, error
):
    scan = publication_scan(mode="standard")
    report_path = scan.scan_dir / "report.md"
    report_path.unlink()
    finding = copy.deepcopy(scan.findings[0])
    finding["provenance"] = {"source": "local_plugin", "candidateId": "candidate-a"}
    checkpoint = scan.checkpoint(scan.scan_dir, findings=[finding], mtime_ns=100)
    checkpoint_bytes = checkpoint.read_bytes()
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": []}))
    scan.coverage["surfaces"] = (
        []
        if label is None
        else [review_surface("rejection", label, "rejected", candidate_id="candidate-a")]
    )
    coverage_path = scan.scan_dir / "coverage.json"
    coverage_path.write_text(json.dumps(scan.coverage))
    coverage_bytes = coverage_path.read_bytes()

    stopped = scan.fail()
    assert stopped["progress"]["status"] == "failed"
    assert checkpoint.read_bytes() == checkpoint_bytes
    manifest = json.loads((scan.scan_dir / "scan-manifest.json").read_text())["scan"]
    warnings = stopped["warnings"]
    if error:
        assert not manifest.get("artifacts")
        assert not report_path.exists()
        assert coverage_path.read_bytes() == coverage_bytes
        assert any(
            "result publication needs follow-up" in warning and error in warning
            for warning in warnings
        )
    else:
        assert manifest["artifacts"]
        assert report_path.is_file()
        assert warnings == []
        findings = json.loads((scan.scan_dir / "findings.json").read_text())["findings"]
        assert [item["title"] for item in findings] == ([finding["title"]] if label is None else [])
        surfaces = read_review_state(workbench_db, scan.scan_dir)["surfaces"]
        assert [(item.get("candidateId"), item["disposition"]) for item in surfaces] == (
            [] if label is None else [("candidate-a", "rejected")]
        )


def test_standard_completion_requires_valid_closure_evidence_before_sealing(
    workbench_db, publication_scan
):
    scan = publication_scan(mode="standard")
    report_path = scan.scan_dir / "report.md"
    report_path.unlink()
    checkpoint = scan.checkpoint(
        scan.scan_dir,
        deferred=[{"id": "review", "reason": "Review authorization remains pending."}],
        mtime_ns=100,
    )
    checkpoint_bytes = checkpoint.read_bytes()
    scan.coverage["deferred"] = []
    closure = {"id": "review", "reason": "Invalid \ud800"}
    scan.coverage["resolvedDeferred"] = [closure]
    coverage_path = scan.scan_dir / "coverage.json"
    coverage_path.write_text(json.dumps(scan.coverage))
    coverage_bytes = coverage_path.read_bytes()

    manifest_path = scan.scan_dir / "scan-manifest.json"
    with pytest.raises(SystemExit, match="well-formed Unicode"):
        scan.complete()
    assert scan.scan_row()["status"] == "running"
    assert not json.loads(manifest_path.read_text())["scan"].get("artifacts")
    assert not report_path.exists()
    assert coverage_path.read_bytes() == coverage_bytes
    assert checkpoint.read_bytes() == checkpoint_bytes

    closure["reason"] = "Review completed."
    coverage_path.write_text(json.dumps(scan.coverage))
    assert scan.complete()["warnings"] == []
    assert scan.scan_row()["status"] == "complete"
    assert json.loads(manifest_path.read_text())["scan"]["artifacts"]
    assert report_path.is_file()
    coverage = read_review_state(workbench_db, scan.scan_dir)
    assert coverage["deferred"] == []
    assert coverage["resolvedDeferred"] == [closure]
    assert checkpoint.read_bytes() == checkpoint_bytes
