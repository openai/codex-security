"""Require evidence for rejection and closure decisions before recovered scans can be sealed."""

from __future__ import annotations

import copy
import json

import pytest
from workbench_test_support import (
    read_review_state,
    review_surface,
)


def link_report_inputs(scan):
    writeup = "findings/example/example.md"
    portfolio = "hardening/hardening.md"
    scan.findings[0]["writeup"] = {"reportPath": writeup}
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": scan.findings}))
    path = scan.scan_dir / "scan-manifest.json"
    manifest = json.loads(path.read_text())
    manifest["scan"]["hardening"] = {"portfolioPath": portfolio}
    path.write_text(json.dumps(manifest))
    for name in (writeup, portfolio):
        linked = scan.scan_dir / name
        linked.parent.mkdir(parents=True, exist_ok=True)
        linked.write_text("Details")
    return writeup, portfolio


@pytest.mark.cross_platform
@pytest.mark.parametrize("mode", ["standard", "deep"])
def test_failed_scan_offers_recovery_when_only_markdown_is_missing(
    publication_scan, monkeypatch, mode
):
    scan = publication_scan(mode=mode)
    links = link_report_inputs(scan)
    failed = scan.fail()
    report = scan.scan_dir / "report.md"
    expected = report.read_bytes()
    assert all(name.encode() in expected for name in links)
    assert not failed["resultsRecoveryNeeded"]
    report.unlink()

    def unexpected_projection(*args):
        pytest.fail("Reading scan status should not render the report.")

    with monkeypatch.context() as patch:
        patch.setattr("finalize_scan_contract._generate_report_projection", unexpected_projection)
        assert scan.needs_recovery()
    assert not report.exists()

    for name in [*links, "findings.json", *scan.manifest()["preservedSources"]]:
        path = scan.scan_dir / name
        saved = path.read_bytes()
        path.unlink()
        assert not scan.needs_recovery(), name
        assert not path.exists(), name
        if name not in links:
            path.write_bytes(b"{}")
            assert not scan.needs_recovery(), name
        path.write_bytes(saved)
    report.mkdir()
    assert not scan.needs_recovery()
    report.rmdir()

    recovered = scan.recover()
    assert recovered["reportAvailable"]
    assert not recovered["resultsRecoveryNeeded"]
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
