"""Require evidence for rejection and closure decisions before recovered scans can be sealed."""

from __future__ import annotations

import copy
import json
import sys
from argparse import Namespace

import pytest
from workbench_test_support import (
    read_review_state,
    review_surface,
)


@pytest.mark.cross_platform
@pytest.mark.parametrize("mode", ["standard", "deep"])
def test_failed_scan_offers_recovery_when_only_markdown_is_missing(
    publication_scan, mode, monkeypatch
):
    scan = publication_scan(mode=mode)
    writeup = "findings/example/example.md"
    portfolio = "hardening/hardening.md"
    for name in (writeup, portfolio):
        linked = scan.scan_dir / name
        linked.parent.mkdir(parents=True)
        linked.write_text("Details")
    manifest = scan.scan_dir / "scan-manifest.json"
    draft = json.loads(manifest.read_bytes())
    draft["scan"]["hardening"] = {"portfolioPath": portfolio}
    manifest.write_text(json.dumps(draft))
    scan.findings[0]["writeup"] = {"reportPath": writeup}
    (scan.scan_dir / "findings.json").write_text(json.dumps({"findings": scan.findings}))

    failed = scan.fail()
    report = scan.scan_dir / "report.md"
    expected = report.read_bytes()
    report.unlink()
    report.mkdir()
    assert not scan.needs_recovery()
    report.rmdir()

    with monkeypatch.context() as patch:
        patch.setattr(
            "finalize_scan_contract._generate_report_projection",
            lambda *_: pytest.fail("Status reads must not render Markdown"),
        )
        assert scan.needs_recovery()
    assert not report.exists()
    for name in (writeup, portfolio, "findings.json", *scan.manifest()["preservedSources"]):
        path = scan.scan_dir / name
        hidden = path.rename(path.with_suffix(".hidden"))
        assert not scan.needs_recovery(), name
        hidden.rename(path)

    recovered = scan.recover()
    assert report.read_bytes() == expected
    assert recovered["sealManifestDigest"] == failed["sealManifestDigest"]
    assert recovered["progress"]["status"] == "failed"
    assert not recovered["resultsRecoveryNeeded"]


@pytest.mark.cross_platform
def test_deeply_nested_findings_do_not_hide_scan_or_committed_triage(publication_scan):
    scan = publication_scan(mode="standard")
    failed = scan.fail()
    (scan.scan_dir / "report.md").unlink()
    findings = scan.scan_dir / "findings.json"
    original = findings.read_bytes()
    depth = sys.getrecursionlimit() + 1
    findings.write_text('{"findings":' + "[" * depth + "]" * depth + "}")

    assert not scan.needs_recovery()
    response = scan.api["set_finding_triage"](
        scan.connection,
        Namespace(
            occurrence_id=failed["findings"][0]["occurrenceId"],
            status="closed",
            close_reason="false_positive",
            note="Reviewed",
        ),
    )
    assert response["scan"]["findings"][0]["triage"]["status"] == "closed"
    assert not response["scan"]["resultsRecoveryNeeded"]
    findings.write_bytes(original)
    assert scan.needs_recovery()
    assert scan.recover()["findings"][0]["triage"]["status"] == "closed"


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
