"""Project sealed findings into SARIF while preserving alert identity, rule metadata, and run warnings."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import shutil
from contextlib import redirect_stderr
from pathlib import Path
from unittest import TestCase

import pytest
from workbench_test_support import load_script

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_DIR = PLUGIN_ROOT / "examples" / "legacy-completed-scan"
FINALIZER = load_script("finalize_scan_contract", module_name="sarif_finalizer")


class SarifProjectionTest(TestCase):
    def setUp(self) -> None:
        self.manifest = json.loads((EXAMPLE_DIR / "scan-manifest.json").read_text())
        self.findings = json.loads((EXAMPLE_DIR / "findings.json").read_text())
        self.finding = self.findings["findings"][0]

    @pytest.mark.cross_platform
    def test_sarif_preserves_alert_identity_when_finding_details_change(self) -> None:
        finding = self.finding
        finding["extensions"] = {"candidateId": "candidate-example", "reportId": "conflicting"}
        run = FINALIZER.build_sarif(self.manifest, self.findings)["runs"][0]
        rule = run["tool"]["driver"]["rules"][0]
        result = run["results"][0]
        self.assertNotEqual(rule["name"], finding["ruleId"])
        self.assertEqual(rule["shortDescription"]["text"], rule["name"])
        self.assertIn(finding["remediation"], rule["help"]["text"])
        for field in ("findingId", "occurrenceId"):
            self.assertEqual(result["properties"][field], finding[field])
        self.assertEqual(result["properties"]["candidateId"], "candidate-example")
        for field in ("reportId", "findingTitle", "writeupPath"):
            self.assertNotIn(field, result["properties"])
        for text in (
            finding["title"],
            finding["summary"],
            *finding["remediationTests"],
            *finding["preventiveControls"],
        ):
            self.assertIn(text, result["message"]["text"])

        finding.update(
            title="A new title",
            summary="A changed summary",
            remediation="A different fix.",
            severity={"level": "critical", "score": 9.4, "scoringSystem": "CVSS:3.1"},
            taxonomy={"category": "path-traversal", "cwe": ["CWE-22", "CWE-59"]},
        )
        changed = FINALIZER.build_sarif(self.manifest, self.findings)["runs"][0]
        changed_rule = changed["tool"]["driver"]["rules"][0]
        for field in ("id", "name", "shortDescription"):
            self.assertEqual(changed_rule[field], rule[field])
        for field in ("ruleId", "ruleIndex", "locations", "partialFingerprints"):
            self.assertEqual(changed["results"][0][field], result[field])
        for field in ("findingId", "occurrenceId", "candidateId"):
            self.assertEqual(
                changed["results"][0]["properties"][field], result["properties"][field]
            )

    @pytest.mark.cross_platform
    def test_sarif_uses_the_same_evidence_coordinates_as_markdown(self) -> None:
        span = {"path": "proof.py", "startLine": 17, "endLine": 19}
        line = {"path": "proof.py", "startLine": 24}
        self.finding["rootCause"] = {
            "summary": "Read before checking the input.",
            "codeEvidence": [
                {"path": "proof.py", "location": span, "code": "read()"},
                {"path": "other.py", "startLine": 39, "location": line, "code": "check()"},
                {"path": "proof.py", "startLine": 32, "location": {}, "code": "close()"},
            ],
        }
        coverage = json.loads((EXAMPLE_DIR / "coverage.json").read_text())
        markdown = FINALIZER.report_projection.build_report_markdown(
            self.manifest, self.findings, coverage
        )
        self.assertIn("proof.py:17-19", markdown)
        self.assertIn("proof.py:24", markdown)
        self.assertIn("proof.py:32", markdown)

        run = FINALIZER.build_sarif(self.manifest, self.findings)["runs"][0]
        locations = run["results"][0]["locations"][1:]
        expected = [(17, 19), (24, 24), (32, 32)]
        for location, (start, end) in zip(locations, expected, strict=True):
            physical = location["physicalLocation"]
            self.assertEqual(physical["artifactLocation"]["uri"], "proof.py")
            self.assertEqual(physical["region"], {"startLine": start, "endLine": end})

    @pytest.mark.cross_platform
    def test_sarif_merges_shared_rule_metadata_without_mixing_results(self) -> None:
        first = copy.deepcopy(self.finding)
        first["severity"] = {"level": "low"}
        first["remediation"] = "Apply the first control."
        second = copy.deepcopy(self.finding)
        second["identity"]["instance"] = "second"
        second["severity"] = {"level": "critical", "score": 9.7, "scoringSystem": "CVSS:3.1"}
        second["taxonomy"] = {
            "category": "archive-extraction",
            "cwe": ["cwe-022", "CWE-23", "unknown"],
        }
        second["remediation"] = "Apply the second control."
        findings = {**self.findings, "findings": [first, second]}
        FINALIZER._populate_unsealed_finding_identities(self.manifest, findings)
        run = FINALIZER.build_sarif(self.manifest, findings)["runs"][0]
        self.assertEqual(
            run, FINALIZER.build_sarif(self.manifest, {"findings": [second, first]})["runs"][0]
        )
        rules = run["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 1)
        self.assertEqual(
            rules[0]["properties"],
            {
                "security-severity": "9.7",
                "tags": [
                    "archive-extraction",
                    "external/cwe/cwe-022",
                    "external/cwe/cwe-023",
                    "path-traversal",
                    "security",
                ],
            },
        )
        results = {result["properties"]["occurrenceId"]: result for result in run["results"]}
        self.assertEqual(results[first["occurrenceId"]]["level"], "note")
        for own, other in ((first, second), (second, first)):
            result = results[own["occurrenceId"]]
            self.assertIn(own["remediation"], rules[0]["help"]["markdown"])
            self.assertIn(own["remediation"], result["message"]["text"])
            self.assertNotIn(other["remediation"], result["message"]["text"])
            self.assertEqual(result["properties"]["severity"], own["severity"]["level"])
            self.assertEqual(result["ruleIndex"], 0)

    @pytest.mark.cross_platform
    def test_sarif_security_severity_mapping(self) -> None:
        for level, score, expected in (
            ("critical", None, "9.5"),
            ("high", None, "8.0"),
            ("medium", None, "5.0"),
            ("low", None, "2.0"),
            ("informational", None, None),
            ("high", 0, None),
            ("high", 6.25, "6.25"),
            ("critical", 10, "10"),
        ):
            with self.subTest(level=level, score=score):
                self.finding["severity"] = {"level": level}
                if score is not None:
                    self.finding["severity"].update(score=score, scoringSystem="CVSS:3.1")
                run = FINALIZER.build_sarif(self.manifest, self.findings)["runs"][0]
                properties = run["tool"]["driver"]["rules"][0]["properties"]
                if expected is None:
                    self.assertNotIn("security-severity", properties)
                else:
                    self.assertEqual(properties["security-severity"], expected)

    def test_sarif_normalizes_long_cwe_identifiers_as_text(self) -> None:
        for label, digits, tag in (
            ("zero-padded", "0" * 5000 + "22", "external/cwe/cwe-022"),
            ("all-zero", "0" * 5000, None),
            ("significant digits", "9" * 5000, "external/cwe/cwe-" + "9" * 5000),
        ):
            with self.subTest(label=label):
                cwe = f"CWE-{digits}"
                finding = copy.deepcopy(self.finding)
                finding["taxonomy"]["cwe"] = [cwe]
                findings = {**self.findings, "findings": [finding]}
                FINALIZER._validate_findings(self.manifest, findings)
                FINALIZER._validate_current_findings(findings, PLUGIN_ROOT / "schemas")
                FINALIZER.validate_against_schema(
                    findings, PLUGIN_ROOT / "schemas" / "findings.schema.json"
                )
                run = FINALIZER.build_sarif(self.manifest, findings)["runs"][0]
                rule = run["tool"]["driver"]["rules"][0]
                self.assertEqual(
                    rule["properties"]["tags"],
                    ([tag] if tag is not None else []) + ["path-traversal", "security"],
                )
                self.assertIn(cwe, rule["fullDescription"]["text"])
                self.assertIn(cwe, run["results"][0]["message"]["text"])
                self.assertEqual(finding["taxonomy"]["cwe"], [cwe])

    def test_sarif_preserves_cwe_tag_rules_and_original_spelling(self) -> None:
        cwes = [
            "CWE-1",
            "cWe-022",
            "CWE-00022",
            "CWE-1234",
            "CWE-0",
            "CWE-000",
            "CWE--50",
            "CWE-+51",
            " CWE-52",
            "CWE-53 ",
            "CWE-５４",
            "CWE-٥٥",
            "unknown",
        ]
        self.finding["taxonomy"]["cwe"] = cwes.copy()
        run = FINALIZER.build_sarif(self.manifest, self.findings)["runs"][0]
        rule = run["tool"]["driver"]["rules"][0]
        self.assertEqual(
            rule["properties"]["tags"],
            [
                "external/cwe/cwe-001",
                "external/cwe/cwe-022",
                "external/cwe/cwe-1234",
                "path-traversal",
                "security",
            ],
        )
        self.assertIn(f"Weaknesses: {', '.join(sorted(cwes))}.", rule["fullDescription"]["text"])
        self.assertIn(f"Weaknesses: {', '.join(cwes)}", run["results"][0]["message"]["text"])
        self.assertEqual(self.finding["taxonomy"]["cwe"], cwes)


@pytest.fixture
def sealed_scan(tmp_path):
    scan = tmp_path / "scan"
    shutil.copytree(EXAMPLE_DIR, scan)
    return scan


@pytest.mark.parametrize(
    ("status", "warnings", "success"),
    [
        ("completed", [], None),
        ("completed", ["Writeup unavailable.\nFinding retained."], True),
        ("failed", ["Failed to finish."], False),
        ("interrupted", [], False),
        ("canceled", [], False),
    ],
)
def test_sarif_execution_status_and_warnings(sealed_scan, status, warnings, success):
    path = sealed_scan / "scan-manifest.json"
    manifest = json.loads(path.read_bytes())
    manifest["scan"].update(status=status, warnings=warnings)
    path.write_text(json.dumps(manifest))
    before = {file: file.read_bytes() for file in sealed_scan.iterdir()}

    contents = FINALIZER.build_findings_export(sealed_scan, "sarif")
    run = json.loads(contents)["runs"][0]
    if success is None:
        assert "invocations" not in run
    else:
        (invocation,) = run["invocations"]
        assert invocation["executionSuccessful"] is success
        assert invocation["toolExecutionNotifications"] == [
            {"level": "warning", "message": {"text": warning}} for warning in warnings
        ]
    FINALIZER.write_sarif_projection(sealed_scan)
    assert (sealed_scan / "exports/results.sarif").read_bytes() == contents
    assert {file: file.read_bytes() for file in before} == before


@pytest.mark.parametrize("status", ["completed", "interrupted"])
def test_sarif_reports_scope_limitations_for_stopped_scans(sealed_scan, status):
    path = sealed_scan / "scan-manifest.json"
    manifest = json.loads(path.read_bytes())
    manifest["scan"]["status"] = status
    manifest["scan"].setdefault("scope", {})["limitations"] = [
        "Discovery stopped before src/upload/."
    ]
    path.write_text(json.dumps(manifest))

    run = FINALIZER.build_sarif_projection(sealed_scan)["runs"][0]
    if status == "completed":
        assert "invocations" not in run
    else:
        (invocation,) = run["invocations"]
        assert invocation["toolExecutionNotifications"] == [
            {"level": "warning", "message": {"text": "Discovery stopped before src/upload/."}}
        ]


def test_sarif_appends_unique_warnings_after_all_deferred_reasons(sealed_scan):
    coverage_path = sealed_scan / "coverage.json"
    coverage = json.loads(coverage_path.read_bytes())
    coverage["deferred"] = [
        {"id": "first", "reason": "deferred"},
        {"id": "second", "reason": "deferred"},
    ]
    coverage_path.write_text(json.dumps(coverage))
    manifest_path = sealed_scan / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    manifest["scan"]["warnings"] = ["warning", "deferred", "warning", "warning "]
    for entry in manifest["scan"]["artifacts"]:
        if entry["path"] == "coverage.json":
            entry["sha256"] = hashlib.sha256(coverage_path.read_bytes()).hexdigest()
    manifest_path.write_text(json.dumps(manifest))

    run = FINALIZER.build_sarif_projection(sealed_scan)["runs"][0]
    (invocation,) = run["invocations"]
    assert invocation["executionSuccessful"] is True
    assert [n["message"]["text"] for n in invocation["toolExecutionNotifications"]] == [
        "deferred",
        "deferred",
        "warning",
        "warning ",
    ]


@pytest.mark.parametrize("artifact_path", ["exports/results.sarif", "exports/sealed-results.sarif"])
def test_sealed_sarif_protected_from_replacement_but_exportable(sealed_scan, artifact_path):
    sarif_path = sealed_scan / "exports/results.sarif"
    sarif_path.parent.mkdir()
    sarif = FINALIZER.build_sarif_projection(sealed_scan)
    # A previously sealed export carries the scan ID in GitHub's category field.
    legacy = copy.deepcopy(sarif)
    run = legacy["runs"][0]
    run["automationDetails"] = {"id": run["properties"].pop("codexSecurityScanId")}
    compact = json.dumps(legacy, separators=(",", ":")).encode()
    sarif_path.write_bytes(compact)
    artifact = sealed_scan / artifact_path
    if artifact != sarif_path:
        os.link(sarif_path, artifact)

    manifest_path = sealed_scan / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    manifest["scan"]["artifacts"].append(
        {
            "path": artifact_path,
            "sha256": hashlib.sha256(compact).hexdigest(),
            "mediaType": "application/sarif+json",
        }
    )
    manifest_path.write_text(json.dumps(manifest))

    with pytest.raises(
        FINALIZER.SealedArtifactError, match="cannot overwrite a sealed scan artifact"
    ):
        FINALIZER.write_sarif_projection(sealed_scan)
    with redirect_stderr(io.StringIO()) as stderr:
        FINALIZER.finalize_scan(sealed_scan)
    assert stderr.getvalue() == ""
    assert sarif_path.read_bytes() == compact
    assert sarif_path.samefile(artifact)
    assert sarif["runs"][0]["properties"]["codexSecurityScanId"] == manifest["scan"]["id"]
    assert "automationDetails" not in sarif["runs"][0]
    assert json.loads(FINALIZER.build_findings_export(sealed_scan, "sarif")) == sarif
