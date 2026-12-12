"""Project sealed findings into SARIF while preserving alert identity, rule metadata, and run warnings."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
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

    @pytest.mark.cross_platform
    def test_sarif_uses_the_root_location_then_lists_distinct_source_and_evidence_spans(self):
        self.finding["locations"] = [
            {
                "path": "src/archive handlers/route.py",
                "startLine": 10,
                "role": "entrypoint/wrapper",
            },
            {"path": "./src//control.py", "startLine": 20, "role": "root_control"},
            {"path": "./src/write.py", "startLine": 30, "role": "sink"},
        ]
        sink = {"id": "duplicate", "path": "src/write.py", "startLine": 30, "code": "write()"}
        self.finding["codeEvidence"] = [
            {
                "id": "template",
                "path": "src/template.html",
                "startLine": 44,
                "endLine": 45,
                "code": "emit()",
            },
            sink,
            {
                "id": "other-span",
                "path": "src/write.py",
                "startLine": 30,
                "endLine": 31,
                "code": "write()",
            },
            {"id": "source", "path": "src/source.py", "startLine": 12, "code": "read()"},
        ]
        self.finding["code_evidence"] = [
            {"id": label, "path": path, "startLine": start, "endLine": end, "code": "legacy()"}
            for label, path, start, end in (
                ("legacy", "old.py", 37, 39),
                ("no-end", "old.py", 40, None),
                ("reversed", "old.py", 48, 47),
                ("text-end", "old.py", 59, "60"),
                ("zero", "invalid.py", 0, 1),
                ("negative", "invalid.py", -1, 1),
                ("boolean", "invalid.py", True, 1),
                ("unsafe", "../outside.py", 81, 82),
                ("source", "duplicate-id.py", 90, 91),
            )
        ]
        self.finding["rootCause"] = {
            "codeEvidence": [
                sink,
                {
                    "id": "guard",
                    "path": "guard.py",
                    "startLine": 7,
                    "endLine": 9,
                    "code": "write()",
                },
            ],
        }
        self.finding["root_cause"] = {
            "code_evidence": [
                {"location": {"path": "older guard.py", "startLine": 8}, "code": "check()"}
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "src").mkdir()
            (root / "src/control.py").write_text("\n" * 19 + "root control\n")
            sarif = FINALIZER.build_sarif(self.manifest, {"findings": [self.finding]}, root)
        (run,) = sarif["runs"]
        (result,) = run["results"]
        self.assertNotIn("relatedLocations", result)
        self.assertNotIn("check()", result["message"]["text"])
        self.assertEqual(
            result["partialFingerprints"]["primaryLocationLineHash"], "41499a4b14756ba2:1"
        )
        expected = [
            ("./src//control.py", 20, 20, "root_control"),
            ("src/archive%20handlers/route.py", 10, 10, "entrypoint/wrapper"),
            ("./src/write.py", 30, 30, "sink"),
            ("src/template.html", 44, 45, "evidence:template"),
            ("src/write.py", 30, 31, "evidence:other-span"),
            ("src/source.py", 12, 12, "evidence:source"),
            ("old.py", 37, 39, "evidence:legacy"),
            ("old.py", 40, 40, "evidence:no-end"),
            ("old.py", 48, 48, "evidence:reversed"),
            ("old.py", 59, 59, "evidence:text-end"),
            ("guard.py", 7, 9, "evidence:guard"),
            ("older%20guard.py", 8, 8, "evidence"),
        ]
        self.assertEqual(
            result["locations"],
            [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": start, "endLine": end},
                    },
                    "message": {"text": role},
                }
                for uri, start, end, role in expected
            ],
        )

    def test_sarif_only_emits_provenance_for_immutable_revision(self) -> None:
        sarif = FINALIZER.build_sarif(self.manifest, {"findings": []})
        self.assertNotIn("originalUriBaseIds", sarif["runs"][0])
        self.assertNotIn("versionControlProvenance", sarif["runs"][0])

        self.manifest["scan"]["target"]["kind"] = "git_revision"
        sarif = FINALIZER.build_sarif(self.manifest, {"findings": []})
        self.assertEqual(
            sarif["runs"][0]["versionControlProvenance"],
            [{"repositoryUri": "https://github.com/example/repo", "revisionId": "deadbeef"}],
        )

    def test_sarif_line_hash_streams_source(self) -> None:
        class ShortReads(io.StringIO):
            def read(self, size: int = -1) -> str:
                if size <= 0:
                    raise AssertionError("expected a bounded source read")
                return super().read(min(size, 3))

        with ShortReads("line 1\nline 2\n") as source:
            self.assertEqual(FINALIZER._github_line_hashes(source, {1}), {1: "a4060029c94de37e:1"})

        # Each repeated line fills a UTF-16 window. The first CRLF splits across reads.
        with ShortReads(("😀" * 50 + "\r\n") * 2) as source:
            self.assertEqual(
                FINALIZER._github_line_hashes(source, {2, 3}),
                {2: "e4a94f1d18cd866a:2", 3: "c129715d7a2bc9a3:1"},
            )


def projected_hashes(root, *sites):
    manifest = json.loads((EXAMPLE_DIR / "scan-manifest.json").read_text())
    example = json.loads((EXAMPLE_DIR / "findings.json").read_text())["findings"][0]
    findings = [
        {**example, "occurrenceId": f"occ_{i}", "locations": [{"path": path, "startLine": line}]}
        for i, (path, line) in enumerate(sites)
    ]
    results = FINALIZER.build_sarif(manifest, {"findings": findings}, root)["runs"][0]["results"]
    return [r["partialFingerprints"].get("primaryLocationLineHash") for r in results]


def test_hashes_multiple_large_files_through_the_last_line(tmp_path):
    padding = b" " * (5 * 1024 * 1024)
    (tmp_path / "large").write_bytes(padding + b"\n" * 100000 + b"source\n")
    (tmp_path / "bad-utf8").write_bytes(padding + b"invalid: \xff\n")
    assert projected_hashes(tmp_path, ("large", 100001), ("bad-utf8", 1)) == [
        "1a05dc69a29a528e:1",
        "aa45e477e7c81a6b:1",
    ]


@pytest.mark.parametrize("replacement", ["missing-root", "root-link", "leaf-link"])
def test_occurrence_hashes_follow_the_open_file_across_replacements(
    tmp_path, monkeypatch, replacement
):
    root = tmp_path / "source"
    moved = tmp_path / "moved"
    other = tmp_path / "other"
    root.mkdir()
    other.mkdir()
    (root / "file").write_text("line 1\nline 2\n")
    (other / "file").write_text("replaced 1\nreplaced 2\n")
    open_file = FINALIZER.open_scan_local_file_descriptor

    def change_after_open(*args, **kwargs):
        fd = open_file(*args, **kwargs)
        if replacement == "leaf-link":
            (root / "file").rename(moved)
            (root / "file").symlink_to(other / "file")
        elif not moved.exists():
            root.rename(moved)
            if replacement == "root-link":
                root.symlink_to(other, target_is_directory=True)
        return fd

    monkeypatch.setattr(FINALIZER, "open_scan_local_file_descriptor", change_after_open)
    assert projected_hashes(root, ("file", 1), ("./file", 2)) == [
        "a4060029c94de37e:1",
        "be45c2d33099e6f7:1",
    ]
    assert moved.exists()


def test_source_created_after_failed_capture_is_not_adopted(tmp_path, monkeypatch):
    root = tmp_path / "late"
    resolve = Path.resolve

    def create_on_miss(path, *args, **kwargs):
        try:
            return resolve(path, *args, **kwargs)
        except FileNotFoundError:
            if path == root:
                root.mkdir()
                (root / "file").write_text("source\n")
            raise

    monkeypatch.setattr(Path, "resolve", create_on_miss)
    assert projected_hashes(root, ("file", 1)) == [None]
    assert projected_hashes(root, ("file", 1)) == ["1a05dc69a29a528e:1"]


def test_unreadable_source_does_not_hide_other_fingerprints(tmp_path, monkeypatch):
    root = tmp_path / "source"
    root.mkdir()
    (root / "valid").write_text("source\n")
    damaged = root / "damaged"
    damaged.write_text("source\n")
    (root / "alias").symlink_to(root / "valid")
    read = FINALIZER._github_line_hashes

    def read_unless_damaged(handle, *args):
        if os.path.samestat(os.fstat(handle.fileno()), damaged.stat()):
            raise OSError("simulated mid-read failure")
        return read(handle, *args)

    monkeypatch.setattr(FINALIZER, "_github_line_hashes", read_unless_damaged)
    assert projected_hashes(root, ("damaged", 1), ("alias", 1), ("valid", 1)) == [
        None,
        None,
        "1a05dc69a29a528e:1",
    ]
    assert FINALIZER._open_source_file(root, "valid\0suffix") is None
    with pytest.raises(FINALIZER.ContractError, match="safe repository-relative"):
        projected_hashes(root, ("valid\0suffix", 1))


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires FIFO support")
def test_sarif_export_does_not_wait_for_a_fifo_writer(tmp_path):
    (tmp_path / "src").mkdir()
    os.mkfifo(tmp_path / "src/extract.py")
    output = subprocess.run(
        [
            sys.executable,
            FINALIZER.__file__,
            "--scan-dir",
            str(EXAMPLE_DIR),
            "--sarif-only",
            "--source-root",
            str(tmp_path),
        ],
        capture_output=True,
        check=True,
        timeout=10,
    )
    (result,) = json.loads(output.stdout)["runs"][0]["results"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/extract.py"
    assert "primaryLocationLineHash" not in result["partialFingerprints"]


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


def project_with_coverage(scan_dir, scan_changes, **coverage_changes):
    coverage_path = scan_dir / "coverage.json"
    coverage = json.loads(coverage_path.read_bytes())
    coverage.update(coverage_changes)
    coverage_path.write_text(json.dumps(coverage))
    manifest_path = scan_dir / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    manifest["scan"].update(scan_changes)
    for entry in manifest["scan"]["artifacts"]:
        if entry["path"] == "coverage.json":
            entry["sha256"] = hashlib.sha256(coverage_path.read_bytes()).hexdigest()
    manifest_path.write_text(json.dumps(manifest))
    return FINALIZER.build_sarif_projection(scan_dir)["runs"][0]


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("mode", "committed"),
    [("commit", True), ("branch_diff", True), ("working_tree", False), ("diff", False)],
)
def test_sarif_records_only_committed_diff_heads(sealed_scan, mode, committed):
    head = "b" * 40
    target = json.loads((sealed_scan / "scan-manifest.json").read_bytes())["scan"]["target"]
    target.update(kind="git_diff", baseRevision="a" * 40, headRevision=head)
    run = project_with_coverage(
        sealed_scan, {"target": target}, mode=mode, inventoryStrategy="diff"
    )
    if committed:
        assert run["versionControlProvenance"] == [
            {"repositoryUri": target["remote"], "revisionId": head}
        ]
    else:
        assert "versionControlProvenance" not in run


def test_sarif_appends_unique_warnings_after_all_deferred_reasons(sealed_scan):
    run = project_with_coverage(
        sealed_scan,
        {"warnings": ["warning", "deferred", "warning", "warning "]},
        deferred=[
            {"id": "first", "reason": "deferred"},
            {"id": "second", "reason": "deferred"},
        ],
    )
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
