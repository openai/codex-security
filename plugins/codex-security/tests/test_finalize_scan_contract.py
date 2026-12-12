"""Exercise sealing and recovery of scan bundles, including inputs that change during finalization."""

from __future__ import annotations

import copy
import csv
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import main, mock, skipIf

import pytest
from finalize_sarif_cases import FINALIZER, FinalizerSarifCases
from workbench_test_support import ScanFixtureTestCase, review_surface

EXAMPLE_DIR = Path(__file__).resolve().parent.parent / "examples" / "legacy-completed-scan"
CANONICAL_FILES = ("scan-manifest.json", "findings.json", "coverage.json")
SOURCE_EVIDENCE = {
    "id": "source",
    "label": "Source",
    "path": "src/extract.py",
    "startLine": 41,
    "code": "read_input()",
    "explanation": "Reads the input.",
}


@pytest.mark.skipif(sys.platform != "linux", reason="requires Linux address-space accounting")
def test_restoration_compares_existing_bytes_with_bounded_memory(tmp_path):
    import resource

    canonical, identity = FINALIZER.scan_root_identity(tmp_path)
    payload = b"x" * (32 * 1024 * 1024)
    artifact = tmp_path / "worker.bin"
    with artifact.open("wb") as stream:
        stream.truncate(len(payload))

    # A single read of the entire existing file would require another 32 MiB.
    pages = int(Path("/proc/self/statm").read_text().split()[0])
    limit = pages * os.sysconf("SC_PAGE_SIZE") + 8 * 1024 * 1024
    previous = resource.getrlimit(resource.RLIMIT_AS)
    resource.setrlimit(resource.RLIMIT_AS, (limit, previous[1]))
    try:
        FINALIZER.write_scan_local_bytes(
            canonical, artifact.name, payload, expected_root_identity=identity
        )
    finally:
        resource.setrlimit(resource.RLIMIT_AS, previous)
    assert artifact.read_bytes() == payload


class FinalizeScanContractTest(FinalizerSarifCases, ScanFixtureTestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.scan_dir = Path(self.temp_dir.name).resolve() / "scan"
        self.scan_dir.mkdir(mode=0o700)
        self.manifest = json.loads((EXAMPLE_DIR / "scan-manifest.json").read_text(encoding="utf-8"))
        scan = self.manifest["scan"]
        scan["id"] = "scan_001"
        scan.pop("sealedAt")
        scan.pop("artifacts")
        scan["scope"]["includePaths"] = ["src/"]
        scan["target"]["snapshotDigest"] = "codex-security-snapshot/v1:sha256:" + "0" * 64
        self.findings = json.loads((EXAMPLE_DIR / "findings.json").read_text(encoding="utf-8"))
        self.finding = self.findings["findings"][0]
        for field in (
            "findingId",
            "occurrenceId",
            "fingerprints",
            "remediationTests",
            "preventiveControls",
        ):
            self.finding.pop(field)
        self.findings["scanId"] = "scan_001"
        self.findings["findings"] = [copy.deepcopy(self.finding)]
        self.coverage = json.loads((EXAMPLE_DIR / "coverage.json").read_text(encoding="utf-8"))
        self.coverage["scanId"] = "scan_001"
        self.coverage["includePaths"] = ["src/"]

    def write_sealed_scan(self) -> tuple[dict, dict, dict]:
        self.write_scan()
        return FINALIZER.finalize_scan(self.scan_dir)

    def seal_and_read_json(self, name: str) -> dict:
        self.write_sealed_scan()
        return self.read_json(name)

    @skipIf(os.name == "nt", "POSIX control-character path fixture")
    def test_missing_directory_escapes_terminal_controls(self) -> None:
        path = self.scan_dir.parent / "missing\x1b[31m\x9b2J"
        result = self.run_finalizer("--scan-dir", str(path))
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("\x1b", result.stderr)
        self.assertNotIn("\x9b", result.stderr)
        self.assertIn(r"missing\x1b[31m\x9b2J", result.stderr)

    def test_cli_rejects_non_string_status_in_sealed_manifest(self) -> None:
        manifest = self.seal_and_read_json("scan-manifest.json")
        manifest["scan"]["status"] = {"outcome": "completed"}
        self.write_json("scan-manifest.json", manifest)
        result = self.run_finalizer()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("manifest.scan.status", result.stderr)

    def test_inline_review_is_checked_before_projection(self) -> None:
        shutil.copytree(EXAMPLE_DIR.parent / "completed-scan", self.scan_dir, dirs_exist_ok=True)
        manifest = self.read_json("scan-manifest.json")
        scan = manifest["scan"]
        for fields, args, error in (
            ({"review": []}, ("--export-format", "sarif"), "manifest.scan.review"),
            ({"reviewState": None}, (), "manifest.scan.reviewState"),
            ({"reviewState": {"explicitExclusions": [{}]}}, (), "explicitExclusions[0].pattern"),
            ({"artifacts": [], "review": {"excludedPaths": 1}}, (), "review.excludedPaths"),
        ):
            with self.subTest(fields=fields):
                manifest["scan"] = scan | fields
                self.write_json("scan-manifest.json", manifest)
                result = self.run_finalizer(*args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(error, result.stderr)
                self.assertEqual(result.stdout, "")

    def test_cli_resolves_noncanonical_scan_directory_arguments(self) -> None:
        self.write_scan()
        for spelling in (
            self.scan_dir.name,
            str(self.scan_dir / ".." / self.scan_dir.name),
        ):
            with self.subTest(spelling=spelling):
                result = self.run_finalizer("--scan-dir", spelling, cwd=self.scan_dir.parent)
                self.assertEqual(result.returncode, 0, result.stderr)

    @skipIf(os.name == "nt", "POSIX directory alias fixture")
    def test_cli_resolves_scan_directory_symlink(self) -> None:
        self.write_scan()
        with tempfile.TemporaryDirectory() as directory:
            alias = Path(directory) / "alias"
            alias.symlink_to(self.scan_dir, target_is_directory=True)
            result = self.run_finalizer("--scan-dir", str(alias))
            self.assertEqual(result.returncode, 0, result.stderr)

    @skipIf(os.name == "nt", "POSIX source filenames")
    def test_sarif_hashes_source_names_that_are_not_portable_artifact_names(self) -> None:
        source_root = self.scan_dir / "source"
        for name in ("aux.c", "con.py", "src/a:b.c", "é:helper.ts", "what?.md", " ", "\u00a0"):
            with self.subTest(name=name):
                source = source_root / name
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_text("synthetic_source()\n")
                self.findings["findings"][0]["locations"] = [{"path": name, "startLine": 1}]
                self.write_scan()
                FINALIZER.finalize_scan(self.scan_dir, source_root=source_root)
                sarif = json.loads((self.scan_dir / "exports/results.sarif").read_text())
                self.assertIn(
                    "primaryLocationLineHash", sarif["runs"][0]["results"][0]["partialFingerprints"]
                )
                with self.assertRaises(FINALIZER.ContractError):
                    FINALIZER.open_scan_local_file_descriptor(source_root, name, "artifact")

    def run_finalizer(
        self, *args: str, cwd: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(Path(FINALIZER.__file__)),
                "--scan-dir",
                str(self.scan_dir),
                *args,
            ],
            capture_output=True,
            text=True,
            check=False,
            cwd=cwd,
        )

    def assert_finalization_fails(self, message: str) -> None:
        with self.assertRaisesRegex(FINALIZER.ContractError, message):
            FINALIZER.finalize_scan(self.scan_dir)

    def write_scan(self) -> None:
        self.write_json("scan-manifest.json", self.manifest)
        self.write_json("findings.json", self.findings)
        self.write_json("coverage.json", self.coverage)
        (self.scan_dir / "report.md").write_text("# Existing report\n", encoding="utf-8")

    def prepare_recovery(self, status: str):
        self.write_scan()
        return FINALIZER._prepare_scan_finalization(
            self.scan_dir,
            completion_binding={**self.completion_binding(), "status": status},
            recover_unsealed=True,
        )

    def completion_binding(self) -> dict[str, object]:
        return {
            "scanId": "scan_001",
            "startedAt": "2026-05-31T18:00:00Z",
            "completedAt": "2026-05-31T18:10:00Z",
            "producer": {"name": "codex-security-plugin", "version": "0.1.0"},
            "target": {
                "targetId": "target_sha256_example",
                "displayName": "example/repo",
                "revision": "deadbeef",
                "snapshotDigest": "codex-security-snapshot/v1:sha256:" + "0" * 64,
            },
            "allowedTargetKinds": ["git_worktree"],
            "scope": {"includePaths": ["src/"], "excludePaths": []},
            "coverageMode": "repository",
        }

    def sarif_finding(self, fingerprint: str, suffix: str = "example") -> dict:
        finding = copy.deepcopy(self.finding)
        finding["findingId"] = f"csf_{suffix}"
        finding["occurrenceId"] = f"occ_{suffix}"
        finding["fingerprints"] = {"primary": fingerprint}
        return finding

    def write_line_hash_source(self) -> Path:
        source_root = self.scan_dir / "source"
        source_path = source_root / "src" / "extract.py"
        source_path.parent.mkdir(parents=True)
        source_path.write_text(
            "\n".join(f"line {index}" for index in range(1, 60)), encoding="utf-8"
        )
        return source_root

    def sarif_result(self, finding: dict, source_root: Path) -> dict:
        return FINALIZER.build_sarif(self.manifest, {"findings": [finding]}, source_root)["runs"][
            0
        ]["results"][0]

    def project_csv(self) -> csv.DictReader:
        finding = {**self.finding, "findingId": "csf_example", "occurrenceId": "occ_example"}
        contents = FINALIZER.build_csv_projection({"findings": [finding]}, self.coverage)
        return csv.DictReader(io.StringIO(contents.decode("utf-8"), newline=""))

    def test_avit_reuses_template_columns_and_maps_findings_individually(self) -> None:
        template = self.scan_dir.parent / "app.csv"
        headers = [
            *FINALIZER.servicenow_avit.AVIT_APP_FIELDS,
            *(name.upper() for name in FINALIZER.servicenow_avit.AVIT_FINDING_FIELDS),
            "Release",
        ]
        defaults = dict.fromkeys(FINALIZER.servicenow_avit.AVIT_APP_FIELDS, "Example")
        defaults.update({"Release": "v1, beta", "Application": "Billing", "CWE CATEGORY": "stale"})
        with template.open("w", encoding="utf-8-sig", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=headers)
            writer.writeheader()
            writer.writerows([{}, defaults, {"Application": "  "}])
        first = self.findings["findings"][0]
        first["locations"] = [{"path": "src/report.py", "startLine": 7, "endLine": 13}]
        first["taxonomy"]["cwe"] = ["=bad", "CWE-" + "9" * 252, "cwe-22"]
        self.findings["findings"].append(
            {
                **first,
                "identity": {**first["identity"], "instance": "second"},
                "locations": [{"path": "src/queue.py", "startLine": 8}],
                "taxonomy": {**first["taxonomy"], "cwe": []},
                "severity": {**first["severity"], "level": "informational"},
                "summary": "x" * 1200,
                "attackPath": {"steps": ["=Read the cell", "Inspect the result."]},
            }
        )
        _, findings, _ = self.write_sealed_scan()
        contents = FINALIZER.build_findings_export(
            self.scan_dir, "servicenow-avit", avit_template=template
        )
        reader = csv.DictReader(io.StringIO(contents.decode(), newline=""))
        self.assertEqual(reader.fieldnames, headers)
        a, b = reader
        self.assertEqual(a["STEPS TO REPRODUCE"], "")
        self.assertEqual((a["CWE CATEGORY"], a["VULNERABILITY ID"]), ("CWE-22", ""))
        self.assertEqual(
            (b["CWE CATEGORY"], b["VULNERABILITY ID"]), ("", findings["findings"][1]["findingId"])
        )
        self.assertEqual(b["RISK RATING"], "None")
        self.assertEqual(b["STEPS TO REPRODUCE"], "'=Read the cell\nInspect the result.")
        self.assertEqual(
            a["TECHNICAL DETAILS"].splitlines()[0],
            f"{findings['findings'][0]['findingId']} | src/report.py:7-13",
        )
        self.assertEqual(
            b["TECHNICAL DETAILS"].splitlines()[0],
            f"{findings['findings'][1]['findingId']} | src/queue.py:8",
        )
        self.assertEqual(len(b["TECHNICAL DETAILS"]), 1000)
        for row in (a, b):
            self.assertEqual((row["Application"], row["Release"]), ("Billing", "v1, beta"))

        with template.open("a", encoding="utf-8", newline="") as file:
            csv.writer(file).writerow(["unexpected second row"])
        with self.assertRaisesRegex(FINALIZER.ContractError, "one application row"):
            FINALIZER.build_findings_export(
                self.scan_dir, "servicenow-avit", avit_template=template
            )

    def write_sealed_receipt_scan(self, receipt_ref: str) -> Path:
        self.coverage["surfaces"][0]["receiptRefs"] = [receipt_ref]
        self.write_scan()
        receipt_path = self.scan_dir / receipt_ref
        receipt_path.parent.mkdir(parents=True)
        receipt_path.write_text('{"status":"reviewed"}\n', encoding="utf-8")
        FINALIZER.finalize_scan(self.scan_dir)
        return receipt_path

    def scan_file_bytes(self, *names: str) -> dict[str, bytes]:
        return {name: (self.scan_dir / name).read_bytes() for name in names}

    def test_finalize_seals_manifest_deterministically(self) -> None:
        manifest, findings, _ = self.write_sealed_scan()
        self.assertEqual(manifest["scan"]["completedAt"], "2026-05-31T18:09:00Z")
        self.assertEqual(
            [artifact["path"] for artifact in manifest["scan"]["artifacts"]],
            ["findings.json", "coverage.json"],
        )
        result = self.read_json("exports/results.sarif")["runs"][0]["results"][0]
        self.assertNotIn("primaryLocationLineHash", result["partialFingerprints"])
        self.assertEqual(
            result["partialFingerprints"]["codexSecurity/v1"],
            findings["findings"][0]["fingerprints"]["primary"],
        )

        before = self.scan_file_bytes(*CANONICAL_FILES, "exports/results.sarif")
        with mock.patch.dict(os.environ, {"CODEX_SECURITY_STARTED_AT": "not-a-timestamp"}):
            FINALIZER.finalize_scan(self.scan_dir)
        self.assertEqual(self.scan_file_bytes(*before), before)

    def test_finalizes_canonical_document_beyond_previous_size_limit(self) -> None:
        self.manifest["metadata"] = "x" * (16 * 1024 * 1024)
        manifest, _, _ = self.write_sealed_scan()

        self.assertEqual(len(manifest["metadata"]), 16 * 1024 * 1024)

    def test_reads_schema_beyond_previous_size_limit(self) -> None:
        schema = self.scan_dir / "large.schema.json"
        schema.write_text(json.dumps({"description": "x" * (4 * 1024 * 1024)}))

        self.assertEqual(len(FINALIZER._read_json(schema)["description"]), 4 * 1024 * 1024)

    def test_finalizes_json_beyond_previous_nesting_limit(self) -> None:
        nested: list[object] | int = 0
        for _ in range(258):
            nested = [nested]
        self.findings["findings"][0]["extensions"]["nested"] = nested
        _, findings, _ = self.write_sealed_scan()

        self.assertEqual(findings["findings"][0]["extensions"]["nested"], nested)

    def test_rejects_unsafe_canonical_json_values_without_reflecting_keys(self) -> None:
        marker = "DO_NOT_REFLECT_PRIVATE_JSON_KEY"
        for payload, reason in (
            ({marker: 1 << 53}, "unsafe integer-valued JSON numbers"),
            ({marker: float(1 << 53)}, "unsafe integer-valued JSON numbers"),
            ({marker: 1e20}, "unsafe integer-valued JSON numbers"),
            ({marker: float("inf")}, "non-finite JSON numbers"),
            ({marker: "bad-" + chr(0xD800)}, "well-formed Unicode"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(FINALIZER.ContractError, reason) as raised:
                    FINALIZER._contract_json_bytes("findings.json", payload)
                self.assertNotIn(marker, str(raised.exception))

    def test_stops_traversing_json_after_first_invalid_value(self) -> None:
        class WideArray(list):
            def __iter__(self):
                yield 1 << 53
                raise AssertionError("read beyond the invalid item")

        with self.assertRaisesRegex(FINALIZER.ContractError, "unsafe integer-valued JSON"):
            FINALIZER._require_safe_json_value(WideArray(), "findings.json")

    def test_rejects_non_object_contract_documents_before_traversing_them(self) -> None:
        self.write_scan()
        self.write_json("findings.json", [1 << 53])
        self.assert_finalization_fails("expected a JSON object")

    def test_sealed_rerun_rejects_malformed_unicode_extensions_without_mutating_files(self) -> None:
        findings = self.seal_and_read_json("findings.json")
        findings["findings"][0]["extensions"]["note"] = "bad-" + chr(0xD800)
        self.rewrite_sealed_artifact("findings.json", findings)
        before = {
            path.name: path.read_bytes() for path in self.scan_dir.iterdir() if path.is_file()
        }

        self.assert_finalization_fails("well-formed Unicode")

        after = {path.name: path.read_bytes() for path in self.scan_dir.iterdir() if path.is_file()}
        self.assertEqual(before, after)

    def test_sealed_rerun_preserves_existing_document_bytes(self) -> None:
        findings = self.seal_and_read_json("findings.json")
        findings["findings"][0]["summary"] = "é" * 128
        compact = (json.dumps(findings, ensure_ascii=False, separators=(",", ":")) + "\n").encode(
            "utf-8"
        )
        path = self.scan_dir / "findings.json"
        path.write_bytes(compact)
        manifest = self.read_json("scan-manifest.json")
        for artifact in manifest["scan"]["artifacts"]:
            if artifact["path"] == "findings.json":
                artifact["sha256"] = hashlib.sha256(compact).hexdigest()
                break
        self.write_json("scan-manifest.json", manifest)
        self.assertGreater(len(FINALIZER._json_bytes(findings)), len(compact))

        _, accepted, _ = FINALIZER.finalize_scan(self.scan_dir)

        self.assertEqual(accepted, findings)
        self.assertEqual(path.read_bytes(), compact)

    @pytest.mark.cross_platform
    def test_sealed_legacy_coverage_remains_readable_and_unchanged(self) -> None:
        _, _, coverage = self.write_sealed_scan()
        coverage["completeness"] = "partial"
        self.rewrite_sealed_artifact("coverage.json", coverage)
        original = self.scan_file_bytes(*CANONICAL_FILES)

        _, _, retained = FINALIZER.finalize_scan(self.scan_dir)

        self.assertEqual(retained["completeness"], "partial")
        self.assertEqual(self.scan_file_bytes(*CANONICAL_FILES), original)

    def assert_sealed_findings_preserved(self, findings: dict) -> None:
        self.rewrite_sealed_artifact("findings.json", findings)
        before = self.scan_file_bytes(*CANONICAL_FILES)
        _, accepted, _ = FINALIZER.finalize_scan(self.scan_dir)
        self.assertEqual(accepted, findings)
        self.assertEqual(self.scan_file_bytes(*CANONICAL_FILES), before)

    @pytest.mark.cross_platform
    def test_sealed_rerun_and_export_preserve_legacy_evidence(self) -> None:
        findings = self.seal_and_read_json("findings.json")
        finding = findings["findings"][0]
        finding["codeEvidence"] = [SOURCE_EVIDENCE]
        finding["code_evidence"] = [
            None,
            {"id": "", "code": "no_id()"},
            {"id": "missing-code"},
            {"id": "empty-code", "code": ""},
            {"id": "source", "code": "shadowed_source()"},
            {"id": "legacy", "code": "first_source()", "path": None},
            {"id": "legacy", "code": "duplicate_source()"},
        ]
        refs = [None, "", 42, "legacy", "missing"]
        finding["rootCause"] = {
            "summary": "Root cause.",
            "code": "root()",
            "language": "python",
            "evidenceRefs": ["source", "legacy", "missing"],
        }
        finding["validation"] = {"evidenceRefs": refs, "evidence_refs": ["missing"]}
        finding["attackPath"] = {
            "evidence_refs": ["missing"],
            "dataFlow": {"evidenceRefs": ["missing"]},
            "dataflow": {"evidence_refs": refs},
        }
        self.assert_sealed_findings_preserved(findings)
        self.assertEqual(
            json.loads(FINALIZER.build_findings_export(self.scan_dir, "json")), findings
        )

    def test_unsealed_scan_rejects_malformed_legacy_evidence_references(self) -> None:
        self.findings["findings"][0]["validation"] = {"evidenceRefs": [None]}
        self.write_scan()

        self.assert_finalization_fails(r"validation\.evidenceRefs: expected strings")

    @pytest.mark.cross_platform
    def test_sealed_rerun_rejects_nullable_canonical_evidence_catalog(self) -> None:
        findings = self.seal_and_read_json("findings.json")
        findings["findings"][0]["codeEvidence"] = None
        self.rewrite_sealed_artifact("findings.json", findings)

        self.assert_finalization_fails(r"codeEvidence: expected (?:an |schema type )?array")

    def test_accepts_custom_schema_beyond_previous_complexity_limits(self) -> None:
        schema = {
            "type": "object",
            "allOf": [{"type": "object"}] * 129,
            "properties": {
                **{f"property_{index}": {} for index in range(4097)},
                "name": {"type": "string", "pattern": "^a+$"},
            },
        }
        path = self.scan_dir / "custom.schema.json"
        path.write_text(json.dumps(schema), encoding="utf-8")

        FINALIZER.validate_against_schema({"name": "aaa"}, path)

    def test_allows_schema_properties_named_like_validation_keywords(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "$ref": {"type": "string"},
                "pattern": {"type": "string"},
                "uniqueItems": {"type": "boolean"},
            },
        }
        path = self.scan_dir / "custom.schema.json"
        path.write_text(json.dumps(schema), encoding="utf-8")

        FINALIZER.validate_against_schema(
            {"$ref": "value", "pattern": "^(a+)+$", "uniqueItems": True},
            path,
        )

    def test_finalize_normalizes_unsealed_deep_inventory_strategy_alias(self) -> None:
        self.coverage["mode"] = "deep_repository"
        self.coverage["inventoryStrategy"] = "deep_repository_repeated_discovery"
        self.write_scan()

        _, _, coverage = FINALIZER.finalize_scan(
            self.scan_dir,
            expected_coverage_mode="deep_repository",
        )

        self.assertEqual(coverage["inventoryStrategy"], "repository")
        self.assertEqual(self.read_json("coverage.json")["inventoryStrategy"], "repository")

    def test_finalize_rejects_deep_inventory_strategy_alias_outside_deep(self) -> None:
        for expected_mode in ("repository", "scoped_path"):
            with self.subTest(expected_mode=expected_mode):
                self.coverage["mode"] = expected_mode
                self.coverage["inventoryStrategy"] = "deep_repository_repeated_discovery"
                self.write_scan()

                with self.assertRaisesRegex(
                    FINALIZER.ContractError,
                    "coverage.schema.inventoryStrategy: unsupported value",
                ):
                    FINALIZER.finalize_scan(
                        self.scan_dir,
                        expected_coverage_mode=expected_mode,
                    )

    def test_finalize_rejects_unknown_inventory_without_selected_deep_mode(self) -> None:
        self.coverage["mode"] = "deep_repository"
        self.coverage["inventoryStrategy"] = "deep_repository_repeated_discovery_v2"
        self.write_scan()

        self.assert_finalization_fails("coverage.schema.inventoryStrategy: unsupported value")

    def test_finalize_rejects_sealed_deep_inventory_strategy_alias(self) -> None:
        self.coverage["mode"] = "deep_repository"
        self.write_scan()
        FINALIZER.finalize_scan(
            self.scan_dir,
            expected_coverage_mode="deep_repository",
        )
        coverage = self.read_json("coverage.json")
        coverage["inventoryStrategy"] = "deep_repository_repeated_discovery"
        self.rewrite_sealed_artifact("coverage.json", coverage)

        with self.assertRaisesRegex(
            FINALIZER.ContractError,
            "coverage.schema.inventoryStrategy: unsupported value",
        ):
            FINALIZER.finalize_scan(
                self.scan_dir,
                expected_coverage_mode="deep_repository",
            )

    def test_finalize_allows_diff_and_deep_findings_without_optional_documents(self) -> None:
        for coverage_mode, inventory_strategy in (
            ("diff", "diff"),
            ("deep_repository", "repository"),
        ):
            with self.subTest(coverage_mode=coverage_mode):
                self.coverage["mode"] = coverage_mode
                self.coverage["inventoryStrategy"] = inventory_strategy
                self.write_scan()

                manifest, findings, coverage = FINALIZER.finalize_scan(
                    self.scan_dir,
                    expected_coverage_mode=coverage_mode,
                )

                self.assertEqual(coverage["mode"], coverage_mode)
                self.assertNotIn("hardening", manifest["scan"])
                self.assertNotIn("writeup", findings["findings"][0])
                self.assertTrue((self.scan_dir / "report.md").is_file())

    def test_finalize_requires_linked_writeup_to_be_regular_scan_local_file(self) -> None:
        report_path = "findings/archive-extraction/archive-extraction.md"
        self.findings["findings"][0]["writeup"] = {"reportPath": report_path}
        self.write_scan()

        self.assert_finalization_fails("expected a file inside")

        with self.assertRaisesRegex(FINALIZER.ContractError, "expected a file inside"):
            FINALIZER._prepare_scan_finalization(
                self.scan_dir, finding_scope=[("unrelated", False)]
            )

        writeup_path = self.scan_dir / report_path
        writeup_path.parent.mkdir(parents=True)
        writeup_path.mkdir()
        self.assert_finalization_fails("regular non-symlink file")

        writeup_path.rmdir()
        writeup_path.write_text("# Archive extraction\n", encoding="utf-8")
        FINALIZER.finalize_scan(self.scan_dir)
        writeup_path.unlink()
        self.assert_finalization_fails("expected a file inside")
        sealed_files = self.scan_file_bytes(*CANONICAL_FILES)
        with self.assertRaises(FINALIZER.ContractError):
            FINALIZER._prepare_scan_finalization(self.scan_dir, allow_missing_writeups=True)
        self.assertEqual(self.scan_file_bytes(*CANONICAL_FILES), sealed_files)

    def test_finalize_requires_hardening_portfolio_to_be_regular_scan_local_file(self) -> None:
        portfolio_path = "hardening/hardening.md"
        self.manifest["scan"]["hardening"] = {"portfolioPath": portfolio_path}
        self.write_scan()

        self.assert_finalization_fails("expected a file inside")

        portfolio = self.scan_dir / portfolio_path
        portfolio.parent.mkdir(parents=True)
        portfolio.mkdir()
        self.assert_finalization_fails("regular non-symlink file")

        portfolio.rmdir()
        portfolio.write_text("# Structural hardening\n", encoding="utf-8")
        FINALIZER.finalize_scan(self.scan_dir)
        portfolio.unlink()
        self.assert_finalization_fails("expected a file inside")

    def test_rerun_regenerates_sarif_projection_without_mutating_seal(self) -> None:
        self.write_sealed_scan()
        first_manifest = (self.scan_dir / "scan-manifest.json").read_bytes()

        source_root = self.write_line_hash_source()
        FINALIZER.finalize_scan(self.scan_dir, source_root=source_root)

        self.assertEqual(first_manifest, (self.scan_dir / "scan-manifest.json").read_bytes())
        sarif = self.read_json("exports/results.sarif")
        result = sarif["runs"][0]["results"][0]
        self.assertIn("primaryLocationLineHash", result["partialFingerprints"])

    def test_sarif_export_failure_does_not_fail_finalization(self) -> None:
        self.write_scan()
        with tempfile.TemporaryDirectory() as external_dir:
            (self.scan_dir / "exports").symlink_to(external_dir, target_is_directory=True)
            stderr = io.StringIO()
            with mock.patch("sys.stderr", stderr):
                FINALIZER.finalize_scan(self.scan_dir)
            self.assertIn("automatic SARIF", stderr.getvalue())
            self.assertIn(
                "Run `codex-security export <scan-dir> --export-format sarif` to retry.",
                stderr.getvalue(),
            )
            with self.assertRaisesRegex(FINALIZER.ContractError, "inside the scan directory"):
                FINALIZER.write_sarif_projection(self.scan_dir)
            self.assertFalse((Path(external_dir) / "results.sarif").exists())
            manifest = self.read_json("scan-manifest.json")
            self.assertEqual(manifest["scan"]["completedAt"], "2026-05-31T18:09:00Z")

    def test_sarif_cli_alias_exports_to_stdout_or_external_file_from_read_only_scan(self) -> None:
        self.write_sealed_scan()
        sarif_path = self.scan_dir / "exports" / "results.sarif"
        expected = sarif_path.read_bytes()
        sarif_path.unlink()
        sarif_path.parent.rmdir()
        canonical = self.scan_file_bytes(*CANONICAL_FILES, "report.md")
        output = self.scan_dir.parent / "results.sarif"
        self.scan_dir.chmod(0o500)
        try:
            stdout = self.run_finalizer("--sarif-only")
            to_file = self.run_finalizer("--sarif-only", "--sarif-output", str(output))
        finally:
            self.scan_dir.chmod(0o700)

        self.assertEqual(stdout.returncode, 0, stdout.stderr)
        self.assertEqual(json.loads(stdout.stdout), json.loads(expected))
        self.assertEqual(to_file.returncode, 0, to_file.stderr)
        self.assertEqual(to_file.stdout, "")
        self.assertEqual(output.read_bytes(), expected)
        self.assertFalse(sarif_path.parent.exists())
        self.assertEqual(canonical, self.scan_file_bytes(*canonical))

    def test_export_entrypoint_writes_json_csv_and_sarif_without_mutating_a_sealed_scan(
        self,
    ) -> None:
        self.finding["title"] = "=Unsafe archive extraction"
        self.finding["locations"] = [
            {"path": "src/support.py", "startLine": 4, "role": "supporting_evidence"},
            {"path": "src/extract.py", "startLine": 41, "endLine": 44, "role": "root_control"},
        ]
        self.findings["findings"] = [copy.deepcopy(self.finding)]
        self.write_sealed_scan()
        canonical = self.scan_file_bytes(*CANONICAL_FILES, "report.md")

        for export_format in ("json", "csv", "sarif"):
            with self.subTest(export_format=export_format):
                result = subprocess.run(
                    [
                        sys.executable,
                        str(Path(FINALIZER.__file__)),
                        "--scan-dir",
                        str(self.scan_dir),
                        "--export-format",
                        export_format,
                    ],
                    capture_output=True,
                    check=False,
                )

                self.assertEqual(result.returncode, 0, result.stderr.decode())
                if export_format == "json":
                    self.assertEqual(result.stdout, canonical["findings.json"])
                elif export_format == "csv":
                    reader = csv.DictReader(io.StringIO(result.stdout.decode(), newline=""))
                    self.assertEqual(
                        reader.fieldnames,
                        [
                            "occurrence_id",
                            "finding_id",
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
                        ],
                    )
                    row = next(reader)
                    self.assertEqual(row["title"], "'=Unsafe archive extraction")
                    self.assertEqual(row["status"], "open")
                    self.assertEqual(row["path"], "src/extract.py")
                    self.assertEqual(row["start_line"], "41")
                    self.assertEqual(row["end_line"], "44")
                else:
                    sarif = json.loads(result.stdout)
                    self.assertEqual(sarif["version"], "2.1.0")
                    rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
                    self.assertEqual(rule["id"], self.finding["ruleId"])
                    self.assertIn(self.finding["remediation"], rule["help"]["markdown"])
                    self.assertEqual(rule["properties"]["security-severity"], "8.1")
                    self.assertIn("external/cwe/cwe-022", rule["properties"]["tags"])
                self.assertEqual(
                    canonical,
                    self.scan_file_bytes(*canonical),
                )

    @pytest.mark.cross_platform
    def test_informational_report_note_preserves_sealed_findings_and_exports(self) -> None:
        self.findings["findings"][0]["severity"]["level"] = "informational"
        self.write_sealed_scan()
        canonical = self.scan_file_bytes(*CANONICAL_FILES)
        report_path = self.scan_dir / "report.md"
        first_report = report_path.read_bytes()
        self.assertIn(b"This report omits details for 1 informational finding.", first_report)
        self.assertEqual(
            self.read_json("findings.json")["findings"][0]["severity"]["level"],
            "informational",
        )

        sarif = json.loads(FINALIZER.build_findings_export(self.scan_dir, "sarif"))
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "note")
        rows = list(
            csv.DictReader(
                io.StringIO(FINALIZER.build_findings_export(self.scan_dir, "csv").decode())
            )
        )
        self.assertEqual([row["severity"] for row in rows], ["informational"])

        report_path.write_text("stale report", encoding="utf-8")
        FINALIZER.finalize_scan(self.scan_dir)
        self.assertEqual(first_report, report_path.read_bytes())
        self.assertEqual(canonical, self.scan_file_bytes(*CANONICAL_FILES))

    def test_scoped_deep_csv_export_keeps_candidate_and_single_line_location(self) -> None:
        self.coverage["mode"] = "scoped_path"
        self.finding["extensions"] = {"candidateId": "DSS-146", "reportId": "DSS-146-rogue"}
        self.finding["locations"] = [{"path": "src/extract.py", "startLine": 41, "role": "sink"}]
        reader = self.project_csv()
        self.assertIn("candidate_id", reader.fieldnames or [])
        row = next(reader)
        self.assertEqual(row["candidate_id"], "DSS-146")
        self.assertNotIn("report_id", row)
        self.assertEqual(row["start_line"], "41")
        self.assertEqual(row["end_line"], "41")

    def test_scoped_deep_csv_export_uses_legacy_candidate_id_fallbacks(self) -> None:
        for field, coverage_mode in (
            ("reportId", "scoped_path"),
            ("ledgerRowId", "deep_repository"),
        ):
            with self.subTest(field=field):
                self.coverage["mode"] = coverage_mode
                self.finding["extensions"] = {field: f"legacy-{field}"}
                reader = self.project_csv()
                self.assertIn("candidate_id", reader.fieldnames or [])
                self.assertEqual(next(reader)["candidate_id"], f"legacy-{field}")

    def test_deep_csv_candidate_selection_preserves_precedence_and_unicode_whitespace(self) -> None:
        self.coverage["mode"] = "deep_repository"
        for provenance, candidate, report, ledger, identity, exported in (
            ("provenance", "candidate", "report", "ledger", "provenance", "provenance"),
            ("\ufeff", "candidate", "report", "ledger", "candidate", "candidate"),
            ("\ufeff", "\ufeff", "report", "ledger", "report", "report"),
            ("\ufeff", "\ufeff", "\ufeff", "ledger", "ledger", "ledger"),
            ("\ufeff", "\ufeff", "\ufeff", "\ufeff", None, "\ufeff"),
            ("\u0085", "candidate", "report", "ledger", "\u0085", "\u0085"),
        ):
            with self.subTest(identity=identity, exported=exported):
                self.finding["provenance"]["candidateId"] = provenance
                self.finding["extensions"] = {
                    "candidateId": candidate,
                    "reportId": report,
                    "ledgerRowId": ledger,
                }
                self.assertEqual(FINALIZER.finding_candidate_id(self.finding), identity)
                self.assertEqual(next(self.project_csv())["candidate_id"], exported)

    def test_scoped_csv_export_does_not_classify_ordinary_ledger_ids_as_deep(self) -> None:
        self.coverage["mode"] = "scoped_path"
        self.finding["extensions"] = {"ledgerRowId": "SCAN-001-parser"}
        reader = self.project_csv()
        self.assertNotIn("candidate_id", reader.fieldnames or [])

    def test_csv_export_escapes_newline_and_full_width_formula_prefixes(self) -> None:
        self.finding["title"] = "\n=1+1"
        self.finding["summary"] = "＝1+1"
        self.finding["remediation"] = " \t＋1+1"
        row = next(self.project_csv())
        self.assertEqual(row["title"], "'\n=1+1")
        self.assertEqual(row["summary"], "'＝1+1")
        self.assertEqual(row["remediation"], "' \t＋1+1")

    def test_export_when_legacy_schema_allows_missing_deferred(self) -> None:
        del self.coverage["deferred"]
        self.write_scan()
        schemas = shutil.copytree(
            EXAMPLE_DIR.parents[1] / "schemas", self.scan_dir.parent / "schemas"
        )
        path = schemas / "coverage.schema.json"
        schema = json.loads(path.read_bytes())
        schema["required"].remove("deferred")
        path.write_text(json.dumps(schema), encoding="utf-8")

        FINALIZER.finalize_scan(self.scan_dir, schema_dir=schemas)

        run = self.read_json("exports/results.sarif")["runs"][0]
        self.assertEqual(len(run["results"]), 1)
        self.assertNotIn("invocations", run)
        exported = FINALIZER.build_findings_export(self.scan_dir, "json", schema_dir=schemas)
        self.assertEqual(exported, (self.scan_dir / "findings.json").read_bytes())

    def test_exports_reject_unsealed_and_tampered_scans(self) -> None:
        self.write_scan()
        for export_format in ("json", "csv"):
            with self.subTest(export_format=export_format, state="unsealed"):
                with self.assertRaisesRegex(
                    FINALIZER.ContractError,
                    f"{export_format.upper()} export requires a sealed scan",
                ):
                    FINALIZER.build_findings_export(self.scan_dir, export_format)

        sarif_path = self.scan_dir / "exports" / "results.sarif"
        result = self.run_finalizer("--export-format", "sarif", "--export-output", str(sarif_path))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SARIF projection requires a sealed scan", result.stderr)
        self.assertFalse(sarif_path.parent.exists())

        FINALIZER.finalize_scan(self.scan_dir)
        sarif_path.unlink()
        self.write_json("findings.json", {"changed": True})
        for export_format in ("json", "csv"):
            with self.subTest(export_format=export_format, state="tampered"):
                with self.assertRaisesRegex(FINALIZER.ContractError, "sealed artifact changed"):
                    FINALIZER.build_findings_export(self.scan_dir, export_format)
        result = self.run_finalizer("--export-format", "sarif")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("sealed artifact changed or is missing", result.stderr)
        self.assertFalse(sarif_path.exists())

    def test_export_entrypoint_writes_external_output_and_rejects_artifact_overwrite(self) -> None:
        self.write_sealed_scan()
        findings = self.scan_dir / "findings.json"
        before = findings.read_bytes()
        output = self.scan_dir.parent / "findings.csv"

        exported = self.run_finalizer("--export-format", "csv", "--export-output", str(output))
        rejected = self.run_finalizer(
            "--export-format", "json", "--export-output", findings.name, cwd=self.scan_dir
        )

        self.assertEqual(exported.returncode, 0, exported.stderr)
        self.assertTrue(output.read_text().startswith("occurrence_id,finding_id,title,summary"))
        self.assertEqual(exported.stdout, "")
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("JSON output path cannot overwrite a scan artifact", rejected.stderr)
        self.assertEqual(findings.read_bytes(), before)

    def test_export_failure_names_the_missing_output_directory(self) -> None:
        self.write_sealed_scan()
        output = self.scan_dir.parent / "missing-output" / "findings.csv"
        result = self.run_finalizer("--export-format", "csv", "--export-output", str(output))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("output directory", result.stderr)
        self.assertIn(str(output.parent), result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_unwritable_export_preserves_the_filesystem_diagnostic(self) -> None:
        self.write_sealed_scan()
        output = self.scan_dir.parent / "findings.csv"
        diagnostic = PermissionError(13, "Synthetic permission denied", str(output))
        stderr = io.StringIO()
        argv = ["finalizer", "--scan-dir", str(self.scan_dir)]
        argv += ["--export-format", "csv", "--export-output", str(output)]
        with (
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(FINALIZER, "write_export_output", side_effect=diagnostic),
            mock.patch.object(sys, "stderr", stderr),
            self.assertRaises(SystemExit) as raised,
        ):
            FINALIZER.main()
        self.assertEqual(raised.exception.code, 2)
        self.assertIn(str(diagnostic), stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_malformed_remote_is_a_contract_error(self) -> None:
        self.manifest["scan"]["target"]["remote"] = "https://[invalid"
        self.write_scan()
        result = self.run_finalizer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("remote", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    @pytest.mark.native_macos
    def test_export_entrypoint_rejects_overwriting_a_sealed_reserved_export(self) -> None:
        for artifact_path in (
            "exports/findings.csv",
            "exports/./findings.csv",
            "exports//findings.csv",
            "exports/FINDINGS.CSV",
            "exports/sealed-findings.csv",
        ):
            with self.subTest(artifact_path=artifact_path):
                self.write_sealed_scan()
                output = self.scan_dir / "exports" / "findings.csv"
                output.parent.mkdir(parents=True, exist_ok=True)
                sealed_export = b"SEALED_EXPORT_SENTINEL\n"
                output.write_bytes(sealed_export)
                if artifact_path.endswith("sealed-findings.csv"):
                    os.link(output, self.scan_dir / artifact_path)
                if (
                    artifact_path.endswith("FINDINGS.CSV")
                    and not (self.scan_dir / artifact_path).exists()
                ):
                    self.skipTest("filesystem is case-sensitive")
                manifest = self.read_json("scan-manifest.json")
                manifest["scan"]["artifacts"].append(
                    {
                        "path": artifact_path,
                        "sha256": hashlib.sha256(sealed_export).hexdigest(),
                        "mediaType": "text/csv",
                    }
                )
                self.write_json("scan-manifest.json", manifest)

                result = self.run_finalizer(
                    "--export-format",
                    "csv",
                    "--export-output",
                    str(output),
                )

                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    "CSV output path cannot overwrite a sealed scan artifact",
                    result.stderr,
                )
                self.assertEqual(output.read_bytes(), sealed_export)

    @pytest.mark.cross_platform
    def test_finalization_preserves_sealed_projection_aliases_and_distinct_paths(self) -> None:
        root = self.scan_dir
        for relative, alias, media_type in (
            ("report.md", "Report.md", "text/markdown"),
            ("report.html", "REPORT.HTML", "text/html"),
            ("exports/results.sarif", "Exports/Results.SARIF", "application/sarif+json"),
        ):
            for hardlink in (False, True):
                with self.subTest(relative=relative, hardlink=hardlink):
                    with tempfile.TemporaryDirectory(dir=root) as directory:
                        self.scan_dir = Path(directory)
                        self.write_sealed_scan()
                        output = self.scan_dir / relative
                        artifact = self.scan_dir / alias
                        artifact.parent.mkdir(exist_ok=True)
                        contents = b"Sealed authored projection.\n"
                        output.write_bytes(contents)
                        # Probe native case lookup before creating any hardlink alias.
                        case_alias = artifact.exists()
                        if not case_alias:
                            if hardlink:
                                os.link(output, artifact)
                            else:
                                artifact.write_bytes(contents)
                        same_file = output.samefile(artifact)
                        self.assertEqual(same_file, case_alias or hardlink)
                        manifest = self.read_json("scan-manifest.json")
                        manifest["scan"]["artifacts"].append(
                            {
                                "path": alias,
                                "mediaType": media_type,
                                "sha256": hashlib.sha256(contents).hexdigest(),
                            }
                        )
                        self.write_json("scan-manifest.json", manifest)
                        sealed_manifest = (self.scan_dir / "scan-manifest.json").read_bytes()
                        for _ in range(2):
                            FINALIZER.finalize_scan(self.scan_dir)
                            self.assertEqual(artifact.read_bytes(), contents)
                            self.assertEqual(
                                (self.scan_dir / "scan-manifest.json").read_bytes(),
                                sealed_manifest,
                            )
                            if same_file:
                                self.assertTrue(output.samefile(artifact))
                                self.assertEqual(output.read_bytes(), contents)
                            elif relative == "report.html":
                                self.assertFalse(output.exists())
                            else:
                                self.assertNotEqual(output.read_bytes(), contents)
        self.scan_dir = root

    @pytest.mark.native_macos
    def test_export_entrypoint_rejects_a_case_aliased_scan_directory(self) -> None:
        self.write_sealed_scan()
        alias = self.scan_dir.parent / self.scan_dir.name.swapcase()
        if alias == self.scan_dir or not alias.exists() or not alias.samefile(self.scan_dir):
            self.skipTest("filesystem is case-sensitive")

        output = self.scan_dir / "exports" / "findings.csv"
        output.parent.mkdir(parents=True, exist_ok=True)
        sealed_export = b"SEALED_EXPORT_SENTINEL\n"
        output.write_bytes(sealed_export)
        manifest = self.read_json("scan-manifest.json")
        manifest["scan"]["artifacts"].append(
            {
                "path": "exports/findings.csv",
                "sha256": hashlib.sha256(sealed_export).hexdigest(),
                "mediaType": "text/csv",
            }
        )
        self.write_json("scan-manifest.json", manifest)

        result = self.run_finalizer(
            "--export-format",
            "csv",
            "--export-output",
            str(alias / "exports" / "findings.csv"),
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CSV output path cannot overwrite a sealed scan artifact", result.stderr)
        self.assertEqual(output.read_bytes(), sealed_export)

    def test_export_entrypoint_rejects_symlink_aliased_scan_directories(self) -> None:
        self.write_sealed_scan()
        output = self.scan_dir / "exports" / "findings.csv"
        protected_contents = b"PROTECTED_EXPORT_SENTINEL\n"

        with tempfile.TemporaryDirectory() as repository:
            repository_path = Path(repository)
            direct_alias = repository_path / "reports"
            parent_alias = repository_path / "workspace"
            direct_alias.symlink_to(self.scan_dir, target_is_directory=True)
            parent_alias.symlink_to(self.scan_dir.parent, target_is_directory=True)

            for alias in (direct_alias, parent_alias / self.scan_dir.name):
                with self.subTest(alias=str(alias)):
                    output.write_bytes(protected_contents)
                    result = self.run_finalizer(
                        "--export-format",
                        "csv",
                        "--export-output",
                        str(alias / "exports" / "findings.csv"),
                    )

                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("symbolic link", result.stderr)
                    self.assertEqual(output.read_bytes(), protected_contents)

    def test_export_entrypoint_rejects_orphaned_or_conflicting_flags(self) -> None:
        self.write_sealed_scan()
        (self.scan_dir / "report.md").write_bytes(b"Retained report\n")
        before = self.scan_file_bytes(*CANONICAL_FILES, "report.md")
        for arguments, error in (
            (
                ("--export-output", "exports/findings.csv"),
                "--export-output requires --export-format",
            ),
            (
                ("--export-format", "csv", "--sarif-output", "output"),
                "--sarif-output requires --sarif-only",
            ),
            (
                ("--sarif-only", "--export-format", "sarif"),
                "--sarif-only cannot be combined with --export-format",
            ),
            (("--report-only", "--export-artifact", "threat-model"), "--report-only cannot"),
            (("--report-only", "--describe-threat-model"), "--report-only cannot"),
            (("--report-only", "--write-threat-model"), "--report-only cannot"),
        ):
            with self.subTest(arguments=arguments):
                result = self.run_finalizer(*arguments)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)
                self.assertEqual(before, self.scan_file_bytes(*before))

    def test_sarif_export_rejects_invalid_source_root(self) -> None:
        self.write_sealed_scan()
        source_file = self.scan_dir / "source-file"
        source_file.write_text("not a directory\n", encoding="utf-8")
        for source_root in (self.scan_dir / "missing-source", source_file):
            with self.subTest(source_root=str(source_root)):
                result = self.run_finalizer(
                    "--export-format", "sarif", "--source-root", str(source_root)
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("source root: expected an existing directory", result.stderr)
                self.assertEqual(result.stdout, "")

    @skipIf(os.name == "nt", "backslash is a path separator on Windows")
    def test_sarif_export_accepts_posix_backslash_output_name(self) -> None:
        self.write_sealed_scan()
        output = self.scan_dir.parent / "results\\v1.sarif"

        result = self.run_finalizer("--export-format", "sarif", "--export-output", str(output))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["version"], "2.1.0")

    def test_sarif_projection_rejects_symlinked_scan_directory(self) -> None:
        outside_dir = self.scan_dir / "outside"
        outside_dir.mkdir()
        stored_scan_dir = self.scan_dir / "stored"
        stored_scan_dir.symlink_to(outside_dir, target_is_directory=True)

        with self.assertRaisesRegex(FINALIZER.ContractError, "non-symlink directory"):
            FINALIZER.write_sarif_projection(stored_scan_dir)

        self.assertFalse((outside_dir / "exports" / "results.sarif").exists())

    def test_sarif_projection_rejects_symlinked_scan_directory_ancestor(self) -> None:
        stored_root = self.scan_dir / "stored-root"
        stored_scan_dir = stored_root / "scan"
        stored_scan_dir.mkdir(parents=True)
        moved_root = self.scan_dir / "moved-root"
        stored_root.rename(moved_root)
        replacement_root = self.scan_dir / "replacement-root"
        (replacement_root / "scan").mkdir(parents=True)
        stored_root.symlink_to(replacement_root, target_is_directory=True)

        with self.assertRaisesRegex(FINALIZER.ContractError, "canonical non-symlink"):
            FINALIZER.write_sarif_projection(stored_scan_dir)

        self.assertFalse((replacement_root / "scan" / "exports" / "results.sarif").exists())

    def test_scan_local_json_read_stays_on_open_ancestor_after_swap(self) -> None:
        original_dir = self.scan_dir / "nested"
        original_dir.mkdir()
        (original_dir / "payload.json").write_text('{"source": "original"}\n', encoding="utf-8")
        outside_dir = self.scan_dir.parent / "outside"
        outside_dir.mkdir()
        (outside_dir / "payload.json").write_text('{"source": "outside"}\n', encoding="utf-8")
        moved_dir = self.scan_dir / "nested-original"
        open_directory = FINALIZER._open_scan_local_directory

        def open_then_swap(root_fd: int, parts: tuple[str, ...], *, create: bool) -> int:
            descriptor = open_directory(root_fd, parts, create=create)
            original_dir.rename(moved_dir)
            original_dir.symlink_to(outside_dir, target_is_directory=True)
            return descriptor

        with mock.patch.object(FINALIZER, "_open_scan_local_directory", side_effect=open_then_swap):
            payload = FINALIZER._read_scan_local_json(
                self.scan_dir, "nested/payload.json", "nested/payload.json"
            )

        self.assertEqual(payload, {"source": "original"})

    def test_sarif_projection_revalidates_sealed_findings(self) -> None:
        findings = self.seal_and_read_json("findings.json")
        findings["findings"][0]["locations"][0]["path"] = "../../outside.py"
        self.rewrite_sealed_artifact("findings.json", findings)

        with self.assertRaisesRegex(FINALIZER.ContractError, "safe repository-relative"):
            FINALIZER.write_sarif_projection(self.scan_dir)

    def test_sarif_projection_uses_findings_read_before_seal_validation(self) -> None:
        self.write_sealed_scan()
        original_summary = self.finding["summary"]
        replaced = self.read_json("findings.json")
        replaced["findings"][0]["summary"] = "Replaced after seal validation"
        validate_seal = FINALIZER._validate_existing_seal

        def validate_then_replace(
            scan_dir: Path,
            scan: dict[str, object],
            *,
            artifact_contents: dict[str, bytes] | None = None,
        ) -> None:
            validate_seal(scan_dir, scan, artifact_contents=artifact_contents)
            self.write_json("findings.json", replaced)

        with mock.patch.object(
            FINALIZER,
            "_validate_existing_seal",
            side_effect=validate_then_replace,
        ):
            FINALIZER.write_sarif_projection(self.scan_dir)

        result = self.read_json("exports/results.sarif")["runs"][0]["results"][0]
        self.assertIn(original_summary, result["message"]["text"])
        self.assertNotIn("Replaced after seal validation", result["message"]["text"])

    def test_sarif_projection_hashes_the_findings_bytes_it_parsed(self) -> None:
        self.write_sealed_scan()
        findings_path = self.scan_dir / "findings.json"
        sealed_bytes = findings_path.read_bytes()
        replaced = self.read_json("findings.json")
        replaced["findings"][0]["summary"] = "Unsealed swap content"
        self.write_json("findings.json", replaced)
        validate_seal = FINALIZER._validate_existing_seal

        def restore_then_validate(
            scan_dir: Path,
            scan: dict[str, object],
            *,
            artifact_contents: dict[str, bytes] | None = None,
        ) -> None:
            findings_path.write_bytes(sealed_bytes)
            validate_seal(scan_dir, scan, artifact_contents=artifact_contents)

        with mock.patch.object(
            FINALIZER,
            "_validate_existing_seal",
            side_effect=restore_then_validate,
        ):
            with self.assertRaisesRegex(FINALIZER.ContractError, "sealed artifact changed"):
                FINALIZER.write_sarif_projection(self.scan_dir)

    def test_first_seal_revalidates_receipts_after_manifest_publication(self) -> None:
        receipt_ref = "artifacts/02_discovery/work_ledger.jsonl"
        receipt = self.scan_dir / receipt_ref
        receipt.parent.mkdir(parents=True)
        receipt.write_text('{"candidate":"original"}\n')
        self.coverage["surfaces"][0]["receiptRefs"] = [receipt_ref]
        self.write_scan()
        artifact_record = FINALIZER._artifact_record

        def record_then_replace(
            scan_dir: Path,
            relative_path: str,
            media_type: str,
            contents: bytes | None = None,
        ) -> dict[str, str]:
            record = artifact_record(scan_dir, relative_path, media_type, contents)
            if relative_path == receipt_ref:
                receipt.write_text('{"candidate":"changed"}\n')
            return record

        with mock.patch.object(
            FINALIZER,
            "_artifact_record",
            side_effect=record_then_replace,
        ):
            self.assert_finalization_fails("sealed artifact changed")

    def test_sarif_projection_requires_canonical_sealed_artifacts(self) -> None:
        sealed_manifest = self.seal_and_read_json("scan-manifest.json")

        for required_path in ("findings.json", "coverage.json"):
            with self.subTest(required_path=required_path):
                manifest = copy.deepcopy(sealed_manifest)
                manifest["scan"]["artifacts"] = [
                    artifact
                    for artifact in manifest["scan"]["artifacts"]
                    if artifact["path"] != required_path
                ]
                self.write_json("scan-manifest.json", manifest)

                with self.assertRaisesRegex(FINALIZER.ContractError, required_path):
                    FINALIZER.write_sarif_projection(self.scan_dir)

    def test_sarif_projection_revalidates_sealed_coverage_receipts(self) -> None:
        receipt_ref = "artifacts/02_discovery/work_ledger.jsonl"
        self.write_sealed_receipt_scan(receipt_ref)
        manifest = self.read_json("scan-manifest.json")
        manifest["scan"]["artifacts"] = [
            artifact
            for artifact in manifest["scan"]["artifacts"]
            if artifact["path"] != receipt_ref
        ]
        self.write_json("scan-manifest.json", manifest)

        with self.assertRaisesRegex(FINALIZER.ContractError, "missing from sealed artifacts"):
            FINALIZER.write_sarif_projection(self.scan_dir)

    def test_sarif_projection_revalidates_manifest_schema(self) -> None:
        manifest = self.seal_and_read_json("scan-manifest.json")
        manifest["scan"]["startedAt"] = "not-a-time"
        self.write_json("scan-manifest.json", manifest)

        with self.assertRaisesRegex(FINALIZER.ContractError, "RFC 3339 timestamp"):
            FINALIZER.write_sarif_projection(self.scan_dir)

    def test_sarif_rejects_unencodable_or_control_location_before_sealing(self) -> None:
        for value in ("\udcff", "\0", "\r"):
            with self.subTest(value=value):
                self.findings["findings"][0]["locations"][0]["path"] = f"src/bad{value}.py"
                self.write_scan()
                self.assert_finalization_fails("safe repository-relative")
                self.assertNotIn("artifacts", self.read_json("scan-manifest.json")["scan"])

    @pytest.mark.cross_platform
    def test_optional_sarif_failure_does_not_abort_first_or_repeated_finalization(self) -> None:
        self.write_scan()
        destination = self.scan_dir / "exports"
        destination.write_bytes(b"existing file")
        with mock.patch("sys.stderr", io.StringIO()) as errors:
            FINALIZER.finalize_scan(self.scan_dir)
            before = self.scan_file_bytes(*CANONICAL_FILES)
            FINALIZER.finalize_scan(self.scan_dir)
        self.assertIn("automatic SARIF export failed", errors.getvalue())
        self.assertEqual(destination.read_bytes(), b"existing file")
        self.assertEqual(self.scan_file_bytes(*CANONICAL_FILES), before)
        self.assertIn("artifacts", self.read_json("scan-manifest.json")["scan"])

    def test_sarif_output_fails_closed_without_secure_file_backend(self) -> None:
        with mock.patch.object(FINALIZER.os, "supports_dir_fd", set()):
            with self.assertRaisesRegex(FINALIZER.ContractError, "descriptor-relative"):
                FINALIZER._write_scan_local_json(
                    self.scan_dir, "exports/results.sarif", {"ok": True}
                )

        self.assertFalse((self.scan_dir / "exports" / "results.sarif").exists())

    def test_rejects_symlink_sarif_export_file(self) -> None:
        self.write_scan()
        exports_dir = self.scan_dir / "exports"
        exports_dir.mkdir()
        with tempfile.TemporaryDirectory() as external_dir:
            external_path = Path(external_dir) / "results.sarif"
            external_path.write_text("unchanged\n", encoding="utf-8")
            (exports_dir / "results.sarif").symlink_to(external_path)
            FINALIZER.finalize_scan(self.scan_dir)
            with self.assertRaisesRegex(FINALIZER.ContractError, "non-symlink file"):
                FINALIZER.write_sarif_projection(self.scan_dir)
            self.assertEqual(external_path.read_text(encoding="utf-8"), "unchanged\n")

    def test_sarif_export_replaces_hard_link_without_overwriting_target(self) -> None:
        self.write_scan()
        exports_dir = self.scan_dir / "exports"
        exports_dir.mkdir()
        with tempfile.TemporaryDirectory() as external_dir:
            external_path = Path(external_dir) / "results.sarif"
            external_path.write_text("unchanged\n", encoding="utf-8")
            sarif_path = exports_dir / "results.sarif"
            os.link(external_path, sarif_path)
            FINALIZER.finalize_scan(self.scan_dir)
            self.assertEqual(external_path.read_text(encoding="utf-8"), "unchanged\n")
            self.assertNotEqual(sarif_path.stat().st_ino, external_path.stat().st_ino)

    def test_rejects_changed_canonical_artifact_after_sealing(self) -> None:
        self.write_sealed_scan()
        (self.scan_dir / "findings.json").write_text("{}\n", encoding="utf-8")
        self.assert_finalization_fails("sealed artifact changed")

    def test_rejects_sealed_findings_missing_derived_identity(self) -> None:
        sealed_findings = self.seal_and_read_json("findings.json")

        for field in ("findingId", "occurrenceId", "fingerprints"):
            with self.subTest(field=field):
                findings = copy.deepcopy(sealed_findings)
                findings["findings"][0].pop(field)
                self.rewrite_sealed_artifact("findings.json", findings)

                self.assert_finalization_fails(field)

    def test_finalize_projects_canonical_details_over_authored_reports(self) -> None:
        scan = self.manifest["scan"]
        scan["scope"].update(summary="Scope summary", runtimeStatus="Authored runtime status")
        scan["threatModel"] = {"summary": "Threat summary"}
        finding = self.findings["findings"][0]
        finding.update(
            rootCause={"summary": "Root cause summary", "evidenceRefs": ["source"]},
            codeEvidence=[SOURCE_EVIDENCE],
            validation={
                "summary": "Validation summary",
                "method": "Source review",
                "assertions": ["Validation assertion"],
                "limitations": ["Validation limitation"],
            },
            attackPath={
                "dataflow": {"summary": "Dataflow summary"},
                "reachability": {"summary": "Reachability summary"},
            },
            remediationTests=["Example regression test"],
            preventiveControls=["Example preventive control"],
        )
        finding["severity"]["rationale"] = "Severity rationale"
        self.coverage["surfaces"][0]["riskArea"] = "Surface risk"
        self.coverage["openQuestions"] = [{"question": "Unresolved question?"}]
        self.write_scan()
        html = self.scan_dir / "report.html"
        html.write_text("Authored HTML")

        FINALIZER.finalize_scan(self.scan_dir)

        report = (self.scan_dir / "report.md").read_text(encoding="utf-8")
        self.assertNotIn("# Existing report", report)
        self.assertNotIn("Authored runtime status", report)
        for text in (
            "Scope summary",
            "Threat summary",
            "Root cause summary",
            "read_input()",
            "Validation summary",
            "Validation method: Source review",
            "Validation assertion",
            "Validation limitation",
            "Dataflow summary",
            "Reachability summary",
            "Severity rationale",
            "Example regression test",
            "Example preventive control",
            "Surface risk",
            "Unresolved question?",
        ):
            self.assertIn(text, report)
        self.assertFalse(html.exists())

    @pytest.mark.cross_platform
    def test_new_findings_use_current_fields_without_coercion(self) -> None:
        invalid_details = [
            {"codeEvidence": [{"id": "incomplete"}]},
            {"code_evidence": []},
            {"taxonomy": {"category": "path-traversal"}},
            {"root_cause": "A legacy cause."},
            {"rootCause": {"summary": "Cause.", "code": "legacy()"}},
            {"rootCause": {"summary": "Cause.", "language": "python"}},
            {"rootCause": {"summary": "Cause.", "evidence_refs": []}},
            {"attackPath": {"dataFlow": "source -> sink"}},
            {"attackPath": {"data_flow": "source -> sink"}},
            {"attackPath": {"evidence_refs": []}},
            {"attackPath": {"dataflow": {"evidence_refs": []}}},
            {"attackPath": {"reachability": {"evidence_refs": []}}},
            {"validation": {"evidence_refs": []}},
            {"validation": {"assertions": "A scalar assertion."}},
            {"severity": {"level": "high", "changeConditions": ["A list condition."]}},
            {"remediationTests": "A scalar test."},
            {"preventiveControls": [42]},
        ]
        for details in invalid_details:
            with self.subTest(details=details):
                self.findings["findings"] = [{**copy.deepcopy(self.finding), **details}]
                self.write_scan()
                before = self.scan_file_bytes(*CANONICAL_FILES, "report.md")
                with self.assertRaisesRegex(
                    FINALIZER.RecoverableContractError, "Scan result contains invalid findings"
                ):
                    FINALIZER.finalize_scan(self.scan_dir)
                self.assertEqual(self.scan_file_bytes(*CANONICAL_FILES, "report.md"), before)

    def test_finalize_accepts_current_text_or_object_report_semantics(self) -> None:
        finding = self.findings["findings"][0]
        finding["rootCause"] = "The extraction destination is not contained."
        finding["validation"] = {"evidence": "A traversal input escapes the destination."}
        finding["attackPath"] = {"dataflow": "archive entry -> filesystem write"}
        self.write_sealed_scan()

        report = (self.scan_dir / "report.md").read_text(encoding="utf-8")
        self.assertIn("The extraction destination is not contained.", report)
        self.assertIn("A traversal input escapes the destination.", report)
        self.assertIn(r"archive entry -\> filesystem write", report)

    @pytest.mark.cross_platform
    def test_finalize_renders_embedded_evidence_with_null_end_line(self) -> None:
        self.findings["findings"][0]["validation"] = {
            "codeEvidence": [
                {
                    "label": "Source control",
                    "path": "src/evidence.py",
                    "startLine": 37,
                    "endLine": None,
                    "code": "handle(request)",
                }
            ]
        }
        self.write_sealed_scan()

        report = (self.scan_dir / "report.md").read_text(encoding="utf-8")
        self.assertIn("**Source control** — `src/evidence.py:37`\n", report)

    def test_finalize_rejects_unknown_code_evidence_reference(self) -> None:
        finding = self.findings["findings"][0]
        finding["rootCause"] = {
            "summary": "The write occurs before containment is checked.",
            "evidenceRefs": ["missing-evidence"],
        }
        self.write_scan()

        self.assert_finalization_fails(
            "rootCause.evidenceRefs: unknown code-evidence ids: missing-evidence"
        )

    @pytest.mark.cross_platform
    def test_finalize_rejects_unknown_nested_code_evidence_reference(self) -> None:
        finding = self.findings["findings"][0]
        finding["attackPath"] = {
            "dataflow": {"evidenceRefs": ["missing-dataflow-evidence"]},
            "reachability": {"evidenceRefs": ["missing-reachability-evidence"]},
        }
        self.write_scan()

        self.assert_finalization_fails(
            "attackPath.dataflow.evidenceRefs: unknown code-evidence ids: missing-dataflow-evidence"
        )

    @pytest.mark.cross_platform
    def test_sealed_rerun_preserves_legacy_finding_details(self) -> None:
        findings = self.seal_and_read_json("findings.json")
        finding = findings["findings"][0]
        finding["code_evidence"] = None
        finding["root_cause"] = ""
        finding["validation"] = {
            "assertions": "A scalar assertion.",
            "evidence": {"kind": "trace"},
            "counterEvidence": [None, "The mitigation was checked."],
            "method": [],
            "summary": {"legacy": True},
            "status": "",
            "disposition": "",
            "result": "",
            "limitations": "",
        }
        finding["attackPath"] = {
            "steps": {"first": "upload"},
            "dataFlow": ["archive entry", "write"],
            "data_flow": "",
            "dataflow": {"summary": "", "source": None, "sink": None, "outcome": None},
            "reachability": ["authenticated uploader"],
            "impact": {"level": "", "rationale": None, "why": None},
            "likelihood": "",
            "summary": "",
        }
        self.assert_sealed_findings_preserved(findings)

    @pytest.mark.cross_platform
    def test_sealed_rerun_rejects_malformed_canonical_root_cause(self) -> None:
        findings = self.seal_and_read_json("findings.json")
        findings["findings"][0]["rootCause"] = {"summary": []}
        self.rewrite_sealed_artifact("findings.json", findings)
        sealed_bytes = (self.scan_dir / "findings.json").read_bytes()

        self.assert_finalization_fails(r"rootCause\.summary")

        self.assertEqual((self.scan_dir / "findings.json").read_bytes(), sealed_bytes)

    @pytest.mark.cross_platform
    def test_sealed_rerun_renders_legacy_evidence_with_reversed_bounds(self) -> None:
        findings = self.seal_and_read_json("findings.json")
        finding = findings["findings"][0]
        finding["code_evidence"] = [
            {
                "id": "legacy-source",
                "label": "Source control",
                "location": {"path": "src/evidence.py", "startLine": 48, "endLine": 47},
                "code": "handle(request)",
            }
        ]
        finding["validation"] = {"evidenceRefs": ["legacy-source"]}
        self.assert_sealed_findings_preserved(findings)

        report = (self.scan_dir / "report.md").read_text(encoding="utf-8")
        self.assertIn("**Source control** — `src/evidence.py:48`\n", report)

    def test_non_standard_json_numbers_are_rejected(self) -> None:
        self.findings["findings"][0]["validation"] = {"score": float("nan")}
        self.write_scan()

        self.assert_finalization_fails("invalid JSON.*non-finite JSON number.*NaN")
        with self.assertRaisesRegex(FINALIZER.ContractError, "cannot encode canonical JSON"):
            FINALIZER._json_bytes({"score": float("nan")})

    def test_report_projection_distinguishes_sealed_entries_from_hard_links(self) -> None:
        report = self.scan_dir / "report.md"
        report.write_bytes(b"Saved report.\n")
        (self.scan_dir / "artifacts").mkdir(exist_ok=True)
        # Open the same inode under each spelling to exercise case-sensitive
        # and case-insensitive directory layouts on every platform.
        descriptor = mock.Mock(side_effect=lambda *_: os.open(report, os.O_RDONLY))
        for artifact, entries, linked_parent, expected in (
            ("./report.md", [], False, "preserve"),
            ("REPORT.md", ["REPORT.md"], False, "preserve"),
            ("REPORT.md", ["report.md"], False, "preserve"),
            ("findings.json", ["report.md", "findings.json"], False, "write"),
            ("REPORT.md", ["REPORT.md", "report.md"], False, "write"),
            ("findings.json", ["Report.md", "findings.json"], False, "write"),
            ("artifacts/report.md", ["report.md"], False, "write"),
            ("artifacts/report.md", ["report.md"], True, "ambiguous"),
            ("REPORT.md", [], False, "ambiguous"),
        ):
            manifest = {"scan": {"artifacts": [{"path": artifact}]}}
            descriptor.reset_mock()
            with (
                self.subTest(artifact=artifact, entries=entries, linked_parent=linked_parent),
                mock.patch.object(os, "listdir", return_value=entries),
                mock.patch.object(os, "close", wraps=os.close) as close,
                mock.patch.object(FINALIZER, "open_scan_local_file_descriptor", descriptor),
                mock.patch.object(
                    FINALIZER,
                    "_require_scan_directory",
                    (lambda _: self.scan_dir) if linked_parent else Path,
                ),
                mock.patch.object(
                    FINALIZER, "_read_sealed_scan", return_value=(manifest, {}, {}, b"")
                ),
                mock.patch.object(FINALIZER, "_generate_report_projection") as project,
                mock.patch.object(FINALIZER, "write_scan_local_bytes") as write,
            ):
                if expected == "ambiguous":
                    with self.assertRaisesRegex(FINALIZER.ContractError, "ambiguous sealed"):
                        FINALIZER.write_report_projection(self.scan_dir)
                else:
                    FINALIZER.write_report_projection(self.scan_dir)
                self.assertEqual(descriptor.call_count, close.call_count)
                if expected == "write":
                    project.assert_called_once_with(manifest, {}, {})
                    write.assert_called_once_with(self.scan_dir, "report.md", project.return_value)
                else:
                    project.assert_not_called()
                    write.assert_not_called()

    def test_report_only_recreates_a_missing_report_with_additive_fingerprints(self) -> None:
        manifest, findings, _ = self.write_sealed_scan()
        report = self.scan_dir / "report.md"
        expected = report.read_bytes()
        report.unlink()
        findings["findings"][0]["fingerprints"]["future"] = "preserved"
        FINALIZER._validate_derived_finding_identities(manifest, findings)
        self.assertEqual(findings["findings"][0]["fingerprints"]["future"], "preserved")
        sarif = self.scan_dir / "exports" / "results.sarif"
        sarif.parent.mkdir(exist_ok=True)
        sarif.write_bytes(b"existing export")
        before = self.scan_file_bytes(*CANONICAL_FILES, "exports/results.sarif")

        schemas = EXAMPLE_DIR.parents[1] / "schemas"
        result = self.run_finalizer("--report-only", "--schema-dir", str(schemas))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(report.read_bytes(), expected)
        self.assertEqual(self.scan_file_bytes(*CANONICAL_FILES, "exports/results.sarif"), before)

    def test_failed_finalization_does_not_rewrite_semantic_artifacts(self) -> None:
        self.manifest["scan"]["target"]["snapshotDigest"] += "\n"
        self.write_scan()
        before = self.scan_file_bytes(*CANONICAL_FILES, "report.md")
        self.assert_finalization_fails("schema pattern")
        self.assertEqual(self.scan_file_bytes(*before), before)

    def test_prepared_finalization_does_not_write_until_committed(self) -> None:
        self.findings["findings"][0]["findingId"] = "csf_wrong"
        self.coverage["openQuestions"] = ["  Which path is reachable?  "]
        self.write_scan()
        before = self.scan_file_bytes(*CANONICAL_FILES, "report.md")

        prepared = FINALIZER._prepare_scan_finalization(self.scan_dir)

        self.assertEqual(
            before,
            self.scan_file_bytes(*CANONICAL_FILES, "report.md"),
        )
        FINALIZER._write_prepared_scan_finalization(prepared)
        manifest = self.read_json("scan-manifest.json")
        self.assertIn("artifacts", manifest["scan"])

    def test_report_projection_rejects_symlink_output_without_sealing(self) -> None:
        self.write_scan()
        (self.scan_dir / "report.md").unlink()
        with tempfile.TemporaryDirectory() as external_dir:
            external_report = Path(external_dir) / "report.md"
            external_report.write_text("unchanged\n", encoding="utf-8")
            (self.scan_dir / "report.md").symlink_to(external_report)

            self.assert_finalization_fails("non-symlink path")

            self.assertEqual(external_report.read_text(encoding="utf-8"), "unchanged\n")
            manifest = self.read_json("scan-manifest.json")
            self.assertNotIn("artifacts", manifest["scan"])

    def test_report_semantics_are_schema_validated_before_projection(self) -> None:
        self.manifest["scan"]["threatModel"] = {"summary": ["not a string"]}
        self.write_scan()
        report_markdown = (self.scan_dir / "report.md").read_bytes()

        self.assert_finalization_fails("schema type string")

        self.assertEqual(report_markdown, (self.scan_dir / "report.md").read_bytes())
        manifest = self.read_json("scan-manifest.json")
        self.assertNotIn("artifacts", manifest["scan"])

    def test_deferred_closeout_seals_only_when_the_review_is_no_longer_active(self):
        closure = {"id": "review-closeout", "reason": "Completed."}
        self.coverage["resolvedDeferred"] = [closure]
        self.coverage["deferred"] = [{"id": closure["id"], "reason": "Still pending."}]
        self.write_scan()
        self.assert_finalization_fails("still active")
        self.assertNotIn("artifacts", self.read_json("scan-manifest.json")["scan"])
        self.coverage["deferred"] = []
        saved = self.seal_and_read_json("coverage.json")
        self.assertEqual(saved["resolvedDeferred"], [closure])
        before = (self.scan_dir / "coverage.json").read_bytes()
        FINALIZER.finalize_scan(self.scan_dir)
        self.assertEqual((self.scan_dir / "coverage.json").read_bytes(), before)

    def test_seals_coverage_receipt_refs(self) -> None:
        receipt_ref = "artifacts/02_discovery/./work_ledger.jsonl"
        normalized_ref = "artifacts/02_discovery/work_ledger.jsonl"
        receipt_path = self.write_sealed_receipt_scan(receipt_ref)

        manifest = self.read_json("scan-manifest.json")
        coverage = self.read_json("coverage.json")
        self.assertEqual(coverage["surfaces"][0]["receiptRefs"], [normalized_ref])
        self.assertIn(
            normalized_ref, [artifact["path"] for artifact in manifest["scan"]["artifacts"]]
        )
        receipt_path.write_text('{"status":"changed"}\n', encoding="utf-8")
        self.assert_finalization_fails("sealed artifact changed")

    def test_seals_import_source_without_claiming_coverage(self) -> None:
        for source_format, with_surface in (("csv", False), ("json", True)):
            with self.subTest(source_format=source_format):
                ref = f"artifacts/import/source.{source_format}"
                path = self.scan_dir / ref
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"source")
                self.manifest["scan"]["extensions"] = {
                    "import": {"format": source_format, "sourceRef": ref}
                }
                self.findings["findings"] = []
                self.coverage["surfaces"] = (
                    [review_surface("import", "import", "reported", receipts=[ref])]
                    if with_surface
                    else []
                )
                self.write_sealed_scan()
                manifest = self.read_json("scan-manifest.json")
                artifacts = manifest["scan"]["artifacts"]
                (record,) = [item for item in artifacts if item["path"] == ref]
                self.assertEqual(record["sha256"], hashlib.sha256(b"source").hexdigest())
                self.assertEqual(record["mediaType"], "application/octet-stream")
                self.assertEqual(
                    self.read_json("coverage.json")["surfaces"], self.coverage["surfaces"]
                )
                # A source that is not referenced by a surface still needs seal validation.
                if not with_surface:
                    path.write_bytes(b"changed")
                    self.assert_finalization_fails("sealed artifact changed")
                    path.unlink()
                    with self.assertRaises(FINALIZER.ContractError):
                        FINALIZER.build_findings_export(self.scan_dir, "json")
                    path.write_bytes(b"source")
                    artifacts.remove(record)
                    self.write_json("scan-manifest.json", manifest)
                    self.assert_finalization_fails("missing from sealed artifacts")

    def test_rejects_missing_or_unsafe_import_source(self) -> None:
        self.findings["findings"] = []

        self.coverage["surfaces"] = []
        for source_ref in ("artifacts/import/missing.json", "../source.json", "findings.json"):
            with self.subTest(source_ref=source_ref):
                self.manifest["scan"]["extensions"] = {"import": {"sourceRef": source_ref}}
                self.write_scan()
                with self.assertRaises(FINALIZER.ContractError):
                    FINALIZER.finalize_scan(self.scan_dir)
                self.assertNotIn("artifacts", self.read_json("scan-manifest.json")["scan"])

    def test_rejects_symlink_import_source(self) -> None:
        source_ref = "artifacts/import/source.json"
        self.manifest["scan"]["extensions"] = {"import": {"sourceRef": source_ref}}
        self.findings["findings"] = []

        self.coverage["surfaces"] = []
        self.write_scan()
        source_path = self.scan_dir / source_ref
        source_path.parent.mkdir(parents=True)
        target = source_path.with_name("retained.json")
        target.write_bytes(b"{}\n")
        source_path.symlink_to(target)
        self.assert_finalization_fails("non-symlink")

    def test_verifies_legacy_aliased_receipt_ref(self) -> None:
        receipt_ref = "artifacts/02_discovery/work_ledger.jsonl"
        legacy_ref = "artifacts/02_discovery/./work_ledger.jsonl"
        self.write_sealed_receipt_scan(receipt_ref)

        coverage = self.read_json("coverage.json")
        coverage["surfaces"][0]["receiptRefs"] = [legacy_ref]
        self.write_json("coverage.json", coverage)
        manifest = self.read_json("scan-manifest.json")
        for artifact in manifest["scan"]["artifacts"]:
            if artifact["path"] == "coverage.json":
                artifact["sha256"] = self.sha256_file("coverage.json")
            elif artifact["path"] == receipt_ref:
                artifact["path"] = legacy_ref
        self.write_json("scan-manifest.json", manifest)
        sealed_manifest = (self.scan_dir / "scan-manifest.json").read_bytes()

        FINALIZER.finalize_scan(self.scan_dir)

        self.assertEqual(sealed_manifest, (self.scan_dir / "scan-manifest.json").read_bytes())

    def test_rejects_unsealed_coverage_receipt_ref_in_sealed_bundle(self) -> None:
        receipt_ref = "artifacts/02_discovery/work_ledger.jsonl"
        self.write_sealed_receipt_scan(receipt_ref)
        manifest = self.read_json("scan-manifest.json")
        manifest["scan"]["artifacts"] = [
            artifact
            for artifact in manifest["scan"]["artifacts"]
            if artifact["path"] != receipt_ref
        ]
        self.write_json("scan-manifest.json", manifest)

        self.assert_finalization_fails("missing from sealed artifacts")

        with self.assertRaisesRegex(FINALIZER.ContractError, "missing from sealed artifacts"):
            FINALIZER._prepare_scan_finalization(self.scan_dir, recover_unsealed=True)

    def test_finding_identity_survives_renamed_file_in_new_worktree_snapshot(self) -> None:
        _, before, _ = self.write_sealed_scan()
        self.manifest["scan"]["target"]["snapshotDigest"] = (
            "codex-security-snapshot/v1:sha256:" + "1" * 64
        )
        self.findings["findings"][0]["locations"] = [{"path": "src/renamed.py", "startLine": 140}]
        _, after, _ = self.write_sealed_scan()
        for field in ("findingId", "fingerprints"):
            self.assertEqual(after["findings"][0][field], before["findings"][0][field])

    def test_sibling_instances_get_distinct_fingerprints(self) -> None:
        sibling = copy.deepcopy(self.finding)
        sibling["identity"]["instance"] = "extract-symlink-entry"
        first = FINALIZER._fingerprint("target_sha256_example", self.finding)
        second = FINALIZER._fingerprint("target_sha256_example", sibling)
        self.assertNotEqual(first, second)

    def test_unsealed_findings_replace_authored_identity_fields(self) -> None:
        self.findings["findings"][0]["findingId"] = "csf_wrong"
        self.findings["findings"][0]["occurrenceId"] = "occ_wrong"
        self.findings["findings"][0]["fingerprints"] = {
            "algorithm": "codex-security/v0",
            "primary": "codex-security/v0:sha256:example",
        }
        _, findings, _ = self.write_sealed_scan()

        finding = findings["findings"][0]
        self.assertRegex(finding["findingId"], r"^csf_[a-f0-9]{24}$")
        self.assertRegex(finding["occurrenceId"], r"^occ_[a-f0-9]{24}$")
        self.assertEqual(finding["fingerprints"]["algorithm"], "codex-security/v1")
        self.assertNotEqual(finding["fingerprints"]["primary"], "codex-security/v0:sha256:example")

    def test_stopped_recovery_normalizes_severity_change_condition_lists(self) -> None:
        self.findings["findings"][0]["severity"]["changeConditions"] = [
            " Raise if the vulnerable path becomes internet-reachable. ",
            "Lower if the input is constrained before parsing.",
        ]
        prepared = self.prepare_recovery("interrupted")

        finding = prepared.findings["findings"][0]
        self.assertEqual(
            finding["severity"]["changeConditions"],
            "Raise if the vulnerable path becomes internet-reachable. "
            "Lower if the input is constrained before parsing.",
        )
        self.assertEqual(
            prepared.warnings, ["Recovered finding 1: normalized severity change conditions."]
        )

    @pytest.mark.cross_platform
    def test_stopped_recovery_ranks_legacy_and_canonical_code_evidence_equally(self) -> None:
        canonical_evidence = {
            "id": "canonical-source",
            "label": "Canonical source",
            "path": "src/extract.py",
            "startLine": 41,
            "code": "canonical_source()",
            "explanation": "Canonical snippet.",
        }
        legacy_evidence = {"id": "legacy-source", "code": "legacy_source()", "path": None}
        for evidence_field, evidence in (
            ("codeEvidence", canonical_evidence),
            ("code_evidence", legacy_evidence),
        ):
            with self.subTest(evidence_field=evidence_field):
                first = copy.deepcopy(self.finding)
                first["summary"] = "FIRST"
                second = copy.deepcopy(self.finding)
                second["summary"] = "SECOND"
                second[evidence_field] = [copy.deepcopy(evidence)]
                second["root_cause"] = None
                self.findings["findings"] = [first, second]
                prepared = self.prepare_recovery("interrupted")

                self.assertEqual(prepared.findings["findings"][0]["summary"], "SECOND")
                self.assertIsNone(prepared.findings["findings"][0]["root_cause"])
                self.assertEqual(prepared.findings["findings"][0][evidence_field], [evidence])
                self.assertEqual(
                    prepared.warnings,
                    ["Recovered finding 2: retained stronger duplicate logical finding."],
                )

    @pytest.mark.cross_platform
    def test_stopped_recovery_ranks_embedded_root_cause_evidence(self) -> None:
        for name, root_cause in (
            (
                "embedded",
                {
                    "summary": "Richer root cause.",
                    "codeEvidence": [{"id": "embedded-root", "code": "embedded_root()"}],
                },
            ),
            (
                "legacy-code",
                {"summary": "Richer root cause.", "code": "legacy_root()"},
            ),
        ):
            with self.subTest(name=name):
                first = copy.deepcopy(self.finding)
                first.pop("codeEvidence", None)
                first["summary"] = "FIRST"
                second = copy.deepcopy(first)
                second["summary"] = "SECOND"
                second["rootCause"] = root_cause
                self.findings["findings"] = [first, second]
                prepared = self.prepare_recovery("interrupted")

                self.assertEqual(prepared.findings["findings"][0]["summary"], "SECOND")
                self.assertEqual(
                    prepared.warnings,
                    ["Recovered finding 2: retained stronger duplicate logical finding."],
                )

    def test_stopped_recovery_preserves_supported_evidence_and_its_references(self) -> None:
        finding = self.findings["findings"][0]
        legacy = {"id": "legacy", "code": "inspect_input()"}
        duplicate = {**SOURCE_EVIDENCE, "id": "ambiguous"}
        finding["codeEvidence"] = [
            SOURCE_EVIDENCE,
            {"id": "legacy"},
            {**SOURCE_EVIDENCE, "id": "outside", "path": "../other.py"},
            duplicate,
            {**duplicate, "startLine": 99},
        ]
        finding["code_evidence"] = [legacy]
        refs = ["outside", "legacy", {}, "ambiguous", "source"]
        finding["rootCause"] = {"summary": "Source review.", "evidenceRefs": refs}
        finding["validation"] = {"evidence_refs": refs}
        finding["attackPath"] = {"dataFlow": {"evidenceRefs": refs}}
        prepared = self.prepare_recovery("interrupted")
        FINALIZER._write_prepared_scan_finalization(prepared)
        (saved,) = self.read_json("findings.json")["findings"]
        self.assertEqual(saved["codeEvidence"], [SOURCE_EVIDENCE])
        self.assertEqual(saved["code_evidence"], [legacy])
        surviving_refs = ["legacy", "source"]
        self.assertEqual(saved["rootCause"]["evidenceRefs"], surviving_refs)
        self.assertEqual(saved["validation"]["evidence_refs"], surviving_refs)
        self.assertEqual(saved["attackPath"]["dataFlow"]["evidenceRefs"], surviving_refs)
        self.assertEqual(saved["taxonomy"], finding["taxonomy"])
        self.assertTrue(any("codeEvidence" in warning for warning in prepared.warnings))

    def test_recovery_uses_the_selected_evidence_schema(self) -> None:
        evidence = [{**SOURCE_EVIDENCE, "explanation": " "}]
        for current in (False, True):
            with self.subTest(current_contract=current):
                draft = copy.deepcopy(self.findings)
                draft["findings"][0]["codeEvidence"] = evidence
                discarded = FINALIZER._recover_unsealed_findings(
                    self.manifest,
                    draft,
                    EXAMPLE_DIR.parents[1] / "schemas",
                    self.scan_dir,
                    [],
                    current_contract=current,
                )
                self.assertEqual(discarded, [])
                (saved,) = draft["findings"]
                self.assertEqual(saved.get("codeEvidence"), None if current else evidence)

    def test_stopped_recovery_backfills_missing_cwe_and_rejects_invalid_findings(self) -> None:
        missing_cwe = copy.deepcopy(self.finding)
        del missing_cwe["taxonomy"]["cwe"]
        invalid_cwe = copy.deepcopy(self.finding)
        invalid_cwe["taxonomy"]["cwe"] = "CWE-22"
        missing_identity = copy.deepcopy(missing_cwe)
        del missing_identity["identity"]
        missing_rationale = copy.deepcopy(missing_cwe)
        del missing_rationale["confidence"]["rationale"]
        missing_rationale["codeEvidence"] = "A source excerpt."
        self.findings["findings"] = [missing_cwe, invalid_cwe, missing_identity, missing_rationale]
        prepared = self.prepare_recovery("canceled")
        FINALIZER._write_prepared_scan_finalization(prepared)
        (saved,) = self.read_json("findings.json")["findings"]
        self.assertEqual(saved["title"], missing_cwe["title"])
        self.assertEqual(saved["taxonomy"], {**missing_cwe["taxonomy"], "cwe": []})
        self.assertFalse(
            any(w.startswith("Skipped malformed codeEvidence") for w in prepared.warnings)
        )
        self.assertTrue(
            any(
                "finding 1" in warning and "cwe" in warning.lower() for warning in prepared.warnings
            )
        )
        for number, field in ((2, "cwe"), (3, "identity"), (4, "rationale")):
            self.assertFalse(any(f"Recovered finding {number}:" in w for w in prepared.warnings))
            self.assertTrue(
                any(
                    f"Skipped malformed finding {number}:" in warning and field in warning
                    for warning in prepared.warnings
                ),
                prepared.warnings,
            )

    def test_stopped_recovery_preserves_finding_with_malformed_optional_fields(self) -> None:
        for field, value in (
            ("codeEvidence", "A source excerpt."),
            ("remediationTests", "Reject unsafe archive paths."),
            ("remediationTests", [{"test": "Reject unsafe archive paths."}]),
            ("preventiveControls", "Validate every archive path."),
        ):
            with self.subTest(field=field, value=value):
                self.findings["findings"] = [{**self.finding, field: value}]
                prepared = self.prepare_recovery("interrupted")

                self.assertEqual(len(prepared.findings["findings"]), 1)
                self.assertNotIn(field, prepared.findings["findings"][0])

                self.assertTrue(
                    any(
                        warning.startswith(f"Skipped malformed {field}")
                        for warning in prepared.warnings
                    )
                )

    def test_recovery_publishes_findings_without_unsafe_deferred_paths(self) -> None:
        valid = {"id": "review", "reason": "Repository review is incomplete.", "paths": ["."]}
        self.coverage["deferred"] = [
            {"id": "invalid", "reason": "Invalid scope.", "paths": ["../outside.py"]},
            valid,
        ]
        for status in ("completed", "interrupted"):
            with self.subTest(status=status):
                prepared = self.prepare_recovery(status)
                manifest, findings, coverage = FINALIZER._write_prepared_scan_finalization(prepared)

                self.assertEqual(manifest["scan"]["status"], status)
                self.assertEqual(len(findings["findings"]), 1)
                self.assertEqual(findings["findings"][0]["title"], self.finding["title"])
                self.assertEqual(coverage["deferred"], [valid])

                self.assertTrue(
                    any(
                        "Skipped malformed deferred coverage item 1" in warning
                        for warning in prepared.warnings
                    )
                )
                self.assertEqual(self.read_json("findings.json"), findings)
                self.assertEqual(self.read_json("coverage.json"), coverage)

    def test_sealed_findings_keep_authored_identity_mismatches_strict(self) -> None:
        findings = self.seal_and_read_json("findings.json")
        findings["findings"][0]["findingId"] = "csf_wrong"
        self.rewrite_sealed_artifact("findings.json", findings)

        self.assert_finalization_fails("findingId: does not match derived fingerprint identity")

    def test_rejects_remote_credentials_and_query(self) -> None:
        self.write_scan()
        for remote in (
            "https://token@example.com/repo",
            "https://example.com/repo?token=secret",
            "https://@example.com/repo",
        ):
            with self.subTest(remote=remote):
                self.manifest["scan"]["target"]["remote"] = remote
                self.write_json("scan-manifest.json", self.manifest)
                self.assert_finalization_fails("must not contain credentials")

    def test_rejects_remote_unsafe_authority(self) -> None:
        self.write_scan()
        for remote in (
            *(f"https://example.com{char}/repo" for char in "\0\t\n\r\x7f\x85\u2028\u2029"),
            "https://example.com:bad/repo",
            "https://example.com:99999/repo",
            "https://exa mple.com/repo",
            "https://example.com>/repo",
            "https://exa^mple.com/repo",
            "https://exa|mple.com/repo",
            "https://:8022/repo",
            "https://a:b:80/repo",
            "https://[::1/repo",
            "https://[example]/repo",
        ):
            with self.subTest(remote=remote):
                self.manifest["scan"]["target"]["remote"] = remote
                self.write_json("scan-manifest.json", self.manifest)
                self.assert_finalization_fails("expected a sanitized canonical absolute URL")

    def test_seals_remote_port_and_ipv6_authority(self) -> None:
        for remote in (
            "https://example.com:8022/repo",
            "https://example.com:/repo",
            "https://[::1]:8022/repo",
            "https://[::ffff:1.2.3.4]/repo",
        ):
            with self.subTest(remote=remote):
                self.manifest["scan"]["target"]["remote"] = remote
                self.write_sealed_scan()
                manifest = self.read_json("scan-manifest.json")
                self.assertEqual(manifest["scan"]["target"]["remote"], remote)

    def test_rejects_repository_root_finding_location(self) -> None:
        self.findings["findings"][0]["locations"][0]["path"] = "."
        self.write_scan()
        with self.assertRaisesRegex(FINALIZER.ContractError, "safe repository-relative"):
            FINALIZER.finalize_scan(self.scan_dir, source_root=self.scan_dir)

    def test_preserves_literal_repository_paths(self) -> None:
        for path in (
            " ",
            "  ",
            "\u00a0",
            " leading\u0085line\u2028separator ",
            "src/a:b.py",
            "report:summary.py",
            "é:helper.ts",
            "src/CON.py:fixture",
        ):
            with self.subTest(path=path):
                self.manifest["scan"]["scope"]["includePaths"] = [path]
                self.coverage["includePaths"] = [path]
                self.coverage["surfaces"][0]["paths"] = [path]
                self.coverage["deferred"] = [
                    {"id": "review", "reason": "Review is incomplete.", "paths": [path]}
                ]
                self.findings["findings"][0]["locations"] = [{"path": path, "startLine": 1}]
                self.findings["findings"][0]["codeEvidence"] = [{**SOURCE_EVIDENCE, "path": path}]
                manifest, findings, coverage = self.write_sealed_scan()
                self.assertEqual(manifest["scan"]["scope"]["includePaths"], [path])
                self.assertEqual(coverage["includePaths"], [path])
                self.assertEqual(coverage["deferred"][0]["paths"], [path])
                self.assertEqual(coverage["surfaces"][0]["paths"], [path])
                self.assertEqual(findings["findings"][0]["locations"][0]["path"], path)
                self.assertEqual(findings["findings"][0]["codeEvidence"][0]["path"], path)
                if path.isascii() and path.isspace():
                    self.assertIn(
                        f'- Included paths: `"{path}"`',
                        (self.scan_dir / "report.md").read_text(encoding="utf-8"),
                    )

    def test_rejects_whitespace_only_artifact_paths(self) -> None:
        for path in (" ", "\u00a0"):
            with self.subTest(path=path), self.assertRaises(FINALIZER.ContractError):
                FINALIZER._require_portable_relative_path(path, "artifact")

    def test_rejects_nonportable_sealed_artifact_paths(self) -> None:
        manifest = self.seal_and_read_json("scan-manifest.json")
        artifact = {"sha256": "0" * 64, "mediaType": "text/plain"}
        manifest["scan"]["artifacts"].append(artifact)
        for path in (
            "D:/escape",
            "D:escape",
            "../escape",
            r"artifacts\escape",
            "artifacts/report.json.",
            "artifacts/report.json ",
            "artifacts/CON.txt",
            "artifacts/COM¹.txt",
            "artifacts/report?.json",
            "artifacts/report:stream",
            "artifacts/control\x01.json",
        ):
            with self.subTest(path=path):
                artifact["path"] = path
                self.write_json("scan-manifest.json", manifest)
                self.assert_finalization_fails("safe .*relative POSIX path")

    def test_rejects_missing_coverage_receipt(self) -> None:
        self.coverage["surfaces"][0]["receiptRefs"] = ["artifacts/02_discovery/work_ledger.jsonl"]
        self.write_scan()
        self.assert_finalization_fails("inside the scan directory")

    def test_rejects_coverage_receipt_refs_outside_artifacts(self) -> None:
        for receipt_ref in (
            "scan-manifest.json",
            "findings.json/.",
            "coverage.json",
            "report.md",
        ):
            with self.subTest(receipt_ref=receipt_ref):
                self.coverage["surfaces"][0]["receiptRefs"] = [receipt_ref]
                self.write_scan()
                self.assert_finalization_fails("under artifacts/")

    def test_rejects_symlink_receipt(self) -> None:
        receipt_ref = "artifacts/02_discovery/work_ledger.jsonl"
        self.coverage["surfaces"][0]["receiptRefs"] = [receipt_ref]
        self.write_scan()
        receipt_path = self.scan_dir / receipt_ref
        receipt_path.parent.mkdir(parents=True)
        target_path = receipt_path.with_name("real_work_ledger.jsonl")
        target_path.write_text('{"status":"reviewed"}\n', encoding="utf-8")
        receipt_path.symlink_to(target_path)
        self.assert_finalization_fails("non-symlink")

    def test_rejects_external_symlink_canonical_document(self) -> None:
        self.write_scan()
        findings_path = self.scan_dir / "findings.json"
        with tempfile.TemporaryDirectory() as external_dir:
            external_path = Path(external_dir) / "findings.json"
            external_path.write_bytes(findings_path.read_bytes())
            findings_path.unlink()
            findings_path.symlink_to(external_path)
            self.assert_finalization_fails("inside the scan directory")

    def test_finalizes_review_notes_and_discards_old_outcome_labels(self) -> None:
        self.coverage["completeness"] = "partial"
        self.coverage["surfaces"][0]["disposition"] = "needs_follow_up"
        self.coverage["deferred"] = [
            {
                "id": "deferred_archive_review",
                "reason": "Runtime verification remains unavailable.",
            }
        ]
        manifest, _, coverage = self.write_sealed_scan()

        self.assertEqual(manifest["scan"]["status"], "completed")
        self.assertNotIn("completeness", coverage)
        self.assertEqual(coverage["deferred"], self.coverage["deferred"])
        self.assertEqual(coverage["surfaces"][0]["disposition"], "needs_follow_up")

    def test_rejects_unsafe_code_evidence_paths(self) -> None:
        for path in ("../../outside.ts", "/outside.ts", r"C:\outside.ts"):
            with self.subTest(path=path):
                self.findings["findings"][0]["codeEvidence"] = [{**SOURCE_EVIDENCE, "path": path}]
                self.write_scan()
                self.assert_finalization_fails(
                    r"codeEvidence\[0\]\.path: expected a safe repository-relative POSIX path"
                )

    def test_rejects_unsafe_deferred_paths(self) -> None:
        for path in (
            "",
            "../../outside.ts",
            "src/../outside.ts",
            "src/..",
            "/outside.ts",
            "//server/share",
            "C:/outside.ts",
            "c:outside.ts",
            "src\\outside.ts",
            "src/\u0000outside.ts",
            "src/\u0001outside.ts",
            "src/\toutside.ts",
            "src/outside.ts\n",
            "src/\routside.ts",
            "src/\u2028/../outside.ts",
        ):
            with self.subTest(path=repr(path)):
                self.coverage["deferred"] = [
                    {"id": "review", "reason": "Review is incomplete.", "paths": [path]}
                ]
                self.write_scan()
                self.assert_finalization_fails(r"coverage.*deferred")

    @pytest.mark.cross_platform
    def test_preserves_safe_deferred_paths(self) -> None:
        paths = [
            "src/queue  options.py",
            "src/queue,extra.py",
            ".",
            "././",
            "./src/./parser.ts",
            "src//parser.ts",
            "src/",
            "src/.hidden",
            "src/naïve file.ts",
            "src/\u007fparser.ts",
            "src/\u2028parser.ts",
            "src/\u2029parser.ts",
            "\u0085",
            "\ufeff",
        ]
        self.coverage["deferred"] = [{"id": "review", "reason": "Incomplete.", "paths": paths}]
        _, _, coverage = self.write_sealed_scan()
        self.assertEqual(coverage["deferred"][0]["paths"], paths)
        report = (self.scan_dir / "report.md").read_text(encoding="utf-8")
        self.assertIn('Paths: `"src/queue  options.py"`, `"src/queue,extra.py"`, .', report)

    def test_rejects_coverage_scope_mismatch(self) -> None:
        self.coverage["includePaths"] = ["other/"]
        self.write_scan()
        self.assert_finalization_fails("must match manifest scope")

    def test_unsealed_contract_refs_are_replaced_with_canonical_refs(self) -> None:
        self.manifest["scan"]["coverageRef"] = "not-the-coverage.json"
        self.manifest["scan"]["findingsRef"] = "not-the-findings.json"
        manifest, _, _ = self.write_sealed_scan()

        self.assertEqual(manifest["scan"]["coverageRef"], "coverage.json")
        self.assertEqual(manifest["scan"]["findingsRef"], "findings.json")

    def test_sealed_contract_refs_remain_strict(self) -> None:
        manifest = self.seal_and_read_json("scan-manifest.json")
        manifest["scan"]["coverageRef"] = "not-the-coverage.json"
        self.write_json("scan-manifest.json", manifest)

        self.assert_finalization_fails("expected 'coverage.json'")

    def test_completion_binding_populates_unsealed_workbench_envelope(self) -> None:
        scan = self.manifest["scan"]
        self.manifest["documentType"] = "wrong.manifest"
        self.manifest["schemaVersion"] = "wrong"
        scan["id"] = "wrong-scan"
        scan["status"] = "running"
        scan["producer"] = {"name": "wrong-producer", "version": "wrong-version"}
        scan["startedAt"] = "wrong"
        scan["completedAt"] = "wrong"
        scan["coverageRef"] = "wrong-coverage.json"
        scan["findingsRef"] = "wrong-findings.json"
        scan["target"]["targetId"] = "wrong-target"
        scan["target"]["displayName"] = "wrong-name"
        scan["target"]["revision"] = "wrong-revision"
        scan["target"]["snapshotDigest"] = (
            "codex-security-snapshot/v1:sha256:"
            "1111111111111111111111111111111111111111111111111111111111111111"
        )
        scan["target"]["baseRevision"] = "stale-base"
        scan["target"]["headRevision"] = "stale-head"
        scan["scope"]["includePaths"] = ["wrong/"]
        scan["scope"]["excludePaths"] = ["wrong/"]
        self.findings["documentType"] = "wrong.findings"
        self.findings["schemaVersion"] = "wrong"
        self.findings["scanId"] = "wrong-scan"
        self.findings["findings"][0]["findingId"] = "csf_wrong"
        self.findings["findings"][0]["occurrenceId"] = "occ_wrong"
        self.coverage["documentType"] = "wrong.coverage"
        self.coverage["schemaVersion"] = "wrong"
        self.coverage["scanId"] = "wrong-scan"
        self.coverage["mode"] = "scoped_path"
        self.coverage["includePaths"] = ["wrong/"]
        self.coverage["excludePaths"] = ["wrong/"]
        self.write_scan()

        with mock.patch.dict(os.environ, {"CODEX_SECURITY_STARTED_AT": "not-a-timestamp"}):
            manifest, findings, coverage = FINALIZER.finalize_scan(
                self.scan_dir,
                expected_coverage_mode="repository",
                completion_binding=self.completion_binding(),
            )

        self.assertEqual(manifest["documentType"], "codex-security.scan-manifest")
        self.assertEqual(manifest["schemaVersion"], "1.0")
        self.assertEqual(manifest["scan"]["id"], "scan_001")
        self.assertEqual(manifest["scan"]["status"], "completed")
        self.assertEqual(
            manifest["scan"]["producer"],
            {"name": "codex-security-plugin", "version": "0.1.0"},
        )
        self.assertEqual(manifest["scan"]["startedAt"], "2026-05-31T18:00:00Z")
        self.assertEqual(manifest["scan"]["completedAt"], "2026-05-31T18:10:00Z")
        self.assertEqual(manifest["scan"]["coverageRef"], "coverage.json")
        self.assertEqual(manifest["scan"]["findingsRef"], "findings.json")
        self.assertEqual(manifest["scan"]["target"]["targetId"], "target_sha256_example")
        self.assertEqual(manifest["scan"]["target"]["displayName"], "example/repo")
        self.assertEqual(manifest["scan"]["target"]["revision"], "deadbeef")
        self.assertNotIn("baseRevision", manifest["scan"]["target"])
        self.assertNotIn("headRevision", manifest["scan"]["target"])
        self.assertEqual(manifest["scan"]["scope"], {"includePaths": ["src/"], "excludePaths": []})
        self.assertEqual(findings["documentType"], "codex-security.findings")
        self.assertEqual(findings["schemaVersion"], "1.0")
        self.assertEqual(findings["scanId"], "scan_001")
        self.assertRegex(findings["findings"][0]["findingId"], r"^csf_[a-f0-9]{24}$")
        self.assertRegex(findings["findings"][0]["occurrenceId"], r"^occ_[a-f0-9]{24}$")
        self.assertEqual(coverage["documentType"], "codex-security.coverage")
        self.assertEqual(coverage["schemaVersion"], "1.0")
        self.assertEqual(coverage["scanId"], "scan_001")
        self.assertEqual(coverage["mode"], "repository")
        self.assertEqual(coverage["includePaths"], ["src/"])
        self.assertEqual(coverage["excludePaths"], [])

    def test_completion_filters_findings_located_only_in_excluded_paths(self) -> None:
        binding = self.completion_binding()
        binding["scope"] = {"includePaths": ["."], "excludePaths": ["src"]}
        title = self.findings["findings"][0]["title"]
        self.write_scan()

        manifest, findings, coverage = FINALIZER.finalize_scan(
            self.scan_dir, completion_binding=binding
        )

        self.assertEqual(findings["findings"], [])
        self.assertEqual(
            manifest["scan"]["scope"], {"includePaths": ["."], "excludePaths": ["src"]}
        )
        self.assertEqual(coverage["excludePaths"], ["src"])
        self.assertNotIn(title, (self.scan_dir / "report.md").read_text())

    def test_completion_binding_rejects_sealed_wrong_producer_without_rewriting(self) -> None:
        manifest, _, _ = self.write_sealed_scan()
        binding = self.completion_binding()
        binding["startedAt"] = manifest["scan"]["startedAt"]
        binding["completedAt"] = manifest["scan"]["completedAt"]
        binding["producer"] = {"name": "wrong-producer", "version": "0.1.0"}
        canonical = self.scan_file_bytes(*CANONICAL_FILES, "report.md")

        with self.assertRaisesRegex(
            FINALIZER.ContractError,
            "manifest.scan.producer: must match the workbench producer",
        ):
            FINALIZER.finalize_scan(
                self.scan_dir,
                expected_coverage_mode="repository",
                completion_binding=binding,
            )

        self.assertEqual(
            canonical,
            self.scan_file_bytes(*canonical),
        )

    def test_completion_binding_preserves_required_unbound_diff_snapshot_digest(self) -> None:
        scan = self.manifest["scan"]
        target = scan["target"]
        target["kind"] = "git_diff"
        target["revision"] = "stale-revision"
        authored_snapshot_digest = target["snapshotDigest"]
        binding = self.completion_binding()
        binding["target"] = {
            "targetId": "target_sha256_example",
            "displayName": "example/repo",
            "baseRevision": "bound-base",
            "headRevision": "bound-head",
        }
        binding["allowedTargetKinds"] = ["git_diff"]
        self.write_scan()

        manifest, _, _ = FINALIZER.finalize_scan(
            self.scan_dir,
            expected_coverage_mode="repository",
            completion_binding=binding,
        )

        finalized_target = manifest["scan"]["target"]
        self.assertNotIn("revision", finalized_target)
        self.assertEqual(finalized_target["baseRevision"], "bound-base")
        self.assertEqual(finalized_target["headRevision"], "bound-head")
        self.assertEqual(finalized_target["snapshotDigest"], authored_snapshot_digest)

    def test_unsealed_open_questions_drop_only_invalid_optional_rows(self) -> None:
        self.coverage["openQuestions"] = [
            "  Which parser paths are reachable?  ",
            "   ",
            {
                "question": "  Can this reach a worker?  ",
                "followUpPrompt": "  Trace the worker path.  ",
            },
            {"question": "  Is auth enforced?  ", "followUpPrompt": "  "},
            {"question": ""},
            {"question": 7},
            42,
        ]
        _, _, coverage = self.write_sealed_scan()

        self.assertEqual(
            coverage["openQuestions"],
            [
                {"question": "Which parser paths are reachable?"},
                {
                    "question": "Can this reach a worker?",
                    "followUpPrompt": "  Trace the worker path.  ",
                },
                {"question": "Is auth enforced?"},
            ],
        )

    def test_unsealed_non_array_open_questions_are_removed(self) -> None:
        self.coverage["openQuestions"] = {"question": "not an array"}
        _, _, coverage = self.write_sealed_scan()

        self.assertNotIn("openQuestions", coverage)

    def test_sealed_coverage_mode_and_open_questions_remain_strict(self) -> None:
        self.coverage["openQuestions"] = [{"question": "Still valid before sealing."}]
        coverage = self.seal_and_read_json("coverage.json")
        coverage["mode"] = "scoped_path"
        coverage["openQuestions"] = ["invalid sealed row"]
        self.rewrite_sealed_artifact("coverage.json", coverage)

        with self.assertRaisesRegex(
            FINALIZER.ContractError,
            "coverage.mode: must match selected scan mode repository",
        ):
            FINALIZER.finalize_scan(self.scan_dir, expected_coverage_mode="repository")

        coverage["mode"] = "repository"
        self.rewrite_sealed_artifact("coverage.json", coverage)
        self.assert_finalization_fails("expected schema type object")

    def test_rejects_duplicate_artifact_paths(self) -> None:
        manifest = self.seal_and_read_json("scan-manifest.json")
        artifacts = manifest["scan"]["artifacts"]
        duplicate = dict(artifacts[0])
        artifacts.append(duplicate)
        for path in (duplicate["path"], duplicate["path"].upper()):
            with self.subTest(path=path):
                duplicate["path"] = path
                self.write_json("scan-manifest.json", manifest)
                self.assert_finalization_fails("duplicate artifact path")

    def test_finalizes_no_findings_scan(self) -> None:
        self.manifest["scan"]["artifacts"] = []
        self.findings["findings"] = []
        self.coverage["mode"] = "diff"
        self.coverage["inventoryStrategy"] = "diff"
        self.coverage["surfaces"][0]["disposition"] = "no_issue_found"
        self.write_scan()
        (self.scan_dir / "report.md").unlink()
        FINALIZER.finalize_scan(self.scan_dir)
        findings = self.read_json("findings.json")
        self.assertEqual(findings["findings"], [])
        self.assertTrue((self.scan_dir / "report.md").is_file())
        sarif = self.read_json("exports/results.sarif")
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_obsolete_timestamp_does_not_seal_a_draft(self) -> None:
        self.manifest["scan"]["sealedAt"] = "legacy timestamp"
        self.manifest["scan"]["artifacts"] = []
        self.write_scan()
        with self.assertRaisesRegex(FINALIZER.ContractError, "requires a sealed scan"):
            FINALIZER.build_sarif_projection(self.scan_dir)
        manifest, _, _ = FINALIZER.finalize_scan(self.scan_dir)
        self.assertNotIn("sealedAt", manifest["scan"])
        self.assertTrue(manifest["scan"]["artifacts"])


if __name__ == "__main__":
    main()
