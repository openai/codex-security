"""Validate the checked-in scan examples and exercise schema boundaries for evidence and coverage."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker, SchemaError, ValidationError
from referencing import Registry, Resource
from workbench_test_support import load_script, saved_coverage

PLUGIN_DIR = Path(__file__).resolve().parent.parent
EXAMPLE_DIR = PLUGIN_DIR / "examples" / "legacy-completed-scan"
SCHEMA_DIR = PLUGIN_DIR / "schemas"


def read_object(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise AssertionError(f"{path}: expected an object")
    return payload


def example(name: str) -> dict[str, Any]:
    return read_object(EXAMPLE_DIR / f"{name}.json")


def draft_example(findings: dict[str, Any]) -> dict[str, Any]:
    finding = dict(findings["findings"][0])
    for field in ("findingId", "occurrenceId", "fingerprints"):
        del finding[field]
    return {
        "scanId": "7fc17317-9594-49e0-b06a-d72fd7e14bba",
        "findings": [finding],
        "reviewState": saved_coverage(),
    }


def schema_validator(name: str, *references: str) -> Draft202012Validator:
    def load(name: str) -> dict[str, Any]:
        return read_object(SCHEMA_DIR / f"{name}.schema.json")

    resources = [load(ref) for ref in references]
    registry = Registry().with_resources(
        (resource["$id"], Resource.from_contents(resource)) for resource in resources
    )
    return Draft202012Validator(load(name), registry=registry, format_checker=FormatChecker())


class ScanContractExamplesTest(unittest.TestCase):
    def assert_invalid(self, schema: str, payload: dict[str, Any], message: str) -> None:
        with self.assertRaises(ValidationError) as caught:
            schema_validator(schema).validate(payload)
        self.assertRegex(caught.exception.message, message)

    def test_examples_match_schemas(self) -> None:
        for name in ("scan-manifest", "findings", "coverage"):
            with self.subTest(name=name):
                schema_validator(name).validate(example(name))

    def test_source_review_example_validates_and_renders_without_attack_steps(self) -> None:
        guide = (PLUGIN_DIR / "references" / "finding-detail-fields.md").read_text(encoding="utf-8")
        fields = json.loads(guide.split("```json\n", 1)[1].split("\n```", 1)[0])
        draft = draft_example(example("findings"))
        finding = {
            **fields,
            "ruleId": "missing-tenant-check",
            "title": "Item rename lacks a tenant ownership check",
            "severity": {"level": "medium"},
            "confidence": {"level": "high", "rationale": "Direct source trace."},
            "taxonomy": {"category": "authorization", "cwe": ["CWE-862"]},
            "locations": [{"path": "example_service/items.py", "startLine": 7}],
            "provenance": {"source": "local_plugin"},
        }
        draft["findings"] = [finding]
        self.assertNotIn("steps", finding["attackPath"])
        schema_validator("tools/scan-draft", "definitions/artifact-common").validate(draft)

        report = load_script("report_projection").build_report_markdown(
            example("scan-manifest"),
            {"findings": [{**finding, "occurrenceId": "example-ownership"}]},
            example("coverage"),
        )
        self.assertIn(finding["validation"]["method"], report)
        self.assertIn(finding["validation"]["limitations"][0], report)
        self.assertIn(finding["attackPath"]["reachability"]["outcome"], report)
        self.assertIn(finding["remediation"], report)
        self.assertNotIn("Attack steps:", report)

    def test_schemas_are_valid_draft_2020_12(self) -> None:
        for schema_path in sorted(SCHEMA_DIR.glob("*.schema.json")):
            with self.subTest(schema=schema_path.name):
                Draft202012Validator.check_schema(read_object(schema_path))

    def test_schema_rejects_invalid_reference(self) -> None:
        with self.assertRaisesRegex(SchemaError, "is not a 'uri-reference'"):
            Draft202012Validator.check_schema({"$ref": "invalid reference"})

    def test_standard_draft_requires_review_state(self) -> None:
        validator = schema_validator("tools/scan-draft", "definitions/artifact-common")
        draft = draft_example(example("findings"))
        draft["reviewState"]["surfaces"] = [{"label": "HTTP responses", "disposition": "reported"}]
        draft["reviewState"]["explicitExclusions"] = [{"pattern": "docs/", "reason": "Docs."}]
        validator.validate(draft)
        self.assertFalse(
            validator.is_valid({"scanId": draft["scanId"], "findings": draft["findings"]})
        )
        for missing_field in ("surfaces", "explicitExclusions", "deferred"):
            with self.subTest(missing_field=missing_field):
                incomplete = copy.deepcopy(draft)
                del incomplete["reviewState"][missing_field]
                self.assertFalse(validator.is_valid(incomplete))
        for missing_field in (
            "ruleId",
            "title",
            "summary",
            "severity",
            "confidence",
            "taxonomy",
            "locations",
            "remediation",
            "provenance",
        ):
            with self.subTest(missing_field=missing_field):
                incomplete = copy.deepcopy(draft)
                del incomplete["findings"][0][missing_field]
                self.assertFalse(validator.is_valid(incomplete))

    def test_manifest_requires_snapshot_signal_for_target_kind(self) -> None:
        for kind, missing_field in (
            ("git_revision", "revision"),
            ("git_worktree", "snapshotDigest"),
            ("git_diff", "snapshotDigest"),
            ("directory_snapshot", "snapshotDigest"),
        ):
            with self.subTest(kind=kind):
                manifest = example("scan-manifest")
                target = manifest["scan"]["target"]
                target["kind"] = kind
                target.pop(missing_field, None)
                self.assert_invalid("scan-manifest", manifest, missing_field)

    def test_manifest_rejects_unversioned_snapshot_digest(self) -> None:
        manifest = example("scan-manifest")
        manifest["scan"]["target"]["snapshotDigest"] = "sha256:worktree-example"
        self.assert_invalid("scan-manifest", manifest, "does not match")

    def test_manifest_rejects_invalid_timestamp(self) -> None:
        manifest = example("scan-manifest")
        manifest["scan"]["startedAt"] = "2026-99-99T00:00:00Z"
        self.assert_invalid("scan-manifest", manifest, "is not a 'date-time'")

    def test_manifest_rejects_credential_bearing_remote(self) -> None:
        for remote in (
            "https://token@example.com/repo",
            "https://example.com/repo?token=secret",
            "https://example.com/repo#token",
        ):
            with self.subTest(remote=remote):
                manifest = example("scan-manifest")
                manifest["scan"]["target"]["remote"] = remote
                self.assert_invalid("scan-manifest", manifest, "does not match")

    def test_manifest_rejects_unsafe_artifact_path(self) -> None:
        for path in ("../../secret.json", "/tmp/secret.json", "exports\\results.sarif"):
            with self.subTest(path=path):
                manifest = example("scan-manifest")
                manifest["scan"]["artifacts"].append(
                    {
                        "path": path,
                        "sha256": "0" * 64,
                        "mediaType": "application/json",
                    }
                )
                self.assert_invalid("scan-manifest", manifest, "does not match")

    def test_manifest_requires_one_record_for_each_canonical_document(self) -> None:
        for path in ("findings.json", "coverage.json"):
            with self.subTest(path=path):
                manifest = example("scan-manifest")
                artifacts = manifest["scan"]["artifacts"]
                manifest["scan"]["artifacts"] = [
                    artifact for artifact in artifacts if artifact["path"] != path
                ]
                self.assert_invalid("scan-manifest", manifest, "does not contain items matching")

                manifest["scan"]["artifacts"] = artifacts + [copy.deepcopy(artifacts[0])]
                manifest["scan"]["artifacts"][-1]["path"] = path
                self.assert_invalid("scan-manifest", manifest, "Too many items match")

    def test_manifest_accepts_only_fixed_hardening_portfolio_path(self) -> None:
        manifest = example("scan-manifest")
        manifest["scan"]["hardening"] = {"portfolioPath": "hardening/hardening.md"}
        schema_validator("scan-manifest").validate(manifest)

        manifest["scan"]["hardening"]["portfolioPath"] = "../hardening.md"
        self.assert_invalid("scan-manifest", manifest, "was expected")

    def test_findings_accept_safe_writeup_and_reject_unsafe_path(self) -> None:
        findings = example("findings")
        findings["findings"][0]["writeup"] = {
            "reportPath": "findings/unsafe-archive/unsafe-archive.md"
        }
        schema_validator("findings").validate(findings)

        findings["findings"][0]["writeup"]["reportPath"] = "../outside.md"
        self.assert_invalid("findings", findings, "does not match")

    def test_findings_accept_code_evidence_call_stack_role(self) -> None:
        draft_validator = schema_validator("tools/scan-draft", "definitions/artifact-common")
        findings = example("findings")
        findings["findings"][0]["codeEvidence"] = [
            {
                "id": "request-input",
                "label": "Request field enters the handler",
                "path": "src/handler.py",
                "startLine": 12,
                "role": "user_input",
                "code": "value = request.json['value']",
                "explanation": "The request controls value before the handler forwards it.",
            }
        ]
        schema_validator("findings").validate(findings)
        draft = draft_example(findings)
        draft_validator.validate(draft)

        for field, replacement in (("code", "snippet"), ("explanation", None)):
            with self.subTest(missing=field):
                invalid_findings = copy.deepcopy(findings)
                evidence = invalid_findings["findings"][0]["codeEvidence"][0]
                value = evidence.pop(field)
                if replacement is not None:
                    evidence[replacement] = value
                self.assert_invalid(
                    "findings", invalid_findings, f"'{field}' is a required property"
                )

                self.assertFalse(draft_validator.is_valid(draft_example(invalid_findings)))

        findings["findings"][0]["codeEvidence"][0]["role"] = ""
        self.assert_invalid("findings", findings, "should be non-empty")

    def test_coverage_rejects_receipt_ref_outside_artifacts(self) -> None:
        for ref in ("report.md", "artifacts/../report.md", "artifacts\\receipt.jsonl"):
            with self.subTest(ref=ref):
                coverage = example("coverage")
                coverage["surfaces"][0]["receiptRefs"] = [ref]
                self.assert_invalid("coverage", coverage, "does not match")

    def test_coverage_accepts_unresolved_work(self) -> None:
        coverage = example("coverage")
        coverage["surfaces"][0]["disposition"] = "needs_follow_up"
        coverage["deferred"] = [
            {
                "id": "deferred_archive_review",
                "reason": "Runtime verification remains unavailable.",
            }
        ]
        schema_validator("coverage").validate(coverage)


if __name__ == "__main__":
    unittest.main()
