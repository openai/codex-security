"""Check how authored Markdown and older threat models are sealed, recovered, and exported."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import test_finalize_scan_contract as fixtures
from workbench_test_support import ScanFixtureTestCase

FINALIZER = fixtures.FINALIZER


class ThreatModelProjectionTest(ScanFixtureTestCase):
    run_finalizer = fixtures.FinalizeScanContractTest.run_finalizer
    setUp = fixtures.FinalizeScanContractTest.setUp
    write_sealed_scan = fixtures.FinalizeScanContractTest.write_sealed_scan
    write_scan = fixtures.FinalizeScanContractTest.write_scan

    def assert_saved_model_error(self, source: Path, message: str) -> None:
        for read_model in (FINALIZER.describe_threat_model, FINALIZER.build_threat_model_export):
            with self.assertRaisesRegex(FINALIZER.ContractError, message):
                read_model(source)

    def test_saves_and_exports_markdown_threat_model_without_changing_authored_body(self) -> None:
        body = "# Service Model\n\n| Asset | Owner |\n| --- | --- |\n| Queue | Service |\n\n```text\nA -> B\n```\n"
        model = {
            "format": "markdown",
            "content": body,
            "origin": "provided",
            "scope": {"includePaths": ["."], "excludePaths": ["vendor/"]},
        }
        self.manifest["scan"]["threatModel"] = model
        self.write_sealed_scan()
        document = (self.scan_dir / "threatmodel.md").read_bytes()
        self.assertTrue(document.startswith(body.encode()))
        self.assertIn(b"Model origin: provided", document)
        self.assertIn(b"Model scope: .", document)
        self.assertIn(b"Scan scope: src/", document)
        self.assertIn(b"Revision: deadbeef", document)
        snapshot_digest = self.manifest["scan"]["target"]["snapshotDigest"]
        self.assertIn(f"Snapshot: {snapshot_digest}".encode(), document)
        self.assertNotIn(b"provisional", document)
        self.assertIn(body, (self.scan_dir / "report.md").read_text())
        before = (self.scan_dir / "scan-manifest.json").read_bytes()
        (self.scan_dir / "threatmodel.md").write_text("stale convenience document")
        self.assertEqual(FINALIZER.build_threat_model_export(self.scan_dir), document)
        self.assertEqual((self.scan_dir / "scan-manifest.json").read_bytes(), before)
        description = FINALIZER.describe_threat_model(self.scan_dir)
        self.assertEqual(description["threatModel"], model)
        self.assertFalse(description["provenance"]["provisional"])
        self.assertEqual(description["provenance"]["snapshotDigest"], snapshot_digest)
        self.assertIsNone(description["path"])

    def test_rejects_blank_markdown_before_sealing(self):
        self.manifest["scan"]["threatModel"] = {"format": "markdown", "content": " \n\t"}
        self.write_scan()
        with self.assertRaises(FINALIZER.ContractError):
            FINALIZER.finalize_scan(self.scan_dir)
        self.assertNotIn("artifacts", self.read_json("scan-manifest.json")["scan"])

    def test_provenance_is_plain_text_while_authored_markdown_is_unchanged(self) -> None:
        body = "# Authored [model]\n\nKeep **this** formatting.\n"
        document = FINALIZER.threat_model_projection.render_threat_model(
            {
                "format": "markdown",
                "content": body,
                "scope": {
                    "includePaths": ["src/[queue]"],
                    "excludePaths": ["tmp/*"],
                    "summary": "Service\nboundaries.",
                },
            },
            {"target": "Sample [workspace]\nwith details"},
        )
        self.assertTrue(document.startswith(body.encode()))
        self.assertIn(b"Sample \\[workspace\\] with details", document)
        self.assertIn(b"src/\\[queue\\]", document)
        self.assertIn(b"tmp/\\*", document)
        self.assertIn(b"Service boundaries.", document)

    def test_reopen_previous_url_escaping(self) -> None:
        self.manifest["scan"]["threatModel"] = {
            "summary": "Service.",
            "scope": {"includePaths": ["src/"], "summary": "https://example.com/a_b/_next"},
        }
        self.write_sealed_scan()
        path = self.scan_dir / "threatmodel.md"
        current = path.read_bytes()
        self.assertIn(rb"a_b/_next", current)
        earlier = current.replace(rb"a_b/_next", rb"a_b/\_next")
        path.write_bytes(earlier)
        self.assertEqual(FINALIZER.describe_threat_model(self.scan_dir)["path"], str(path))
        self.assertEqual(FINALIZER.build_threat_model_export(self.scan_dir), current)
        self.assertEqual(path.read_bytes(), earlier)
        path.write_bytes(earlier + b"stale")
        self.assertIsNone(FINALIZER.describe_threat_model(self.scan_dir)["path"])

    def test_scope_paths_distinguish_ambiguous_literals_from_empty_paths(self):
        scope = {
            "includePaths": ["a  b", "Résumé.md", "Résumé, final.md", "\U0001fae9,notes.md"],
            "excludePaths": [" "],
        }
        empty = {"includePaths": [""], "excludePaths": [""]}
        document = (
            FINALIZER.threat_model_projection.render_threat_model(
                {"summary": "Model", "scope": scope}, {"scanScope": empty}
            )
            .decode()
            .splitlines()
        )
        self.assertIn(
            '- Model scope: `"a  b"`, Résumé.md, `"R\\u00e9sum\\u00e9, final.md"`, '
            '`"\\ud83e\\udee9,notes.md"`',
            document,
        )
        self.assertIn('- Model scope exclusions: `" "`', document)
        self.assertIn("- Scan scope: none", document)
        self.assertIn("- Scan scope exclusions: none", document)

    def test_legacy_structured_model_survives_blank_markdown_extension(self):
        model = {
            "summary": "Existing structured model.",
            "format": "markdown",
            "content": " \n",
            "origin": ["generated"],
            "scope": {"includePaths": ["src"], "excludePaths": 42, "summary": []},
        }
        self.manifest["scan"]["threatModel"] = model
        self.write_sealed_scan()
        self.assertEqual(self.read_json("scan-manifest.json")["scan"]["threatModel"], model)
        document = FINALIZER.build_threat_model_export(self.scan_dir)
        self.assertIn(b"Existing structured model.", document)
        self.assertIn(b"- Model origin: not recorded", document.splitlines())
        self.assertIn(b"- Model scope: src", document.splitlines())
        self.assertNotIn(b"Model scope exclusions:", document)
        self.assertNotIn(b"Model scope description:", document)
        self.assertEqual((self.scan_dir / "threatmodel.md").read_bytes(), document)

    def test_exports_legacy_metadata_with_markdown_content(self) -> None:
        body = "# Saved model\n\nKeep **authored** detail.\n"
        for metadata, expected_origin in (
            ({"origin": "legacy-import", "scope": "Repository-wide"}, "legacy-import"),
            ({"origin": {"tool": "legacy"}, "scope": {"includePaths": 42}}, "not recorded"),
        ):
            with self.subTest(metadata=metadata):
                model = {
                    "summary": "Existing structured model.",
                    "assets": ["Queue records"],
                    "trustBoundaries": [],
                    "format": "markdown",
                    "content": body,
                    **metadata,
                }
                self.manifest["scan"]["threatModel"] = model
                self.write_sealed_scan()
                sealed = (self.scan_dir / "scan-manifest.json").read_bytes()
                document = FINALIZER.build_threat_model_export(self.scan_dir)
                self.assertTrue(document.startswith(body.encode()))
                self.assertNotIn(b"Existing structured model.", document)
                self.assertIn(b"- Model scope: not recorded", document.splitlines())
                self.assertIn(f"- Model origin: {expected_origin}".encode(), document.splitlines())
                self.assertEqual((self.scan_dir / "threatmodel.md").read_bytes(), document)
                self.assertEqual(
                    FINALIZER.describe_threat_model(self.scan_dir)["threatModel"], model
                )
                self.assertEqual((self.scan_dir / "scan-manifest.json").read_bytes(), sealed)

    def test_failed_projection_update_does_not_expose_the_previous_model(self) -> None:
        self.manifest["scan"]["threatModel"] = {"summary": "Original queue boundaries."}
        self.write_scan()
        FINALIZER.write_threat_model_projection_if_possible(self.scan_dir, self.manifest)
        self.manifest["scan"]["threatModel"] = {"summary": "Updated queue boundaries."}
        self.write_scan()
        with (
            unittest.mock.patch.object(
                FINALIZER,
                "write_scan_local_bytes",
                side_effect=OSError("Synthetic locked document"),
            ),
            unittest.mock.patch("sys.stderr", new_callable=io.StringIO),
        ):
            self.assertIsNotNone(
                FINALIZER.write_threat_model_projection_if_possible(self.scan_dir, self.manifest)
            )
        self.assertIsNone(FINALIZER.describe_threat_model(self.scan_dir)["path"])
        self.assertIn("Original queue", (self.scan_dir / "threatmodel.md").read_text())
        self.assertIn(b"Updated queue", FINALIZER.build_threat_model_export(self.scan_dir))

    def test_marker_only_structured_values_remain_visible(self) -> None:
        self.manifest["scan"]["threatModel"] = {
            "summary": "---\n",
            "assumptions": ["*", "***", "_ _ _", ">", "~~~", "```"],
            "assets": [" # ", "1. ", "---", "**Records**", "First\n- Nested"],
        }
        self.write_scan()
        document = FINALIZER.build_threat_model_export(self.scan_dir).decode()
        self.assertIn(r"\---", document.split("## Assets")[0])
        for marker in self.manifest["scan"]["threatModel"]["assumptions"]:
            self.assertIn(f"- \\{marker}\n", document)
        self.assertIn("-  \\# \n- 1\\. \n- \\---\n- **Records**\n- First\n  - Nested", document)

    def test_exports_provisional_model_without_sealing_or_collapsing_summary_markdown(self) -> None:
        body = "A summary.\n\n- First boundary\n- Second boundary\n\n```text\nA -> B\n```"
        self.manifest["scan"]["threatModel"] = {"summary": body, "assets": ["Stored records"]}
        self.manifest["scan"]["status"] = "running"
        self.write_scan()
        before = (self.scan_dir / "scan-manifest.json").read_bytes()
        document = FINALIZER.build_threat_model_export(self.scan_dir).decode()
        self.assertIn(body, document)
        self.assertIn("## Assets\n\n- Stored records", document)
        self.assertIn("Model scope: not recorded", document)
        self.assertIn("provisional", document)
        self.assertEqual((self.scan_dir / "scan-manifest.json").read_bytes(), before)
        self.assertFalse((self.scan_dir / "threatmodel.md").exists())

    def test_finalization_preserves_markdown_summary_and_embeds_it_in_report(self) -> None:
        body = "# Existing threat model\n\n## Assumptions\n\nPrivate inputs stay isolated.\n"
        model = {"summary": body}
        self.manifest["scan"]["threatModel"] = model
        self.write_sealed_scan()
        self.assertEqual(self.read_json("scan-manifest.json")["scan"]["threatModel"], model)
        self.assertIn(body, (self.scan_dir / "threatmodel.md").read_text(encoding="utf-8"))
        report = (self.scan_dir / "report.md").read_text(encoding="utf-8")
        self.assertIn("Private inputs stay isolated.", report)
        self.assertIn("Existing threat model", report)
        self.assertNotIn("\n# Existing threat model\n", report)

    def test_diff_export_recognizes_only_current_and_exact_legacy_documents(self) -> None:
        scan = self.manifest["scan"]
        scan["target"]["displayName"] = "org.example/repo_name"
        scan["threatModel"] = {
            "summary": "See https://example.com/body_link.",
            "scope": {
                "includePaths": ["src/"],
                "summary": "See https://example.com/policy_v1?q=&amp; and `code_sample`.",
            },
        }
        target = scan["target"]
        target.pop("revision")
        target.update(kind="git_diff", baseRevision="base", headRevision="head")
        path = self.scan_dir / "threatmodel.md"
        revisions = b"- Diff base: base\n- Revision: head\n"
        for fields, old_revision in [({}, "head"), ({"revision": "old"}, "old")]:
            scan["target"] = target | fields
            self.write_sealed_scan()
            document = path.read_bytes()
            self.assertIn(revisions, document)
            self.assertEqual(FINALIZER.describe_threat_model(self.scan_dir)["path"], str(path))
            old_header = f"- Revision: {old_revision}\n".encode()
            legacy = document.replace(revisions, old_header)
            self.assertIn(b"policy_v1?q=&amp;", document)
            escaped = document.replace(b"repo_name", rb"repo\_name").replace(
                b"policy_v1", rb"policy\_v1"
            )
            for stored in (legacy, escaped, escaped.replace(revisions, old_header)):
                path.write_bytes(stored)
                description = FINALIZER.describe_threat_model(self.scan_dir)
                self.assertEqual(description["path"], str(path))
            self.assertEqual(description["provenance"]["baseRevision"], "base")
            self.assertEqual(description["provenance"]["revision"], "head")
            self.assertEqual(FINALIZER.build_threat_model_export(self.scan_dir), document)
            for stale in (
                document.replace(b"Diff base: base", b"Diff base: other"),
                document.replace(revisions, b"- Revision: wrong\n"),
                legacy.replace(b"body_link", b"stale"),
                escaped.replace(b"body_link", rb"body\_link"),
                escaped.replace(b"code_sample", rb"code\_sample"),
                escaped.replace(rb"policy\_v1", rb"policy\_v2"),
            ):
                path.write_bytes(stale)
                self.assertIsNone(FINALIZER.describe_threat_model(self.scan_dir)["path"])

    def test_reopen_previous_structured_markers(self) -> None:
        self.manifest["scan"]["threatModel"] = {"summary": "---", "assets": ["#"]}
        self.write_sealed_scan()
        path = self.scan_dir / "threatmodel.md"
        current = path.read_bytes()
        self.assertIn(rb"\---", current)
        partial = current.replace(rb"\---", b"---")
        path.write_bytes(partial)
        self.assertIsNone(FINALIZER.describe_threat_model(self.scan_dir)["path"])
        earlier = partial.replace(rb"- \#", b"- #")
        path.write_bytes(earlier)
        self.assertEqual(FINALIZER.describe_threat_model(self.scan_dir)["path"], str(path))
        self.assertEqual(FINALIZER.build_threat_model_export(self.scan_dir), current)
        self.assertEqual(path.read_bytes(), earlier)
        path.write_bytes(earlier + b"stale")
        self.assertIsNone(FINALIZER.describe_threat_model(self.scan_dir)["path"])

    def test_missing_threat_model_does_not_create_placeholder(self) -> None:
        self.write_sealed_scan()
        self.assertFalse((self.scan_dir / "threatmodel.md").exists())
        unrecorded = self.scan_dir / "threatmodel.md"
        unrecorded.write_bytes(b"# Unrecorded")
        with unittest.mock.patch.object(
            FINALIZER, "_read_sealed_scan", wraps=FINALIZER._read_sealed_scan
        ) as read_sealed:
            self.assert_saved_model_error(self.scan_dir, "No saved threat model")
            read_sealed.assert_not_called()
        self.assertEqual(unrecorded.read_bytes(), b"# Unrecorded")

        manifest = self.read_json("scan-manifest.json")
        corrupted = {**manifest["scan"]["artifacts"][0], "sha256": "invalid"}
        for record in (None, corrupted):
            manifest["scan"]["artifacts"][0] = record
            self.write_json("scan-manifest.json", manifest)
            before = (self.scan_dir / "scan-manifest.json").read_bytes()
            self.assert_saved_model_error(self.scan_dir, r"artifacts\[0\]")
            self.assertEqual((self.scan_dir / "scan-manifest.json").read_bytes(), before)

    def test_blank_legacy_summary_keeps_assets_and_remains_exportable(self) -> None:
        self.manifest["scan"]["threatModel"] = {
            "summary": " \n\t",
            "assets": ["Stored records"],
        }
        self.write_sealed_scan()
        FINALIZER.finalize_scan(self.scan_dir)
        for document in (
            (self.scan_dir / "report.md").read_text(),
            FINALIZER.build_threat_model_export(self.scan_dir).decode(),
        ):
            self.assertIn("No explicit canonical threat-model summary was recorded.", document)
            self.assertIn("- Stored records", document)
        self.assertEqual(
            FINALIZER.build_findings_export(self.scan_dir, "json"),
            (self.scan_dir / "findings.json").read_bytes(),
        )

    def test_scan_manifest_takes_precedence_over_policy_and_legacy_models(self) -> None:
        self.write_scan()
        self.write_json(
            "policy-draft.json",
            {
                "documentType": "codex-security.policy-draft",
                "threatModel": {"summary": "A separate policy model."},
            },
        )
        FINALIZER.finalize_scan(self.scan_dir)
        legacy = self.scan_dir / "threatmodel.md"
        self.assertFalse(legacy.exists())
        self.assert_saved_model_error(self.scan_dir, "No saved threat model")
        manifest = self.scan_dir / "scan-manifest.json"
        manifest.unlink()
        policy = FINALIZER.build_threat_model_export(self.scan_dir)
        self.assertIn(b"A separate policy model.", policy)

        manifest.symlink_to("missing-manifest.json")
        legacy.write_text("# Earlier model\n")
        self.assert_saved_model_error(self.scan_dir, r"scan-manifest\.json")
        self.assertTrue(manifest.is_symlink())
        self.assertEqual(legacy.read_text(), "# Earlier model\n")
        manifest.unlink()
        self.assertEqual(FINALIZER.build_threat_model_export(self.scan_dir), policy)

    def test_threat_model_write_failure_preserves_canonical_content(self) -> None:
        self.manifest["scan"]["threatModel"] = {"summary": "Queue ownership and boundaries."}
        self.write_scan()
        with tempfile.TemporaryDirectory() as outside:
            destination = Path(outside) / "keep.md"
            destination.write_text("unchanged")
            (self.scan_dir / "threatmodel.md").symlink_to(destination)
            with unittest.mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
                FINALIZER.finalize_scan(self.scan_dir)
            self.assertIn("automatic threat model save failed", stderr.getvalue().lower())
            self.assertEqual(destination.read_text(), "unchanged")
        self.assertIn("artifacts", self.read_json("scan-manifest.json")["scan"])
        self.assertIn(b"Queue ownership", FINALIZER.build_threat_model_export(self.scan_dir))

    @unittest.skipIf(os.name == "nt", "POSIX permission modes")
    def test_model_files_remain_private_and_editable_under_restrictive_umask(self) -> None:
        self.manifest["scan"]["threatModel"] = {"summary": "Queue ownership and boundaries."}
        self.write_scan()
        with tempfile.TemporaryDirectory() as external:
            exported = Path(external).resolve() / "threatmodel.md"
            previous_umask = os.umask(0o600)
            try:
                warning = FINALIZER.write_threat_model_projection_if_possible(
                    self.scan_dir, self.manifest
                )
                self.assertIsNone(warning)
                FINALIZER.write_export_output(
                    self.scan_dir,
                    exported,
                    "md",
                    FINALIZER.build_threat_model_export(self.scan_dir),
                )
            finally:
                os.umask(previous_umask)
            for path in (self.scan_dir / "threatmodel.md", exported):
                with self.subTest(path=str(path)):
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                    content = path.read_text()
                    self.assertIn("Queue ownership", content)
                    path.write_text(content + "\nOwner edits remain possible.\n")

    def test_threat_model_export_validates_existing_scan_seal(self) -> None:
        self.manifest["scan"]["threatModel"] = {"summary": "Queue ownership and boundaries."}
        self.write_sealed_scan()
        (self.scan_dir / "findings.json").write_text("{}")
        with self.assertRaisesRegex(FINALIZER.ContractError, "sealed artifact changed"):
            FINALIZER.build_threat_model_export(self.scan_dir)

    def test_projection_preserves_existing_sealed_threat_model(self) -> None:
        self.manifest["scan"]["threatModel"] = {"summary": "Canonical queue boundaries."}
        self.write_sealed_scan()
        original = b"# Historical model\n\nRetained sealed evidence.\n"
        document = self.scan_dir / "threatmodel.md"
        document.write_bytes(original)
        manifest = self.read_json("scan-manifest.json")
        manifest["scan"]["artifacts"].append(
            FINALIZER._artifact_record(self.scan_dir, "threatmodel.md", "text/markdown")
        )
        self.write_json("scan-manifest.json", manifest)
        sealed_manifest = (self.scan_dir / "scan-manifest.json").read_bytes()

        FINALIZER.finalize_scan(self.scan_dir)
        self.assertEqual(document.read_bytes(), original)
        written = self.run_finalizer("--write-threat-model")
        self.assertEqual(written.returncode, 0, written.stderr)
        self.assertEqual(document.read_bytes(), original)
        self.assertEqual((self.scan_dir / "scan-manifest.json").read_bytes(), sealed_manifest)
        self.assertEqual(
            FINALIZER.build_findings_export(self.scan_dir, "json"),
            (self.scan_dir / "findings.json").read_bytes(),
        )
        self.assertIn(
            b"Canonical queue boundaries.", FINALIZER.build_threat_model_export(self.scan_dir)
        )

    def test_invalid_model_rejects_export_and_warns_without_mutating_content(self):
        self.manifest["scan"]["threatModel"] = {"summary": "Queue", "assets": [""]}
        self.write_scan()
        self.assert_saved_model_error(self.scan_dir, r"threatModel\.assets\[0\]")
        warning = FINALIZER.write_threat_model_projection_if_possible(self.scan_dir)
        self.assertIn("threatModel.assets[0]", warning)
        self.assertEqual(self.read_json("scan-manifest.json"), self.manifest)
        self.assertFalse((self.scan_dir / "threatmodel.md").exists())

    def test_invalid_model_reports_offending_field(self):
        markdown = {"format": "markdown", "content": "# Queue"}
        legacy = {**markdown, "origin": "legacy-import"}
        structured = {**legacy, "summary": "Queue"}
        for model, field in (
            ({"summary": "Queue", "assets": "records"}, "assets"),
            ({**markdown, "origin": {"tool": "legacy"}}, "origin"),
            ({**markdown, "scope": None}, "scope"),
            ({**markdown, "scope": {}}, "scope"),
            ({**markdown, "scope": {"includePaths": "src"}}, "scope.includePaths"),
            ({**markdown, "scope": {"includePaths": [""]}}, "scope.includePaths"),
            (
                {**markdown, "scope": {"includePaths": [], "excludePaths": [None]}},
                "scope.excludePaths",
            ),
            ({**markdown, "scope": {"includePaths": [], "summary": ""}}, "scope.summary"),
            ({**legacy, "summary": ""}, "origin"),
            ({**legacy, "summary": 42}, "origin"),
            ({**structured, "assets": None}, "origin"),
            ({**structured, "trustBoundaries": [""]}, "origin"),
            ({**structured, "attackerCapabilities": [None]}, "origin"),
            ({**structured, "securityObjectives": "Unavailable"}, "origin"),
            ({**structured, "assumptions": {}}, "origin"),
        ):
            with self.subTest(model=model):
                with self.assertRaises(ValueError) as failure:
                    FINALIZER.threat_model_projection.render_threat_model(model, {})
                self.assertIn(f"threatModel.{field}:", str(failure.exception))

    def test_exports_legacy_documents_without_reformatting_or_mutating_them(self) -> None:
        body = b"# Existing Model\r\n\r\n    Preserve indentation.\r\n"
        for filename in (
            "threatmodel.md",
            "THREAT_MODEL.md",
            "artifacts/01_context/threat_model.md",
            "threat_model.md",
        ):
            with self.subTest(filename=filename), tempfile.TemporaryDirectory() as directory:
                source = Path(directory).resolve()
                path = source / filename
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(body)
                self.assertEqual(FINALIZER.build_threat_model_export(source), body)
                self.assertEqual(path.read_bytes(), body)
                description = FINALIZER.describe_threat_model(source)
                self.assertEqual(description["path"], str(path))
                self.assertEqual(description["provenance"]["source"], filename)

    @unittest.skipUnless(
        FINALIZER._descriptor_relative_writes_available(), "requires descriptor-relative reads"
    )
    def test_legacy_document_spelling_stays_on_open_parent_after_swap(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = root / "scan"
            parent = source / "artifacts" / "01_context"
            parent.mkdir(parents=True)
            body = "# Original model\n"
            (parent / "threat_model.md").write_text(body)
            outside = root / "outside"
            outside.mkdir()
            (outside / "threat_model.md").write_text("# Replacement model\n")
            open_directory = FINALIZER._open_scan_local_directory
            iterdir = Path.iterdir
            outside_lookups = []

            def open_then_swap(root_fd, parts, *, create):
                descriptor = open_directory(root_fd, parts, create=create)
                parent.rename(parent.with_name("original"))
                parent.symlink_to(outside, target_is_directory=True)
                return descriptor

            def record_listing(path):
                if path.resolve() == outside:
                    outside_lookups.append(path)
                return iterdir(path)

            with (
                unittest.mock.patch.object(
                    FINALIZER, "_open_scan_local_directory", side_effect=open_then_swap
                ),
                unittest.mock.patch.object(Path, "iterdir", record_listing),
            ):
                description = FINALIZER.describe_threat_model(source)

            self.assertEqual(description["threatModel"]["content"], body)
            self.assertEqual(
                description["provenance"]["source"], "artifacts/01_context/threat_model.md"
            )
            self.assertEqual(outside_lookups, [])

    def test_null_canonical_model_rejects_legacy_document_until_model_key_removed(self):
        legacy = self.scan_dir / "threatmodel.md"
        body = b"# Earlier model"
        legacy.write_bytes(body)
        for filename, manifest in (
            ("scan-manifest.json", {"scan": {"threatModel": None}}),
            (
                "policy-draft.json",
                {"documentType": "codex-security.policy-draft", "threatModel": None},
            ),
        ):
            with self.subTest(filename=filename):
                self.write_json(filename, manifest)
                self.assert_saved_model_error(self.scan_dir, "threatModel: expected an object")
                self.assertEqual(self.read_json(filename), manifest)
                del manifest.get("scan", manifest)["threatModel"]
                self.write_json(filename, manifest)
                self.assertEqual(FINALIZER.build_threat_model_export(self.scan_dir), body)
                (self.scan_dir / filename).unlink()

    def test_policy_models_share_projection_and_offline_export(self) -> None:
        manifest = {
            "documentType": "codex-security.policy-draft",
            "repository": "/example/project",
            "scope": "services/queue",
            "revision": "abc123",
            "status": "threat_model_ready",
            "threatModel": {
                "format": "markdown",
                "content": "# Queue\n\nRetain this body.\n",
                "scope": {"includePaths": ["services/queue"]},
                "origin": "generated",
            },
        }
        self.write_json("policy-draft.json", manifest)
        saved = self.run_finalizer("--write-threat-model")
        self.assertEqual(saved.returncode, 0, saved.stderr)
        self.assertIn("provisional", (self.scan_dir / "threatmodel.md").read_text())
        manifest["status"] = "completed"
        self.write_json("policy-draft.json", manifest)
        exported = self.run_finalizer("--export-artifact", "threat-model")
        self.assertEqual(exported.returncode, 0, exported.stderr)
        self.assertTrue(exported.stdout.startswith(manifest["threatModel"]["content"]))
        self.assertNotIn("provisional", exported.stdout)
        self.assertIn("Source: policy", exported.stdout)
        destination = self.scan_dir / "exports" / "threatmodel.md"
        exported_with_metadata = self.run_finalizer(
            "--export-artifact",
            "threat-model",
            "--export-output",
            str(destination),
            "--export-metadata",
        )
        self.assertEqual(exported_with_metadata.returncode, 0, exported_with_metadata.stderr)
        metadata = json.loads(exported_with_metadata.stdout)
        self.assertEqual(metadata["path"], str(destination))
        self.assertEqual(metadata["threatModel"], manifest["threatModel"])
        self.assertFalse(metadata["provenance"]["provisional"])
        self.assertEqual(destination.read_text(), exported.stdout)

        del manifest["threatModel"]
        self.write_json("policy-draft.json", manifest)
        description = FINALIZER.describe_threat_model(self.scan_dir)
        self.assertEqual(description["provenance"]["source"], "policy")
        self.assertEqual(description["provenance"]["revision"], "abc123")
        self.assertFalse(description["provenance"]["provisional"])
        original = (self.scan_dir / "threatmodel.md").read_bytes()
        self.assertEqual(FINALIZER.build_threat_model_export(self.scan_dir), original)

    def test_legacy_document_preserves_available_result_context(self) -> None:
        body = "# Existing model\n\nReview the recorded service boundaries.\n"
        self.write_sealed_scan()
        legacy_path = self.scan_dir / "artifacts" / "01_context" / "threat_model.md"
        legacy_path.parent.mkdir(parents=True)
        legacy_path.write_bytes(body.encode())
        manifest = self.read_json("scan-manifest.json")
        manifest["scan"]["artifacts"].append(
            FINALIZER._artifact_record(
                self.scan_dir, "./artifacts/01_context/threat_model.md", "text/markdown"
            )
        )
        self.write_json("scan-manifest.json", manifest)
        unrecorded_path = self.scan_dir / "threatmodel.md"
        unrecorded_path.write_text("# Unrecorded convenience document\n")
        description = FINALIZER.describe_threat_model(self.scan_dir)
        self.assertEqual(description["provenance"]["source"], "scan")
        self.assertEqual(description["provenance"]["scanId"], self.manifest["scan"]["id"])
        self.assertEqual(description["provenance"]["scanScope"], self.manifest["scan"]["scope"])
        self.assertFalse(description["provenance"]["provisional"])
        self.assertNotIn("scope", description["threatModel"])
        self.assertEqual(description["path"], str(legacy_path))
        self.assertEqual(FINALIZER.build_threat_model_export(self.scan_dir), body.encode())
        legacy_path.write_text(body + "\nChanged since sealing.\n")
        self.assert_saved_model_error(self.scan_dir, "sealed artifact changed")

    def test_threat_model_export_rejects_canonical_overwrite(self) -> None:
        self.manifest["scan"]["threatModel"] = {"summary": "Queue boundaries."}
        self.write_scan()
        for filename in ("scan-manifest.json", "report.md", "threatmodel.md"):
            with self.subTest(filename=filename):
                with self.assertRaisesRegex(FINALIZER.ContractError, "cannot overwrite"):
                    FINALIZER.write_export_output(
                        self.scan_dir, self.scan_dir / filename, "md", b"model"
                    )
        destination = self.scan_dir / "exports" / "threatmodel.md"
        FINALIZER.write_export_output(self.scan_dir, destination, "md", b"model")
        self.assertEqual(destination.read_bytes(), b"model")


def test_null_threat_model_has_an_input_error_without_traceback() -> None:
    result = subprocess.run(
        [
            sys.executable,
            str(Path(FINALIZER.__file__).with_name("threat_model_projection.py")),
            "--input-json-stdin",
        ],
        input='{"threatModel": null}',
        text=True,
        capture_output=True,
    )
    assert result.returncode != 0
    assert "threatModel" in result.stderr
    assert "Traceback" not in result.stderr
