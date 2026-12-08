"""Exercise SARIF source locations, URI encoding, and fingerprints against the scan's captured source."""

from __future__ import annotations

import io
import os
import threading
from unittest import mock, skipUnless

import pytest
from workbench_test_support import load_script

FINALIZER = load_script("finalize_scan_contract")


def evidence(path, start, end=None):
    return {"id": path, "path": path, "startLine": start, "endLine": end, "code": "call()"}


def source_locations(result):
    locations = []
    for location in result["locations"]:
        physical = location["physicalLocation"]
        region = physical["region"]
        locations.append(
            (
                physical["artifactLocation"]["uri"],
                region["startLine"],
                region["endLine"],
                location["message"]["text"],
            )
        )
    return locations


class FinalizerSarifCases:
    @pytest.mark.cross_platform
    def test_sarif_projects_the_explicit_candidate_identity(self) -> None:
        finding = self.findings["findings"][0]
        for candidate, extensions, expected in (
            ("canonical", {}, "canonical"),
            ("canonical", {"candidateId": "legacy"}, "canonical"),
            ("\ufeff", {"candidateId": "legacy"}, "legacy"),
            ("\ufeff", {"reportId": "report", "ledgerRowId": "ledger"}, None),
        ):
            with self.subTest(candidate=candidate, extensions=extensions):
                finding["provenance"]["candidateId"] = candidate
                finding["extensions"] = extensions
                run = self.seal_and_read_json("exports/results.sarif")["runs"][0]
                self.assertEqual(run["results"][0]["properties"].get("candidateId"), expected)

    @pytest.mark.cross_platform
    def test_sarif_puts_root_first_and_merges_distinct_evidence_locations(self) -> None:
        finding = self.sarif_finding("fingerprint")
        finding["locations"] = [
            {"path": "route.py", "startLine": 10, "role": "entrypoint/wrapper"},
            {"path": "root control.py", "startLine": 20, "role": "root_control"},
            {"path": "./sink.py", "startLine": 30, "role": "sink"},
        ]
        finding["codeEvidence"] = [
            evidence("sink.py", 30),
            evidence("template.html", 44, 45),
        ]
        finding["code_evidence"] = [evidence("legacy.py", 37, 39)]
        finding["rootCause"] = {
            "codeEvidence": [evidence("sink.py", 30), evidence("guard.py", 7, 9)],
        }
        finding["root_cause"] = {
            "code_evidence": [
                {"location": {"path": "older guard.py", "startLine": 8}, "code": "check()"}
            ],
        }
        run = FINALIZER.build_sarif(self.manifest, {"findings": [finding]})["runs"][0]
        (result,) = run["results"]
        self.assertEqual(
            source_locations(result),
            [
                ("root%20control.py", 20, 20, "root_control"),
                ("route.py", 10, 10, "entrypoint/wrapper"),
                ("./sink.py", 30, 30, "sink"),
                ("template.html", 44, 45, "evidence:template.html"),
                ("legacy.py", 37, 39, "evidence:legacy.py"),
                ("guard.py", 7, 9, "evidence:guard.py"),
                ("older%20guard.py", 8, 8, "evidence"),
            ],
        )
        self.assertNotIn("relatedLocations", result)
        self.assertNotIn("check()", result["message"]["text"])
        self.assertNotIn("originalUriBaseIds", run)
        self.assertNotIn(
            "uriBaseId", result["locations"][0]["physicalLocation"]["artifactLocation"]
        )

    @pytest.mark.cross_platform
    def test_sarif_recovers_only_usable_legacy_evidence_locations(self) -> None:
        finding = self.sarif_finding("fingerprint")
        finding["code_evidence"] = [
            evidence("null.py", 37, None),
            evidence("reversed.py", 48, 47),
            evidence("text.py", 59, "60"),
            evidence("zero.py", 0),
            evidence("negative.py", -1),
            evidence("../outside.py", 81),
        ]

        result = FINALIZER.build_sarif(self.manifest, {"findings": [finding]})["runs"][0][
            "results"
        ][0]
        self.assertEqual(
            source_locations(result)[1:],
            [
                ("null.py", 37, 37, "evidence:null.py"),
                ("reversed.py", 48, 48, "evidence:reversed.py"),
                ("text.py", 59, 59, "evidence:text.py"),
            ],
        )

    def test_sarif_only_emits_provenance_for_immutable_revision(self) -> None:
        sarif = FINALIZER.build_sarif(self.manifest, {"findings": []})
        self.assertNotIn("versionControlProvenance", sarif["runs"][0])

        self.manifest["scan"]["target"]["kind"] = "git_revision"
        sarif = FINALIZER.build_sarif(self.manifest, {"findings": []})
        self.assertEqual(
            sarif["runs"][0]["versionControlProvenance"],
            [{"repositoryUri": "https://github.com/example/repo", "revisionId": "deadbeef"}],
        )

    @pytest.mark.cross_platform
    def test_sarif_records_only_committed_diff_heads(self) -> None:
        target = self.manifest["scan"]["target"]
        head = "b" * 40
        target.update(kind="git_diff", baseRevision="a" * 40, headRevision=head)
        provenance = [{"repositoryUri": target["remote"], "revisionId": head}]
        for mode, expected in (
            ("commit", provenance),
            ("branch_diff", provenance),
            ("working_tree", None),
            ("diff", None),
        ):
            with self.subTest(mode=mode):
                self.coverage.update(mode=mode, inventoryStrategy="diff")
                self.write_sealed_scan()
                run = FINALIZER.build_sarif_projection(self.scan_dir)["runs"][0]
                self.assertEqual(run.get("versionControlProvenance"), expected)

    @pytest.mark.cross_platform
    def test_sarif_line_hash_uses_root_control_location(self) -> None:
        source_root = self.scan_dir / "source"
        entrypoint_path = source_root / "src" / "route.py"
        control_path = source_root / "src" / "control.py"
        entrypoint_path.parent.mkdir(parents=True)
        entrypoint_path.write_text("entrypoint\n", encoding="utf-8")
        control_path.write_text("root control\n", encoding="utf-8")
        sarif_finding = self.sarif_finding("semantic-fingerprint")
        sarif_finding["locations"] = [
            {"path": "src/route.py", "startLine": 1, "role": "entrypoint/wrapper"},
            {"path": "./src//control.py", "startLine": 1, "role": "root_control"},
        ]

        result = self.sarif_result(sarif_finding, source_root)

        self.assertEqual(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "./src//control.py",
        )
        self.assertEqual(
            result["partialFingerprints"]["primaryLocationLineHash"], "41499a4b14756ba2:1"
        )

    def test_sarif_line_hash_tolerates_non_utf8_source(self) -> None:
        source_root = self.scan_dir / "source"
        source_path = source_root / "src" / "extract.py"
        source_path.parent.mkdir(parents=True)
        source_path.write_bytes(b"\n" * 40 + b"invalid: \xff\n")
        sarif_finding = self.sarif_finding("semantic-fingerprint")
        result = self.sarif_result(sarif_finding, source_root)
        self.assertIn("primaryLocationLineHash", result["partialFingerprints"])

    def test_sarif_line_hash_skips_symlink_source(self) -> None:
        root = self.write_line_hash_source()
        path = root / "src/extract.py"
        external = path.rename(self.scan_dir / "outside.py")
        path.symlink_to(external)
        result = self.sarif_result(self.sarif_finding("fingerprint"), root)
        self.assertNotIn("primaryLocationLineHash", result["partialFingerprints"])

    @skipUnless(hasattr(os, "mkfifo"), "requires FIFO support")
    def test_sarif_line_hash_skips_fifo_source_without_blocking(self) -> None:
        source_root = self.scan_dir / "source"
        source_root.mkdir()
        source_path = source_root / "named-pipe"
        os.mkfifo(source_path)
        results: list[object] = []

        thread = threading.Thread(
            target=lambda: results.append(FINALIZER._open_source_file(source_root, "named-pipe")),
            daemon=True,
        )
        thread.start()
        thread.join(1)
        blocked = thread.is_alive()
        if blocked:
            with source_path.open("w", encoding="utf-8"):
                pass
            thread.join(1)
        for handle in results:
            if handle is not None:
                handle.close()

        self.assertFalse(blocked)
        self.assertEqual(results, [None])

    def test_sarif_line_hash_skips_nul_source_path(self) -> None:
        source_root = self.scan_dir / "source"
        (source_root / "src").mkdir(parents=True)

        self.assertIsNone(FINALIZER._open_source_file(source_root, "src/bad\0.py"))

    def test_sarif_line_hash_uses_opened_source_file(self) -> None:
        root = self.write_line_hash_source()
        path = root / "src/extract.py"
        external = self.scan_dir / "outside.py"
        external.write_text("outside\n" * 41)
        open_source = FINALIZER._open_source_file

        def open_then_swap(*args):
            handle = open_source(*args)
            path.unlink()
            path.symlink_to(external)
            return handle

        with mock.patch.object(FINALIZER, "_open_source_file", side_effect=open_then_swap):
            result = self.sarif_result(self.sarif_finding("fingerprint"), root)
        self.assertTrue(path.is_symlink())
        self.assertEqual(
            result["partialFingerprints"]["primaryLocationLineHash"], "614150a715d5311d:1"
        )

    def test_sarif_line_hash_skips_source_read_error(self) -> None:
        source_root = self.write_line_hash_source()
        sarif_finding = self.sarif_finding("semantic-fingerprint")
        with mock.patch.object(FINALIZER, "_github_line_hashes", side_effect=PermissionError):
            result = self.sarif_result(sarif_finding, source_root)
        self.assertNotIn("primaryLocationLineHash", result["partialFingerprints"])

    def test_sarif_line_hash_streams_source(self) -> None:
        class ShortReads(io.StringIO):
            def read(self, size: int = -1) -> str:
                if size <= 0:
                    raise AssertionError("expected a bounded source read")
                return super().read(min(size, 3))

        with ShortReads("line 1\nline 2\n") as source:
            self.assertEqual(FINALIZER._github_line_hashes(source)[1], "a4060029c94de37e:1")

        # Each repeated line fills a UTF-16 window. The first CRLF splits across reads.
        with ShortReads(("😀" * 50 + "\r\n") * 2) as source:
            self.assertEqual(
                FINALIZER._github_line_hashes(source, {2, 3}),
                {2: "e4a94f1d18cd866a:2", 3: "c129715d7a2bc9a3:1"},
            )

    def test_sarif_line_hash_includes_lines_beyond_previous_limit(self) -> None:
        source = io.StringIO("\n" * 100_000 + "source\n")

        self.assertIn(100_001, FINALIZER._github_line_hashes(source, {100_001}))

    def test_sarif_line_hashes_every_source_file(self) -> None:
        source_root = self.scan_dir / "source"
        source_dir = source_root / "src"
        source_dir.mkdir(parents=True)
        findings = []
        for index in range(2):
            relative_path = f"src/extract-{index}.py"
            # The two files together exceed the former 10 MiB source budget.
            (source_root / relative_path).write_text(" " * (5 * 1024 * 1024) + "x")
            finding = self.sarif_finding(f"fingerprint-{index}", str(index))
            finding["locations"][0] = {"path": relative_path, "startLine": 1}
            findings.append(finding)

        sarif = FINALIZER.build_sarif(self.manifest, {"findings": findings}, source_root)

        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        for result in results:
            self.assertIn("primaryLocationLineHash", result["partialFingerprints"])

    def test_sarif_keeps_captured_hash_when_source_root_changes(self) -> None:
        root = self.write_line_hash_source()
        replacement = self.scan_dir / "replacement"
        (replacement / "src").mkdir(parents=True)
        (replacement / "src/extract.py").write_text("replacement\n" * 41)
        read_hashes = FINALIZER._github_line_hashes_for_source

        def read_then_move(*args):
            hashes = read_hashes(*args)
            root.rename(self.scan_dir / "original")
            root.symlink_to(replacement, target_is_directory=True)
            return hashes

        with mock.patch.object(
            FINALIZER, "_github_line_hashes_for_source", side_effect=read_then_move
        ):
            result = self.sarif_result(self.sarif_finding("semantic-fingerprint"), root)
        self.assertTrue(root.is_symlink())
        fingerprints = result["partialFingerprints"]
        self.assertEqual(fingerprints["primaryLocationLineHash"], "614150a715d5311d:1")
        self.assertEqual(fingerprints["codexSecurity/v1"], "semantic-fingerprint")

    def test_sarif_does_not_retry_source_root_that_appears_after_capture(self) -> None:
        source_root = self.scan_dir / "source"
        sarif_rule = FINALIZER._sarif_rule

        def create_source_then_render_rule(*args):
            self.write_line_hash_source()
            return sarif_rule(*args)

        with mock.patch.object(
            FINALIZER, "_sarif_rule", side_effect=create_source_then_render_rule
        ):
            result = self.sarif_result(self.sarif_finding("semantic-fingerprint"), source_root)

        self.assertNotIn("primaryLocationLineHash", result["partialFingerprints"])

    def test_sarif_caches_line_hashes_per_source_file(self) -> None:
        source_root = self.write_line_hash_source()
        findings = []
        for index in range(2):
            finding = self.sarif_finding(f"fingerprint-{index}", str(index))
            finding["locations"][0]["startLine"] += index
            finding["locations"][0]["endLine"] += index
            findings.append(finding)

        with mock.patch.object(
            FINALIZER, "_github_line_hashes", wraps=FINALIZER._github_line_hashes
        ) as line_hashes:
            FINALIZER.build_sarif(self.manifest, {"findings": findings}, source_root)

        self.assertEqual(line_hashes.call_count, 1)
