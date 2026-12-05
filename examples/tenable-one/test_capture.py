import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CAPTURE = Path(__file__).with_name("capture.py")
ASSET_ID = "6e51b7ca-7ca3-48d0-990f-65a86af6b9c8"
OTHER_ID = "3b1febad-1a8a-414a-8302-20cff925f4af"
URL = "https://example.org/example/repo"
ASSET = {"asset_id": ASSET_ID, "asset_name": "example/repo", "asset_class": "CODE_REPOSITORY"}
DEVICE = {**ASSET, "asset_id": OTHER_ID, "asset_class": "DEVICE"}
FINDING = {
    "asset_id": ASSET_ID,
    "finding_id": "Demo:0001",
    "finding_name": "Example finding",
    "severity": "HIGH",
    "state": "ACTIVE",
}
LOCATIONS = ["--path-column", "src", "--line-column", "pos"]


class CaptureTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.output = self.directory / "selection.json"
        self.assets = self.csv("assets", DEVICE, ASSET)

    def csv(self, name, *rows):
        path = self.directory / (name + ".csv")
        with path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=rows[0])
            writer.writeheader()
            writer.writerows(rows)
        return path

    def capture(self, *chunks_and_flags, error=None):
        args = [
            sys.executable,
            CAPTURE,
            "--assets",
            self.assets,
            "--asset-id",
            ASSET_ID,
            "--repository-url",
            URL,
            "--output",
            self.output,
            "--findings",
            *chunks_and_flags,
        ]
        previous = self.output.read_bytes() if self.output.exists() else None
        result = subprocess.run(args, capture_output=True, text=True, check=False)
        if error is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            self.assertEqual(self.output.read_bytes() if self.output.exists() else None, previous)
            return None
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(self.output.read_text())

    def test_selected_fields_and_case_sensitive_ids_across_chunks(self):
        # The description exceeds csv's default field limit and includes quoted CSV syntax.
        description = "x" * 131072 + ' "two lines",\nand a comma.'
        evidence = {"description": description, "solution": "Use the existing guard."}
        located = {**FINDING, **evidence, "src": "lib/example.py", "pos": "9007199254740991"}
        path_only = {**located, "finding_id": "demo:0001", "src": "other.py", "pos": "0"}
        unlocated = {**located, "finding_id": "another", "src": "", "pos": "0"}
        blank = {**unlocated, "finding_id": "blank", "pos": ""}
        result = self.capture(
            self.csv("first", located),
            self.csv("second", path_only, unlocated, blank),
            *LOCATIONS,
        )
        self.assertEqual(
            result,
            {
                "format": "tenable-one-code-repository/v1",
                "asset": ASSET,
                "repository_url": URL,
                "findings": [
                    {
                        **FINDING,
                        **evidence,
                        "code_file_path": "lib/example.py",
                        "code_line_number": 9007199254740991,
                    },
                    {
                        **FINDING,
                        **evidence,
                        "finding_id": "demo:0001",
                        "code_file_path": "other.py",
                    },
                    {**FINDING, **evidence, "finding_id": "another"},
                    {**FINDING, **evidence, "finding_id": "blank"},
                ],
            },
        )

    def test_default_vendor_headers_without_mapped_locations(self):
        row = {
            "asset_id": ASSET_ID,
            "finding_id": FINDING["finding_id"],
            "state": FINDING["state"],
            "finding_detection_name": FINDING["finding_name"],
            "finding_severity": FINDING["severity"],
            "finding_solution": "Fix",
            "finding_description": "Details",
            "code_file_path": "ignored.py",
            "code_line_number": "9",
            "other": "ignored",
        }
        result = self.capture(self.csv("chunk", row))
        self.assertEqual(
            result["findings"], [{**FINDING, "solution": "Fix", "description": "Details"}]
        )

    def test_header_only_export_is_saved_and_cannot_be_overwritten(self):
        chunk = self.directory / "empty.csv"
        chunk.write_text("asset_id,finding_id,finding_detection_name,finding_severity,state\n")
        self.assertEqual(self.capture(chunk)["findings"], [])
        self.capture(self.csv("chunk", FINDING), error="selection.json")

    def test_mixed_assets_duplicate_ids_and_inconsistent_or_missing_headers(self):
        first = self.csv("first", FINDING)
        for row, error in [
            ({**FINDING, "asset_id": OTHER_ID}, "different or missing asset_id"),
            ({**FINDING, "finding_name": "Conflicting title"}, "duplicate finding_id"),
            (dict(reversed(FINDING.items())), "column names or order differ"),
            ({k: v for k, v in FINDING.items() if k != "state"}, "missing CSV columns"),
        ]:
            with self.subTest(error=error):
                self.capture(first, self.csv("second", row), error=error)
        self.capture(first, "--path-column", "not_exported", error="missing CSV columns")

    def test_asset_selection_requires_one_matching_repository(self):
        chunk = self.csv("chunk", FINDING)
        for rows, error in [
            ([DEVICE], "not found"),
            ([ASSET, ASSET], "multiple inventory rows"),
            ([{**ASSET, "asset_class": "DEVICE"}], "must have asset_class CODE_REPOSITORY"),
        ]:
            with self.subTest(error=error):
                self.assets = self.csv("assets", *rows)
                self.capture(chunk, error=error)

    def test_invalid_locations_never_publish(self):
        for path, line, error in [
            ("", "7", "requires a mapped repository path"),
            ("a.py", "9007199254740992", "exceeds the maximum exact line number"),
            ("a.py", "-1", "must be a nonnegative integer"),
            ("a.py", "3.5", "must be a nonnegative integer"),
        ]:
            with self.subTest(path=path, line=line):
                chunk = self.csv("chunk", {**FINDING, "src": path, "pos": line})
                self.capture(chunk, *LOCATIONS, error=error)


if __name__ == "__main__":
    unittest.main()
