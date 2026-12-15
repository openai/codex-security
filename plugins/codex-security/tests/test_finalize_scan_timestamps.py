"""Distinguish workbench timestamps from model-supplied times when sealing and exporting a scan."""

from __future__ import annotations

import os
import unittest
import unittest.mock as mock
from datetime import datetime, timezone

import test_finalize_scan_contract as fixtures

FINALIZER = fixtures.FINALIZER
CANONICAL_FILES = fixtures.CANONICAL_FILES


class FinalizeScanTimestampsTest(unittest.TestCase):
    setUp = fixtures.FinalizeScanContractTest.setUp
    tearDown = fixtures.FinalizeScanContractTest.tearDown
    write_scan = fixtures.FinalizeScanContractTest.write_scan
    write_json = fixtures.FinalizeScanContractTest.write_json
    read_json = fixtures.FinalizeScanContractTest.read_json
    scan_file_bytes = fixtures.FinalizeScanContractTest.scan_file_bytes

    def test_headless_finalization_replaces_model_timestamps_with_machine_clock(self) -> None:
        self.manifest["scan"]["startedAt"] = "2026-07-21T23:20:33Z"
        self.manifest["scan"]["completedAt"] = "2026-07-21T23:30:52Z"
        self.write_scan()
        started_at = "2026-07-22T06:20:33.1Z"
        before = datetime.now(timezone.utc)

        with mock.patch.dict(os.environ, {"CODEX_SECURITY_STARTED_AT": started_at}):
            manifest, _, _ = FINALIZER.finalize_scan(self.scan_dir)

        completed_at = manifest["scan"]["completedAt"]
        self.assertEqual(manifest["scan"]["startedAt"], started_at)
        self.assertTrue(completed_at.endswith("Z"))
        completed_datetime = datetime.fromisoformat(completed_at.replace("Z", "+00:00"))
        self.assertGreaterEqual(completed_datetime, before)
        self.assertLessEqual(completed_datetime, datetime.now(timezone.utc))
        self.assertNotIn("sealedAt", manifest["scan"])

    def test_headless_finalization_rejects_invalid_authoritative_start(self) -> None:
        self.write_scan()

        with mock.patch.dict(os.environ, {"CODEX_SECURITY_STARTED_AT": "not-a-timestamp"}):
            with self.assertRaisesRegex(FINALIZER.ContractError, "RFC 3339 timestamp"):
                FINALIZER.finalize_scan(self.scan_dir)

        self.assertNotIn("artifacts", self.read_json("scan-manifest.json")["scan"])

    def test_preserves_fractional_timestamps_through_sealing_and_export(self) -> None:
        started = "2024-02-29T18:09:00.123+02:59"
        completed = f"2024-02-29t18:09:00.{'123456789' * 8}z"
        self.manifest["scan"].update(startedAt=started, completedAt=completed)
        self.write_scan()

        FINALIZER.finalize_scan(self.scan_dir)
        scan = self.read_json("scan-manifest.json")["scan"]
        self.assertEqual(scan["startedAt"], started)
        self.assertEqual(scan["completedAt"], completed)
        self.assertNotIn("sealedAt", scan)

        before = self.scan_file_bytes(*CANONICAL_FILES)
        FINALIZER.finalize_scan(self.scan_dir)
        sarif = FINALIZER.build_sarif_projection(self.scan_dir)
        self.assertEqual(len(sarif["runs"]), 1)
        self.assertEqual(self.scan_file_bytes(*CANONICAL_FILES), before)

    def test_rejects_non_rfc3339_timestamps(self) -> None:
        for timestamp in (
            "2026-W22-7T18:09:00+00:00",
            "2026-05-31T18:09:00+0000",
            "2026-02-29T18:09:00.123456Z",
            "2026-05-31T24:09:00.123Z",
            "2026-05-31T18:60:00.123Z",
            "2026-05-31T18:09:61.1Z",
            "2026-05-31T18:09:00.123456+24:00",
            "2026-05-31T18:09:00.123456-24:00",
            "2026-05-31T18:09:00.123456+00:60",
            "2026-05-31T18:09:00-01:99",
            "2026-05-31T18:09:00.Z",
            "2026-05-31T18:09:00,123Z",
            "2026-05-31T18:09:00.123",
            "2026-05-31T18:09:00.\u0661Z",
            "2026-05-31T18:09:00.123\u0664Z",
            "２０２６-05-31T18:09:00.1Z",
        ):
            with self.subTest(timestamp=timestamp):
                self.manifest["scan"]["startedAt"] = timestamp
                self.write_scan()
                with self.assertRaisesRegex(FINALIZER.ContractError, "RFC 3339 timestamp"):
                    FINALIZER.finalize_scan(self.scan_dir)
