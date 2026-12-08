"""Exercise coordinated Wolfi updates without fetching or installing packages."""

import hashlib
import importlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
updater = importlib.import_module("update-packages")


def records(*versions):
    return {v: {"C": "checksum-" + v, "t": "100"} for v in versions}


def packages(pins):
    return {n: {"name": n, "version": v, "checksum": "checksum-" + v} for n, v in pins.items()}


class SelectionTest(unittest.TestCase):
    @patch.object(updater, "uploaded", return_value=100)
    def test_defers_new_dependency_but_accepts_matching_sibling_revision(self, _):
        versions = records("1-r0", "1-r1", "1-r2")
        for version, fields in versions.items():
            fields["D"] = f"sibling={version}"
        versions["1-r2"]["D"] += " so:liblmdb.so.0"
        chosen = updater.choose({"p": "1-r0"}, {"p": versions}, "repo", 100, set())
        self.assertEqual(chosen, {"p": "1-r1"})

    @patch.object(updater, "uploaded", side_effect=[101, 100])
    def test_choose_highest_numeric_revision_past_both_cooldowns(self, uploaded):
        versions = records("1-r1", "1-r9", "1-r10", "1-r11", "1-r12", "2-r0")
        versions["1-r12"]["t"] = "101"
        chosen = updater.choose({"p": "1-r1"}, {"p": versions}, "repo", 100, set())
        self.assertEqual(chosen, {"p": "1-r10"})
        self.assertEqual(uploaded.call_count, 2)

    def test_security_exception_only_for_explicit_available_revisions(self):
        pins = {"a": "1-r1", "b": "1-r1"}
        index = {k: records("1-r1", "1-r2", "2-r0") for k in pins}
        self.assertEqual(updater.choose(pins, index, "repo", 0, {"a=1-r2"}), {"a": "1-r2"})
        for invalid in ("a=1-r3", "a=2-r0", "b=1-r1"):
            with self.assertRaisesRegex(ValueError, "Security fixes"):
                updater.choose(pins, index, "repo", 0, {invalid})

    def test_missing_and_nonexact_pins_require_review(self):
        with self.assertRaisesRegex(ValueError, "missing"):
            updater.choose({"p": "1-r1"}, {"p": {}}, "repo", 100, set())
        with self.assertRaisesRegex(ValueError, "exact"):
            updater.read_pins("  packages:\n    - a=1-r0\n    - b\narchs:\n")


class UpdateTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / updater.KEY).write_bytes(b"example")
        self.inputs = {
            "repository": "https://example.org",
            "wolfi_key_sha256": hashlib.sha256(b"example").hexdigest(),
            "payload_sha256": "unchanged",
            "image_revision": 0,
            "snapshots": {},
        }
        self.builder = self.root / "builder.yaml"
        self.builder.write_text("contents:\n  packages:\n    - a=1-r0\n")
        self.runtime = self.root / "apko.yaml"
        self.runtime.write_text(
            self.builder.read_text() + '    - b=1-r0\n    - "@LOCAL_PACKAGE@"\n'
        )
        for group, name in updater.MANIFESTS.items():
            text = (self.root / name).read_text()
            digest = updater.identity(packages(updater.read_pins(text)))
            self.inputs["snapshots"][group] = {"lock_identity_sha256": digest}
        self.path = self.root / "build-inputs.json"
        self.path.write_text(json.dumps(self.inputs))
        self.index = {"a": records("1-r0", "1-r1"), "b": records("1-r0")}

    def run_update(self):
        with (
            tempfile.TemporaryDirectory() as work,
            patch.object(updater, "resolve", side_effect=lambda work, inputs, pins: packages(pins)),
            patch.object(updater, "read_index", return_value=self.index),
            patch.object(updater, "uploaded", return_value=100),
        ):
            updater.update(self.root, Path(work), set())

    def test_shared_pins_must_agree(self):
        self.builder.write_text(self.builder.read_text().replace("1-r0", "1-r1"))
        with self.assertRaisesRegex(ValueError, "subset"):
            self.run_update()

    def test_updates_both_hashes_once_and_preserves_scanner(self):
        self.run_update()
        self.run_update()
        result = json.loads(self.path.read_text())
        self.assertEqual(result["image_revision"], 1)
        self.assertEqual(result["payload_sha256"], "unchanged")
        for group, name in updater.MANIFESTS.items():
            pins = updater.read_pins((self.root / name).read_text())
            self.assertEqual(pins["a"], "1-r1")
            updater.verify(packages(pins), result, group)
        self.assertIn('"@LOCAL_PACKAGE@"', self.runtime.read_text())

    def test_runtime_mismatch_does_not_write_partial_update(self):
        self.index["b"]["1-r0"]["C"] = "different"
        with self.assertRaisesRegex(ValueError, "Unexpected change to b"):
            self.run_update()
        self.assertEqual(json.loads(self.path.read_text()), self.inputs)
        self.assertIn("a=1-r0", self.builder.read_text())

    def test_does_not_adopt_unreviewed_current_snapshot(self):
        self.inputs["snapshots"]["runtime"]["lock_identity_sha256"] = "changed"
        self.path.write_text(json.dumps(self.inputs))
        with self.assertRaisesRegex(ValueError, "identities differ"):
            self.run_update()

    def test_checks_origin_keyring_and_local_scanner_before_hashing(self):
        self.inputs["local_package"] = "scanner=1-r0"
        (self.root / "melange.rsa.pub").write_text("local")
        public = {
            "name": "a",
            "version": "1-r0",
            "architecture": "x86_64",
            "url": "https://example.org/x86_64/a-1-r0.apk",
        }
        local = {**public, "name": "scanner", "url": "./packages/x86_64/scanner-1-r0.apk"}
        keys = [
            {"name": updater.KEY, "content": "example"},
            {"name": "melange.rsa.pub", "content": "local"},
        ]

        def read(rows, keys):
            lock = {"contents": {"packages": rows, "keyring": keys}}
            return updater.public_packages(lock, self.inputs, self.root, with_scanner=True)

        self.assertEqual(set(read([public, local], keys)), {"a"})
        for rows, keyring in [
            ([public], keys),
            ([public, local], keys[:1]),
            ([dict(public, url="elsewhere"), local], keys),
        ]:
            with self.assertRaises(ValueError):
                read(rows, keyring)
