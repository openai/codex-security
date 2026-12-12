"""Wolfi proposals must preserve the scanner, lock checks and cooldown."""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import update


class PackageUpdateTest(unittest.TestCase):
    @patch.object(update, "uploaded", side_effect=[101, 100])
    def test_revision_order_dependencies_and_both_cooldowns(self, uploaded):
        rows = {f"1-r{i}": {"D": f"sibling=1-r{i}", "t": 100} for i in (0, 9, 10, 11, 12, 13)}
        rows["1-r12"]["t"] = 101
        rows["1-r13"]["D"] += " so:liblmdb.so.0"
        rows["2-r0"] = {"t": 100}
        self.assertEqual(update.select("p", "1-r0", rows, "repo", 100, set()), "1-r10")
        self.assertEqual(uploaded.call_count, 2)
        self.assertEqual(update.select("p", "1-r0", rows, "repo", 0, {"p=1-r12"}), "1-r12")
        self.assertEqual(update.select("q", "1-r0", rows, "repo", 0, {"p=1-r12"}), "1-r0")

    @patch.object(update, "uploaded", return_value=100)
    def test_revising_existing_dependency_constraints_is_not_a_new_package(self, uploaded):
        rows = {
            "1-r0": {"t": 100, "D": "zlib libx>=1 so:liba.so.0"},
            "1-r1": {"t": 100, "D": "zlib>=1.2 libx~2 so:liba.so.0=3"},
            "1-r2": {"t": 100, "D": "zlib libx so:liba.so.1"},
        }
        self.assertEqual(update.select("p", "1-r0", rows, "repo", 100, set()), "1-r1")
        uploaded.assert_called_once_with("repo/x86_64/p-1-r1.apk")

    def test_rejects_missing_and_floating_pins(self):
        with self.assertRaisesRegex(ValueError, "Missing"):
            update.select("p", "1-r0", {}, "repo", 100, set())
        with self.assertRaisesRegex(ValueError, "exact"):
            update.pins("  packages:\n    - a=1-r0\n    - b\narchs:\n")

    def test_only_runtime_pins_include_exactly_one_local_scanner(self):
        recipe = "  packages:\n    - p=1-r0\n"
        scanner = '    - "@LOCAL_PACKAGE@"\n'
        for count, runtime in ((0, True), (2, True), (1, False)):
            with (
                self.subTest(count=count, runtime=runtime),
                self.assertRaisesRegex(ValueError, "local scanner"),
            ):
                update.pins(recipe + count * scanner, with_scanner=runtime)

    def test_lock_requires_declared_sources_and_scanner(self):
        inputs = {"repository": "repo", "local_package": "scanner=1-r0"}
        keys = [{"name": name, "content": "key"} for name in (update.KEY, "melange.rsa.pub")]
        local = {
            "name": "scanner",
            "version": "1-r0",
            "architecture": "x86_64",
            "url": "./packages/x86_64/scanner-1-r0.apk",
        }
        lock = {"contents": {"keyring": keys, "packages": [local]}}
        with patch.object(Path, "read_text", return_value="key"):
            self.assertEqual(update.public_packages(lock, inputs, Path(), with_scanner=True), {})
            for change in (
                {"packages": []},
                {"keyring": keys[:1]},
                {"packages": [local, dict(local, url="elsewhere")]},
            ):
                with patch.dict(lock["contents"], change), self.assertRaises(ValueError):
                    update.public_packages(lock, inputs, Path(), with_scanner=True)

    def test_shared_pins_and_hashes_change_together_once(self):
        def resolve(work, inputs, pins):
            return {n: {"name": n, "version": v, "checksum": v} for n, v in pins.items()}

        versions = {"p": {v: {"t": 100, "C": v} for v in ("1-r0", "1-r1")}}
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(update, "resolve", resolve),
            patch.object(update, "index", return_value=versions),
            patch.object(update, "uploaded", return_value=100),
        ):
            root = Path(tmp)
            work = root / "work"
            work.mkdir()
            (root / update.KEY).write_bytes(b"key")
            recipe = "  packages:\n    - p=1-r0\n"
            (root / "builder.yaml").write_text(recipe)
            (root / "apko.yaml").write_text(recipe + '    - "@LOCAL_PACKAGE@"\n')
            baseline = resolve(work, {}, {"p": "1-r0"})
            digest = update.identity(baseline)
            inputs = {
                "repository": "repo",
                "wolfi_key_sha256": hashlib.sha256(b"key").hexdigest(),
                "image_revision": 0,
                "payload_sha256": "unchanged",
                "snapshots": {k: {"lock_identity_sha256": digest} for k in ("builder", "runtime")},
            }
            (root / "build-inputs.json").write_text(json.dumps(inputs))

            def propose(*fixes):
                return update.package_updates(root, work, 100, set(fixes))

            with self.assertRaisesRegex(ValueError, "Security fixes"):
                propose("p=2-r0")
            for revision in ("1-r0", "1-r1"):
                with (
                    self.subTest(revision=revision),
                    patch.dict(versions["p"][revision], C="changed"),
                    self.assertRaisesRegex(ValueError, "Unexpected change"),
                ):
                    propose()
            # A candidate must also work as the baseline for the next update.
            rows = resolve(work, inputs, {"p": "1-r1"})
            other = {"p": dict(rows["p"], data={"checksum": "different"})}
            with (
                patch.object(update, "resolve", side_effect=[baseline, rows, other]),
                self.assertRaisesRegex(ValueError, "Builder"),
            ):
                propose()
            files = propose()
            result = json.loads(files["build-inputs.json"])
            self.assertEqual((result["image_revision"], result["payload_sha256"]), (1, "unchanged"))
            self.assertIn('"@LOCAL_PACKAGE@"', files["apko.yaml"])
            (root / "builder.yaml").write_text(files["builder.yaml"])
            with self.assertRaisesRegex(ValueError, "subset"):
                propose()
            (root / "apko.yaml").write_text(files["apko.yaml"])
            with self.assertRaisesRegex(ValueError, "identities differ"):
                propose()
            (root / "build-inputs.json").write_text(files["build-inputs.json"])
            self.assertEqual(propose(), {})


class ToolUpdateTest(unittest.TestCase):
    def setUp(self):
        date = "1970-01-01T00:00:00Z"
        self.archive = "apko_1.10.0_linux_amd64.tar.gz"
        self.sha = "a" * 64
        self.sums = f"{self.sha}  {self.archive}\n".encode()
        self.binary = {"name": self.archive, "updated_at": date, "digest": "sha256:" + self.sha}
        self.manifest = {
            "name": "checksums.txt",
            "updated_at": date,
            "digest": "sha256:" + hashlib.sha256(self.sums).hexdigest(),
        }
        self.release = {
            "tag_name": "v1.10.0",
            "published_at": date,
            "assets": [self.binary, self.manifest],
            "draft": False,
            "prerelease": False,
            "immutable": True,
        }

    def latest(self, current="1.9.0", pages=None):
        api = "https://api.github.com/repos/chainguard-dev/apko/releases"
        download = "https://github.com/chainguard-dev/apko/releases/download/v1.10.0/checksums.txt"
        responses = {download: self.sums}
        for i, page in enumerate(pages or [[self.release]], 1):
            responses[f"{api}?per_page=100&page={i}"] = json.dumps(page)
        return update.latest_tool("apko", {"version": current}, 0, responses.__getitem__)

    def test_highest_eligible_version_across_pages(self):
        def candidate(version, **overrides):
            binary = dict(self.binary, name=f"apko_{version}_linux_amd64.tar.gz")
            release = dict(self.release, tag_name=f"v{version}", assets=[binary, self.manifest])
            return release | overrides

        first = [
            candidate("1.9.1"),
            candidate("1.11.0", assets=[]),
            candidate("1.11.1", immutable=False),
            candidate("1.11.2", draft=True),
            candidate("1.11.3", prerelease=True),
        ]
        first.extend(candidate(f"2.0.{i}") for i in range(100 - len(first)))
        result = self.latest(pages=[first, [self.release]])
        self.assertEqual(result, {"version": "1.10.0", "sha256": self.sha})
        self.assertEqual(self.latest("1.10.0"), {"version": "1.10.0"})

    def test_release_and_assets_must_be_old_enough(self):
        dates = [
            (self.release, "published_at"),
            (self.binary, "updated_at"),
            (self.manifest, "updated_at"),
        ]
        for metadata, key in dates:
            for date in (None, "1970-01-01T00:00:01Z"):
                with patch.dict(metadata, {key: date}):
                    self.assertEqual(self.latest(), {"version": "1.9.0"})

    def test_both_asset_digests_must_match(self):
        for asset in (self.binary, self.manifest):
            for digest in (None, "sha256:" + "b" * 64):
                with patch.dict(asset, digest=digest), self.assertRaisesRegex(ValueError, "digest"):
                    self.latest()

    def test_binary_mode_and_text_mode_identify_the_same_file(self):
        self.sums = f"{self.sha} *{self.archive}\n".encode()
        self.manifest["digest"] = "sha256:" + hashlib.sha256(self.sums).hexdigest()
        self.assertEqual(self.latest()["sha256"], self.sha)
        self.sums = f"{self.sha}  {self.archive}\n{'b' * 64} *{self.archive}\n".encode()
        self.manifest["digest"] = "sha256:" + hashlib.sha256(self.sums).hexdigest()
        with self.assertRaisesRegex(ValueError, "one matching"):
            self.latest()
