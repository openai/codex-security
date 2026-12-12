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
            with (
                patch.dict(versions["p"]["1-r1"], C="changed"),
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
    def test_release_selection_and_integrity(self):
        date = "1970-01-01T00:00:00Z"
        sha = "a" * 64
        archive = "apko_1.10.0_linux_amd64.tar.gz"
        sums = f"{sha}  {archive}\n".encode()
        binary = {"name": archive, "updated_at": date, "digest": "sha256:" + sha}
        checksum = "sha256:" + hashlib.sha256(sums).hexdigest()
        manifest = {"name": "checksums.txt", "updated_at": date, "digest": checksum}
        release = {"tag_name": "v1.10.0", "published_at": date, "assets": [binary, manifest]}
        release.update(draft=False, prerelease=False, immutable=True)
        releases = [dict(release, tag_name="v1.9.0"), release, dict(release, tag_name="v2.0.0")]
        for field in ("immutable", "draft", "prerelease"):
            releases.append(dict(release, tag_name="v1.11.0", **{field: not release[field]}))

        def fetch(url):
            return json.dumps(releases) if url.endswith("/releases") else sums

        def latest(current="1.0.0"):
            return update.latest_tool("apko", {"version": current}, 0, fetch)

        self.assertEqual(latest(), {"version": "1.10.0", "sha256": sha})
        self.assertEqual(latest("1.10.0"), {"version": "1.10.0"})
        dates = [(release, "published_at"), (binary, "updated_at"), (manifest, "updated_at")]
        for metadata, key in dates:
            with patch.dict(metadata, {key: "1970-01-01T00:00:01Z"}):
                self.assertEqual(latest("1.9.0"), {"version": "1.9.0"})
        for asset in (binary, manifest):
            with (
                patch.dict(asset, digest="sha256:" + "b" * 64),
                self.assertRaisesRegex(ValueError, "digest"),
            ):
                latest()
