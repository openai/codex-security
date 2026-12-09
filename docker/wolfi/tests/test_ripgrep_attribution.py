"""Check the staged source and notice provenance for bundled ripgrep releases."""

import json
import runpy
import tempfile
import unittest
from pathlib import Path


payload = Path(__file__).resolve().parents[1] / "payload"
stage = runpy.run_path(str(payload / "stage.py"))


class RipgrepAttributionTest(unittest.TestCase):
    def stage_attributions(self, codex_version):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        app = root / stage["INSTALL"]
        license_dir = root / stage["LICENSE_DIR"]
        license_dir.mkdir(parents=True)
        wanted = {}
        for path, name, version, license_name, repo in (
            ("node_modules/@openai/codex-linux-x64", "@openai/codex", codex_version,
             "Apache-2.0", "openai/codex"),
            ("node_modules/@napi-rs/canvas-linux-x64-gnu", "@napi-rs/canvas-linux-x64-gnu", "1.0.10",
             "MIT", "Brooooooklyn/canvas"),
        ):
            record = {"name": name, "version": version, "license": license_name,
                      "resolved": "https://registry.npmjs.org/example.tgz", "integrity": "sha512-example"}
            wanted[path] = record
            package = app / path
            package.mkdir(parents=True)
            (package / "package.json").write_text(json.dumps(record | {"repository": repo}))
        for path in (
            stage["VENDOR"] + "/bin/codex", stage["VENDOR"] + "/bin/codex-code-mode-host",
            stage["VENDOR"] + "/codex-resources/bwrap", stage["VENDOR"] + "/codex-path/rg",
            "node_modules/@napi-rs/canvas-linux-x64-gnu/skia.linux-x64-gnu.node",
        ):
            target = app / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"fixture")
        stage["write_attributions"](root, app, wanted)
        return license_dir

    def test_preserves_pinned_payload_and_attributes_new_ripgrep(self):
        for version, source in (
            ("0.164.0-linux-x64", "e89fff89ac9af12e8d4ce9d5fd07beb408ca730f"),
            ("0.174.0-linux-x64", "669cb4c755db20b26c3af3d923c042ae224c7496"),
            ("0.175.0-linux-x64", "669cb4c755db20b26c3af3d923c042ae224c7496"),
        ):
            with self.subTest(version=version):
                licenses = self.stage_attributions(version)
                manifest = json.loads((licenses / "SOURCES.json").read_text())
                rg = next(item for item in manifest["native_executables_and_addons"]
                          if item["path"].endswith("/codex-path/rg"))
                self.assertEqual(rg["source"], f"https://github.com/BurntSushi/ripgrep/tree/{source}")
                notice_file = licenses / "NOTICE-SOURCES.json"
                notices = json.loads(notice_file.read_text())
                self.assertEqual(notices["RIPGREP-LICENSE-MIT"]["source"],
                                 f"https://raw.githubusercontent.com/BurntSushi/ripgrep/{source}/LICENSE-MIT")
                if version == "0.164.0-linux-x64":
                    self.assertEqual(notice_file.read_bytes(), (payload / "notices/sources.json").read_bytes())

    def test_requires_review_for_an_unknown_codex_archive(self):
        with self.assertRaisesRegex(ValueError, "Review the bundled ripgrep source and notice"):
            self.stage_attributions("0.999.0-linux-x64")


if __name__ == "__main__":
    unittest.main()
