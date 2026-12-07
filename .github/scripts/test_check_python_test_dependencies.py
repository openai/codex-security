"""Exercise universal resolution against a private, timestamped wheel index."""

import datetime as dt
import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

import check_python_test_dependencies as deps

CUTOFF = "2025-01-08T00:00:00Z"


class DependencyLockTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        directory = Path(temp.name)
        self.index = directory / "index"
        self.index.mkdir()
        fixtures = patch.multiple(deps, SOURCE=directory / "pins.txt", LOCK=directory / "lock.txt")
        fixtures.start()
        self.addCleanup(fixtures.stop)
        env = patch.dict(
            os.environ,
            {
                "PATH": os.environ["PATH"],
                "UV_DEFAULT_INDEX": self.index.as_uri(),
                "UV_OFFLINE": "1",
                "UV_CACHE_DIR": str(directory / "cache"),
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)

    def wheel(self, name, *, uploaded="2025-01-01T00:00:00Z", build=1, dependency=None):
        directory = self.index / name
        directory.mkdir(exist_ok=True)
        path = directory / f"{name}-1.0-{build}-py3-none-any.whl"
        metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n"
        if dependency:
            metadata += f"Requires-Dist: {dependency}\n"
        with ZipFile(path, "w") as wheel:
            wheel.writestr(f"{name}-1.0.dist-info/METADATA", metadata)
            wheel.writestr("build", str(build))
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        time = f'data-upload-time="{uploaded}"' if uploaded else ""
        with (directory / "index.html").open("a") as index:
            index.write(f'<a href="{path.name}#sha256={digest}" {time}>{path.name}</a>\n')
        return digest

    def test_keeps_transitive_marker_when_direct_pin_is_conditional(self):
        self.wheel("leaf")
        self.wheel("root", dependency="leaf>=1")
        deps.SOURCE.write_text('root==1.0\nleaf==1.0; python_version < "3.12"\n')
        deps.update(CUTOFF)
        self.assertIn("\nleaf==1.0 \\\n", deps.LOCK.read_text())
        deps.check()
        deps.SOURCE.write_text('root==1.0; python_version < "3.12"\n')
        with self.assertRaisesRegex(ValueError, "Regenerate"):
            deps.check()
        deps.update(CUTOFF)
        self.assertIn("leaf==1.0 ; python_full_version < '3.12'", deps.LOCK.read_text())

    def test_removing_direct_pin_removes_its_transitive_dependencies(self):
        self.wheel("tool")
        self.wheel("leaf")
        self.wheel("root", dependency="leaf>=1")
        deps.SOURCE.write_text("tool==1.0\nroot==1.0\n")
        deps.update(CUTOFF)
        deps.SOURCE.write_text("tool==1.0\n")
        with self.assertRaisesRegex(ValueError, "Regenerate"):
            deps.check()
        deps.update(CUTOFF)
        self.assertNotIn("root==", deps.LOCK.read_text())
        self.assertNotIn("leaf==", deps.LOCK.read_text())
        deps.check()

    def test_checks_each_artifact_and_first_party_exemption(self):
        eligible = self.wheel("tool")
        recent = self.wheel("tool", uploaded="2025-01-09T00:00:00Z", build=2)
        undated = self.wheel("tool", uploaded=None, build=3)
        exempt = self.wheel("openai", uploaded="2025-01-09T00:00:00Z")
        deps.SOURCE.write_text("tool==1.0\nopenai==1.0\n")
        deps.update(CUTOFF)
        lock = deps.LOCK.read_text()
        self.assertIn(eligible, lock)
        self.assertIn(exempt, lock)
        self.assertNotIn(recent, lock)
        self.assertNotIn(undated, lock)
        deps.LOCK.write_text(lock.replace(exempt, eligible))
        with self.assertRaisesRegex(ValueError, "Regenerate"):
            deps.check()

    def test_rejects_a_new_cutoff_before_resolution(self):
        cutoff = dt.datetime.now(dt.timezone.utc).strftime(deps.TIMESTAMP)
        deps.LOCK.write_text(deps.HEADER + cutoff + "\n")
        with self.assertRaisesRegex(ValueError, "seven days"):
            deps.check()

    def test_failed_resolution_preserves_the_previous_lock(self):
        self.wheel("tool", uploaded="2025-01-09T00:00:00Z")
        deps.SOURCE.write_text("tool==1.0\n")
        deps.LOCK.write_text("existing")
        with self.assertRaises(subprocess.CalledProcessError):
            deps.update(CUTOFF)
        self.assertEqual(deps.LOCK.read_text(), "existing")

    def test_rejects_pip_options_and_alternate_decoding_in_source(self):
        for source in [
            "tool==1.0 ; python_version > '3' --hash=sha256:abc",
            "tool==1.0 ; python_version > '3' " + "$" + "{EXTRA}",
            "# coding: unicode_escape\n# notes\\ntool==1.0",
            "-r other.txt",
        ]:
            with self.subTest(source=source), self.assertRaises(ValueError):
                deps.SOURCE.write_text(source)
                deps.source_pins()


if __name__ == "__main__":
    unittest.main()
