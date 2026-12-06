#!/usr/bin/env python3
"""Offline contract tests for the plugin test dependency lock checker."""

import datetime as dt
import tempfile
import unittest
from pathlib import Path

import check_python_test_dependencies as deps


class DependencyLockTests(unittest.TestCase):
    digest = "a" * 64
    now = dt.datetime(2026, 12, 6, tzinfo=dt.timezone.utc)

    def release(self, uploaded, digest=None):
        return lambda name, version: {
            "urls": [
                {"digests": {"sha256": digest or self.digest}, "upload_time_iso_8601": uploaded}
            ]
        }

    def test_source_update_requires_actionable_regeneration(self):
        source = deps.source_entries('backports.zstd==1.8.1; python_version < "3.14"\n')
        locked = deps.lock_entries(
            f"backports-zstd==1.8.0 ; python_version < '3.14' \\\n    --hash=sha256:{self.digest}\n"
        )
        with self.assertRaisesRegex(ValueError, "Regenerate it with: python"):
            deps.check_source(source, locked)

    def test_source_marker_is_preserved(self):
        source = deps.source_entries('backports.zstd==1.8.1; python_version < "3.14"\n')
        locked = deps.lock_entries(
            f'backports-zstd==1.8.1 ; python_version < "3.14" \\\n    --hash=sha256:{self.digest}\n'
        )
        deps.check_source(source, locked)
        locked[0].marker = "python_version < '3. 14'"
        with self.assertRaisesRegex(ValueError, "Lock is missing source pin or marker"):
            deps.check_source(source, locked)
        locked[0].marker = '"python_version" < "3.14"'
        with self.assertRaisesRegex(ValueError, "Lock is missing source pin or marker"):
            deps.check_source(source, locked)

    def test_unhashed_dependency_fails(self):
        with self.assertRaisesRegex(ValueError, "Missing hashes"):
            deps.lock_entries("pytest==9.2.0\n")

    def test_inline_pip_options_cannot_bypass_checked_hashes(self):
        for option in (
            f"--hash=sha256:{'b' * 64}",
            "--index-url=https://example.invalid",
            "-f=https://example.invalid",
        ):
            with self.subTest(option=option), self.assertRaisesRegex(ValueError, "Pip options"):
                deps.lock_entries(
                    f"attrs==26.1.0 ; python_version >= '3.10' {option} \\\n    --hash=sha256:{self.digest}\n"
                )

    def test_pip_cannot_expand_an_unchecked_hash_in_a_marker(self):
        pin = "attrs==26.1.0 ; python_version >= '3.10' ${EXTRA_HASH}"
        with self.assertRaisesRegex(ValueError, "environment"):
            deps.source_entries(pin)
        with self.assertRaisesRegex(ValueError, "environment"):
            deps.lock_entries(f"{pin} \\\n    --hash=sha256:{self.digest}")

    def test_pip_cannot_decode_a_requirement_hidden_in_a_comment(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "requirements.txt"
            path.write_bytes(b"# coding: unicode_escape\n# notes\\nattrs==26.1.0\n")
            with self.assertRaisesRegex(ValueError, "coding declaration"):
                deps.read_requirements(path)

    def test_continuation_cannot_swallow_another_dependency(self):
        bypass = (
            f"attrs==26.1.0 \\\n    --hash=sha256:{self.digest} \\\n"
            f"backports-zstd==1.8.1 \\\n    --hash=sha256:{'b' * 64}\n"
        )
        with self.assertRaisesRegex(ValueError, "followed only by hash lines"):
            deps.lock_entries(bypass)

    def test_ambiguous_continuation_boundaries_fail(self):
        for middle in ("", "# comment", "pytest==9.2.0"):
            with (
                self.subTest(middle=middle),
                self.assertRaisesRegex(ValueError, "followed only by hash lines"),
            ):
                deps.lock_entries(f"attrs==26.1.0 \\\n{middle}\n")
        with self.assertRaisesRegex(ValueError, "end of file"):
            deps.lock_entries(f"attrs==26.1.0 \\\n    --hash=sha256:{self.digest} \\\n")
        with self.assertRaisesRegex(ValueError, "Hash without"):
            deps.lock_entries(f"--hash=sha256:{self.digest}\n")

    def test_age_boundary_and_hash_are_checked(self):
        entry = deps.Entry("pytest", "9.2.0", None, {self.digest})
        deps.check_release(entry, self.now, self.release("2026-11-29T00:00:00Z"))
        with self.assertRaisesRegex(ValueError, "younger than seven days"):
            deps.check_release(entry, self.now, self.release("2026-11-29T00:00:01Z"))
        with self.assertRaisesRegex(ValueError, "absent from PyPI"):
            deps.check_release(entry, self.now, self.release("2026-11-20T00:00:00Z", "b" * 64))

    def test_existing_first_party_exclusion_skips_age_but_not_hash(self):
        entry = deps.Entry("openai", "1.0.0", None, {self.digest})
        deps.check_release(entry, self.now, self.release("2026-12-06T00:00:00Z"))
        with self.assertRaisesRegex(ValueError, "absent from PyPI"):
            deps.check_release(entry, self.now, self.release("2026-12-06T00:00:00Z", "b" * 64))


if __name__ == "__main__":
    unittest.main()
