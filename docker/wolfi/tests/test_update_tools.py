"""Exercise release selection and archive digest checks without network access."""

import hashlib
import json
import runpy
import unittest
from datetime import datetime, timezone
from pathlib import Path

latest = runpy.run_path(str(Path(__file__).resolve().parents[1] / "update-tools.py"))["latest"]


class ToolUpdateTest(unittest.TestCase):
    def setUp(self):
        self.cutoff = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.pin = {"version": "1.0.0", "sha256": "0" * 64}
        self.releases = []
        self.checksums = {}

    def release(self, version, **fields):
        archive = f"apko_{version}_linux_amd64.tar.gz"
        sums = f"{'a' * 64}  {archive}\n".encode()
        self.checksums[
            f"https://github.com/chainguard-dev/apko/releases/download/v{version}/checksums.txt"
        ] = sums
        published = "2026-01-01T00:00:00Z"
        release = {
            "tag_name": f"v{version}",
            "published_at": published,
            "draft": False,
            "prerelease": False,
            "immutable": True,
            **fields,
            "assets": [
                {"name": archive, "digest": "sha256:" + "a" * 64, "updated_at": published},
                {
                    "name": "checksums.txt",
                    "digest": "sha256:" + hashlib.sha256(sums).hexdigest(),
                    "updated_at": published,
                },
            ],
        }
        self.releases.append(release)
        return release

    def get(self, url):
        if url == "https://api.github.com/repos/chainguard-dev/apko/releases":
            return json.dumps(self.releases).encode()
        return self.checksums[url]

    def test_selects_highest_eligible_version(self):
        self.release("1.9.0")
        self.release("1.10.0")
        recent = "2026-01-01T00:00:01Z"
        self.release("1.11.0", published_at=recent)
        self.release("1.12.0")["assets"][0]["updated_at"] = recent
        self.release("1.13.0")["assets"][1]["updated_at"] = None
        self.release("1.14.0", draft=True)
        self.release("1.15.0", prerelease=True)
        self.release("1.16.0", immutable=False)
        self.release("1.17.0-rc1")
        self.release("2.0.0")
        updated = latest("apko", self.pin, self.cutoff, self.get)
        self.assertEqual(updated, {"version": "1.10.0", "sha256": "a" * 64})
        self.checksums.clear()
        self.assertEqual(latest("apko", updated, self.cutoff, self.get), updated)

    def test_rejects_inconsistent_archive_or_checksum_file(self):
        for index in (0, 1):
            with self.subTest(asset=index):
                self.releases.clear()
                self.release("1.1.0")["assets"][index]["digest"] = "sha256:" + "b" * 64
                with self.assertRaisesRegex(ValueError, "digest"):
                    latest("apko", self.pin, self.cutoff, self.get)
