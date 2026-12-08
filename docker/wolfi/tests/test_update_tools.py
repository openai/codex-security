"""Exercise release selection and archive digest checks without network access."""

import hashlib
import json
import runpy
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock

latest = runpy.run_path(str(Path(__file__).resolve().parents[1] / "update-tools.py"))["latest"]
CUTOFF = datetime(2026, 1, 1, tzinfo=timezone.utc)
SHA = "a" * 64
PIN = {"version": "1.0.0", "sha256": "0" * 64}


def sums(version):
    return f"{SHA}  apko_{version}_linux_amd64.tar.gz\n".encode()


def release(version, **fields):
    date = CUTOFF.isoformat()
    assets = {
        f"apko_{version}_linux_amd64.tar.gz": SHA,
        "checksums.txt": hashlib.sha256(sums(version)).hexdigest(),
    }
    return {
        "tag_name": "v" + version,
        "published_at": date,
        "draft": False,
        "prerelease": False,
        "immutable": True,
        "assets": [
            {"name": n, "updated_at": date, "digest": "sha256:" + h} for n, h in assets.items()
        ],
        **fields,
    }


class ToolUpdateTest(unittest.TestCase):
    def test_selects_highest_eligible_version(self):
        recent = "2026-01-01T00:00:01Z"
        releases = [
            release(v) for v in ("1.9.0", "1.10.0", "1.11.0", "1.12.0", "1.13.0-rc1", "2.0.0")
        ]
        releases[2]["assets"][0]["updated_at"] = recent
        releases[3]["assets"][1]["updated_at"] = None
        releases += [
            release("1.14.0", published_at=recent),
            release("1.15.0", draft=True),
            release("1.16.0", prerelease=True),
            release("1.17.0", immutable=False),
        ]
        get = Mock(side_effect=[json.dumps(releases), sums("1.10.0"), json.dumps(releases)])
        updated = {"version": "1.10.0", "sha256": SHA}
        for current in (PIN, updated):
            self.assertEqual(latest("apko", current, CUTOFF, get), updated)

    def test_rejects_inconsistent_archive_or_checksum_file(self):
        for index in (0, 1):
            candidate = release("1.1.0")
            candidate["assets"][index]["digest"] = "sha256:" + "b" * 64
            get = Mock(side_effect=[json.dumps([candidate]), sums("1.1.0")])
            with self.assertRaisesRegex(ValueError, "digest"):
                latest("apko", PIN, CUTOFF, get)
