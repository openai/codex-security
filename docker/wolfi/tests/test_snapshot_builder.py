"""Exercise snapshot publication against signed, unsigned, and corrupted APK byte streams."""

import io
import runpy
import tempfile
import unittest
from pathlib import Path

snapshot = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "snapshot-builder.py")
)["snapshot"]


def package(name, signed):
    # Locked checksums for the byte ranges S, CC and DDD. An unsigned package omits S.
    return {
        "name": name,
        "version": "1-r0",
        "architecture": "x86_64",
        "url": f"https://packages.wolfi.dev/os/x86_64/{name}-1-r0.apk",
        "signature": {
            "range": "bytes=0-0",
            "checksum": "sha1-AqpinIsWzRekTzoO/sL+7UOTdkI=",
        }
        if signed
        else {"range": "", "checksum": ""},
        "control": {
            "range": "bytes=1-2" if signed else "bytes=0-1",
            "checksum": "sha1-xal23ntSMfphb76sii0oBcHoTuI=",
        },
        "data": {
            "range": "bytes=3-5" if signed else "bytes=2-4",
            "checksum": "sha256-TF+R2EJPlSms9xGNEzqT0qbKsZFBw1wwZIN+bdV7maM=",
        },
    }


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name) / "repository"
        self.first = package("first", signed=False)
        self.second = package("second", signed=True)
        self.served = {self.first["url"]: b"CCDDD", self.second["url"]: b"SCCDDD"}

    def stage(self):
        lock = {"version": "v1", "contents": {"packages": [self.first, self.second]}}
        snapshot(lock, self.repo, lambda url, timeout: io.BytesIO(self.served[url]))

    def test_stages_exact_bytes_for_signed_and_unsigned_packages(self):
        self.stage()
        apks = {f.name: f.read_bytes() for f in (self.repo / "x86_64").iterdir()}
        self.assertEqual(
            apks, {"first-1-r0.apk": b"CCDDD", "second-1-r0.apk": b"SCCDDD"}
        )

    def test_same_url_tampering_never_publishes_a_partial_repository(self):
        for changed in (b"xCCDDD", b"SxCDDD", b"SCCxDD", b"SCCDD", b"SCCDDDx"):
            with self.subTest(changed=changed):
                self.served[self.second["url"]] = changed
                with self.assertRaises(ValueError):
                    self.stage()
                self.assertEqual(list(self.repo.iterdir()), [])

    def test_refuses_a_gap_before_control(self):
        self.first["control"]["range"] = "bytes=1-1"
        with self.assertRaisesRegex(ValueError, "invalid control range"):
            self.stage()

    def test_refuses_an_unlocked_origin(self):
        self.first["url"] = "https://example.org/first-1-r0.apk"
        with self.assertRaisesRegex(ValueError, "Unexpected package source"):
            self.stage()


if __name__ == "__main__":
    unittest.main()
