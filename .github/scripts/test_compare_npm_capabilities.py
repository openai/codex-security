"""Behavior and archive-abuse checks for npm capability review."""

import base64
import gzip
import hashlib
import io
import json
import tarfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import compare_npm_capabilities as review


def archive(version, files, *, mode=None, link=None):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as tar:
        entries = {
            "package/package.json": json.dumps(
                {"name": "example", "version": version, **files.pop("manifest", {})}
            ).encode(),
            **files,
        }
        for name, content in entries.items():
            member = tarfile.TarInfo(name)
            member.size = len(content)
            member.mode = mode if mode is not None else 0o644
            tar.addfile(member, io.BytesIO(content))
        if link:
            member = tarfile.TarInfo(link)
            member.type = tarfile.SYMTYPE
            member.linkname = "../../outside"
            tar.addfile(member)
    data = output.getvalue()
    sri = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
    return data, sri


def sri(data):
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def record(name, contents):
    member = tarfile.TarInfo(name)
    member.size = len(contents)
    return (
        member.tobuf(format=tarfile.USTAR_FORMAT)
        + contents
        + bytes((-len(contents)) % 512)
    )


def checksum(header):
    header[148:156] = b" " * 8
    header[148:156] = f"{sum(header):06o}\0 ".encode()
    return bytes(header)


def physical_archive(body):
    data = gzip.compress(body)
    return data, sri(data)


class CapabilityReviewTests(unittest.TestCase):
    def test_changed_files_and_advisory_indicators(self):
        old = archive("1.0.0", {"package/index.js": b"export const ok = true"})
        new = archive(
            "1.1.0",
            {
                "manifest": {"scripts": {"postinstall": "node setup.js"}},
                "package/index.js": b"import fs from 'node:fs'; fetch('https://example.invalid')",
                "package/addon.node": b"native",
            },
            mode=0o755,
        )
        result = review.compare(
            review.package(*old, "example", "1.0.0"),
            review.package(*new, "example", "1.1.0"),
        )
        self.assertEqual(
            result["manifest_changes"]["lifecycle"]["postinstall"]["new"],
            "node setup.js",
        )
        self.assertEqual(
            {x["category"] for x in result["new_static_signals"]},
            {"filesystem", "network"},
        )
        self.assertIn("addon.node", result["new_native_or_wasm"])
        self.assertEqual(
            {x["file"] for x in result["changed_files"]},
            {"package.json", "index.js", "addon.node"},
        )

    def test_sri_and_identity_are_verified_before_review(self):
        data, sri = archive("1.0.0", {})
        with self.assertRaisesRegex(ValueError, "SRI mismatch"):
            review.package(data + b"x", sri, "example", "1.0.0")
        with self.assertRaisesRegex(ValueError, "identity"):
            review.package(data, sri, "different", "1.0.0")

    def test_links_traversal_and_decompression_limits_are_uninspected(self):
        for files, link in [
            ({"package/../escape.js": b"x"}, None),
            ({}, "package/link"),
        ]:
            data, sri = archive("1.0.0", files, link=link)
            with self.assertRaises(ValueError):
                review.package(data, sri, "example", "1.0.0")
        data, sri = archive("1.0.0", {"package/big.js": b"a" * 50000})
        with (
            patch.object(review, "MAX_UNCOMPRESSED", 10000),
            self.assertRaisesRegex(ValueError, "decompressed"),
        ):
            review.package(data, sri, "example", "1.0.0")

    def test_physical_framing_cannot_hide_later_entries(self):
        manifest = record(
            "package/package.json", b'{"name":"example","version":"1.0.0"}'
        )
        hidden = record("package/extra.js", b"eval('hidden')")
        bad = bytearray(record("package/bad.js", b"")[:512])
        bad[0] ^= 1
        for separator in (bytes(512), bytes(bad), bytes(1024)):
            data, integrity = physical_archive(
                manifest + separator + hidden + bytes(1024)
            )
            with self.assertRaisesRegex(ValueError, "terminator|header|checksum"):
                review.package(data, integrity, "example", "1.0.0")
        data, _ = physical_archive(manifest + bytes(1024))
        corrupt = data[:-1] + bytes([data[-1] ^ 1])
        with self.assertRaises(OSError):
            review.package(corrupt, sri(corrupt), "example", "1.0.0")

    def test_ambiguous_regular_headers_and_nested_manifest_are_rejected(self):
        manifest = record(
            "package/package.json", b'{"name":"example","version":"1.0.0"}'
        )
        hidden = record("package/extra.js", b"eval('hidden')")
        hiding = bytearray(record("package/hidden", hidden)[:512])
        variations = []
        slash = bytearray(hiding)
        slash[:100] = b"package/hidden/".ljust(100, b"\0")
        variations.append(checksum(slash))
        link = bytearray(hiding)
        link[157:257] = b"target".ljust(100, b"\0")
        variations.append(checksum(link))
        size = bytearray(hiding)
        size[124:136] = b"0000000_2000"
        variations.append(checksum(size))
        magic = bytearray(hiding)
        magic[257:263] = b"ustar "
        variations.append(checksum(magic))
        for header in variations:
            data, integrity = physical_archive(manifest + header + hidden + bytes(1024))
            with self.assertRaises(ValueError):
                review.package(data, integrity, "example", "1.0.0")
        old = archive("1.0.0", {})
        new = archive("1.1.0", {"manifest": {"bin": {"example": {"nested": "value"}}}})
        with self.assertRaisesRegex(ValueError, "capability map"):
            review.compare(
                review.package(*old, "example", "1.0.0"),
                review.package(*new, "example", "1.1.0"),
            )

    def test_sparse_and_long_pax_extensions_are_rejected(self):
        for metadata in (
            {"GNU.sparse.map": "4194304,0", "GNU.sparse.size": "4194304"},
            {"path": "package/" + "x" * 10000},
        ):
            output = io.BytesIO()
            with tarfile.open(
                fileobj=output, mode="w:gz", format=tarfile.PAX_FORMAT
            ) as tar:
                member = tarfile.TarInfo("package/file.js")
                member.pax_headers = metadata
                tar.addfile(member, io.BytesIO())
            data = output.getvalue()
            with self.assertRaisesRegex(ValueError, "extension"):
                review.package(data, sri(data), "example", "1.0.0")

    def test_npm_strip_one_root_and_large_regular_members(self):
        body = record("node/package.json", b'{"name":"example","version":"1.0.0"}')
        body += record("node/large.bin", b"x" * (5 * 1024 * 1024)) + bytes(1024)
        data, integrity = physical_archive(body)
        result = review.package(data, integrity, "example", "1.0.0")
        self.assertIn("large.bin", result["digests"])

    def test_node_tar_timestamps_require_an_unambiguous_prefix(self):
        entry = record("node/package.json", b'{"name":"example","version":"1.0.0"}')
        header = bytearray(entry[:512])
        header[476:488] = b"15245630055\0"
        header[488:500] = b"15245630055\0"
        data, integrity = physical_archive(checksum(header) + entry[512:] + bytes(1024))
        self.assertIn(
            "package.json",
            review.package(data, integrity, "example", "1.0.0")["digests"],
        )
        header[346] = ord("x")  # Prefix continues after an initial NUL.
        data, integrity = physical_archive(checksum(header) + entry[512:] + bytes(1024))
        with self.assertRaisesRegex(ValueError, "padding"):
            review.package(data, integrity, "example", "1.0.0")

    def test_invalid_utf8_and_cross_platform_path_aliases_are_rejected(self):
        manifest = record(
            "package/package.json", b'{"name":"example","version":"1.0.0"}'
        )
        entry = record("package/x.js", b"eval('hidden')")
        header = bytearray(entry[:512])
        header[:100] = b"package/\xff.js".ljust(100, b"\0")
        data, integrity = physical_archive(
            manifest + checksum(header) + entry[512:] + bytes(1024)
        )
        with self.assertRaises(UnicodeDecodeError):
            review.package(data, integrity, "example", "1.0.0")
        for a, b in (("Main.js", "main.js"), ("é.js", "e\u0301.js")):
            body = (
                manifest
                + record("package/" + a, b"safe")
                + record("package/" + b, b"eval('hidden')")
                + bytes(1024)
            )
            data, integrity = physical_archive(body)
            with self.assertRaisesRegex(ValueError, "aliased"):
                review.package(data, integrity, "example", "1.0.0")
        for filename in ("package/C:package.json", "package/C:/package.json"):
            data, integrity = physical_archive(
                manifest + record(filename, b"{}") + bytes(1024)
            )
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                review.package(data, integrity, "example", "1.0.0")

    def test_recursive_manifest_is_reported_uninspected(self):
        old = archive("1.0.0", {})
        nested = (
            b'{"name":"example","version":"1.1.0","bin":'
            + b"[" * 1500
            + b"0"
            + b"]" * 1500
            + b"}"
        )
        new = physical_archive(record("package/package.json", nested) + bytes(1024))
        output = io.StringIO()
        arguments = [
            "compare",
            "example",
            "1.0.0",
            "1.1.0",
            "--old-integrity",
            old[1],
            "--new-integrity",
            new[1],
        ]
        with (
            patch("sys.argv", arguments),
            patch.object(review, "download", side_effect=[old[0], new[0]]),
            redirect_stdout(output),
            self.assertRaises(SystemExit) as result,
        ):
            review.main()
        self.assertEqual(result.exception.code, 1)
        self.assertEqual(json.loads(output.getvalue())["status"], "uninspected")

    def test_registry_url_is_constructed_and_redirects_are_disabled(self):
        self.assertEqual(
            review.registry_url("@scope/example", "1.2.3"),
            "https://registry.npmjs.org/@scope/example/-/example-1.2.3.tgz",
        )
        for name in ("https://elsewhere", "../escape", "@scope/../../escape"):
            with self.assertRaises(ValueError):
                review.registry_url(name, "1.2.3")
        self.assertIsNone(
            review.NoRedirect().redirect_request(
                None, None, 302, "", {}, "https://elsewhere"
            )
        )


if __name__ == "__main__":
    unittest.main()
