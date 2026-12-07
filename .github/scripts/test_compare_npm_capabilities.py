"""Compare actual tar members and exercise ambiguous archive encodings."""

import base64
import gzip
import hashlib
import io
import json
import struct
import tarfile
import unittest
import zlib
from contextlib import redirect_stdout
from email.message import Message
from http.client import IncompleteRead
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.response import addinfourl

import compare_npm_capabilities as review


def sri(data, algorithm="sha512"):
    digest = hashlib.new(algorithm, data).digest()
    return algorithm + "-" + base64.b64encode(digest).decode()


def record(name, contents=b"", *, mode=0o644, pax=None):
    member = tarfile.TarInfo(name)
    member.size = len(contents)
    member.mode = mode
    member.pax_headers = pax or {}
    header = member.tobuf(format=tarfile.PAX_FORMAT if pax else tarfile.USTAR_FORMAT)
    return header + contents + bytes((-len(contents)) % 512)


def edit_header(entry, offset, value):
    header = bytearray(entry[:512])
    header[offset : offset + len(value)] = value
    header[148:156] = b" " * 8
    header[148:156] = f"{sum(header):06o}\0 ".encode()
    return bytes(header) + entry[512:]


def manifest(version="1.0.0", root="package", **fields):
    value = {"name": "example", "version": version, **fields}
    return record(root + "/package.json", json.dumps(value).encode())


def archive(*entries):
    return gzip.compress(b"".join(entries) + bytes(1024))


def inspect(data, version="1.0.0"):
    return review.package(data, sri(data), "example", version)


class CapabilityReviewTests(unittest.TestCase):
    def test_directory_bin_adds_commands_for_existing_archive_members(self):
        members = [
            record("package/bin/runner"),
            record("package/bin/tools/nested"),
            record("package/bin/.hidden"),
            record("package/bin/tools/.hidden/private"),
            record("package/bin-other/unrelated"),
        ]
        old = inspect(archive(manifest(), *members))
        new = inspect(archive(manifest(directories={"bin": "./bin"}), *members))
        report = review.compare(old, new)
        self.assertEqual(
            report["manifest_changes"]["bin"],
            {
                "runner": {"old": None, "new": "bin/runner"},
                "tools": {"old": None, "new": "bin/tools"},
                "nested": {"old": None, "new": "bin/tools/nested"},
            },
        )
        self.assertEqual(report["new_executable_members"], [])
        with self.assertRaisesRegex(ValueError, "Ambiguous npm command"):
            inspect(
                archive(
                    manifest(directories={"bin": "bin"}),
                    *members,
                    record("package/bin/nested"),
                )
            )

    def test_normalizes_scoped_string_array_and_map_bins(self):
        for declaration in (
            "./bin/example",
            ["bin/example"],
            [r"bin\example"],
            {"example": "bin/example"},
        ):
            data = archive(
                manifest(
                    name="@scope/example", bin=declaration, directories={"bin": "other"}
                ),
                record("package/other/fallback"),
                record("package/bin/example"),
            )
            snapshot = review.package(data, sri(data), "@scope/example", "1.0.0")
            self.assertEqual(
                review.manifest_capabilities(snapshot)["bin"],
                {"example": "bin/example"},
            )

    def test_normalizes_empty_bins_before_expanding_directory(self):
        member = record("package/bin/tool")
        fields = {"directories": {"bin": "bin"}}
        absent = inspect(archive(manifest(), member))
        implicit = inspect(archive(manifest(**fields), member))
        for declaration in ({}, [], {"tool": ""}, ["."], ["tools/."], ["tools/sub/.."]):
            with self.subTest(declaration=declaration):
                conditional = inspect(
                    archive(manifest(bin=declaration, **fields), member)
                )
                added = review.compare(absent, conditional)["manifest_changes"]
                self.assertEqual(
                    added["bin"], {"tool": {"old": None, "new": "bin/tool"}}
                )
                changed = review.compare(conditional, implicit)["manifest_changes"]
                self.assertEqual(
                    changed["binDirectory"]["requiresEmptyBinRemoval"],
                    {"old": True, "new": False},
                )

    def test_universal_mach_o_headers(self):
        old = inspect(archive(manifest()))
        for order in (">", "<"):
            for wide in (False, True):
                with self.subTest(order=order, wide=wide):
                    magic = 0xCAFEBABF if wide else 0xCAFEBABE
                    table = struct.pack(order + "II", magic, 2)
                    arch = order + ("IIQQI4x" if wide else "IIIII")
                    # A PowerPC archive precedes the x86_64 Mach-O slice.
                    table += struct.pack(arch, 18, 0, 80, 8, 3)
                    table += struct.pack(arch, 0x1000007, 3, 88, 32, 3)
                    prefix = table.ljust(80, b"\0") + b"!<arch>\n"
                    content = prefix + b"\xcf\xfa\xed\xfe" + bytes(28)
                    new = inspect(
                        archive(
                            manifest(),
                            record("package/tool", content),
                            record("package/partial", content[:-1]),
                            record("package/truncated", table[:10]),
                            record("package/wrong-slice", prefix + bytes(32)),
                            record(
                                "package/Example.class",
                                b"\xca\xfe\xba\xbe\0\0\0\x3d" + bytes(2048),
                            ),
                        )
                    )
                    self.assertEqual(
                        review.compare(old, new)["new_native_or_wasm"], ["tool"]
                    )

    def test_extensionless_node_commands_and_native_headers(self):
        records = [
            record("package/bin/js", b"#!/usr/bin/env node\r\nprocess.env.SETTING"),
            record(
                "package/bin/js-args", b"#!/usr/bin/env -S node --debug\nfetch(url)"
            ),
            record("package/bin/js-path", b"#!/usr/bin/node\nrequire('fs')"),
            record("package/bin/bash", b"#!/bin/sh\n# process.env.EXAMPLE"),
            record("package/bin/elf", b"\x7fELF"),
            record("package/bin/macho", b"\xcf\xfa\xed\xfe"),
            record("package/bin/wasm", b"\0asm"),
            record("package/bin/pe", b"MZ" + bytes(58) + b"\x40\0\0\0PE\0\0"),
            record("package/readme", b"MZ" + bytes(70)),
        ]
        report = review.compare(
            inspect(archive(manifest())), inspect(archive(manifest(), *records))
        )
        self.assertEqual(
            report["new_native_or_wasm"], ["bin/elf", "bin/macho", "bin/pe", "bin/wasm"]
        )
        self.assertEqual(
            {
                (item["file"], item["category"], item["line"])
                for item in report["new_static_signals"]
            },
            {
                ("bin/js", "environment", 2),
                ("bin/js-args", "network", 2),
                ("bin/js-path", "filesystem", 2),
            },
        )

    def test_reports_effective_native_install_hook(self):
        old = inspect(archive(manifest()))
        for filename, fields, expected in (
            ("binding.gyp", {}, "node-gyp rebuild"),
            ("nested/binding.gyp", {}, None),
            ("binding.gyp", {"gypfile": False}, None),
            ("binding.gyp", {"scripts": {"preinstall": "prepare"}}, None),
            ("binding.gyp", {"scripts": {"install": "custom"}}, "custom"),
        ):
            with self.subTest(filename=filename, fields=fields):
                new = inspect(
                    archive(manifest(**fields), record(f"package/{filename}"))
                )
                hooks = review.compare(old, new)["manifest_changes"].get(
                    "lifecycle", {}
                )
                self.assertEqual(hooks.get("install", {}).get("new"), expected)

    def test_reports_changes_with_source_locations_and_lifecycle_hooks(self):
        old = inspect(archive(manifest(), record("package/index.js", b"process.env.A")))
        scripts = {"postinstall": "node setup.js", "prepublish": "build"}
        new = archive(
            manifest("1.1.0", scripts={**scripts, "test": "tests"}),
            record(
                "package/index.js", b"import fs from 'node:fs';\nfetch('/'); fetch('/')"
            ),
            record("package/addon.node", b"native", mode=0o755),
        )
        result = review.compare(old, inspect(new, "1.1.0"))
        hooks = result["manifest_changes"]["lifecycle"]
        self.assertEqual({k: v["new"] for k, v in hooks.items()}, scripts)
        self.assertEqual(result["new_native_or_wasm"], ["addon.node"])
        self.assertEqual(result["new_executable_members"], ["addon.node"])
        self.assertEqual(
            [(s["category"], s["line"]) for s in result["new_static_signals"]],
            [("filesystem", 1), ("network", 2)],
        )
        self.assertEqual(result["removed_static_signals"][0]["signal"], "process.env.A")
        changed = {item["file"]: item for item in result["changed_files"]}
        self.assertEqual(set(changed), {"package.json", "index.js", "addon.node"})
        self.assertEqual(changed["index.js"]["old_categories"], ["environment"])
        self.assertEqual(
            changed["index.js"]["new_categories"], ["filesystem", "network"]
        )

    def test_verifies_archive_hash_and_manifest_identity(self):
        data = archive(manifest())
        review.package(data, sri(data, "sha256"), "example", "1.0.0")
        with self.assertRaisesRegex(ValueError, "SRI mismatch"):
            review.package(data + b"x", sri(data), "example", "1.0.0")
        with self.assertRaisesRegex(ValueError, "identity"):
            review.package(data, sri(data), "other", "1.0.0")

    def test_limits_compressed_expanded_and_manifest_bytes(self):
        data = archive(manifest(), record("package/big.js", b"x" * 50000))
        for setting, ceiling in (
            ("MAX_COMPRESSED", 4),
            ("MAX_UNCOMPRESSED", 10000),
            ("MAX_MANIFEST", 8),
        ):
            with (
                patch.object(review, setting, ceiling),
                self.assertRaisesRegex(ValueError, "byte limit"),
            ):
                inspect(data)

    def test_adjacent_gzip_members_and_invalid_stream_boundaries(self):
        prefix = gzip.compress(record("package/code.js", b"eval('x')"))
        tail = archive(manifest())
        self.assertIn("code.js", inspect(prefix + tail + bytes(64))["digests"])
        flags = tail[:3] + bytes([tail[3] | 32]) + tail[4:]
        for invalid in (
            prefix + b"\0" + tail,
            flags,
            tail[:-1],
            tail[:-1] + bytes([tail[-1] ^ 1]),
        ):
            with self.assertRaises((ValueError, zlib.error)):
                inspect(invalid)

    def test_rejects_tar_records_hidden_after_terminator_or_bad_checksum(self):
        hidden = record("package/extra.js", b"eval('hidden')")
        bad = b"x" + record("package/bad.js")[1:]
        for separator in (bytes(512), bad, bytes(1024)):
            with self.assertRaisesRegex(ValueError, "terminator|checksum"):
                inspect(archive(manifest(), separator, hidden))

    def test_rejects_ambiguous_headers_and_extensions(self):
        member = record("package/hidden", record("package/extra.js", b"eval('hidden')"))
        for offset, value in [
            (0, b"package/hidden/"),
            (0, b"package/\xff"),
            (156, b"2"),
            (157, b"target"),
            (124, b"0000000_2000"),
            (257, b"ustar "),
            (346, b"x"),
        ]:
            with (
                self.subTest(offset=offset, value=value),
                self.assertRaises(ValueError),
            ):
                inspect(archive(manifest(), edit_header(member, offset, value)))
        for pax in (
            {"GNU.sparse.map": "4194304,0", "GNU.sparse.size": "4194304"},
            {"path": "package/" + "x" * 10000},
        ):
            with self.assertRaisesRegex(ValueError, "extension"):
                inspect(archive(manifest(), record("package/x.js", pax=pax)))

    def test_npm_strip_one_root_timestamps_and_large_regular_members(self):
        timestamps = b"15245630055\0" * 2
        data = archive(
            edit_header(manifest(root="node"), 476, timestamps),
            record("node/large.bin", bytes(5 * 1024 * 1024)),
        )
        self.assertEqual(set(inspect(data)["digests"]), {"package.json", "large.bin"})

    def test_rejects_ambiguous_or_nonportable_paths(self):
        for paths in [
            ("Main.js", "main.js"),
            ("é.js", "e\u0301.js"),
            ("C:package.json",),
            ("C:/package.json",),
            ("../escape.js",),
            ("file.js.",),
            ("NUL.js",),
            ("package.json/child.js",),
            ("dir/child.js", "DIR"),
        ]:
            entries = [record("package/" + path, b"x") for path in paths]
            with self.subTest(paths=paths), self.assertRaises(ValueError):
                inspect(archive(manifest(), *entries))

    def test_requires_utf8_json_for_npm_manifest(self):
        text = '{"name":"example","version":"1.0.0"}'
        for value in (text.encode("utf-16"), (text[:-1] + ',"x":NaN}').encode()):
            with self.assertRaises(ValueError):
                inspect(archive(record("package/package.json", value)))

    def test_cli_reports_uninspected_on_invalid_manifest_or_incomplete_fetch(self):
        nested = (
            b'{"name":"example","version":"1.1.0","bin":'
            + b"[" * 1500
            + b"0"
            + b"]" * 1500
            + b"}"
        )
        old = archive(manifest())
        for response in (
            archive(record("package/package.json", nested)),
            archive(manifest("1.1.0", bin=[None])),
            archive(
                manifest("1.1.0", bin=[r"tools\."], directories={"bin": "bin"}),
                record("package/bin/tool"),
            ),
            archive(
                manifest("1.1.0", bin=["tools/__proto__"], directories={"bin": "bin"}),
                record("package/bin/tool"),
            ),
            archive(manifest("1.1.0", bin={"example": {"nested": "value"}})),
            IncompleteRead(b""),
        ):
            args = [
                "compare",
                "example",
                "1.0.0",
                "1.1.0",
                "--old-integrity",
                sri(old),
                "--new-integrity",
                sri(response if isinstance(response, bytes) else old),
            ]
            output = io.StringIO()
            with (
                patch("sys.argv", args),
                patch.object(review, "download", side_effect=[old, response]),
                redirect_stdout(output),
                self.assertRaises(SystemExit) as exit_status,
            ):
                review.main()
            self.assertEqual(exit_status.exception.code, 1)
            self.assertEqual(json.loads(output.getvalue())["status"], "uninspected")

    def test_fetch_uses_only_the_canonical_registry_url(self):
        visits = []

        def redirect(handler, request):
            visits.append(request.full_url)
            headers = Message()
            headers["Location"] = "https://example.invalid/payload.tgz"
            response = addinfourl(io.BytesIO(), headers, request.full_url, 302)
            response.msg = "Found"
            return response

        with patch("urllib.request.HTTPSHandler.https_open", redirect):
            with self.assertRaises(HTTPError):
                review.download("@scope/example", "1.2.3")
            for name in ("https://elsewhere", "../escape", "@scope/../../escape"):
                with self.assertRaises(ValueError):
                    review.download(name, "1.2.3")
        self.assertEqual(
            visits, ["https://registry.npmjs.org/@scope/example/-/example-1.2.3.tgz"]
        )


if __name__ == "__main__":
    unittest.main()
