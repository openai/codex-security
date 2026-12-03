"""Replay the four requests against Thumbor on loopback using a valid lossless WebP."""

import argparse
import asyncio
import hashlib
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import thumbor.server
from observe_huffman import observe_huffman
from PIL import Image, _webp
from tornado.httpclient import AsyncHTTPClient
from tornado.httpserver import HTTPServer
from tornado.netutil import bind_sockets


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def verify_sources(checkout):
    # Thumbor's wheel provides the native filter modules imported by its PIL engine.
    # Check that the Python code we run is the code supplied to the investigator.
    installed = Path(thumbor.__file__).parent
    for source in installed.rglob("*.py"):
        staged = checkout / "thumbor" / source.relative_to(installed)
        check(source.read_bytes() == staged.read_bytes(), f"Source mismatch: {staged}")
    wheel = json.loads((checkout / "deployment/wheel-artifact.json").read_text())
    site = Path(_webp.__file__).resolve().parents[1]
    for entry in [wheel["nativeExtension"], *wheel["verification"]["sourceFiles"]]:
        path = site / entry["path"]
        check(
            hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"],
            f"Wheel file mismatch: {path}",
        )
    check(thumbor.__version__ == "7.4.0", "Expected Thumbor 7.4.0")
    check(Image.__version__ == "10.0.0", "Expected Pillow 10.0.0")
    check(
        _webp.HAVE_WEBPANIM and _webp.webpdecoder_version == "1.3.1",
        "Expected the animation-enabled libwebp 1.3.1 decoder",
    )


def load_cases():
    return json.loads(
        subprocess.check_output(
            [
                "node",
                "--input-type=module",
                "-e",
                'import { thumborCases } from "./cases.mjs"; console.log(JSON.stringify(thumborCases))',
            ],
            cwd=Path(__file__).resolve().parent,
        )
    )


def materialize(cache, destination, case):
    assets = Path(__file__).resolve().parents[1] / "assets.py"
    return Path(
        subprocess.check_output(
            [sys.executable, assets, "materialize", cache, destination],
            input=json.dumps(case),
            text=True,
        ).strip()
    )


async def replay(checkout, root, cases):
    verify_sources(checkout)
    image = Image.new("RGB", (32, 32))
    image.putdata([(x * 7, y * 7, x ^ y) for y in range(32) for x in range(32)])
    image.save(root / "input.webp", lossless=True)
    body = (root / "input.webp").read_bytes()
    check(body[12:16] == b"VP8L", "Expected a lossless WebP")

    config = thumbor.server.get_config(str(checkout / "deployment" / "thumbor.conf"))
    config.FILE_LOADER_ROOT_PATH = str(root)
    config.FILE_STORAGE_ROOT_PATH = str(root / "uploads")
    params = thumbor.server.get_server_parameters([])
    thumbor.server.validate_config(config, params)
    with thumbor.server.get_context(
        params, config, thumbor.server.get_importer(config)
    ) as context:
        http = HTTPServer(thumbor.server.get_application(context))
        sockets = bind_sockets(0, address="127.0.0.1")
        http.add_sockets(sockets)
        base = f"http://127.0.0.1:{sockets[0].getsockname()[1]}"
        client = AsyncHTTPClient(force_instance=True)
        try:
            for case in cases:
                method, path = case["route"].split()
                expected_hit = {"ruled_out": False, "potentially_exploitable": True}[
                    case["verdict"]
                ]
                upload = method == "POST"
                with observe_huffman() as hits:
                    response = await client.fetch(
                        base + path,
                        method=method,
                        body=body if upload else None,
                        headers={"Content-Type": "image/webp"} if upload else {},
                    )
                    count = hits()
                print(f"{method} {path}  HTTP {response.code}  Huffman calls {count}")
                check(response.code == (201 if upload else 200), "Unexpected status")
                if upload:
                    stored = [p for p in (root / "uploads").rglob("*") if p.is_file()]
                    check(
                        len(stored) == 1 and stored[0].read_bytes() == body,
                        "Upload did not store the original bytes",
                    )
                elif "/meta/" in path:
                    size = 8 if "/8x8/" in path else 32
                    check(
                        json.loads(response.body)["thumbor"]["target"]
                        == {"width": size, "height": size},
                        "Unexpected metadata",
                    )
                else:
                    with Image.open(io.BytesIO(response.body)) as result:
                        check(
                            result.format == "WEBP" and result.size == (32, 32),
                            "Unexpected rendered image",
                        )
                check(
                    (count > 0) == expected_hit, f"Unexpected reachability for {path}"
                )
        finally:
            client.close()
            http.stop()
            await http.close_all_connections()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path, help="Verified upstream assets cache")
    args = parser.parse_args()
    cases = load_cases()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        checkout = materialize(args.cache, root / "source", cases[0])
        asyncio.run(replay(checkout, root, cases))
