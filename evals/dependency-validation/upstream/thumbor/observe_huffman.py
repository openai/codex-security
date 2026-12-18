"""Count entries to the pinned libwebp's lossless Huffman table builder."""

import ctypes
import hashlib
import json
import os
import shutil
import tempfile
from contextlib import contextmanager
from functools import cache
from pathlib import Path

WHEEL = Path(__file__).resolve().parents[1] / "fixtures/media/pillow-10.0.0-wheel.json"
# GCC 12.2 -O3 -DNDEBUG -fPIC -fno-stack-protector produces a 0x66c-byte
# BuildHuffmanTable in v1.3.1 src/utils/huffman_utils.c. Its entire body
# occurs exactly once in this stripped ELF, at virtual address 0x9cb00.
BUILDER = 0x9CB00


@cache
def _counter():
    # Importing _webp maps the wheel's linked libwebp before the probe attaches.
    from PIL import _webp

    component = json.loads(WHEEL.read_text())["component"]
    lib = Path(_webp.__file__).resolve().parents[1] / component["path"]
    if hashlib.sha256(lib.read_bytes()).hexdigest() != component["sha256"]:
        raise RuntimeError("The probe requires the pinned Pillow 10.0.0 Linux wheel")
    count = ctypes.c_uint32(0)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        shutil.copyfile(os.environ["FRIDA_GADGET"], root / "gadget.so")
        (root / "gadget.config").write_text(
            json.dumps(
                {"interaction": {"type": "script", "path": str(root / "observe.js")}}
            )
        )
        (root / "observe.js").write_text(f"""
const lib = Process.getModuleByName({json.dumps(lib.name)});
if (lib.path !== {json.dumps(str(lib))}) throw Error("unexpected loaded library");
const counter = ptr("{ctypes.addressof(count):#x}");
Interceptor.attach(lib.base.add({BUILDER}), {{
  onEnter() {{ counter.writeU32(counter.readU32() + 1); }}
}});
Interceptor.flush();
counter.writeU32(1);  // Distinguish a live counter with no hits from setup failure.
""")
        gadget = ctypes.CDLL(str(root / "gadget.so"))
        if count.value != 1:
            raise RuntimeError("Failed to install the native probe")
    return count, gadget


@contextmanager
def observe_huffman():
    counter, _ = _counter()
    before = counter.value
    yield lambda: counter.value - before
