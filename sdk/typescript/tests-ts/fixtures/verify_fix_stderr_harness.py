"""Launch the Node verification fixture with a real, unusable stderr."""

import json
import os
import signal
import subprocess
import sys
from contextlib import suppress

module, mode = sys.argv[1:]


def interrupt(signum, _frame):
    raise SystemExit(128 + signum)


signal.signal(signal.SIGTERM, interrupt)
reader, writer = os.pipe() if mode == "pipe" else os.openpty()
if mode == "full":
    os.set_blocking(writer, False)
    with suppress(BlockingIOError):
        while True:
            os.write(writer, b"x" * 4096)
    os.set_blocking(writer, True)

with subprocess.Popen(
    [
        "node",
        "--input-type=module",
        "--eval",
        f"import {json.dumps(module)}",
        mode,
        str(reader),
    ],
    stdin=subprocess.PIPE,
    stderr=writer,
    pass_fds=(reader,),
    start_new_session=True,
) as process:
    try:
        os.close(writer)
        os.close(reader)
        # EOF tells Node it owns the only reader. Closing it now causes a real hangup.
        process.stdin.close()
        sys.exit(process.wait(timeout=30))
    finally:
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
