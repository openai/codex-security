"""Launch the Node verification fixture with a real, unusable stderr."""

import os
import signal
import subprocess
import sys
from contextlib import suppress

module, mode, *flags = sys.argv[1:]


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
    ["node", "--import", module, "--eval", "", mode, *flags],
    stdin=subprocess.PIPE,
    stderr=writer,
    pass_fds=(reader,),
    start_new_session=True,
) as process:
    try:
        os.close(writer)
        os.close(reader)
        # Send the descriptor number once Node owns the only reader.
        process.communicate(str(reader).encode(), timeout=30)
        sys.exit(process.returncode)
    finally:
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
