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
if mode == "device":
    reader = None
    writer = os.open("/dev/full", os.O_WRONLY)
elif mode in ("pipe", "full-pipe"):
    reader, writer = os.pipe()
else:
    reader, writer = os.openpty()
if mode in ("full", "full-pipe"):
    os.set_blocking(writer, False)
    with suppress(BlockingIOError):
        while True:
            os.write(writer, b"x" * 4096)
    os.set_blocking(writer, True)

with subprocess.Popen(
    ["node", "--import", module, "--eval", "", mode, *flags],
    stdin=subprocess.PIPE,
    stderr=writer,
    pass_fds=(reader,) if reader is not None else (),
    start_new_session=True,
) as process:
    try:
        os.close(writer)
        descriptor = b""
        if reader is not None:
            os.close(reader)
            # Send the descriptor number once Node owns the only reader.
            descriptor = str(reader).encode()
        process.communicate(descriptor, timeout=30)
        sys.exit(process.returncode)
    finally:
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
