/** Launch the Node verification fixture with a real, unusable stderr. */
import { dlopen, FFIType } from "bun:ffi";
import { closeSync, constants, openSync, writeSync } from "node:fs";

const [, , module, mode, ...flags] = process.argv;

function endpoints() {
  if (mode === "device") return { writer: openSync("/dev/full", "w") };
  const { ptr, i32 } = FFIType;
  const libc = dlopen(
    process.platform === "darwin" ? "libSystem.B.dylib" : "libc.so.6",
    {
      pipe: { args: [ptr], returns: i32 },
      openpty: { args: [ptr, ptr, ptr, ptr, ptr], returns: i32 },
      fcntl: { args: [i32, i32, i32], returns: i32 },
    },
  );
  const pair = new Int32Array(2);
  try {
    const status =
      mode === "pipe" || mode === "full-pipe"
        ? libc.symbols.pipe(pair)
        : libc.symbols.openpty(pair, pair.subarray(1), null, null, null);
    if (status !== 0) throw Error("Failed to create stderr descriptors");
    const reader = pair[0]!,
      writer = pair[1]!;
    if (mode === "full" || mode === "full-pipe") {
      // F_SETFL sets nonblocking mode while filling the buffer.
      const setFlags = (flags: number) => {
        if (libc.symbols.fcntl(writer, 4, flags) !== 0)
          throw Error("Failed to set stderr flags");
      };
      setFlags(constants.O_NONBLOCK);
      const data = Buffer.alloc(4096, "x");
      try {
        for (;;) writeSync(writer, data);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EAGAIN") throw error;
      }
      setFlags(0);
    }
    return { reader, writer };
  } finally {
    libc.close();
  }
}

const { reader, writer } = endpoints();
const child = Bun.spawn(
  ["node", "--import", module!, "--eval", "", mode!, ...flags],
  {
    stdio:
      reader === undefined
        ? ["pipe", "inherit", writer]
        : ["pipe", "inherit", writer, reader],
    detached: true,
  },
);
function killGroup() {
  try {
    process.kill(-child.pid, "SIGKILL");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error;
  }
}
process.on("SIGTERM", killGroup);
const timer = setTimeout(killGroup, 30_000);
try {
  closeSync(writer);
  // The child owns the only remaining reader at descriptor 3.
  if (reader !== undefined) {
    closeSync(reader);
    child.stdin.write("3");
  }
  child.stdin.end();
  process.exitCode = await child.exited;
} finally {
  clearTimeout(timer);
  killGroup();
}
