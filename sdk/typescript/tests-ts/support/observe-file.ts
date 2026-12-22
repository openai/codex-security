import { spyOn } from "bun:test";
import fs from "node:fs";
import { basename } from "node:path";

// Intercept the first matching descriptor in the packaged reader. Tests
// restore the spies and run in isolated subprocesses.
export function observeFile(
  name: string,
  hooks: {
    opening?: () => void;
    opened?: () => void;
    reading?: () => void;
    closed?: () => void;
  },
) {
  const { openSync, readSync, closeSync } = fs;
  let held: number | undefined;
  let closed = false;
  const open = spyOn(fs, "openSync").mockImplementation((...args) => {
    if (held !== undefined || basename(args[0].toString()) !== name)
      return openSync(...args);
    hooks.opening?.();
    held = openSync(...args);
    hooks.opened?.();
    return held;
  });
  const read = spyOn(fs, "readSync").mockImplementation(
    (fd: number, ...args: unknown[]): number => {
      if (fd === held && !closed) hooks.reading?.();
      return Reflect.apply(readSync, fs, [fd, ...args]);
    },
  );
  const close = spyOn(fs, "closeSync").mockImplementation((fd) => {
    closeSync(fd);
    if (fd === held && !closed) {
      closed = true;
      hooks.closed?.();
    }
  });
  return {
    get closed() {
      return closed;
    },
    [Symbol.dispose]() {
      open.mockRestore();
      read.mockRestore();
      close.mockRestore();
    },
  };
}

export function renameOpenPath(path: string, destination: string) {
  try {
    fs.renameSync(path, destination);
    return true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    // Some Windows filesystems block renames while a child is open.
    if (
      process.platform === "win32" &&
      ["EBUSY", "EPERM", "EACCES"].includes(code ?? "")
    )
      return false;
    throw error;
  }
}
