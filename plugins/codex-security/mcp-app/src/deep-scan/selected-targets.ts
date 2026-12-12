import {
  accessSync,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  opendirSync,
  openSync,
  readlinkSync,
} from "node:fs";
import { isAbsolute, join, relative } from "node:path";
import { decodePosixBytes, encodePosixPath } from "../helpers/posix-path.js";
import { fsPath, resolvedPathText } from "../helpers/helper-files.js";

interface Selection {
  targetPath: string;
  includePaths: string[];
  filePaths: string[];
}

// Linux O_PATH requires no read permission on selected files and never
// opens a FIFO or device for I/O. Inspect links without following them.
const flags = 0x200000 | constants.O_NOFOLLOW;
const held = (fd: number) => `/proc/self/fd/${fd}`;
const windows = process.platform === "win32";

function openRoot(path: string) {
  if (process.platform !== "linux") return;
  try {
    accessSync("/proc/self/fd", constants.X_OK);
  } catch {
    return;
  }
  return openSync(encodePosixPath(path), flags);
}

function filesystemFailure(error: unknown) {
  return error instanceof Error && "syscall" in error;
}

function inspect(
  path: string,
  root: number | undefined,
  selection: string,
  file: boolean,
  pending?: string[],
): boolean {
  const parts = selection.split(windows ? /[\\/]/u : "/");
  if (
    !selection ||
    isAbsolute(selection) ||
    parts.includes("..") ||
    (windows && selection.includes(":"))
  )
    throw new Error(`Scope must be inside repo: ${selection}`);

  let current = path;
  let fd = root;
  try {
    let info = fd === undefined ? lstatSync(fsPath(path)) : fstatSync(fd);
    if (!info.isDirectory())
      throw new Error(`Deep Scan repository is no longer a directory: ${path}`);
    for (const part of parts) {
      if (!part || part === ".") continue;
      current = join(current, part);
      if (fd !== undefined) {
        const child = openSync(encodePosixPath(join(held(fd), part)), flags);
        if (fd !== root) closeSync(fd);
        fd = child;
        info = fstatSync(fd);
      } else {
        info = lstatSync(fsPath(current));
      }
      if (info.isSymbolicLink())
        throw new Error(
          `Requested scope must not contain symbolic links: ${current}`,
        );
    }
    const same =
      fd === undefined
        ? relative(current, resolvedPathText(current)) === ""
        : readlinkSync(held(fd), { encoding: "buffer" }).equals(
            encodePosixPath(current),
          );
    if (!same) throw new Error(`Scope must be inside repo: ${current}`);
    if (info.isFile()) return true;
    if (file)
      throw new Error(
        `Selected file is no longer a regular file: ${selection}`,
      );
    if (!info.isDirectory())
      throw new Error(
        `[Errno 20] Expected a regular file or directory: '${current}'`,
      );
    if (!pending) return false;

    // Links encountered during enumeration count as content. Keep raw
    // POSIX filename bytes for subsequent lookups.
    const directory = opendirSync(
      fd === undefined ? fsPath(current) : held(fd),
      {
        encoding: windows ? "utf8" : ("buffer" as BufferEncoding),
      },
    );
    try {
      for (let entry; (entry = directory.readSync());) {
        if (!entry.isDirectory()) return true;
        const name = windows
          ? entry.name
          : decodePosixBytes(Buffer.from(entry.name));
        pending.push(join(selection, name));
      }
    } finally {
      directory.closeSync();
    }
    return false;
  } catch (error) {
    // Descriptor paths are private to this helper and disappear on exit.
    const failure = error as NodeJS.ErrnoException;
    if (fd !== undefined && failure.path?.startsWith("/proc/self/fd/")) {
      failure.message = failure.message.replace(failure.path, () => current);
      failure.path = current;
    }
    throw error;
  } finally {
    if (fd !== undefined && fd !== root) closeSync(fd);
  }
}

export function checkSelectedTargets({
  targetPath,
  includePaths,
  filePaths,
}: Selection): "ok" {
  const files = new Set(filePaths);
  const root = openRoot(targetPath);
  try {
    // Validate every selection before accepting content from any of them.
    for (const path of includePaths)
      inspect(targetPath, root, path, files.has(path));

    let failure: unknown;
    for (const selected of includePaths) {
      const pending = [selected];
      while (pending.length) {
        const path = pending.pop()!;
        try {
          if (inspect(targetPath, root, path, files.has(path), pending))
            return "ok";
        } catch (error) {
          if (files.has(selected) || !filesystemFailure(error)) throw error;
          failure ??= error;
        }
      }
    }
    if (failure) throw failure;
    throw new Error(
      "Deep Scan target is empty; no security audit was performed.",
    );
  } finally {
    if (root !== undefined) closeSync(root);
  }
}
