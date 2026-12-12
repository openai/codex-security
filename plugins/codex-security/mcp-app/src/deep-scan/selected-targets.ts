import {
  accessSync,
  closeSync,
  constants,
  fstatSync,
  opendirSync,
  openSync,
  readlinkSync,
} from "node:fs";
import { isAbsolute, join } from "node:path";
import { decodePosixBytes, encodePosixPath } from "../helpers/posix-path.js";

interface Selection {
  targetPath: string;
  includePaths: string[];
  filePaths: string[];
}

// Linux O_PATH requires no read permission on selected files and never
// opens a FIFO or device for I/O. Inspect links without following them.
const flags = 0x200000 | constants.O_NOFOLLOW;
const held = (fd: number) => `/proc/self/fd/${fd}`;

class SpecialFile extends Error {}

function filesystemFailure(error: unknown) {
  return (
    error instanceof SpecialFile ||
    (error instanceof Error && "syscall" in error)
  );
}

function inspect(
  path: string,
  root: number,
  selection: string,
  file: boolean,
  pending?: string[],
): boolean {
  const parts = selection.split("/");
  if (!selection || isAbsolute(selection) || parts.includes(".."))
    throw new Error(`Scope must be inside repo: ${selection}`);

  let current = path;
  let fd = root;
  try {
    for (const part of parts) {
      if (!part || part === ".") continue;
      const child = openSync(encodePosixPath(join(held(fd), part)), flags);
      if (fd !== root) closeSync(fd);
      fd = child;
      current = join(current, part);
      if (fstatSync(fd).isSymbolicLink())
        throw new Error(
          `Requested scope must not contain symbolic links: ${current}`,
        );
    }
    if (
      !readlinkSync(held(fd), { encoding: "buffer" }).equals(
        encodePosixPath(current),
      )
    )
      throw new Error(`Scope must be inside repo: ${current}`);
    const info = fstatSync(fd);
    if (info.isFile()) return true;
    if (file)
      throw new Error(
        `Selected file is no longer a regular file: ${selection}`,
      );
    if (!info.isDirectory()) throw new SpecialFile();
    if (!pending) return false;

    // Only descend into directories. Links encountered during enumeration
    // count as content, even if their destinations are missing.
    // Node supports buffer names here, though OpenDirOptions only lists
    // string encodings. Keep raw filename bytes for subsequent lookups.
    const directory = opendirSync(held(fd), {
      encoding: "buffer" as BufferEncoding,
    });
    try {
      for (let entry; (entry = directory.readSync());) {
        if (!entry.isDirectory()) return true;
        const name = decodePosixBytes(Buffer.from(entry.name));
        pending.push(join(selection, name));
      }
    } finally {
      directory.closeSync();
    }
    return false;
  } finally {
    if (fd !== root) closeSync(fd);
  }
}

export function checkSelectedTargets({
  targetPath,
  includePaths,
  filePaths,
}: Selection): "ok" | "python" | "diagnostic" {
  if (process.platform !== "linux") return "python";
  try {
    accessSync("/proc/self/fd", constants.X_OK);
  } catch {
    return "python";
  }
  const files = new Set(filePaths);
  let root: number | undefined;
  try {
    root = openSync(encodePosixPath(targetPath), flags);
    if (!fstatSync(root).isDirectory())
      throw new Error(
        `Deep Scan repository is no longer a directory: ${targetPath}`,
      );
    // Validate every selection before accepting content from any of them.
    for (const path of includePaths)
      inspect(targetPath, root, path, files.has(path));

    let unreadable = false;
    for (const selected of includePaths) {
      const pending = [selected];
      while (pending.length) {
        const path = pending.pop()!;
        try {
          if (inspect(targetPath, root, path, files.has(path), pending))
            return "ok";
        } catch (error) {
          if (files.has(selected) || !filesystemFailure(error)) throw error;
          unreadable = true;
        }
      }
    }
    if (unreadable) return "diagnostic";
    throw new Error(
      "Deep Scan target is empty; no security audit was performed.",
    );
  } catch (error) {
    if (filesystemFailure(error)) return "diagnostic";
    throw error;
  } finally {
    if (root !== undefined) closeSync(root);
  }
}
