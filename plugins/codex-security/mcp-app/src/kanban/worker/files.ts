import { constants } from "node:fs";
import { open, readlink, type FileHandle } from "node:fs/promises";
import { isAbsolute, relative, sep } from "node:path";

export function within(root: string, path: string) {
  const rel = relative(root, path);
  return !isAbsolute(rel) && rel !== ".." && !rel.startsWith(".." + sep);
}

// A mailbox can be renamed or replaced by the agent. Pin the actual directory
// for the entire attempt and address its entries through that descriptor.
export async function pin(path: string) {
  const handle = await open(
    path,
    constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
  );
  return { path: "/proc/self/fd/" + handle.fd, close: () => handle.close() };
}

// Walk from a pinned directory as openat would. O_PATH lets us inspect an
// inode without opening a device or a FIFO. Resolve relative links ourselves
// so the kernel never follows a link outside that directory, even briefly.
const O_PATH = 0x200000; // Linux, absent from Node's fs.constants
export async function openRegular(
  root: string,
  path: string,
): Promise<FileHandle> {
  const invalid = () =>
    new Error("expected regular file inside workspace: " + path);
  if (isAbsolute(path)) throw invalid();
  const dirs: FileHandle[] = [],
    todo = path.split("/").reverse();
  let links = 0;
  try {
    while (todo.length) {
      const name = todo.pop()!;
      if (!name || name === ".") continue;
      if (name === "..") {
        if (!dirs.length) throw invalid();
        await dirs.pop()!.close();
        continue;
      }
      const parent = dirs.length ? "/proc/self/fd/" + dirs.at(-1)!.fd : root;
      const entry = parent + "/" + name;
      const inode = await open(entry, O_PATH | constants.O_NOFOLLOW);
      try {
        const info = await inode.stat();
        if (info.isSymbolicLink()) {
          const target = await readlink(entry);
          if (isAbsolute(target) || ++links > 40) throw invalid(); // Linux traversal limit
          todo.push(...target.split("/").reverse());
        } else if (info.isDirectory()) {
          dirs.push(inode);
        } else if (!todo.length && info.isFile()) {
          return await open("/proc/self/fd/" + inode.fd, "r");
        } else throw invalid();
      } finally {
        if (dirs.at(-1) !== inode) await inode.close();
      }
    }
    throw invalid();
  } finally {
    await Promise.all(dirs.map((dir) => dir.close()));
  }
}

export async function boundedText(
  file: FileHandle,
  limit: number,
  signal?: AbortSignal,
) {
  const parts = [];
  let total = 0;
  for (;;) {
    signal?.throwIfAborted();
    const buf = Buffer.allocUnsafe(Math.min(64 * 1024, limit + 1 - total));
    const { bytesRead } = await file.read(buf, 0, buf.length, null);
    if (!bytesRead) return Buffer.concat(parts).toString();
    total += bytesRead;
    if (total > limit) throw new Error("input exceeds " + limit + " bytes");
    parts.push(buf.subarray(0, bytesRead));
  }
}

export const message = (error: unknown) =>
  error instanceof Error ? error.message : String(error);
