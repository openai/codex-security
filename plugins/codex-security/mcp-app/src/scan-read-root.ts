import {
  closeSync,
  constants,
  createReadStream,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  realpathSync,
  type BigIntStats,
} from "node:fs";
import { join, resolve } from "node:path";
import { fsPath } from "./helpers/helper-files.js";

const linux = process.platform === "linux";
const windows = process.platform === "win32";
// Darwin's O_NOFOLLOW_ANY rejects links in every component of the lookup.
const noFollow =
  process.platform === "darwin" ? 0x20000000 : (constants.O_NOFOLLOW ?? 0);
const fileFlags = constants.O_RDONLY | noFollow | (constants.O_NONBLOCK ?? 0);
// Linux O_PATH permits traversal through search-only directories.
const searchDirectoryFlags =
  (linux ? 0x200000 | noFollow : fileFlags) | constants.O_DIRECTORY;
const metadata = (path: string) => lstatSync(fsPath(path), { bigint: true });
const identity = (fd: number) => fstatSync(fd, { bigint: true });

function verifyIdentity(before: BigIntStats, after: BigIntStats) {
  if (before.dev !== after.dev || before.ino !== after.ino)
    throw new Error("Scan path changed while opening");
}

function heldFile(descriptor: number) {
  let fd: number | undefined = descriptor;
  return {
    read(buffer: Buffer) {
      if (fd === undefined) throw new Error("Scan file is closed");
      const size = buffer.length;
      return buffer.subarray(0, readSync(fd, buffer, 0, size, null));
    },
    close() {
      if (fd !== undefined) closeSync(fd);
      fd = undefined;
    },
    async readAndClose() {
      if (fd === undefined) throw new Error("Scan file is closed");
      const stream = createReadStream("", { fd });
      fd = undefined; // The stream owns the descriptor until EOF or failure.
      const chunks: Buffer[] = [];
      for await (const chunk of stream) chunks.push(chunk);
      return Buffer.concat(chunks);
    },
  };
}

export function openScanReadRoot(path: string, readable = false) {
  const directoryFlags = readable
    ? fileFlags | constants.O_DIRECTORY
    : searchDirectoryFlags;
  const bytes = fsPath(path);
  const root = metadata(path);
  if (!root.isDirectory()) throw new Error("Expected a scan directory");
  const rootFd = windows ? undefined : openSync(bytes, directoryFlags);
  let closed = false;

  function verify() {
    if (closed) throw new Error("Scan directory is closed");
    const current = metadata(path);
    verifyIdentity(root, current);
    if (rootFd !== undefined) {
      verifyIdentity(root, identity(rootFd));
      if (
        Buffer.isBuffer(bytes) &&
        !realpathSync.native(bytes, { encoding: "buffer" }).equals(bytes)
      )
        throw new Error("Scan directory must remain canonical");
    }
    return current;
  }

  // On Linux, look up each child from a held parent descriptor. Walk again
  // to verify each identity without keeping every ancestor open at once.
  function withLeaf<T>(
    parts: string[],
    parents: BigIntStats[],
    use: (path: string) => T,
  ): T {
    let current = path;
    let parent = rootFd;
    try {
      for (const [index, part] of parts.entries()) {
        const info = linux ? identity(parent!) : metadata(current);
        if (!info.isDirectory())
          throw new Error("Expected a non-symlink scan file parent");
        const before = parents[index];
        if (before) {
          verifyIdentity(before, info);
          // Detect parents renamed away and restored around a Darwin path lookup.
          if (process.platform === "darwin" && before.ctimeNs !== info.ctimeNs)
            throw new Error("Scan file parent changed while opening");
        } else parents.push(info);
        current = join(linux ? "/proc/self/fd/" + parent : current, part);
        if (linux && index < parts.length - 1) {
          const next = openSync(fsPath(current), directoryFlags);
          if (parent !== rootFd) closeSync(parent!);
          parent = next;
        }
      }
      return use(current);
    } finally {
      if (parent !== rootFd) closeSync(parent!);
    }
  }

  return {
    // The caller validates the portable relative path before opening it.
    openFile(relativePath: string, binding: "path" | "parent" = "path") {
      if (binding === "parent" && (!linux || !readable)) return null;
      const parents = [verify()];
      const parts = relativePath.split("/");
      let fd: number | undefined;
      try {
        const leaf = withLeaf(parts, parents, (current) => {
          const info = metadata(current);
          if (!info.isFile())
            throw new Error("Expected a regular non-symlink scan file");
          fd = openSync(fsPath(current), fileFlags);
          return info;
        });
        const opened = identity(fd!);
        if (!opened.isFile())
          throw new Error("Expected a regular non-symlink scan file");
        // A supplemental read follows its held parent across a rename.
        if (binding === "parent") return heldFile(fd!);
        // Windows reports different volume serial widths through lstat and fstat.
        // Compare full path identities again below on every platform.
        if (leaf.ino !== opened.ino || (!windows && leaf.dev !== opened.dev))
          throw new Error("Scan file changed while opening");
        withLeaf(parts, parents, (current) =>
          verifyIdentity(leaf, metadata(current)),
        );
        verify();
        return heldFile(fd!);
      } catch (error) {
        if (fd !== undefined) closeSync(fd);
        else if (
          binding === "parent" ||
          (error as NodeJS.ErrnoException).code === "ENOENT"
        )
          return null;
        throw error;
      }
    },
    verify,
    close() {
      if (!closed && rootFd !== undefined) closeSync(rootFd);
      closed = true;
    },
  };
}

export function scanRestorationIdentity(path: string) {
  if (
    (!linux && process.platform !== "darwin") ||
    !path.isWellFormed() ||
    resolve(path) !== path
  )
    return null;
  const root = openScanReadRoot(path, true);
  try {
    const { dev, ino } = root.verify();
    // Node's bigint stats can represent unsigned inode numbers as negative.
    return [path, ...[dev, ino].map((id) => String(BigInt.asUintN(64, id)))];
  } finally {
    root.close();
  }
}
