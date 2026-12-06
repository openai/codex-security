import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  read,
  readSync,
  realpathSync,
  type BigIntStats,
} from "node:fs";
import { promisify } from "node:util";
import { join } from "node:path";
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
    read(size: number) {
      if (fd === undefined) throw new Error("Scan file is closed");
      const buffer = Buffer.allocUnsafe(size);
      return buffer.subarray(0, readSync(fd, buffer, 0, size, null));
    },
    close() {
      if (fd !== undefined) closeSync(fd);
      fd = undefined;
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

  // Callers validate portable relative paths before opening them.
  function openLeaf(relativePath: string, supplemental = false) {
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
      return { fd: fd!, parts, parents, leaf, opened };
    } catch (error) {
      if (fd !== undefined) closeSync(fd);
      else if (
        supplemental ||
        (error as NodeJS.ErrnoException).code === "ENOENT"
      )
        return null;
      throw error;
    }
  }

  return {
    async readSupplementalFile(relativePath: string) {
      if (!linux) return;
      const file = openLeaf(relativePath, true);
      if (!file) return;
      // Continue reading the opened file across parent or leaf renames.
      try {
        const readChunk = promisify(read);
        const chunks: Buffer[] = [];
        while (true) {
          const buffer = Buffer.allocUnsafe(64 * 1024);
          const { bytesRead } = await readChunk(file.fd, { buffer });
          if (!bytesRead) return Buffer.concat(chunks);
          chunks.push(buffer.subarray(0, bytesRead));
        }
      } finally {
        closeSync(file.fd);
      }
    },
    openFile(relativePath: string) {
      const file = openLeaf(relativePath);
      if (!file) return null;
      const { fd, leaf, opened, parts, parents } = file;
      try {
        // Windows reports different volume serial widths through lstat and fstat.
        // Compare full path identities again below on every platform.
        if (leaf.ino !== opened.ino || (!windows && leaf.dev !== opened.dev))
          throw new Error("Scan file changed while opening");
        withLeaf(parts, parents, (current) =>
          verifyIdentity(leaf, metadata(current)),
        );
        verify();
        return heldFile(fd);
      } catch (error) {
        closeSync(fd);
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
