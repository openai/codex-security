import { promisify } from "node:util";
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
import { join, resolve } from "node:path";
import { fsPath } from "./helpers/helper-files.js";
import { trackingPortableRelativePath } from "./tracking-contract-compat.js";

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

async function* readChunks(fd: number, nextBuffer: () => Buffer) {
  const readChunk = promisify(read);
  while (true) {
    const buffer = nextBuffer();
    const { bytesRead } = await readChunk(fd, { buffer });
    if (!bytesRead) return;
    yield buffer.subarray(0, bytesRead);
  }
}

function heldFile(descriptor: number) {
  let fd: number | undefined = descriptor;
  return {
    async matchContents(contents: Uint8Array, signal?: AbortSignal) {
      if (fd === undefined) throw new Error("Scan file is closed");
      const before = identity(fd);
      if (before.size !== BigInt(contents.length)) return null;
      const buffer = Buffer.allocUnsafe(
        Math.min(64 * 1024, contents.length + 1),
      );
      let offset = 0;
      for await (const chunk of readChunks(fd, () =>
        buffer.subarray(0, contents.length - offset + 1),
      )) {
        signal?.throwIfAborted();
        const end = offset + chunk.length;
        if (!chunk.equals(contents.subarray(offset, end))) return null;
        offset = end;
      }
      return offset === contents.length ? before : null;
    },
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

  return {
    // The caller validates the portable relative path before opening it.
    openFile(relativePath: string) {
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
        else if ((error as NodeJS.ErrnoException).code === "ENOENT")
          return null;
        throw error;
      }
    },
    verify,
    async matches(
      relativePath: string,
      contents: Uint8Array,
      signal?: AbortSignal,
    ) {
      signal?.throwIfAborted();
      const file = this.openFile(relativePath);
      if (!file) return false;
      try {
        const before = await file.matchContents(contents, signal);
        signal?.throwIfAborted();
        if (!before) return false;
        const after = withLeaf(relativePath.split("/"), [], metadata);
        verifyIdentity(before, after);
        verify();
        return before.ctimeNs === after.ctimeNs;
      } finally {
        file.close();
      }
    },
    close() {
      if (!closed && rootFd !== undefined) closeSync(rootFd);
      closed = true;
    },
  };
}

// Node's bigint stats can represent unsigned inode numbers as negative.
const unsignedId = (n: bigint) => String(BigInt.asUintN(64, n));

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
    return [path, unsignedId(dev), unsignedId(ino)];
  } finally {
    root.close();
  }
}

export async function matchesSavedArtifact(
  [path, dev, ino]: [string, string, string],
  relativePath: string,
  contents: Uint8Array,
) {
  if (!linux) return false;
  const name = trackingPortableRelativePath(relativePath, "Saved artifact");
  const root = openScanReadRoot(path, true);
  try {
    const current = root.verify();
    if (unsignedId(current.dev) !== dev || unsignedId(current.ino) !== ino)
      return false;
    return await root.matches(name, contents);
  } finally {
    root.close();
  }
}
