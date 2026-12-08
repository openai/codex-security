import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  realpathSync,
  type BigIntStats,
} from "node:fs";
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

function verifyDescriptorPath(fd: number, expected: BigIntStats) {
  verifyIdentity(expected, metadata("/proc/self/fd/" + fd + "/."));
}

// Select the writer before looking up the artifact root. Retrying a failed
// root lookup by name could publish into a replacement directory.
export function requireDescriptorPaths() {
  const fd = openSync("/", searchDirectoryFlags);
  try {
    verifyDescriptorPath(fd, identity(fd));
  } finally {
    closeSync(fd);
  }
}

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
  if (readable) verifyCanonical();
  const rootFd = windows ? undefined : openSync(bytes, directoryFlags);
  let closed = false;

  function verifyCanonical() {
    if (
      Buffer.isBuffer(bytes) &&
      !realpathSync.native(bytes, { encoding: "buffer" }).equals(bytes)
    )
      throw new Error("Scan directory must remain canonical");
  }

  function verify() {
    if (closed) throw new Error("Scan directory is closed");
    const current = metadata(path);
    verifyIdentity(root, current);
    if (rootFd !== undefined) {
      verifyIdentity(root, identity(rootFd));
      verifyCanonical();
    }
    return current;
  }

  // On Linux, look up each child from a held parent descriptor. Walk again
  // to verify each identity without keeping every ancestor open at once.
  function holdLeaf(
    parts: string[],
    parents: BigIntStats[],
    createDirectories = false,
  ) {
    let current = path;
    let parent = rootFd;
    function close() {
      if (parent !== rootFd) closeSync(parent!);
    }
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
          if (createDirectories) {
            try {
              mkdirSync(current, { mode: 0o700 });
            } catch (error) {
              if ((error as NodeJS.ErrnoException).code !== "EEXIST")
                throw error;
            }
          }
          const previous = parent;
          parent = openSync(fsPath(current), directoryFlags);
          if (previous !== rootFd) closeSync(previous!);
        }
      }
      return { path: current, close };
    } catch (error) {
      close();
      throw error;
    }
  }

  function withLeaf<T>(
    parts: string[],
    parents: BigIntStats[],
    use: (path: string) => T,
  ): T {
    const leaf = holdLeaf(parts, parents);
    try {
      return use(leaf.path);
    } finally {
      leaf.close();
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
    // The caller validates the relative path and keeps the root open until publication.
    prepareWrite(relativePath: string) {
      if (!linux || !readable || closed)
        throw new Error("Expected an open, readable Linux directory");
      verifyDescriptorPath(rootFd!, root);
      try {
        return holdLeaf(relativePath.split("/"), [root], true);
      } catch (cause) {
        throw new Error(
          `${relativePath}: expected a path inside the scan directory`,
          { cause },
        );
      }
    },
    verify,
    close() {
      if (!closed && rootFd !== undefined) closeSync(rootFd);
      closed = true;
    },
  };
}
