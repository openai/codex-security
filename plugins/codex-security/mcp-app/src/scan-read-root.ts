import { promisify } from "node:util";
import { StringDecoder } from "node:string_decoder";
import { createHash, randomUUID } from "node:crypto";
import {
  closeSync,
  constants,
  createReadStream,
  fstatSync,
  existsSync,
  fchmodSync,
  fsyncSync,
  futimesSync,
  lstatSync,
  mkdirSync,
  openSync,
  read,
  readFile,
  readSync,
  readdirSync,
  type Stats,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
  type BigIntStats,
} from "node:fs";
import { dirname, join, parse, relative, resolve, sep } from "node:path";
import { portableRelativePath } from "./contract-values.js";
import { fsPath } from "./helpers/helper-files.js";
import { ancestors } from "./helpers/inventory-paths.js";
import { windowsUnsafePathComponent } from "./windows-path.js";

const linux = process.platform === "linux" && existsSync("/proc/self/fd");
const windows = process.platform === "win32";
// Darwin's O_NOFOLLOW_ANY rejects links in every component of the lookup.
const noFollow =
  process.platform === "darwin" ? 0x20000000 : (constants.O_NOFOLLOW ?? 0);
export const fileFlags =
  constants.O_RDONLY | noFollow | (constants.O_NONBLOCK ?? 0);
// Linux O_PATH permits traversal through search-only directories.
const searchDirectoryFlags =
  (linux ? 0x200000 | noFollow : fileFlags) | constants.O_DIRECTORY;
const metadata = (path: string) => lstatSync(fsPath(path), { bigint: true });
const identity = (fd: number) => fstatSync(fd, { bigint: true });

function verifyIdentity(before: BigIntStats, after: BigIntStats) {
  if (before.dev !== after.dev || before.ino !== after.ino)
    throw new Error("Scan path changed while opening");
}

export function scanParentProblem(parent: Stats, uid: number | undefined) {
  if (!parent.isDirectory()) return "must be a non-symlink directory";
  // Windows exposes synthetic POSIX permission bits, not the directory ACL.
  if (windows) return;
  if (uid !== undefined && parent.uid !== 0 && parent.uid !== uid)
    return "must have a trusted owner";
  if ((parent.mode & 0o022) !== 0 && (parent.mode & 0o1000) === 0)
    return "must not be group- or world-writable without the sticky bit";
}

export function requireScanParents(dir: string, uid: number | undefined) {
  for (const parent of ancestors(dirname(dir))) {
    const problem = scanParentProblem(lstatSync(parent), uid);
    if (problem) throw new Error(`Scan output parent ${problem}.`);
  }
}

// A junction in any component can redirect an otherwise regular leaf.
// Save the identities of the entire chain and recheck them across publication.
function windowsParents(path: string) {
  const parents = new Map<string, BigIntStats>();
  if (!windows) return parents;
  if (windowsUnsafePathComponent(path) || resolve(path) !== path)
    throw new Error("Expected a canonical Windows scan path.");
  for (let current = dirname(path); ; current = dirname(current)) {
    const info = metadata(current);
    if (!info.isDirectory() || info.isSymbolicLink())
      throw new Error("Expected a non-symlink scan directory parent.");
    parents.set(current, info);
    if (dirname(current) === current) return parents;
  }
}

const readChunk = promisify(read);
const readBytes = promisify(readFile);

function heldFile(descriptor: number) {
  let fd: number | undefined = descriptor;
  return {
    stat() {
      if (fd === undefined) throw new Error("Scan file is closed");
      return identity(fd);
    },
    read(buffer: Buffer) {
      if (fd === undefined) throw new Error("Scan file is closed");
      const size = buffer.length;
      return buffer.subarray(0, readSync(fd, buffer, 0, size, null));
    },
    // Pass scratch only when each chunk is consumed before advancing.
    *chunks(scratch?: Buffer) {
      for (;;) {
        const chunk = this.read(scratch ?? Buffer.allocUnsafe(64 * 1024));
        if (!chunk.length) return;
        yield chunk;
      }
    },
    matchesSha256(before: BigIntStats, expected: string) {
      const hash = createHash("sha256");
      let remaining = before.size;
      for (const chunk of this.chunks(Buffer.allocUnsafe(64 * 1024))) {
        remaining -= BigInt(chunk.length);
        if (remaining < 0n) return false;
        hash.update(chunk);
      }
      return (
        remaining === 0n &&
        sameVersion(before, this.stat()) &&
        "sha256:" + hash.digest("hex") === expected
      );
    },
    async matchContents(contents: Uint8Array, signal?: AbortSignal) {
      if (fd === undefined) throw new Error("Scan file is closed");
      const before = identity(fd);
      if (before.size !== BigInt(contents.length)) return null;
      const buffer = Buffer.allocUnsafe(
        Math.min(64 * 1024, contents.length + 1),
      );
      let offset = 0;
      while (true) {
        const length = Math.min(buffer.length, contents.length - offset + 1);
        const { bytesRead } = await readChunk(fd, { buffer, length });
        signal?.throwIfAborted();
        if (!bytesRead) return offset === contents.length ? before : null;
        const expected = contents.subarray(offset, offset + bytesRead);
        if (!buffer.subarray(0, bytesRead).equals(expected)) return null;
        offset += bytesRead;
      }
    },
    close() {
      if (fd !== undefined) closeSync(fd);
      fd = undefined;
    },
    readBytes() {
      if (fd === undefined) throw new Error("Scan file is closed");
      return readBytes(fd);
    },
    async readText() {
      if (fd === undefined) throw new Error("Scan file is closed");
      const decoder = new StringDecoder("utf8");
      const buffer = Buffer.allocUnsafe(64 * 1024);
      let contents = "";
      for (;;) {
        const { bytesRead } = await readChunk(fd, { buffer });
        if (!bytesRead) break;
        contents += decoder.write(buffer.subarray(0, bytesRead));
      }
      return {
        contents: contents + decoder.end(),
        modifiedMs: fstatSync(fd).mtimeMs,
      };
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

export type ScanFile = ReturnType<typeof heldFile>;

// The caller validates the path relative to the bound directory.
export async function readScanFile<T>(
  rootPath: string,
  relativePath: string,
  read: (
    file: ScanFile,
    root: ReturnType<typeof openScanReadRoot>,
  ) => T | Promise<T>,
) {
  const root = openScanReadRoot(rootPath);
  let file;
  try {
    file = root.openFile(relativePath);
    if (!file) throw new Error("Artifact changed while opening.");
    return await read(file, root);
  } catch (error) {
    const failure = error as NodeJS.ErrnoException;
    if (failure.path?.startsWith("/proc/self/fd/")) {
      const path = join(rootPath, relativePath);
      failure.message = failure.message.replace(failure.path, () => path);
      failure.path = path;
    }
    throw error;
  } finally {
    file?.close();
    root.close();
  }
}

// Standalone artifact commands accept paths relative to the caller. Reject
// traversal before resolving so a link followed by ".." cannot disappear.
export function openArtifactRoot(path: string) {
  const root = parse(path).root;
  if (
    !path.isWellFormed() ||
    (windows
      ? (sep === "\\" && root.length > 0 && root.length < 3) ||
        windowsUnsafePathComponent(path)
      : path.split("/").includes(".."))
  )
    throw new Error("Expected a canonical artifact root.");
  return openScanReadRoot(resolve(path), true);
}

export type FileVersions = Map<string, BigIntStats | undefined>;
export class ScanOutputChanged extends Error {}

function sameFileMetadata(a?: BigIntStats, b?: BigIntStats) {
  return (
    a?.dev === b?.dev &&
    a?.ino === b?.ino &&
    a?.mode === b?.mode &&
    a?.uid === b?.uid &&
    a?.gid === b?.gid &&
    a?.size === b?.size &&
    a?.mtimeNs === b?.mtimeNs
  );
}

export function sameVersion(a?: BigIntStats, b?: BigIntStats) {
  return (
    sameFileMetadata(a, b) && a?.ctimeNs === b?.ctimeNs && a?.nlink === b?.nlink
  );
}

export function openScanReadRoot(
  path: string,
  readable = false,
  versions?: FileVersions,
  digests?: ReadonlyMap<string, string>,
) {
  const directoryFlags = readable
    ? fileFlags | constants.O_DIRECTORY
    : searchDirectoryFlags;
  const bytes = fsPath(path);
  const root = metadata(path);
  if (!root.isDirectory()) throw new Error("Expected a scan directory");
  const ancestors = windowsParents(path);
  const rootFd = windows ? undefined : openSync(bytes, directoryFlags);
  let closed = false;

  function verify() {
    if (closed) throw new Error("Scan directory is closed");
    const current = metadata(path);
    verifyIdentity(root, current);
    if (windows) {
      if (relative(path, realpathSync.native(bytes)) !== "")
        throw new Error("Scan directory must remain canonical");
      for (const [name, original] of ancestors) {
        const parent = metadata(name);
        if (!parent.isDirectory() || parent.isSymbolicLink())
          throw new Error("Expected a non-symlink scan directory parent.");
        verifyIdentity(original, parent);
      }
    }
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
    operation?: "create" | "stat",
  ): T {
    let current = path;
    let parent = rootFd;
    try {
      for (const [index, part] of parts.entries()) {
        const info = linux ? identity(parent!) : metadata(current);
        if (!info.isDirectory())
          throw new Error("Expected a non-symlink scan file parent");
        if (
          windows &&
          relative(current, realpathSync.native(fsPath(current))) !== ""
        )
          throw new Error("Scan file parent must remain canonical");
        const before = parents[index];
        if (before) {
          verifyIdentity(before, info);
          // Detect parents renamed away and restored around a Darwin path lookup.
          if (process.platform === "darwin" && before.ctimeNs !== info.ctimeNs)
            throw new Error("Scan file parent changed while opening");
        } else parents.push(info);
        current = join(linux ? "/proc/self/fd/" + parent : current, part);
        if (index < parts.length - 1) {
          if (
            operation === "create" &&
            !lstatSync(fsPath(current), { throwIfNoEntry: false })
          ) {
            try {
              mkdirSync(fsPath(current), { mode: 0o700 });
            } catch (error) {
              if ((error as NodeJS.ErrnoException).code !== "EEXIST")
                throw error;
            }
          }
          if (!linux) {
            // A newly created child changes the parent ctime on Darwin.
            if (operation === "create") {
              const after = metadata(dirname(current));
              verifyIdentity(info, after);
              parents[index] = after;
            }
            continue;
          }
          // Rechecking a hashed file only requires search permission on its parents.
          const next = openSync(
            fsPath(current),
            operation === "stat" ? searchDirectoryFlags : directoryFlags,
          );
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
    restorationIds() {
      const { dev, ino } = verify();
      // Node's bigint stats can represent unsigned inode numbers as negative.
      return [dev, ino].map((id) => String(BigInt.asUintN(64, id)));
    },
    // Both methods take validated portable relative paths.
    readOptionalDirectory(relativePath: string) {
      try {
        return this.readDirectory(relativePath);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
        throw error;
      }
    },
    readDirectory(relativePath: string) {
      const parents = [verify()];
      const parts = relativePath.split("/");
      if (!linux) {
        const before = withLeaf(parts, parents, metadata);
        if (!before.isDirectory())
          throw new Error("Expected a non-symlink scan directory");
        const entries = withLeaf(parts, parents, (current) =>
          readdirSync(fsPath(current), {
            withFileTypes: true,
            encoding: "buffer",
          }),
        );
        const after = withLeaf(parts, parents, metadata);
        verifyIdentity(before, after);
        if (before.ctimeNs !== after.ctimeNs)
          throw new Error("Scan directory changed while reading");
        verify();
        return entries;
      }
      const fd = withLeaf(parts, parents, (current) =>
        openSync(fsPath(current), fileFlags | constants.O_DIRECTORY),
      );
      try {
        const before = identity(fd);
        const entries = readdirSync("/proc/self/fd/" + fd, {
          withFileTypes: true,
          encoding: "buffer",
        });
        const after = withLeaf(parts, parents, metadata);
        verifyIdentity(before, after);
        if (before.ctimeNs !== after.ctimeNs)
          throw new Error("Scan directory changed while reading");
        verify();
        return entries;
      } finally {
        closeSync(fd);
      }
    },
    // Recovery retains the original file and metadata. Hold both parent
    // descriptors across the rename so a symlink cannot redirect either end.
    renameFile(source: string, target: string) {
      const from = portableRelativePath(source, "scan-local source").split("/");
      const to = portableRelativePath(target, "scan-local output").split("/");
      const origin = [verify()],
        destination = [verify()];
      withLeaf(from, origin, (src) =>
        withLeaf(to, destination, (dst) => {
          const file = withLeaf(from, origin, metadata);
          const output = withLeaf(to, destination, (path) =>
            lstatSync(path, { throwIfNoEntry: false }),
          );
          if (!file.isFile() || (output && !output.isFile()))
            throw new Error("Expected a regular non-symlink scan file");
          verify();
          renameSync(src, dst);
          verifyIdentity(file, metadata(dst));
          verify();
        }),
      );
    },
    hasFile(name: string) {
      const file = this.openFile(name);
      file?.close();
      return !!file;
    },
    statFile(name: string) {
      const file = this.openFile(name);
      try {
        return file?.stat();
      } finally {
        file?.close();
      }
    },
    // An obsolete output may be a symlink we can unlink without opening it.
    outputVersion(name: string) {
      try {
        const entry = withLeaf(name.split("/"), [verify()], metadata, "stat");
        return windows && entry.isFile() ? this.statFile(name) : entry;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
        return undefined;
      }
    },
    verifyOutputs() {
      if (versions)
        for (const [name, expected] of versions)
          if (!sameVersion(expected, this.outputVersion(name)))
            throw new ScanOutputChanged(`${name} changed during publication.`);
      verify();
    },
    // Never follow a symlink in an output path. Stage, sync, then rename
    // through the same held parent after verifying the directory chain.
    publishFile(
      relativePath: string,
      contents: Buffer | ScanFile | null,
      ownerReadWrite = false,
      observedAtNs?: bigint,
      binding: "path" | "parent" = "path",
    ) {
      if (
        !path.isWellFormed() ||
        relative(realpathSync.native(bytes), path) !== ""
      )
        throw new Error("Scan publication requires a canonical directory.");
      const parts = portableRelativePath(
        relativePath,
        "scan-local output",
      ).split("/");
      const parents = [verify()];
      const replaced = withLeaf(
        parts,
        parents,
        (leaf) => {
          const tracked = versions?.has(relativePath) ? versions : undefined;
          const checkExisting = (current: string) => {
            const existing = lstatSync(current, {
              bigint: true,
              throwIfNoEntry: false,
            });
            // A new checkpoint must still be absent. Use descriptor stats
            // on Windows, where a path lookup reports a different device ID.
            const version =
              windows && existing?.isFile() && (tracked || digests)
                ? this.statFile(relativePath)
                : existing;
            if (tracked && !sameVersion(tracked.get(relativePath), version))
              throw new ScanOutputChanged(
                `${relativePath} changed before publication.`,
              );
            if (
              existing &&
              !existing.isFile() &&
              !(contents === null && existing.isSymbolicLink())
            )
              throw new Error(
                `${relativePath}: expected a regular non-symlink file`,
              );
            return version;
          };
          const check = () => {
            verify();
            // Supplemental writes stay relative to the already opened parent
            // if it moves. Canonical scan publications also require the full path.
            return binding === "parent" && linux
              ? checkExisting(leaf)
              : withLeaf(parts, parents, checkExisting);
          };
          if (contents === null) {
            const entry = check();
            if (entry) unlinkSync(leaf);
            tracked?.set(relativePath, undefined);
            return entry;
          }
          const temp = join(dirname(leaf), ".codex-security-" + randomUUID());
          const fd = openSync(temp, "wx", 0o600);
          const checkFile = (entry: BigIntStats) => {
            const held = identity(fd);
            if (
              !entry.isFile() ||
              held.ino !== entry.ino ||
              (!windows && held.dev !== entry.dev)
            )
              throw new ScanOutputChanged(
                "Scan output changed while publishing",
              );
            return held;
          };
          try {
            if (!linux) {
              const after = metadata(dirname(leaf));
              verifyIdentity(parents.at(-1)!, after);
              parents[parents.length - 1] = after;
            }
            // On Windows this clears the read-only attribute without changing the ACL.
            if (ownerReadWrite) fchmodSync(fd, 0o600);
            if (Buffer.isBuffer(contents)) writeFileSync(fd, contents);
            else {
              const before = contents.stat();
              let remaining = before.size;
              for (const chunk of contents.chunks(
                Buffer.allocUnsafe(64 * 1024),
              )) {
                remaining -= BigInt(chunk.length);
                if (remaining < 0n) break;
                writeFileSync(fd, chunk);
              }
              if (remaining !== 0n || !sameVersion(before, contents.stat()))
                throw new ScanOutputChanged("Scan file changed while copying.");
              fchmodSync(fd, Number(before.mode & 0o777n));
            }
            if (observedAtNs !== undefined) {
              const seconds = Number(observedAtNs / 1000n) / 1e6;
              futimesSync(fd, seconds, seconds);
            }
            fsyncSync(fd);
            const entry = check();
            const staged = checkFile(metadata(temp));
            renameSync(temp, leaf);
            if (tracked) {
              // Rename can change ctime. Do not claim an intervening edit.
              const installed = identity(fd);
              if (
                installed.size !== staged.size ||
                installed.mtimeNs !== staged.mtimeNs
              )
                throw new ScanOutputChanged(
                  "Scan output changed while publishing",
                );
              tracked.set(relativePath, installed);
            }
            checkFile(metadata(leaf));
            verify();
            return entry;
          } finally {
            try {
              const entry = lstatSync(temp, {
                bigint: true,
                throwIfNoEntry: false,
              });
              if (entry) {
                checkFile(entry);
                unlinkSync(temp);
              }
            } finally {
              closeSync(fd);
            }
          }
        },
        contents === null ? undefined : "create",
      );
      // Replacing a projection may unlink an alias of a sealed input. Only
      // accept the resulting ctime change on the same inode with verified bytes.
      if (!digests || !versions || !replaced || replaced.nlink < 2n) return;
      for (const [name, before] of versions) {
        if (!before || !sameVersion(before, replaced)) continue;
        const digest = digests.get(name);
        if (!digest) continue;
        const proof = openScanReadRoot(path);
        let file;
        try {
          verifyIdentity(root, proof.verify());
          file = proof.openFile(name);
          if (!file) continue;
          const after = file.stat();
          if (
            sameFileMetadata(before, after) &&
            after.nlink + 1n === before.nlink &&
            file.matchesSha256(after, "sha256:" + digest)
          )
            versions.set(name, after);
        } finally {
          file?.close();
          proof.close();
        }
      }
    },
    // The caller validates the portable relative path before opening it.
    openFile(relativePath: string, binding: "path" | "parent" = "path") {
      if (binding === "parent" && !readable) return null;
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
        if (binding === "parent" && linux) return heldFile(fd!);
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
        if (before.ino !== after.ino || (!windows && before.dev !== after.dev))
          return false;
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

export function scanRestorationIdentity(path: string) {
  if (!path.isWellFormed() || resolve(path) !== path) return null;
  const root = openScanReadRoot(path, true);
  try {
    return [path, ...root.restorationIds()];
  } finally {
    root.close();
  }
}

export async function restoreScanArtifact(
  [directory, device, inode]: readonly [string, string, string],
  relativePath: string,
  contents: Uint8Array,
  ownerReadWrite = false,
) {
  const name = portableRelativePath(relativePath, "scan-local output");
  const reader = openScanReadRoot(directory, true);
  try {
    const [dev, ino] = reader.restorationIds();
    if (dev !== device || ino !== inode)
      throw new Error(
        "Scan directory changed after artifact restoration setup.",
      );
    try {
      // An editable projection must also restore the mode of an existing copy.
      if (!ownerReadWrite && (await reader.matches(name, contents))) return;
    } catch (error) {
      // A follow-up can remove read permission. Replacement still requires
      // a regular file and the same verified parent chain.
      if ((error as NodeJS.ErrnoException).code !== "EACCES") throw error;
    }
    reader.publishFile(name, Buffer.from(contents), ownerReadWrite);
  } finally {
    reader.close();
  }
}
