import { spawnSync } from "node:child_process";
import { promisify } from "node:util";
import { StringDecoder } from "node:string_decoder";
import { randomUUID } from "node:crypto";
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

// libuv opens Windows directories with FILE_FLAG_BACKUP_SEMANTICS. Its
// UV_FS_O_EXLOCK flag denies delete sharing, so ancestors cannot be replaced
// between the identity check and the final rename or cleanup.
const exclusive = 0x10000000;
const temporaryFlags =
  constants.O_WRONLY |
  constants.O_CREAT |
  constants.O_EXCL |
  (windows ? exclusive : 0);
const deleteOnClose = 0x40; // libuv UV_FS_O_TEMPORARY on Windows
function pinDirectory(
  name: string,
  expected: BigIntStats,
  handles: Map<string, number>,
) {
  if (handles.has(name) || dirname(name) === name) return;
  // Windows holds its current directory open without delete sharing.
  // The lookup is synchronous, so that handle lives through the mutation.
  if (relative(name, realpathSync.native(".")) === "") {
    verifyIdentity(expected, metadata("."));
    return;
  }
  const fd = openSync(fsPath(name), constants.O_RDONLY | exclusive);
  handles.set(name, fd);
  const held = identity(fd);
  // As for file reads, compare volume IDs only between path lookups.
  if (!held.isDirectory() || held.ino !== expected.ino)
    throw new Error("Scan directory changed while locking");
  verifyIdentity(expected, metadata(name));
  // A runtime ignoring the flag must never silently allow unlocked writes.
  if (sep === "\\") {
    try {
      closeSync(openSync(fsPath(name), "r"));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EBUSY") return;
      throw error;
    }
    throw new Error("Cannot securely lock the scan directory.");
  }
}

function prepareRename(target: string, locks?: Map<string, number>) {
  const parent = dirname(target);
  const directory = locks?.get(parent);
  if (sep === "\\" && locks && directory !== undefined) {
    // MoveFileEx needs write sharing on the destination directory. Windows
    // also prevents moving a directory containing an open file, so acquire
    // that protection before releasing the directory's exclusive handle.
    const guard = join(parent, ".codex-security-" + randomUUID());
    locks.set(parent, openSync(guard, temporaryFlags | deleteOnClose, 0o600));
    closeSync(directory);
  }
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
  read: (file: ScanFile) => Promise<T>,
) {
  const root = openScanReadRoot(rootPath);
  let file;
  try {
    file = root.openFile(relativePath);
    if (!file) throw new Error("Artifact changed while opening.");
    return await read(file);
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

// Darwin has no /proc/self/fd directory traversal and Node has no renameat.
// A short-lived process can hold each directory as its working directory
// without changing cwd for concurrent requests. Pass the opened root on fd 3,
// the bytes on stdin, and validated names as arguments only.
function mutateFromDirectory(
  root: string,
  fd: number,
  parts: string[],
  op:
    | {
        type: "write";
        ownerReadWrite: boolean;
        seconds?: number;
        binding: "path" | "parent";
      }
    | { type: "remove" }
    | { type: "rename"; source: string },
  contents?: Buffer,
) {
  const script = `(() => {
    const fs = require("node:fs");
    const {root, parts, op} = JSON.parse(process.argv[1]);
    const stat = name => fs.lstatSync(name, {bigint:true, throwIfNoEntry:false});
    const check = (a,b) => {
      if (!b || a.dev !== b.dev || a.ino !== b.ino) throw Error("Scan path changed while publishing");
    };
    process.chdir(root);
    check(fs.fstatSync(3, {bigint:true}), stat("."));
    const leaf = parts.pop();
    for (const name of parts) {
      let dir = stat(name);
      if (!dir && op.type === "write") {
        fs.mkdirSync(name, {mode:0o700});
        dir = stat(name);
      }
      if (!dir?.isDirectory()) throw Error("Expected a non-symlink scan file parent");
      process.chdir(name);
      check(dir, stat("."));
    }
    const existing = stat(leaf);
    if (existing && !existing.isFile() && !(op.type === "remove" && existing.isSymbolicLink()))
      throw Error("Expected a regular non-symlink file");
    if (op.type === "remove") {
      if (existing) fs.unlinkSync(leaf);
      return;
    }
    if (op.type === "rename") {
      const from = stat(op.source);
      if (!from?.isFile()) throw Error("Expected a regular non-symlink file");
      fs.renameSync(op.source, leaf);
      check(from, stat(leaf));
      return;
    }
    const temp = ".codex-security-" + require("node:crypto").randomUUID();
    const out = fs.openSync(temp, "wx", 0o600);
    const held = fs.fstatSync(out,{bigint:true});
    try {
      if (op.ownerReadWrite) fs.fchmodSync(out, 0o600);
      fs.writeFileSync(out, fs.readFileSync(0));
      if (op.seconds !== undefined) fs.futimesSync(out, op.seconds, op.seconds);
      fs.fsyncSync(out);
      if (op.binding === "path") check(stat("."), stat(require("node:path").join(root, ...parts)));
      check(held, stat(temp));
      fs.renameSync(temp, leaf);
      check(held, stat(leaf));
    } finally {
      fs.closeSync(out);
      const entry = stat(temp);
      if (entry) {
        check(held, entry);
        fs.unlinkSync(temp);
      }
    }
  })();`;
  const request = JSON.stringify({ root, parts, op });
  const result = spawnSync(
    process.execPath,
    ["--input-type=commonjs", "-e", script, "--", request],
    {
      // Don't load runtime configuration from an untrusted scan directory.
      cwd: "/",
      env: {},
      input: contents,
      stdio: ["pipe", "ignore", "pipe", fd],
    },
  );
  if (result.error) throw result.error;
  if (result.status !== 0)
    throw new Error(
      result.stderr.toString().trim() || "Could not publish the scan artifact.",
    );
}

export function openScanReadRoot(path: string, readable = false) {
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
    use: (path: string, locks?: Map<string, number>) => T,
    operation: "inspect" | "read" | "write" | "remove" | "rename" = "inspect",
    sharedLocks?: Map<string, number>,
  ): T {
    let current = path;
    let parent = rootFd;
    const locks =
      sharedLocks ??
      (windows && operation !== "inspect"
        ? new Map<string, number>()
        : undefined);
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
        if (locks) {
          // An open descendant already prevents Windows from moving its
          // ancestors. Recheck the chain after locking the scan root without
          // taking exclusive locks on directories shared with other scans.
          pinDirectory(current, info, locks);
          if (index === 0) verify();
        }
        current = join(linux ? "/proc/self/fd/" + parent : current, part);
        if (index < parts.length - 1) {
          if (
            operation === "write" &&
            !lstatSync(fsPath(current), { throwIfNoEntry: false })
          ) {
            try {
              mkdirSync(fsPath(current), { mode: 0o700 });
            } catch (error) {
              if ((error as NodeJS.ErrnoException).code !== "EEXIST")
                throw error;
            }
          }
          if (!linux) continue;
          const next = openSync(fsPath(current), directoryFlags);
          if (parent !== rootFd) closeSync(parent!);
          parent = next;
        }
      }
      return use(current, locks);
    } finally {
      if (locks && !sharedLocks)
        for (const handle of locks.values()) closeSync(handle);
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
    // Recovery retains the original file and metadata. On macOS one working
    // directory must anchor both ends of the rename.
    renameFile(source: string, target: string) {
      const from = portableRelativePath(source, "scan-local source").split("/");
      const to = portableRelativePath(target, "scan-local output").split("/");
      if (process.platform === "darwin") {
        verify();
        if (from.slice(0, -1).join("/") !== to.slice(0, -1).join("/"))
          throw new Error(
            "Stage scan files in the destination directory for an atomic rename on macOS.",
          );
        mutateFromDirectory(path, rootFd!, to, {
          type: "rename",
          source: from.at(-1)!,
        });
        verify();
        return;
      }
      const origin = [verify()],
        destination = [verify()];
      withLeaf(
        from,
        origin,
        (src, locks) =>
          withLeaf(
            to,
            destination,
            (dst) => {
              prepareRename(dst, locks);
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
            },
            "rename",
            locks,
          ),
        "rename",
      );
    },
    // Never follow a symlink in an output path. Stage, sync, then rename
    // through the same held parent after verifying the directory chain.
    publishFile(
      relativePath: string,
      contents: Buffer | null,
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
      const seconds =
        observedAtNs === undefined
          ? undefined
          : Number(observedAtNs / 1000n) / 1e6;
      if (process.platform === "darwin") {
        if (contents === null)
          mutateFromDirectory(path, rootFd!, parts, { type: "remove" });
        else
          mutateFromDirectory(
            path,
            rootFd!,
            parts,
            { type: "write", ownerReadWrite, seconds, binding },
            contents,
          );
        verify();
        return;
      }
      withLeaf(
        parts,
        parents,
        (leaf, locks) => {
          const checkExisting = (current: string) => {
            const existing = lstatSync(current, {
              bigint: true,
              throwIfNoEntry: false,
            });
            if (
              existing &&
              !existing.isFile() &&
              !(contents === null && existing.isSymbolicLink())
            )
              throw new Error(
                `${relativePath}: expected a regular non-symlink file`,
              );
            return existing;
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
            if (check()) unlinkSync(leaf);
            return;
          }
          const temp = join(dirname(leaf), ".codex-security-" + randomUUID());
          const fd = openSync(temp, temporaryFlags, 0o600);
          let held: BigIntStats | undefined;
          const checkFile = (entry: BigIntStats) => {
            if (
              !held ||
              !entry.isFile() ||
              held.ino !== entry.ino ||
              (!windows && held.dev !== entry.dev)
            )
              throw new Error("Scan output changed while publishing");
          };
          try {
            try {
              held = identity(fd);
              // On Windows this clears the read-only attribute without changing the ACL.
              if (ownerReadWrite) fchmodSync(fd, 0o600);
              writeFileSync(fd, contents);
              if (seconds !== undefined) futimesSync(fd, seconds, seconds);
              fsyncSync(fd);
              prepareRename(leaf, locks);
              check();
            } finally {
              // MoveFileEx needs the exclusive temporary handle released. Keep
              // the directory chain pinned through rename and cleanup.
              if (windows) closeSync(fd);
            }
            checkFile(metadata(temp));
            renameSync(temp, leaf);
            checkFile(metadata(leaf));
            verify();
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
              if (!windows) closeSync(fd);
            }
          }
        },
        contents === null ? "remove" : "write",
      );
    },
    // The caller validates the portable relative path before opening it.
    openFile(relativePath: string, binding: "path" | "parent" = "path") {
      if (binding === "parent" && !readable) return null;
      const parents = [verify()];
      const parts = relativePath.split("/");
      let fd: number | undefined;
      try {
        // Pin supplemental parents from the first leaf lookup through open.
        // The stream then reads only the verified descriptor.
        const leaf = withLeaf(
          parts,
          parents,
          (current) => {
            const info = metadata(current);
            if (!info.isFile())
              throw new Error("Expected a regular non-symlink scan file");
            fd = openSync(fsPath(current), fileFlags);
            return info;
          },
          binding === "parent" ? "read" : "inspect",
        );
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
