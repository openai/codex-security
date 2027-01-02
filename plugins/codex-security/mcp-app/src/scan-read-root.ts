import { spawnSync } from "node:child_process";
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
import { portableRelativePath } from "./contract-values.ts";
import { fsPath } from "./helpers/helper-files.ts";
import { ancestors, isSourceMetadata } from "./helpers/inventory-paths.ts";
import {
  isWindowsUnsafePathComponent,
  windowsUnsafePathComponent,
} from "./windows-path.ts";

const linux = process.platform === "linux";
const windows = process.platform === "win32";

// Report locations can refer to metadata, Windows streams or devices.
export function unsafeSourceLocation(path: string) {
  if (isSourceMetadata(path.toLowerCase())) return true;
  return windows && path.split("/").some(isWindowsUnsafePathComponent);
}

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
    get descriptor() {
      if (fd === undefined) throw new Error("Scan file is closed");
      return fd;
    },
    stat() {
      return identity(this.descriptor);
    },
    read(buffer: Buffer) {
      return buffer.subarray(
        0,
        readSync(this.descriptor, buffer, 0, buffer.length, null),
      );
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
      const fd = this.descriptor;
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
      return readBytes(this.descriptor);
    },
    async readText() {
      const fd = this.descriptor;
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
    takeReadStream(start?: number) {
      const stream = createReadStream("", { fd: this.descriptor, start });
      fd = undefined; // The stream owns the descriptor until EOF or failure.
      return stream;
    },
    async readAndClose() {
      const chunks: Buffer[] = [];
      const stream: AsyncIterable<Buffer> = this.takeReadStream();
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
  contents?: Buffer | ScanFile,
  expected?: string,
) {
  const script = `function publish() {
    const fs = require("node:fs");
    const {root, parts, op, fields, expected, copy} = JSON.parse(process.argv[1]);
    const version = info => info ? fields.map(key => info[key]).join(":") : "";
    const changed = () => { process.exitCode = 75; };
    const info = fd => fs.fstatSync(fd, {bigint:true});
    const stat = name => fs.lstatSync(name, {bigint:true, throwIfNoEntry:false});
    const check = (a,b) => {
      if (!b || a.dev !== b.dev || a.ino !== b.ino) throw Error("Scan path changed while publishing");
      return a;
    };
    process.chdir(root);
    check(info(3), stat("."));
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
    if (expected !== undefined && version(existing) !== expected) return changed();
    if (existing && !existing.isFile() && !(op.type === "remove" && existing.isSymbolicLink()))
      throw Error("expected a regular non-symlink file");
    if (op.type === "remove") {
      if (existing) fs.unlinkSync(leaf);
      return;
    }
    if (op.type === "rename") {
      const from = stat(op.source);
      if (!from?.isFile()) throw Error("expected a regular non-symlink source: " + [...parts, op.source].join("/"));
      fs.renameSync(op.source, leaf);
      check(from, stat(leaf));
      return;
    }
    const temp = ".codex-security-" + require("node:crypto").randomUUID();
    const out = fs.openSync(temp, "wx", 0o600);
    try {
      if (op.ownerReadWrite) fs.fchmodSync(out, 0o600);
      if (copy) {
        const source = info(0);
        const buffer = Buffer.allocUnsafe(64 * 1024);
        let remaining = source.size;
        for (;;) {
          const n = fs.readSync(0, buffer, 0, buffer.length, null);
          if (!n) break;
          remaining -= BigInt(n);
          if (remaining < 0n) return changed();
          fs.writeFileSync(out, buffer.subarray(0, n));
        }
        if (remaining || copy !== version(info(0))) return changed();
        fs.fchmodSync(out, Number(source.mode & 0o777n));
      } else fs.writeFileSync(out, fs.readFileSync(0));
      if (op.seconds !== undefined) fs.futimesSync(out, op.seconds, op.seconds);
      fs.fsyncSync(out);
      if (op.binding === "path") check(stat("."), stat(require("node:path").join(root, ...parts)));
      // On FAT and exFAT the first write can change the file's inode.
      const staged = check(info(out), stat(temp));
      if (expected !== undefined && version(stat(leaf)) !== expected) return changed();
      fs.renameSync(temp, leaf);
      const installed = check(info(out), stat(leaf));
      if (installed.size !== staged.size || installed.mtimeNs !== staged.mtimeNs) return changed();
      if (expected !== undefined) fs.writeSync(1, version(installed));
    } finally {
      try {
        const entry = stat(temp);
        if (entry) {
          check(info(out), entry);
          fs.unlinkSync(temp);
        }
      } finally {
        fs.closeSync(out);
      }
    }
  }
  try { publish(); } catch (error) {
    process.stderr.write(error.message);
    process.exitCode = 1;
  }`;
  const copy = contents && !Buffer.isBuffer(contents) ? contents : undefined;
  const request = JSON.stringify({
    root,
    parts,
    op,
    fields: versionFields,
    expected,
    copy: copy && versionKey(copy.stat()),
  });
  const result = spawnSync(
    process.execPath,
    ["--input-type=commonjs", "-e", script, "--", request],
    {
      // Don't load runtime configuration from an untrusted scan directory.
      cwd: "/",
      env: {},
      input: Buffer.isBuffer(contents) ? contents : undefined,
      stdio: [copy?.descriptor ?? "pipe", "pipe", "pipe", fd],
    },
  );
  if (result.status === 0 && !result.error) return result.stdout.toString();
  // Early refusal may also break a large stdin write.
  if (result.status === 75)
    throw new ScanOutputChanged("Scan file changed during publication.");
  const message = result.stderr?.toString().trim();
  const error: NodeJS.ErrnoException | undefined = result.error;
  if (error && !(error.code === "EPIPE" && result.status === 1 && message))
    throw error;
  throw new Error(
    `${parts.join("/")}: ${message || "could not publish the scan artifact"}`,
  );
}

export type FileVersions = Map<string, BigIntStats | undefined>;
export class ScanOutputChanged extends Error {}

const metadataFields = [
  "dev",
  "ino",
  "mode",
  "uid",
  "gid",
  "size",
  "mtimeNs",
] as const;
const versionFields = [...metadataFields, "ctimeNs", "nlink"] as const;

// Keep bigint precision across the child process boundary. An empty key means
// the entry must be absent, distinct from an untracked destination.
function versionKey(info?: BigIntStats) {
  return info ? versionFields.map((key) => info[key]).join(":") : "";
}

export function sameFileMetadata(a?: BigIntStats, b?: BigIntStats) {
  return metadataFields.every((key) => a?.[key] === b?.[key]);
}

export function sameVersion(a?: BigIntStats, b?: BigIntStats) {
  return versionFields.every((key) => a?.[key] === b?.[key]);
}

export function changedVersionFields(before: BigIntStats, after: BigIntStats) {
  return versionFields.filter((key) => before[key] !== after[key]);
}

export function openScanReadRoot(
  path: string,
  readable = false,
  versions?: FileVersions,
  digests?: ReadonlyMap<string, string>,
) {
  if (linux && !existsSync("/proc/self/fd"))
    throw new Error("Linux scan storage requires /proc/self/fd.");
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
    operation:
      "inspect" | "read" | "stat" | "write" | "remove" | "rename" = "inspect",
    sharedLocks?: Map<string, number>,
  ): T {
    let current = path;
    let parent = rootFd;
    const locks =
      sharedLocks ??
      (windows && operation !== "inspect" && operation !== "stat"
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
          // Rechecking a hashed file only requires search permission on its parents.
          const next = openSync(
            fsPath(current),
            operation === "stat" ? searchDirectoryFlags : directoryFlags,
          );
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

  function refreshAliases(replaced?: BigIntStats) {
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
  }

  return {
    restorationIds() {
      const { dev, ino } = verify();
      // Node's bigint stats can represent unsigned inode numbers as negative.
      return [
        String(BigInt.asUintN(64, dev)),
        String(BigInt.asUintN(64, ino)),
      ] as const;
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
      const readEntries = (dir: string) =>
        readdirSync(fsPath(dir), { withFileTypes: true, encoding: "buffer" });
      const fd = linux
        ? withLeaf(parts, parents, (current) =>
            openSync(fsPath(current), fileFlags | constants.O_DIRECTORY),
          )
        : undefined;
      try {
        const before =
          fd === undefined ? withLeaf(parts, parents, metadata) : identity(fd);
        if (!before.isDirectory())
          throw new Error("Expected a non-symlink scan directory");
        const entries =
          fd === undefined
            ? withLeaf(parts, parents, readEntries)
            : readEntries("/proc/self/fd/" + fd);
        const after = withLeaf(parts, parents, metadata);
        verifyIdentity(before, after);
        if (before.ctimeNs !== after.ctimeNs)
          throw new Error("Scan directory changed while reading");
        verify();
        return entries;
      } finally {
        if (fd !== undefined) closeSync(fd);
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
      const seconds =
        observedAtNs === undefined
          ? undefined
          : Number(observedAtNs / 1000n) / 1e6;
      const tracked = versions?.has(relativePath) ? versions : undefined;
      if (process.platform === "darwin") {
        const previous = digests ? this.outputVersion(relativePath) : undefined;
        const result = mutateFromDirectory(
          path,
          rootFd!,
          parts,
          contents === null
            ? { type: "remove" }
            : { type: "write", ownerReadWrite, seconds, binding },
          contents ?? undefined,
          tracked && versionKey(tracked.get(relativePath)),
        );
        verify();
        if (tracked) {
          const installed = this.outputVersion(relativePath);
          if (versionKey(installed) !== result)
            throw new ScanOutputChanged(
              relativePath + " changed during publication.",
            );
          tracked.set(relativePath, installed);
        }
        return refreshAliases(previous);
      }
      const replaced = withLeaf(
        parts,
        parents,
        (leaf, locks) => {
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
          const fd = openSync(temp, temporaryFlags, 0o600);
          let held: BigIntStats | undefined;
          let entry: BigIntStats | undefined;
          const checkFile = (entry?: BigIntStats) => {
            if (
              !held ||
              !entry?.isFile() ||
              held.ino !== entry.ino ||
              (!windows && held.dev !== entry.dev)
            )
              throw new ScanOutputChanged(
                "Scan output changed while publishing",
              );
            return entry;
          };
          try {
            try {
              held = identity(fd);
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
                  throw new ScanOutputChanged(
                    "Scan file changed while copying.",
                  );
                fchmodSync(fd, Number(before.mode & 0o777n));
              }
              if (seconds !== undefined) futimesSync(fd, seconds, seconds);
              fsyncSync(fd);
              prepareRename(leaf, locks);
              entry = check();
            } finally {
              // MoveFileEx needs the exclusive temporary handle released. Keep
              // the directory chain pinned through rename and cleanup.
              if (windows) closeSync(fd);
            }
            const staged = checkFile(metadata(temp));
            renameSync(temp, leaf);
            if (tracked) {
              // Rename can change ctime. Do not claim an intervening edit.
              const installed = checkFile(
                windows ? this.statFile(relativePath) : identity(fd),
              );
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
              if (!windows) closeSync(fd);
            }
          }
        },
        contents === null ? "remove" : "write",
      );
      refreshAliases(replaced);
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
    return [path, ...root.restorationIds()] as const;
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
