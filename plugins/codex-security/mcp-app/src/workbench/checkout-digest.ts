import {
  replaceEntries,
  refreshIndex,
  trackedEntries,
  worktreeConfig,
} from "../git-worktree";
import { isUtf8 } from "node:buffer";
import { spawnSync } from "node:child_process";
import { createHash, type Hash } from "node:crypto";
import {
  type BigIntStats,
  closeSync,
  constants,
  lstatSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
  openSync,
  readSync,
  readdirSync,
  readlinkSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, relative, sep } from "node:path";
import { setImmediate } from "node:timers/promises";
import { isDeepStrictEqual } from "node:util";
import {
  checkoutGitFlags,
  comparisonIndex,
  indexPath,
  indexVersion,
  decodeGitPath,
  encodeGitPath,
  gitLine,
  gitlinkEntries,
  gitlinkQuery,
  hasMetadata,
  invalidComponent,
  offlineGitEnvironment,
  scopedGitListing,
} from "../helpers/inventory-git";
import { fsPath } from "../helpers/helper-files";
import { gitPathResolver, inside, sameFile } from "../helpers/inventory-paths";
import { compareCodePoints } from "../helpers/json";
import { openScanReadRoot } from "../scan-read-root";

const format = "codex-security-snapshot/v1";
const windows = process.platform === "win32";
const directoryFlags =
  constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;

class UnreadableLocalFile extends Error {
  constructor(relative: string, cause?: unknown) {
    super("Could not read local file: " + relative, { cause });
  }
}

function fieldHeader(label: string, size: number) {
  // v1 uses a 32-bit label length and a 64-bit byte count, in network order.
  const header = Buffer.alloc(12 + label.length);
  header.writeUInt32BE(label.length);
  header.write(label, 4);
  header.writeBigUInt64BE(BigInt(size), 4 + label.length);
  return header;
}

function field(hash: Hash | Buffer[], label: string, value: string | Buffer) {
  const header = fieldHeader(label, Buffer.byteLength(value));
  if (Array.isArray(hash)) hash.push(header, Buffer.from(value));
  else hash.update(header).update(value);
}

type ExpectedDigest = string | null | ((digest: string) => boolean);

// Only a stored v1 digest can select an earlier serialization. New snapshots
// and genuinely changed checkouts always use the current digest.
async function matchSnapshot(
  current: string | undefined,
  expected: ExpectedDigest | undefined,
  alternate: () => Promise<string | undefined>,
) {
  if (!current || expected == null) return current;
  const matches = (digest: string) =>
    typeof expected === "function" ? expected(digest) : digest === expected;
  if (matches(current)) return current;
  const previous = await alternate();
  return !previous || matches(previous) ? previous : current;
}

async function fileHash(
  reader: ReturnType<typeof openScanReadRoot>,
  name: string,
  scratch?: Buffer,
) {
  const file = reader.openFile(name);
  if (!file) throw new UnreadableLocalFile(name);
  try {
    const hash = createHash("sha256");
    let size = 0n;
    for (const chunk of file.chunks(scratch ?? Buffer.allocUnsafe(64 * 1024))) {
      size += BigInt(chunk.length);
      hash.update(chunk);
      await setImmediate();
    }
    return { size, digest: hash.digest() };
  } finally {
    file.close();
  }
}

// Git emits raw filename bytes on POSIX. Windows requires valid UTF-8.
function gitRecords(
  git: string,
  root: string,
  args: string[],
  env?: NodeJS.ProcessEnv,
  onDiagnostic?: (error: Error) => void,
) {
  const result = checkoutGit(
    git,
    root,
    args,
    env,
    // Capture stderr for admission. Git may report a partial inventory even
    // when ls-files succeeds, e.g. a directory without read permission.
    onDiagnostic ? Buffer.alloc(0) : undefined,
  );
  if (onDiagnostic) {
    if (result.error) throw result.error;
    const detail = result.stderr.toString().trim();
    if (result.status !== 0 && detail) throw new Error(detail);
    if (/^(?:warning|error): /mu.test(detail)) onDiagnostic(new Error(detail));
  }
  if (
    result.status !== 0 ||
    (process.platform === "win32" && !isUtf8(result.stdout))
  )
    return;
  return decodeGitPath(result.stdout).split("\0");
}

export function inGitlink(
  git: string,
  root: string,
  prefix: string,
  onDiagnostic?: (error: Error) => void,
  env?: NodeJS.ProcessEnv,
  ignoreCase?: Buffer,
) {
  const query = gitlinkQuery(
    root,
    prefix,
    () =>
      ignoreCase ??
      checkoutGit(git, root, ["config", "--bool", "core.ignorecase"], env)
        .stdout,
  );
  return !query
    .entries(gitRecords(git, root, query.args, env, onDiagnostic))
    .next().done;
}

// A Git directory without a revision still has index entries and ignore rules.
// Store the listed leaves separately so traversing a path does not add unlisted
// parent directories to the snapshot.
export function gitSelection(
  git: string,
  target: string,
  env?: NodeJS.ProcessEnv,
  retained: Iterable<string> = [],
  onDiagnostic?: (error: Error) => void,
) {
  const ignoreCase = checkoutGit(
    git,
    target,
    ["config", "--bool", "core.ignorecase"],
    env,
  ).stdout;
  const fold = ignoreCase.toString().trim() === "true";
  const root = checkoutGit(git, target, ["rev-parse", "--show-toplevel"], env);
  if (root.status !== 0) throw new Error("Could not locate Git working tree.");
  let repository = resolve(gitLine(root.stdout));
  if (sameFile(repository, target)) repository = target;
  else if (hasMetadata(target))
    throw new Error("Could not inspect the nested Git working tree.");
  let prefix = inside(repository, target);
  let listing = scopedGitListing(
    repository,
    target,
    prefix === "." ? "" : prefix,
    ignoreCase,
  );
  // Only an enclosing gitlink suspends the parent checkout's exclusions.
  const scoped = prefix !== "." && listing.selected(prefix) !== undefined;
  if (
    scoped &&
    inGitlink(git, repository, prefix, onDiagnostic, env, ignoreCase)
  ) {
    // Admission walks until the first file. Snapshots and replay need all
    // leaves and nested checkout boundaries, even after a case-only rename.
    const entries = onDiagnostic
      ? []
      : [...gitlinkEntries(target), ...retained];
    const files = pathSelection(entries, gitPathResolver(target, ignoreCase));
    files.nested.add(".");
    return files;
  }
  // Without folding, start the ordinary listing at the selected directory:
  // its ancestors may be searchable without being readable.
  if (scoped && !fold) {
    repository = target;
    prefix = ".";
    listing = scopedGitListing(target, target, "", ignoreCase);
  }
  const entries = gitRecords(git, repository, listing.args, env, onDiagnostic);
  if (!entries)
    throw new Error(
      "Could not inspect files in the selected Git working tree.",
    );
  for (const name of retained)
    entries.push(prefix === "." ? name : prefix + "/" + name);
  return pathSelection(entries, listing.selected, onDiagnostic);
}

function pathSelection(
  paths: readonly string[],
  resolvePath: (raw: string) => string[] | undefined,
  onDiagnostic?: (error: Error) => void,
) {
  const names = new Set<string>();
  const directories = new Set<string>();
  const nested = new Set<string>();
  for (const raw of paths) {
    if (!raw) continue;
    // Git reports a directly selected gitlink as "./".
    let parts: string[] | undefined;
    try {
      parts = raw === "./" ? [] : resolvePath(raw);
    } catch (error) {
      if (!onDiagnostic || !(error instanceof Error && "syscall" in error))
        throw error;
      onDiagnostic(error);
      continue;
    }
    if (!parts?.length) continue;
    const name = parts.join("/");
    names.add(name);
    // Untracked repositories end in a slash. Indexed gitlinks do not.
    if (raw.endsWith("/")) nested.add(name);
    for (let n = 1; n < parts.length; n++)
      directories.add(parts.slice(0, n).join("/"));
  }
  return {
    names,
    directories,
    nested,
    includes: (path: string) => names.has(path) || directories.has(path),
  };
}

export function retainedUnder(
  retained: ReadonlySet<string> | readonly string[],
  root: string,
  path: string,
) {
  if (path === root) return retained;
  const prefix = relative(root, path).split(sep).join("/") + "/";
  return Array.from(retained)
    .filter((name) => name.startsWith(prefix))
    .map((name) => name.slice(prefix.length));
}

// Only the original checkout can supply Git metadata. Re-list the private
// worktrees after reversal so restored files and ignore rules take effect.
export type CheckoutReplay = {
  modes: Map<string, number>;
  repositories: Map<string, NodeJS.ProcessEnv>;
};

// While hashing a later file, earlier entries or directories can change.
// Keep only paths and a digest of their stat records to recheck the entire
// inventory without keeping file descriptors or stat objects alive.
class Versions {
  constructor(readonly root: string) {}

  private readonly paths: string[] = [];
  private readonly digest = createHash("sha256");

  private record(
    hash: Hash,
    { dev, ino, size, mtimeNs, ctimeNs }: BigIntStats,
  ) {
    hash.update([dev, ino, size, mtimeNs, ctimeNs].join(":") + "\0");
  }

  observe(path: string, info: BigIntStats) {
    this.paths.push(path);
    this.record(this.digest, info);
  }

  unchanged() {
    const current = createHash("sha256");
    for (const path of this.paths) {
      const info = lstatSync(fsPath(join(this.root, path)), {
        bigint: true,
        throwIfNoEntry: false,
      });
      if (!info) return false;
      this.record(current, info);
    }
    return current.digest().equals(this.digest.digest());
  }
}

type DirectoryOptions = {
  versions?: Versions;
  replay?: CheckoutReplay;
  reviewedFiles?: Map<string, string>;
  retained?: readonly string[];
  expected?: ExpectedDigest;
  order?: "component" | "path";
};

// Private directories remain writable for cleanup. Git patches can change
// file type and executable bits, but cannot describe other permissions.
function snapshotMode(
  path: string,
  mode: number,
  original = mode,
  link?: Buffer,
) {
  const changed = original ^ mode;
  const type = mode & constants.S_IFMT;
  const mask = constants.S_IFMT | (type === constants.S_IFREG ? 0o100 : 0);
  const permissions = (changed & mask ? mode : original) & 0o7777;
  // Node.js reports no execute bits on Windows. Snapshots saved by the Python
  // workbench have them for directories and names Windows runs directly.
  // Treat absolute links as junctions without following their targets.
  const executable =
    windows &&
    (type === constants.S_IFDIR ||
      link?.indexOf(linkPrefix) === 0 ||
      /\.(?:bat|cmd|com|exe)$/iu.test(path));
  return String(executable ? permissions | 0o111 : permissions);
}

// The Python workbench also ordered Windows names without regard to case.
function compareNames(a: string, b: string) {
  return (
    (windows && compareCodePoints(a.toLowerCase(), b.toLowerCase())) ||
    compareCodePoints(a, b)
  );
}

// Node.js removes this prefix from junctions and other absolute Windows links.
// Saved snapshots include it.
const linkPrefix = Buffer.from("\\\\?\\");

function linkBytes(path: string) {
  const target = readlinkSync(fsPath(path), { encoding: "buffer" });
  return windows && /^[a-z]:\\/iu.test(String(target))
    ? Buffer.concat([linkPrefix, target])
    : target;
}

export async function directoryContentDigest(
  target: string,
  excluded: readonly string[] = [],
  mode: "checkout" | "source" | "evidence" = "checkout",
  git?: string,
  {
    replay,
    expected,
    order,
    retained,
    reviewedFiles,
    versions,
  }: DirectoryOptions = {},
): Promise<string | undefined> {
  if (resolve(target) !== target) return;
  function inventory(path: string, child?: string) {
    if (!git || mode !== "checkout") return;
    if (replay) {
      const env = replay.repositories.get(path);
      return env && gitSelection(git, path, env);
    }
    if (
      child
        ? lstatSync(fsPath(join(child, ".git")), { throwIfNoEntry: false })
        : checkoutGit(git, path, ["rev-parse", "--show-toplevel"]).status === 0
    ) {
      if (!retained) return gitSelection(git, path);
      // The ordinary digest already covers the Git selection. Hash just the
      // retained leaves here, respecting each nested repository's inventory.
      if (path === target) {
        const ignoreCase = checkoutGit(git, path, [
          "config",
          "--bool",
          "core.ignorecase",
        ]).stdout;
        return pathSelection(retained, gitPathResolver(path, ignoreCase));
      }
      return gitSelection(
        git,
        path,
        undefined,
        retainedUnder(retained, target, path),
      );
    }
  }
  if (reviewedFiles)
    for (const path of reviewedFiles.keys()) reviewedFiles.set(path, "");
  const observed =
    mode === "checkout" ? (versions ?? new Versions(target)) : undefined;
  const subtree = versions ? relative(versions.root, target) : "";
  if (!versions)
    observed?.observe(".", lstatSync(fsPath(target), { bigint: true }));
  const scope = inventory(target);
  if (order && !scope) return;
  // Match the released Git inventory even before a scan ID is known.
  // Plain directories and retained patch paths still use component order.
  order ??= scope && !retained ? "path" : "component";
  const directory = createHash("sha256");
  field(directory, "format", "codex-security-directory/v1");
  // Buffer only encoded metadata for the path sort, never file contents.
  const records: [string, Buffer][] = [];
  const scratch = Buffer.allocUnsafe(64 * 1024);
  const reader = openScanReadRoot(target, true);
  try {
    if (!excluded.includes(target) && !(await visit(target, "", scope))) return;
    if (!versions && observed && !observed.unchanged()) return;
    reader.verify();
  } finally {
    reader.close();
  }
  for (const [, fields] of records.sort(([a], [b]) => compareCodePoints(a, b)))
    directory.update(fields);
  const current = format + ":sha256:" + directory.digest("hex");
  return matchSnapshot(current, scope && expected, () =>
    directoryContentDigest(target, excluded, mode, git, {
      replay,
      retained,
      reviewedFiles,
      order: "component",
    }),
  );

  async function visit(
    path: string,
    prefix: string,
    selection?: ReturnType<typeof gitSelection>,
    base = "",
  ): Promise<boolean> {
    const fd =
      process.platform === "win32"
        ? undefined
        : openSync(fsPath(path), directoryFlags);
    try {
      const parent =
        process.platform === "linux" ? "/proc/self/fd/" + fd : path;
      // Directory snapshots order decoded components, but hash the original
      // filename bytes, including any undecodable POSIX bytes.
      const entries = readdirSync(fsPath(parent), { encoding: "buffer" });
      if (process.platform === "win32" && entries.some((name) => !isUtf8(name)))
        return false;
      for (const name of entries.map(decodeGitPath).sort(compareNames)) {
        const relative = prefix ? prefix + "/" + name : name;
        const local = relative.slice(base.length);
        if (selection && !selection.includes(local)) continue;
        if (
          (mode !== "evidence" && (name === ".git" || name === ".svn")) ||
          excluded.includes(join(target, relative))
        )
          continue;
        const child = join(parent, name);
        // Do not expose the internal /proc descriptor path in warnings.
        function unreadable(error: unknown): never {
          if (typeof (error as NodeJS.ErrnoException)?.errno === "number")
            throw new UnreadableLocalFile(relative, error);
          throw error;
        }
        let info;
        try {
          if (observed) {
            info = lstatSync(fsPath(child), { bigint: true });
            observed.observe(
              subtree ? join(subtree, relative) : relative,
              info,
            );
          } else info = lstatSync(fsPath(child));
        } catch (error) {
          unreadable(error);
        }
        if (selection && !selection.names.has(local) && info.isDirectory()) {
          if (!(await visit(child, relative, selection, base))) return false;
          continue;
        }
        const hash = order === "path" ? [] : directory;
        const link = info.isSymbolicLink() ? linkBytes(child) : undefined;
        field(hash, "path", encodeGitPath(relative));
        field(
          hash,
          "mode",
          snapshotMode(
            name,
            Number(info.mode),
            replay?.modes.get(join(target, relative)),
            link,
          ),
        );
        if (link) {
          field(hash, "kind", "symlink");
          field(hash, "content", link);
        } else if (info.isDirectory()) {
          field(hash, "kind", "directory");
          const nested = join(target, relative);
          const selected = selection && inventory(nested, child);
          if (!(await visit(child, relative, selected, relative + "/")))
            return false;
        } else if (info.isFile()) {
          const { size, digest } = await fileHash(
            reader,
            relative,
            scratch,
          ).catch(unreadable);
          field(hash, "kind", "file");
          field(hash, "size", String(size));
          field(hash, "content-sha256", digest);
          if (reviewedFiles?.has(relative))
            reviewedFiles.set(relative, digest.toString("hex"));
        } else throw new Error("Unsupported local file type: " + relative);
        if (Array.isArray(hash))
          records.push([relative.replaceAll("/", sep), Buffer.concat(hash)]);
      }
      return true;
    } finally {
      if (fd !== undefined) closeSync(fd);
    }
  }
}

export function checkoutGit(
  git: string,
  root: string,
  args: string[],
  env?: NodeJS.ProcessEnv,
  input?: Buffer,
  output?: number,
) {
  const environment = {
    ...offlineGitEnvironment(),
    GIT_OPTIONAL_LOCKS: "0",
    ...env,
  };
  // An untracked nested repository may have a non-UTF-8 name. Node would
  // replace its raw bytes in argv, potentially selecting a different tree.
  const fd = root.isWellFormed()
    ? undefined
    : openSync(fsPath(root), directoryFlags);
  try {
    const base = checkoutGitFlags(
      fd === undefined
        ? root
        : process.platform === "linux"
          ? "/proc/self/fd/3"
          : "/dev/fd/3",
    );
    const run = (argv: string[], data?: Buffer, stdout?: number) =>
      spawnSync(git, [...base, ...argv], {
        env: environment,
        maxBuffer: Infinity,
        stdio: [
          data ? "pipe" : "ignore",
          stdout ?? "pipe",
          data ? "pipe" : "ignore",
          ...(fd === undefined ? [] : [fd]),
        ],
        input: data,
      });
    const config = worktreeConfig(args);
    if (config) {
      const cfg = run(config.query);
      if (cfg.status !== 0) return cfg;
      args = config.command(cfg.stdout);
    }
    return run(args, input, output);
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function trackedHash(fd: number, stable: boolean, hash?: Hash) {
  const raw = createHash("sha256");
  const normalize = stable && hash !== undefined;
  const buffer = Buffer.allocUnsafe(1024 * 1024);
  function* chunks(record?: Hash) {
    let offset = 0;
    for (;;) {
      let n = 0;
      while (n < buffer.length) {
        const read = readSync(fd, buffer, n, buffer.length - n, offset + n);
        if (!read) break;
        n += read;
      }
      if (!n) break;
      let part = buffer.subarray(0, n);
      // Start the next read at the last newline, so Git's short hunk
      // headers stay intact. Long source lines can span any number of reads.
      if (normalize && n === buffer.length) {
        const last = part.lastIndexOf(10);
        if (last > 0) part = part.subarray(0, last);
      }
      offset += part.length;
      record?.update(part);
      // Drop the optional function label without decoding non-UTF-8 changes.
      if (normalize && part.includes("\n@@ ")) {
        part = Buffer.from(
          part.toString("latin1").replace(/(\n@@ [^\n]*? @@)[^\n]*/g, "$1"),
          "latin1",
        );
      }
      yield part;
    }
  }
  // v1 puts the normalized byte count before the patch. Read the same
  // output twice, retaining a raw digest for the checkout change check.
  let size = 0;
  for (const part of chunks(raw)) size += part.length;
  if (hash) {
    hash.update(fieldHeader("tracked-diff", size));
    for (const part of chunks()) hash.update(part);
  }
  return raw.digest("hex");
}

// Linux Git lists names in raw bytes. The snapshot uses byte order even for
// non-ASCII names, without interpreting quoted filenames or line separators.
export function untrackedNames(
  git: string,
  root: string,
  paths: string[] = [],
  replay?: NodeJS.ProcessEnv,
) {
  const options = [
    "--no-literal-pathspecs",
    "ls-files",
    "--others",
    "--exclude-standard",
    "-z",
    "--",
  ];
  const names = gitRecords(git, root, [...options, ...paths], replay)?.filter(
    Boolean,
  );
  if (!names) return;
  // Nested repositories require their own inventory and ignore rules.
  for (const name of names) {
    if (name.replace(/\/$/u, "").split("/").some(invalidComponent)) return;
  }
  return names.sort((a, b) =>
    Buffer.compare(encodeGitPath(a), encodeGitPath(b)),
  );
}

async function appendUntracked(
  hash: Hash,
  root: string,
  names: string[],
  git: string,
  replay?: CheckoutReplay,
  order?: "component",
) {
  if (!names.length) return true;
  const reader = openScanReadRoot(root, true);
  const versions = new Versions(root);
  try {
    for (const name of names) {
      const local = name.replace(/\/$/u, "");
      const path = join(root, local);
      const info = lstatSync(fsPath(path), {
        bigint: true,
        throwIfNoEntry: false,
      });
      if (!info) throw new Error("Could not read untracked file: " + name);
      versions.observe(local, info);
      field(hash, "untracked-path", encodeGitPath(name));
      field(
        hash,
        "untracked-mode",
        snapshotMode(path, Number(info.mode), replay?.modes.get(path)),
      );
      if (info.isSymbolicLink()) {
        field(hash, "untracked-kind", "symlink");
        field(hash, "untracked-content", linkBytes(path));
        continue;
      }
      if (info.isDirectory()) {
        const digest = await directoryContentDigest(path, [], "checkout", git, {
          versions,
          replay,
          order,
        });
        if (!digest) return false;
        field(hash, "untracked-kind", "directory");
        field(hash, "untracked-content", digest);
        continue;
      }
      if (!info.isFile())
        throw new Error("Unsupported untracked file type: " + name);
      const contents = await fileHash(reader, name);
      field(hash, "untracked-kind", "file");
      field(hash, "untracked-size", String(contents.size));
      field(hash, "untracked-content-sha256", contents.digest);
    }
    if (!versions.unchanged()) return false;
    reader.verify();
    return true;
  } finally {
    reader.close();
  }
}

function checkoutIndex(git: string, root: string, replay?: NodeJS.ProcessEnv) {
  const location = checkoutGit(git, root, indexPath, replay);
  if (location.status !== 0) throw new Error("Could not locate the Git index.");
  return indexVersion(location.stdout);
}

function prepareIndex(
  git: string,
  root: string,
  index: ReturnType<typeof comparisonIndex>,
  replay?: NodeJS.ProcessEnv,
) {
  if (!index) return replay;
  index.copy();
  const env = { ...replay, GIT_INDEX_FILE: index.file };
  if (checkoutGit(git, root, replaceEntries, env, index.input).status !== 0)
    throw new Error("Could not prepare the comparison index.");
  return env;
}

export function checkSubmodules(git: string, root: string, pathspec: string) {
  const query = gitlinkQuery(
    root,
    pathspec,
    () =>
      checkoutGit(git, root, ["config", "--bool", "core.ignorecase"]).stdout,
    true,
  );
  const records = gitRecords(git, root, query.args);
  for (const { id, child } of query.entries(records)) {
    if (!readdirSync(fsPath(child)).length) continue;
    const name = relative(join(root, pathspec), child);
    const gitInfo = (field: string) => {
      const result = checkoutGit(git, child, ["rev-parse", field]);
      return result.status === 0 ? gitLine(result.stdout) : null;
    };
    const top = gitInfo("--show-toplevel");
    if (!top || !sameFile(top, child))
      throw new Error(
        "Could not inspect initialized Git submodule contents: " + name,
      );
    if (gitInfo("HEAD") !== id)
      throw new Error(
        "Initialized Git submodules must be checked out at the revision recorded by the parent repository: " +
          name,
      );
    const source = checkoutIndex(git, child);
    const index = comparisonIndex(source, checkSubmodules(git, child, "."));
    try {
      const status = checkoutGit(
        git,
        child,
        [
          "status",
          "--porcelain=v1",
          "-z",
          "--untracked-files=all",
          "--ignore-submodules=dirty",
        ],
        prepareIndex(git, child, index),
      );
      if (status.status !== 0 || !source.unchanged())
        throw new Error("Could not inspect Git submodule contents: " + name);
      if (status.stdout.length)
        throw new Error(
          "Dirty Git submodules are not supported for remediation integrity checks: " +
            name,
        );
    } finally {
      index?.remove();
    }
  }
  return records;
}

/** Git must already have been selected outside every protected checkout. */
export async function worktreeContentDigest(
  git: string,
  root: string,
  pathspec: string,
  expected?: ExpectedDigest,
  options: {
    replay?: CheckoutReplay;
    order?: "component";
    fullCheckout?: boolean;
  } = {},
) {
  const { replay: copy, order, fullCheckout } = options;
  const replay = copy?.repositories.get(root);
  if (copy && !replay) return;
  const source = checkoutIndex(git, root, replay);
  // A replay contains only files already checked in the original worktree.
  const records = replay
    ? gitRecords(git, root, [...trackedEntries, "--", pathspec], replay)
    : checkSubmodules(git, root, pathspec);
  const drivers = checkoutGit(
    git,
    root,
    ["config", "--name-only", "--null", "--get-regexp", "^diff\\..+\\.binary$"],
    { ...replay, LC_ALL: "C" },
  );
  if (drivers.status !== 1 && drivers.status !== 0)
    throw new Error("Could not inspect Git diff-driver configuration.");
  const driverNames = drivers.stdout
    .toString("latin1")
    .split("\0")
    .filter(Boolean);
  const paths = [
    ":(literal)" + pathspec,
    ":(top,glob,exclude)**/.svn",
    ":(top,glob,exclude)**/.svn/**",
  ];
  let env: NodeJS.ProcessEnv | undefined;
  function trackedDiff(stable: boolean, hash?: Hash) {
    const config = stable
      ? [
          "-c",
          "core.quotePath=true",
          "-c",
          "diff.suppressBlankEmpty=false",
          "-c",
          "core.compression=1",
        ]
      : [];
    const display = stable
      ? [
          "--no-color",
          "--src-prefix=a/",
          "--dst-prefix=b/",
          "--unified=3",
          "--diff-algorithm=myers",
          "--indent-heuristic",
          "--inter-hunk-context=0",
          "--find-renames=50%",
          "-l1000",
          "--submodule=short",
        ]
      : [];
    const temporary = mkdtempSync(
      join(resolve(tmpdir()), "codex-security-diff-"),
    );
    let output;
    try {
      // Override diff.orderFile with an empty file on every platform.
      if (stable) {
        const order = join(temporary, "order");
        writeFileSync(order, "", { mode: 0o600, flag: "wx" });
        display.push("-O", order);
      }
      // A private include avoids argv size limits and preserves driver-name bytes.
      if (stable && driverNames.length) {
        const file = join(temporary, "drivers");
        const text = driverNames
          .map((key) => {
            const driver = key.slice(5, -7).replace(/["\\]/gu, (c) => "\\" + c);
            return '[diff "' + driver + '"]\n\tbinary = auto\n';
          })
          .join("");
        writeFileSync(file, Buffer.from(text, "latin1"), {
          mode: 0o600,
          flag: "wx",
        });
        config.push("-c", "include.path=" + file);
      }
      output = openSync(join(temporary, "patch"), "wx+", 0o600);
      const diff = checkoutGit(
        git,
        root,
        [
          ...config,
          // Keep cleared stats clear for the second comparison.
          "-c",
          "diff.autoRefreshIndex=false",
          "--no-literal-pathspecs",
          "diff",
          ...display,
          "--binary",
          "--full-index",
          "--no-ext-diff",
          "--no-textconv",
          "--ignore-submodules=dirty",
          "HEAD",
          "--",
          ...paths,
        ],
        stable ? { ...env, GIT_DIFF_OPTS: "" } : env,
        undefined,
        output,
      );
      if (diff.status === 0) return trackedHash(output, stable, hash);
    } finally {
      if (output !== undefined) closeSync(output);
      rmSync(temporary, { recursive: true, force: true });
    }
  }
  async function calculate(
    stable: boolean,
    order?: "component",
  ): Promise<string | undefined> {
    const hash = createHash("sha256");
    field(hash, "format", format);
    const diff = trackedDiff(stable, hash);
    if (!diff) return;
    const names = untrackedNames(git, root, paths, replay);
    if (!names) return;
    if (!(await appendUntracked(hash, root, names, git, copy, order))) return;
    // HEAD can stay put while reading untracked files yields to other writers.
    if (
      trackedDiff(stable) !== diff ||
      !source.unchanged() ||
      !isDeepStrictEqual(untrackedNames(git, root, paths, replay), names)
    )
      return;
    const current = format + ":sha256:" + hash.digest("hex");
    return !order && names.some((name) => name.endsWith("/"))
      ? matchSnapshot(current, expected, () => calculate(stable, "component"))
      : current;
  }
  if (fullCheckout && records?.some((record) => /^[Ss] /u.test(record)))
    throw new Error(
      "Committed-diff scans require a full repository checkout. Sparse checkouts are not supported; materialize skipped tracked files and retry.",
    );
  const index = comparisonIndex(source, records);
  try {
    env = prepareIndex(git, root, index, replay);
    // A component-ordered launch snapshot can differ only inside a nested Git inventory.
    if (order) {
      if (
        untrackedNames(git, root, paths, replay)?.some((p) => p.endsWith("/"))
      )
        return await calculate(true, order);
      return;
    }
    // Older snapshots included display settings and hunk labels.
    const digest = await matchSnapshot(await calculate(true), expected, () =>
      calculate(false),
    );
    if (fullCheckout && index) {
      const refreshed = checkoutGit(git, root, refreshIndex, env);
      if (refreshed.status === 1)
        throw new Error(
          "A tracked file marked assume-unchanged changed since the scan. Run a new scan before validating its findings.",
        );
      if (refreshed.status !== 0)
        throw new Error("Could not refresh the scan target's Git index.");
    }
    return digest;
  } finally {
    index?.remove();
  }
}
