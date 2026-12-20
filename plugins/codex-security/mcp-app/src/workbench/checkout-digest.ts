import { worktreeConfig } from "../git-worktree";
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
  readdirSync,
  readlinkSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, relative, sep } from "node:path";
import { setImmediate } from "node:timers/promises";
import { isDeepStrictEqual } from "node:util";
import {
  checkoutGitFlags,
  decodeGitPath,
  encodeGitPath,
  offlineGitEnvironment,
} from "../helpers/inventory-git";
import { fsPath } from "../helpers/helper-files";
import { gitPathResolver, sameFile } from "../helpers/inventory-paths";
import { compareCodePoints } from "../helpers/json";
import { openScanReadRoot } from "../scan-read-root";

const format = "codex-security-snapshot/v1";
const directoryFlags =
  constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;

export class UnreadableLocalFile extends Error {
  constructor(relative: string, cause?: unknown) {
    super("Could not read local file: " + relative, { cause });
  }
}

function field(hash: Hash | Buffer[], label: string, value: string | Buffer) {
  // v1 uses a 32-bit label length and a 64-bit byte count, in network order.
  const header = Buffer.alloc(12 + label.length);
  header.writeUInt32BE(label.length);
  header.write(label, 4);
  header.writeBigUInt64BE(BigInt(Buffer.byteLength(value)), 4 + label.length);
  if (Array.isArray(hash)) hash.push(header, Buffer.from(value));
  else hash.update(header).update(value);
}

// Only a stored v1 digest can select an earlier serialization. New snapshots
// and genuinely changed checkouts always use the current digest.
async function matchSnapshot(
  current: string | undefined,
  expected: string | null | undefined,
  alternate: () => Promise<string | undefined>,
) {
  if (current && expected != null && current !== expected) {
    const previous = await alternate();
    if (!previous || previous === expected) return previous;
  }
  return current;
}

export async function fileHash(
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
  const entries = gitRecords(
    git,
    target,
    ["ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", "."],
    env,
    onDiagnostic,
  );
  if (!entries)
    throw new Error(
      "Could not inspect files in the selected Git working tree.",
    );
  return pathSelection(
    git,
    target,
    [...entries, ...retained],
    env,
    onDiagnostic,
  );
}

function pathSelection(
  git: string,
  target: string,
  paths: readonly string[],
  env?: NodeJS.ProcessEnv,
  onDiagnostic?: (error: Error) => void,
) {
  const names = new Set<string>();
  const directories = new Set<string>();
  const nested = new Set<string>();
  const resolvePath = gitPathResolver(
    target,
    checkoutGit(git, target, ["config", "--bool", "core.ignorecase"], env)
      .stdout,
  );
  for (const raw of paths) {
    if (!raw) continue;
    // Git reports a directly selected gitlink as "./". Keep that marker for
    // admission without treating the directory itself as reviewable content.
    if (onDiagnostic && raw === "./") {
      nested.add(".");
      continue;
    }
    let parts;
    try {
      parts = resolvePath(raw);
    } catch (error) {
      if (!onDiagnostic || !(error instanceof Error && "syscall" in error))
        throw error;
      onDiagnostic(error);
      continue;
    }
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
  retained?: readonly string[];
  expected?: string | null;
  order?: "component" | "path";
};

// Private directories remain writable for cleanup. Git patches can change
// file type and executable bits, but cannot describe other permissions.
function snapshotMode(mode: number, original = mode) {
  const changed = original ^ mode;
  const mask =
    constants.S_IFMT |
    ((mode & constants.S_IFMT) === constants.S_IFREG ? 0o100 : 0);
  return String((changed & mask ? mode : original) & 0o7777);
}

function linkBytes(path: string) {
  return readlinkSync(fsPath(path), { encoding: "buffer" });
}

export async function directoryContentDigest(
  target: string,
  excluded: readonly string[] = [],
  mode: "checkout" | "source" | "evidence" = "checkout",
  git?: string,
  { replay, expected, order, retained, versions }: DirectoryOptions = {},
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
      if (path === target) return pathSelection(git, path, retained);
      return gitSelection(
        git,
        path,
        undefined,
        retainedUnder(retained, target, path),
      );
    }
  }
  const observed =
    mode === "checkout" ? (versions ?? new Versions(target)) : undefined;
  const subtree = versions ? relative(versions.root, target) : "";
  if (!versions)
    observed?.observe(".", lstatSync(fsPath(target), { bigint: true }));
  const scope = inventory(target);
  if (order === "path" && !scope) return;
  const directory = createHash("sha256");
  field(directory, "format", "codex-security-directory/v1");
  // Earlier Git inventories sorted whole paths. Buffer only the encoded
  // metadata for that retry, never the files themselves.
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
      order: "path",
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
      for (const name of entries.map(decodeGitPath).sort(compareCodePoints)) {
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
            const stat = lstatSync(fsPath(child), { bigint: true });
            observed.observe(
              subtree ? join(subtree, relative) : relative,
              stat,
            );
            info = {
              mode: Number(stat.mode),
              isDirectory: () => stat.isDirectory(),
              isFile: () => stat.isFile(),
              isSymbolicLink: () => stat.isSymbolicLink(),
            };
          } else info = lstatSync(fsPath(child));
        } catch (error) {
          unreadable(error);
        }
        if (selection && !selection.names.has(local) && info.isDirectory()) {
          if (!(await visit(child, relative, selection, base))) return false;
          continue;
        }
        const hash = order === "path" ? [] : directory;
        field(hash, "path", encodeGitPath(relative));
        field(
          hash,
          "mode",
          snapshotMode(info.mode, replay?.modes.get(join(target, relative))),
        );
        if (info.isSymbolicLink()) {
          field(hash, "kind", "symlink");
          field(hash, "content", linkBytes(child));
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
        } else throw new Error("Unsupported local file type: " + relative);
        if (Array.isArray(hash)) records.push([relative, Buffer.concat(hash)]);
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
    const run = (argv: string[], data?: Buffer) =>
      spawnSync(git, [...base, ...argv], {
        env: environment,
        maxBuffer: Infinity,
        stdio: [
          data ? "pipe" : "ignore",
          "pipe",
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
    return run(args, input);
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function trackedHash(diff: Buffer, stable: boolean) {
  // Drop Git's optional function label, never a source line or hunk coordinate.
  // Use a byte-preserving encoding for non-UTF-8 changes.
  if (stable && diff.includes("\n@@ ")) {
    diff = Buffer.from(
      diff.toString("latin1").replace(/(\n@@ [^\n]*? @@)[^\n]*/g, "$1"),
      "latin1",
    );
  }
  const hash = createHash("sha256");
  field(hash, "format", format);
  field(hash, "tracked-diff", diff);
  return hash;
}

function invalidComponent(name: string) {
  return !name || name === "." || name === "..";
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
  order?: "path",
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
        snapshotMode(Number(info.mode), replay?.modes.get(path)),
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

export function checkSubmodules(git: string, root: string, pathspec: string) {
  const records = gitRecords(git, root, [
    "ls-files",
    "--stage",
    "-z",
    "--",
    pathspec,
  ]);
  const invalid =
    "Could not inspect Git submodules in the selected working tree.";
  if (!records) throw new Error(invalid);
  for (const record of records) {
    if (!record.startsWith("160000 ")) continue;
    const tab = record.indexOf("\t");
    const id = record.split(" ")[1];
    const parts = record.slice(tab + 1).split("/");
    if (tab < 0 || parts.some(invalidComponent)) throw new Error(invalid);
    let child = root;
    if (
      !parts.every((part) => {
        child = join(child, part);
        return lstatSync(fsPath(child), {
          throwIfNoEntry: false,
        })?.isDirectory();
      }) ||
      !readdirSync(fsPath(child)).length
    )
      continue;
    const name = relative(join(root, pathspec), child);
    const gitInfo = (field: string) => {
      const result = checkoutGit(git, child, ["rev-parse", field]);
      return result.status === 0
        ? decodeGitPath(result.stdout).replace(
            process.platform === "win32" ? /\r?\n$/u : /\n$/u,
            "",
          )
        : null;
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
    const status = checkoutGit(git, child, [
      "status",
      "--porcelain=v1",
      "-z",
      "--untracked-files=all",
      "--ignore-submodules=dirty",
    ]);
    if (status.status !== 0)
      throw new Error("Could not inspect Git submodule contents: " + name);
    if (status.stdout.length)
      throw new Error(
        "Dirty Git submodules are not supported for remediation integrity checks: " +
          name,
      );
    checkSubmodules(git, child, ".");
  }
}

/** Git must already have been selected outside every protected checkout. */
export async function worktreeContentDigest(
  git: string,
  root: string,
  pathspec: string,
  expected?: string | null,
  copy?: CheckoutReplay,
) {
  const replay = copy?.repositories.get(root);
  if (copy && !replay) return;
  const run = (args: string[], env?: NodeJS.ProcessEnv) =>
    checkoutGit(git, root, args, { ...replay, ...env });
  // A replay contains only files already checked in the original worktree.
  if (!replay) checkSubmodules(git, root, pathspec);
  const drivers = run(
    ["config", "--name-only", "--null", "--get-regexp", "^diff\\..+\\.binary$"],
    { LC_ALL: "C" },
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
  function trackedDiff(stable: boolean) {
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
    const temporary =
      stable && (process.platform === "win32" || driverNames.length > 0)
        ? mkdtempSync(join(resolve(tmpdir()), "codex-security-diff-"))
        : undefined;
    try {
      // Override diff.orderFile with an empty file. Git for Windows rejects
      // Node's null device path. Keep the usual POSIX path when no scratch
      // directory is needed for driver configuration.
      if (stable) {
        const order = temporary ? join(temporary, "order") : "/dev/null";
        if (temporary) writeFileSync(order, "", { mode: 0o600, flag: "wx" });
        display.push("-O", order);
      }
      // A private include avoids argv size limits and preserves driver-name bytes.
      if (temporary && driverNames.length) {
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
      return run(
        [
          ...config,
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
        stable ? { GIT_DIFF_OPTS: "" } : undefined,
      );
    } finally {
      if (temporary) rmSync(temporary, { recursive: true, force: true });
    }
  }
  async function calculate(
    stable: boolean,
    order?: "path",
  ): Promise<string | undefined> {
    const diff = trackedDiff(stable);
    if (diff.status !== 0) return;
    const names = untrackedNames(git, root, paths, replay);
    if (!names) return;
    const hash = trackedHash(diff.stdout, stable);
    if (!(await appendUntracked(hash, root, names, git, copy, order))) return;
    // HEAD can stay put while reading untracked files yields to other writers.
    const latest = trackedDiff(stable);
    if (
      latest.status !== 0 ||
      !latest.stdout.equals(diff.stdout) ||
      !isDeepStrictEqual(untrackedNames(git, root, paths, replay), names)
    )
      return;
    const current = format + ":sha256:" + hash.digest("hex");
    return !order && names.some((name) => name.endsWith("/"))
      ? matchSnapshot(current, expected, () => calculate(stable, "path"))
      : current;
  }
  // Older snapshots included display settings and hunk labels.
  return matchSnapshot(await calculate(true), expected, () => calculate(false));
}
