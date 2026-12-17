import { worktreeConfig } from "../git-worktree";
import { isUtf8 } from "node:buffer";
import { spawnSync } from "node:child_process";
import { createHash, type Hash } from "node:crypto";
import {
  closeSync,
  constants,
  lstatSync,
  openSync,
  readdirSync,
  readlinkSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { setImmediate } from "node:timers/promises";
import { isDeepStrictEqual } from "node:util";
import { offlineGitEnvironment } from "../helpers/inventory-git";
import { ancestors } from "../helpers/inventory-paths";
import { openScanReadRoot } from "../scan-read-root";

const format = "codex-security-snapshot/v1";

export class UnreadableLocalFile extends Error {
  constructor(relative: string, cause?: unknown) {
    super("Could not read local file: " + relative, { cause });
  }
}

function field(hash: Hash, label: string, value: string | Buffer) {
  // v1 uses a 32-bit label length and a 64-bit byte count, in network order.
  const header = Buffer.alloc(12 + label.length);
  header.writeUInt32BE(label.length);
  header.write(label, 4);
  header.writeBigUInt64BE(BigInt(Buffer.byteLength(value)), 4 + label.length);
  hash.update(header).update(value);
}

export async function fileHash(
  reader: ReturnType<typeof openScanReadRoot>,
  name: string,
) {
  const file = reader.openFile(name);
  if (!file) throw new UnreadableLocalFile(name);
  try {
    const hash = createHash("sha256");
    const buffer = Buffer.allocUnsafe(64 * 1024);
    let size = 0n;
    while (true) {
      const chunk = file.read(buffer);
      if (!chunk.length) break;
      size += BigInt(chunk.length);
      hash.update(chunk);
      await setImmediate();
    }
    return { size, digest: hash.digest() };
  } finally {
    file.close();
  }
}

// A directory in an unborn worktree needs Git's index and ignore rules.
// Bare Git repositories can also supply a revision without a .git entry.
function plainDirectory(target: string): boolean {
  for (const path of ancestors(target)) {
    const exists = (name: string) =>
      lstatSync(join(path, name), { throwIfNoEntry: false });
    const git = exists(".git");
    if (exists("HEAD") || (git && (!git.isDirectory() || exists(".git/HEAD"))))
      return false;
  }
  return true;
}

export async function directoryContentDigest(
  target: string,
  excluded: readonly string[] = [],
  mode: "checkout" | "source" | "evidence" = "checkout",
): Promise<string | undefined> {
  if (
    process.platform !== "linux" ||
    resolve(target) !== target ||
    (mode === "checkout" && !plainDirectory(target))
  )
    return;
  const hash = createHash("sha256");
  field(hash, "format", "codex-security-directory/v1");
  const reader = openScanReadRoot(target, true);
  try {
    if (!excluded.includes(target) && !(await visit(target, ""))) return;
    reader.verify();
    return format + ":sha256:" + hash.digest("hex");
  } finally {
    reader.close();
  }

  async function visit(path: string, prefix: string): Promise<boolean> {
    const fd = openSync(
      path,
      constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
    );
    try {
      const parent = "/proc/self/fd/" + fd;
      // Python sorts Path objects component by component. UTF-8 byte
      // order gives the same code-point order for well-formed names.
      const names = readdirSync(parent, { encoding: "buffer" }).sort(
        Buffer.compare,
      );
      for (const bytes of names) {
        if (!isUtf8(bytes)) return false;
        const name = bytes.toString();
        const relative = join(prefix, name);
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
          info = lstatSync(child);
        } catch (error) {
          unreadable(error);
        }
        field(hash, "path", relative);
        field(hash, "mode", String(info.mode & 0o7777));
        if (info.isSymbolicLink()) {
          field(hash, "kind", "symlink");
          field(hash, "content", readlinkSync(child, { encoding: "buffer" }));
        } else if (info.isDirectory()) {
          field(hash, "kind", "directory");
          if (!(await visit(child, relative))) return false;
        } else if (info.isFile()) {
          const { size, digest } = await fileHash(reader, relative).catch(
            unreadable,
          );
          field(hash, "kind", "file");
          field(hash, "size", String(size));
          field(hash, "content-sha256", digest);
        } else return false;
      }
      return true;
    } finally {
      closeSync(fd);
    }
  }
}

export function checkoutGitFlags(root: string) {
  return [
    "-c",
    "core.fsmonitor=false",
    "-c",
    "i18n.logOutputEncoding=UTF-8",
    "-C",
    root,
  ];
}

export function checkoutGit(
  git: string,
  root: string,
  args: string[],
  env?: NodeJS.ProcessEnv,
  input?: Buffer,
) {
  const environment = { ...offlineGitEnvironment(), ...env };
  const base = checkoutGitFlags(root);
  const config = worktreeConfig(args);
  if (config) {
    const cfg = spawnSync(git, [...base, ...config.query], {
      env: environment,
      maxBuffer: Infinity,
    });
    if (cfg.status !== 0) return cfg;
    args = config.command(cfg.stdout);
  }
  return spawnSync(git, [...base, ...args], {
    env: environment,
    maxBuffer: Infinity,
    stdio: input ? ["pipe", "pipe", "pipe"] : ["ignore", "pipe", "ignore"],
    input,
  });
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

// Linux Git lists names in raw bytes. The snapshot uses byte order even for
// non-ASCII names, without interpreting quoted filenames or line separators.
export function untrackedNames(
  git: string,
  root: string,
  paths: string[] = [],
) {
  const result = checkoutGit(git, root, [
    "--no-literal-pathspecs",
    "ls-files",
    "--others",
    "--exclude-standard",
    "-z",
    "--",
    ...paths,
  ]);
  if (result.status !== 0 || !isUtf8(result.stdout)) return;
  const names = result.stdout.toString().split("\0").filter(Boolean);
  // Nested repositories require their own inventory and ignore rules.
  if (
    names.some((name) =>
      name.split("/").some((part) => !part || part === ".." || part === "."),
    )
  )
    return;
  return names.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
}

async function appendUntracked(hash: Hash, root: string, names: string[]) {
  if (!names.length) return true;
  const reader = openScanReadRoot(root, true);
  const versions = [];
  try {
    for (const name of names) {
      const path = join(root, name);
      const info = lstatSync(path, { bigint: true, throwIfNoEntry: false });
      if (!info?.isFile()) return false;
      const { dev, ino, ctimeNs, mtimeNs, size: length } = info;
      versions.push({ path, dev, ino, ctimeNs, mtimeNs, length });
      const { size, digest } = await fileHash(reader, name);
      field(hash, "untracked-path", name);
      field(hash, "untracked-mode", String(info.mode & 0o7777n));
      field(hash, "untracked-kind", "file");
      field(hash, "untracked-size", String(size));
      field(hash, "untracked-content-sha256", digest);
    }
    // Reading a later file can yield while an earlier one changes. Recheck
    // every path together without keeping the file descriptors open.
    for (const version of versions) {
      const current = lstatSync(version.path, {
        bigint: true,
        throwIfNoEntry: false,
      });
      if (
        !current ||
        current.dev !== version.dev ||
        current.ino !== version.ino ||
        current.ctimeNs !== version.ctimeNs ||
        current.mtimeNs !== version.mtimeNs ||
        current.size !== version.length
      )
        return false;
    }
    reader.verify();
    return true;
  } finally {
    reader.close();
  }
}

/** Git must already have been selected outside every protected checkout. */
export async function worktreeContentDigest(
  git: string,
  root: string,
  pathspec: string,
  expected?: string | null,
) {
  const run = (args: string[], env?: NodeJS.ProcessEnv) =>
    checkoutGit(git, root, args, env);
  // Python recursively verifies gitlinks and normalizes custom binary drivers.
  const staged = run(["ls-files", "--stage", "-z", "--", pathspec]);
  if (
    staged.status !== 0 ||
    /(?:^|\0)160000 /u.test(staged.stdout.toString("latin1"))
  )
    return;
  const drivers = run(
    ["config", "--name-only", "--null", "--get-regexp", "^diff\\..+\\.binary$"],
    { LC_ALL: "C" },
  );
  if (drivers.status !== 1) return;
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
          "-O",
          "/dev/null",
        ]
      : [];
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
        "--ignore-submodules=none",
        "HEAD",
        "--",
        ...paths,
      ],
      stable ? { GIT_DIFF_OPTS: "" } : undefined,
    );
  }
  async function calculate(stable: boolean) {
    const diff = trackedDiff(stable);
    if (diff.status !== 0) return;
    const hash = trackedHash(diff.stdout, stable);
    const names = untrackedNames(git, root, paths);
    if (!names || !(await appendUntracked(hash, root, names))) return;
    // HEAD can stay put while reading untracked files yields to other writers.
    const current = trackedDiff(stable);
    if (
      current.status !== 0 ||
      !current.stdout.equals(diff.stdout) ||
      !isDeepStrictEqual(untrackedNames(git, root, paths), names)
    )
      return;
    return format + ":sha256:" + hash.digest("hex");
  }
  const current = await calculate(true);
  if (current && expected != null && current !== expected) {
    // Older snapshots included display settings and hunk labels.
    const legacy = await calculate(false);
    if (!legacy || legacy === expected) return legacy;
  }
  return current;
}
