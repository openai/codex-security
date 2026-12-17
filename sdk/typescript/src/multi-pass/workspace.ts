import { execFile as execFileCallback } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import {
  cp,
  lstat,
  mkdir,
  readdir,
  readlink,
  writeFile,
} from "node:fs/promises";
import { basename, join, relative } from "node:path";
import { promisify } from "node:util";
import { localToolEnvironment } from "../codex-sdk-environment.js";
import { safeRelativePath } from "../contract-values.js";
import { CodexSecurityError } from "../errors.js";
import { executablePathForSpawn } from "../executable-path.js";
import { nullIfMissingFile } from "../targets.js";

export interface WorkspaceSource {
  repository: string;
  commit: string;
  root: string;
  snapshotObjects?: string;
  submodules: SubmoduleSnapshot;
  git: string;
  environment: NodeJS.ProcessEnv;
  signal: AbortSignal;
}

const execFile = promisify(execFileCallback);

// Keep the caller's index, hooks, filters and Git configuration out of the isolated checkout.
function gitEnvironment(environment: NodeJS.ProcessEnv) {
  const env = localToolEnvironment(environment);
  for (const name of Object.keys(env))
    if (name.toUpperCase().startsWith("GIT_")) delete env[name];
  Object.assign(env, {
    GIT_CONFIG_NOSYSTEM: "1",
    // Git for Windows recognizes /dev/null but rejects Node's os.devNull.
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_NO_LAZY_FETCH: "1",
    GIT_ALLOW_PROTOCOL: "",
  });
  return env;
}

function localGit(
  source: Pick<WorkspaceSource, "git" | "environment" | "signal">,
  cwd: string,
  metadata?: string,
) {
  const env = gitEnvironment(source.environment);
  return async (...args: string[]) => {
    source.signal.throwIfAborted();
    const { stdout } = await execFile(
      executablePathForSpawn(source.git),
      [
        "--no-replace-objects",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        ...(metadata ? [`--git-dir=${metadata}`, `--work-tree=${cwd}`] : []),
        ...args,
      ],
      {
        cwd,
        env,
        signal: source.signal,
        encoding: "buffer",
        maxBuffer: Infinity,
        windowsHide: true,
      },
    );
    return new TextDecoder("utf8", { fatal: true, ignoreBOM: true }).decode(
      stdout,
    );
  };
}

async function gitAlternates(source: WorkspaceSource) {
  const origin = localGit(source, source.repository);
  const objects = (
    await origin("rev-parse", "--path-format=absolute", "--git-path", "objects")
  ).replace(/\r?\n$/u, "");
  const alternates = source.snapshotObjects
    ? [objects, source.snapshotObjects]
    : [objects];
  if (alternates.some((path) => /[\r\n]/u.test(path)))
    throw new CodexSecurityError(
      "Git object directory cannot contain a line break.",
    );
  return alternates.join("\n") + "\n";
}

export interface SubmoduleSnapshot {
  paths: string[];
  fingerprint: string;
}

export function validatePatch(patch: string) {
  // A dirty gitlink at the pinned commit lacks the usual mode/index header.
  const gitlink =
    /^(?:old mode|new mode|new file mode|deleted file mode|index [0-9a-f]+\.\.[0-9a-f]+) 160000$/mu;
  const dirty = /^\+Subproject commit (?:[0-9a-f]{40}|[0-9a-f]{64})-dirty$/mu;
  if (
    gitlink.test(patch) ||
    patch
      .split(/^diff --git /mu)
      .some((section) => !section.includes("\nindex ") && dirty.test(section))
  )
    throw new CodexSecurityError(
      "The patch cannot export changes inside Git submodules or new nested repositories. Keep build checkouts outside the repair tree.",
    );
}

async function submoduleDirectory(root: string, name: string) {
  let path = root;
  for (const part of name.split("/")) {
    path = join(path, part);
    const entry = await lstat(path).catch(nullIfMissingFile);
    if (!entry) return;
    if (!entry.isDirectory())
      throw new CodexSecurityError(
        `Linked or replaced submodule directory: ${name}`,
      );
  }
  return path;
}

function submodulePaths(entries: string) {
  return entries
    .split("\0")
    .filter((entry) => entry.startsWith("160000 commit "))
    .map((entry) =>
      safeRelativePath(entry.slice(entry.indexOf("\t") + 1), "submodule"),
    );
}

export async function fingerprintSubmodules(
  repository: string,
  paths: readonly string[],
  { signal, omitGit = true }: { signal?: AbortSignal; omitGit?: boolean } = {},
) {
  const hash = createHash("sha256");
  async function children(path: string) {
    for (const child of (await readdir(path)).sort())
      if (!omitGit || child.toLowerCase() !== ".git")
        await visit(join(path, child));
  }
  async function visit(path: string) {
    signal?.throwIfAborted();
    const entry = await lstat(path);
    hash.update(`${relative(repository, path)}\0${entry.mode}\0`);
    if (entry.isDirectory()) {
      await children(path);
    } else if (entry.isSymbolicLink()) {
      hash.update(await readlink(path)).update("\0");
    } else if (entry.isFile()) {
      hash.update(`${entry.size}\0`);
      for await (const chunk of createReadStream(path, { signal }))
        hash.update(chunk);
    } else throw new CodexSecurityError(`Unsupported submodule file: ${path}`);
  }
  for (const name of paths) {
    signal?.throwIfAborted();
    hash.update(`${name}\0`);
    const path = await submoduleDirectory(repository, name);
    // Git creates an empty directory for an uninitialized submodule. Its
    // absence in the caller and presence in a role expose the same contents.
    if (path) await children(path);
  }
  return hash.digest("hex");
}

export async function snapshotSubmodules(
  repository: string,
  entries: string,
  signal: AbortSignal,
): Promise<SubmoduleSnapshot> {
  const paths = submodulePaths(entries);
  return {
    paths,
    fingerprint: await fingerprintSubmodules(repository, paths, { signal }),
  };
}

/** Borrow only immutable objects. The caller owns the disposable root. */
export async function checkout(source: WorkspaceSource) {
  const { commit, root, submodules, signal } = source;
  if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u.test(commit))
    throw new CodexSecurityError("Expected a full Git commit ID.");
  const repo = join(root, "repo");
  await mkdir(repo);
  const metadata = join(repo, ".git");
  const git = localGit(source, repo, metadata);
  await git(
    "init",
    "--quiet",
    "--template=",
    `--object-format=${commit.length === 40 ? "sha1" : "sha256"}`,
  );
  await writeFile(
    join(metadata, "objects/info/alternates"),
    await gitAlternates(source),
  );
  await git("checkout", "--quiet", "--detach", commit);

  // The parent tree doesn't contain initialized submodules' working files.
  for (const name of submodules.paths) {
    const origin = await submoduleDirectory(source.repository, name);
    if (origin)
      await cp(origin, join(repo, name), {
        recursive: true,
        verbatimSymlinks: true,
        filter: (path) => basename(path).toLowerCase() !== ".git",
      });
  }
  if (
    (await fingerprintSubmodules(repo, submodules.paths, {
      signal,
      omitGit: false,
    })) !== submodules.fingerprint
  )
    throw new CodexSecurityError("Submodule contents changed before review.");
  return repo;
}
