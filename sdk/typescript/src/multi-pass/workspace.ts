import { execFile as execFileCallback } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { createReadStream } from "node:fs";
import {
  cp,
  copyFile,
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  readlink,
  rename,
  rm,
  utimes,
  writeFile,
} from "node:fs/promises";
import { basename, join, relative } from "node:path";
import { promisify } from "node:util";
import { localToolEnvironment } from "../codex-sdk-environment.js";
import { safeRelativePath, sha256Text } from "../contract-values.js";
import { CodexSecurityError } from "../errors.js";
import { executablePathForSpawn } from "../executable-path.js";
import { nullIfMissingFile } from "../targets.js";

export interface WorkspaceSource {
  repository: string;
  commit: string;
  root: string;
  snapshotObjects?: string;
  pool?: Record<string, RetainedWorkspace>;
  reviews?: Map<string, ReviewCheckout>;
  retained?: RetainedWorkspace;
  git: string;
  environment: NodeJS.ProcessEnv;
  signal: AbortSignal;
}

export interface RetainedWorkspace {
  directory: string;
  snapshots: Record<string, { tree: string; submodules: string }>;
  ready?: "baseline" | `solver:${string}` | `review:${string}`;
}

// A role gets a fresh parent directory. Only its repo can move to a later
// role, never the solver's notes, prompts or other output files.
export function roleWorkspaces(source: WorkspaceSource) {
  const pool: Record<string, RetainedWorkspace> = {};
  const reviews = new Map<string, ReviewCheckout>();
  return (key: string) => {
    if (!pool[key]) {
      const directory = join(source.root, "work-" + randomUUID());
      pool[key] = { directory, snapshots: {} };
    }
    return { ...source, pool, reviews, retained: pool[key] };
  };
}

export class CandidateExportError extends CodexSecurityError {}

const execFile = promisify(execFileCallback);

// Keep the caller's index, hooks, filters and Git configuration out of role checkouts.
function localGit(source: WorkspaceSource, cwd: string) {
  const env = localToolEnvironment(source.environment);
  for (const name of Object.keys(env))
    if (name.toUpperCase().startsWith("GIT_")) delete env[name];
  Object.assign(env, {
    GIT_CONFIG_NOSYSTEM: "1",
    // Git for Windows recognizes /dev/null but rejects Node's os.devNull.
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_NO_LAZY_FETCH: "1",
    GIT_ALLOW_PROTOCOL: "",
  });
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
    // Never replace invalid bytes in the diff we are about to review and apply.
    return new TextDecoder("utf8", { fatal: true, ignoreBOM: true }).decode(
      stdout,
    );
  };
}

type Git = ReturnType<typeof localGit>;

async function diff(git: Git, commit: string) {
  // Canonicalize both new and tracked files independently of solver preferences.
  return git(
    "-c",
    "core.quotePath=true",
    "-c",
    "diff.suppressBlankEmpty=false",
    "diff",
    "--binary",
    "--full-index",
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--no-renames",
    "--no-relative",
    "--submodule=short",
    "--ignore-submodules=none",
    "--src-prefix=a/",
    "--dst-prefix=b/",
    "--diff-algorithm=myers",
    "--indent-heuristic",
    "--unified=3",
    "--inter-hunk-context=0",
    "--output-indicator-new=+",
    "--output-indicator-old=-",
    "--output-indicator-context= ",
    "--end-of-options",
    commit,
    "--",
    ".",
  );
}

function validatePatch(patch: string) {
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
    throw new CandidateExportError(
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
      throw new CandidateExportError(
        `Linked or replaced submodule directory: ${name}`,
      );
  }
  return path;
}

// Git's parent tree cannot represent source edits inside a submodule. Copy local
// dependency sources without metadata, and check their contents independently.
async function prepareSubmodules(
  source: WorkspaceSource,
  repo: string,
  git: Git,
  saved?: string,
) {
  const entries = await git("ls-tree", "-r", "-z", source.commit);
  const links = entries
    .split("\0")
    .filter((entry) => entry.startsWith("160000 commit "))
    .map((entry) =>
      safeRelativePath(entry.slice(entry.indexOf("\t") + 1), "submodule"),
    );
  if (saved === undefined)
    for (const name of links) {
      const origin = await submoduleDirectory(source.repository, name);
      if (origin)
        await cp(origin, join(repo, name), {
          recursive: true,
          verbatimSymlinks: true,
          filter: (path) => basename(path).toLowerCase() !== ".git",
        });
    }
  async function fingerprint() {
    const hash = createHash("sha256");
    async function visit(path: string) {
      const entry = await lstat(path);
      hash.update(`${relative(repo, path)}\0${entry.mode}\0`);
      if (entry.isDirectory()) {
        for (const child of (await readdir(path)).sort())
          await visit(join(path, child));
      } else if (entry.isSymbolicLink()) {
        hash.update(await readlink(path)).update("\0");
      } else if (entry.isFile()) {
        hash.update(`${entry.size}\0`);
        for await (const chunk of createReadStream(path, {
          signal: source.signal,
        }))
          hash.update(chunk);
      } else
        throw new CandidateExportError(`Unsupported submodule file: ${path}`);
    }
    for (const name of links) {
      const path = await submoduleDirectory(repo, name);
      if (path) await visit(path);
    }
    return hash.digest("hex");
  }
  const original = saved ?? (await fingerprint());
  async function verify() {
    if ((await fingerprint()) !== original)
      throw new CandidateExportError(
        "Submodule contents changed. Only edits tracked by the parent repository can be exported.",
      );
  }
  return { original, verify };
}

async function checkDirectories(directory: string) {
  // Do not redirect a move or a Git index write through a replaced checkout.
  const repo = join(directory, "repo");
  for (const path of [directory, repo, join(repo, ".git")])
    if (!(await lstat(path)).isDirectory())
      throw new CodexSecurityError(
        "Candidate checkout directory was replaced.",
      );
}

async function indexDigest(path: string, signal: AbortSignal) {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path, { signal }))
    hash.update(chunk);
  return hash.digest("hex");
}

// Only completed roles are reusable. A missing or changed checkout can be
// reconstructed from the exported patch, including on checkpoint resume.
async function reuse(
  source: WorkspaceSource,
  directory: string,
  patch: string | undefined,
  key: NonNullable<RetainedWorkspace["ready"]>,
) {
  const previous = Object.values(source.pool ?? {}).find(
    (work) => work.ready === key,
  );
  if (previous) {
    delete previous.ready;
    try {
      return await checkout(source, directory, patch, { previous });
    } catch {
      source.signal.throwIfAborted();
      await rm(directory, { recursive: true, force: true });
    }
  }
  return checkout(source, directory, patch);
}

async function checkout(
  source: WorkspaceSource,
  directory: string,
  patch?: string,
  { previous, solver }: { previous?: RetainedWorkspace; solver?: boolean } = {},
) {
  const { commit } = source;
  if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u.test(commit))
    throw new CodexSecurityError("Expected a full Git commit ID.");
  const repo = join(directory, "repo");
  const git = localGit(source, repo);
  const patchPath = join(directory, "candidate.patch");
  const snapshots = source.retained?.snapshots;
  const moved = previous?.snapshots[previous.directory];
  const index = join(repo, ".git/index");
  const saved = join(directory, "base.index");
  let baseIndex: { digest: string; mtime: Date } | undefined;

  async function initializeGit() {
    const origin = localGit(source, source.repository);
    const objects = (
      await origin(
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "objects",
      )
    ).replace(/\r?\n$/u, "");
    const alternates = source.snapshotObjects
      ? [objects, source.snapshotObjects]
      : [objects];
    if (alternates.some((path) => /[\r\n]/u.test(path)))
      throw new CodexSecurityError(
        "Git object directory cannot contain a line break.",
      );
    // Borrow immutable Git objects only. Refs, index and working files are private.
    await git(
      "--git-dir=.git",
      "--work-tree=.",
      "init",
      "--quiet",
      "--template=",
      `--object-format=${commit.length === 40 ? "sha1" : "sha256"}`,
    );
    await writeFile(
      join(repo, ".git/objects/info/alternates"),
      alternates.join("\n") + "\n",
    );
  }

  if (previous) {
    await checkDirectories(previous.directory);
    await mkdir(directory, { recursive: true });
    await rename(join(previous.directory, "repo"), repo);
    await checkDirectories(directory);
  } else {
    await mkdir(repo, { recursive: true });
    await initializeGit();
    await git("checkout", "--quiet", "--detach", commit);
    if (solver) {
      // Preserve the baseline stat cache for large checkouts, even on retries.
      await copyFile(index, saved);
      baseIndex = {
        digest: await indexDigest(saved, source.signal),
        mtime: (await lstat(index)).mtime,
      };
    }
  }
  const submodules = await prepareSubmodules(
    source,
    repo,
    git,
    moved?.submodules,
  );
  if (patch !== undefined) {
    validatePatch(patch);
    await writeFile(patchPath, patch);
    if (!previous)
      await git(
        "apply",
        "--binary",
        "--index",
        "--whitespace=nowarn",
        "--",
        patchPath,
      );
  }
  const tree = moved?.tree ?? (await git("write-tree")).trim();
  async function verify() {
    await checkDirectories(directory);
    if ((await git("rev-parse", "HEAD")).trim() !== commit)
      throw new CodexSecurityError("Candidate base commit changed.");
    if ((await git("write-tree")).trim() !== tree)
      throw new CodexSecurityError("Staged candidate tree changed.");
    if (
      patch !== undefined &&
      (!(await lstat(patchPath)).isFile() ||
        !(await readFile(patchPath)).equals(Buffer.from(patch)))
    )
      throw new CodexSecurityError("Candidate patch file changed.");
    if ((await diff(git, commit)) !== (patch ?? ""))
      throw new CodexSecurityError(
        "Working files differ from the reviewed patch.",
      );
    // A repo handed to another role must be free of ignored build artifacts.
    const exclusions = source.pool ? [] : ["--exclude-standard"];
    if (await git("ls-files", "--others", ...exclusions, "-z"))
      throw new CodexSecurityError(
        "Unexpected untracked files in the reviewed checkout.",
      );
    await submodules.verify();
  }
  if (patch !== undefined || previous) await verify();
  if (snapshots)
    snapshots[directory] = { tree, submodules: submodules.original };
  async function capturePatch() {
    await checkDirectories(directory);
    await submodules.verify();
    if (!baseIndex || !(await lstat(saved)).isFile())
      throw new CodexSecurityError("Missing base index.");
    // The solver can change local filters and redirect the index. Discard
    // its entire Git directory before running any Git command in this checkout.
    await rm(join(repo, ".git"), { recursive: true });
    await initializeGit();
    await copyFile(saved, index);
    if ((await indexDigest(index, source.signal)) !== baseIndex.digest)
      throw new CodexSecurityError("Base index changed.");
    // A newer index timestamp can hide same-size edits made in the same
    // filesystem clock tick as checkout. Preserve Git's racy-file detection.
    await utimes(index, baseIndex.mtime, baseIndex.mtime);
    await git("update-ref", "--no-deref", "HEAD", commit);
    await git("add", "--all", "--", ".");
    const result = await diff(git, commit);
    validatePatch(result);
    if (result && source.retained) {
      await git("clean", "-ffdx", "--quiet");
      source.retained.snapshots[directory] = {
        tree: (await git("write-tree")).trim(),
        submodules: submodules.original,
      };
      source.retained.ready = `solver:${sha256Text(result)}`;
    }
    return result;
  }
  return {
    repo,
    git,
    tree,
    patchPath,
    verify,
    capturePatch,
  };
}

async function temporary<T>(
  source: WorkspaceSource,
  run: (dir: string) => Promise<T>,
) {
  source.signal.throwIfAborted();
  if (source.retained) return run(source.retained.directory);
  const path = await mkdtemp(join(source.root, "patch-"));
  try {
    return await run(path);
  } finally {
    await rm(path, { recursive: true, force: true });
  }
}

interface ReviewCheckout {
  workspace: ReturnType<typeof checkout>;
  verified: Promise<void>;
}

export async function withCheckout<T>(
  source: WorkspaceSource,
  patch: string | undefined,
  run: (
    repo: string,
    capturePatch: () => Promise<string>,
    tree: string,
  ) => Promise<T>,
  role: "solver" | "reviewer" = patch === undefined ? "solver" : "reviewer",
) {
  if (
    source.reviews &&
    source.retained &&
    role === "reviewer" &&
    patch !== undefined
  ) {
    source.signal.throwIfAborted();
    const { directory } = source.retained;
    const digest = sha256Text(patch);
    let shared = source.reviews.get(directory);
    if (!shared) {
      shared = {
        workspace: reuse(source, directory, patch, `solver:${digest}`),
        verified: Promise.resolve(),
      };
      source.reviews.set(directory, shared);
    }
    const workspace = await shared.workspace;
    const result = await run(
      workspace.repo,
      workspace.capturePatch,
      workspace.tree,
    );
    // Reviews run concurrently, but write-tree locks the shared index.
    shared.verified = shared.verified.then(workspace.verify);
    await shared.verified;
    source.retained.ready = `review:${digest}`;
    return result;
  }
  return temporary(source, async (dir) => {
    const workspace = await checkout(source, dir, patch, {
      solver: role === "solver",
    });
    const result = await run(
      workspace.repo,
      workspace.capturePatch,
      workspace.tree,
    );
    if (role === "reviewer") await workspace.verify();
    return result;
  });
}

export interface JudgeWorkspace {
  path: string;
  patch_path: string;
  tree: string;
  inspection_command: string;
}

export async function withJudge<T>(
  source: WorkspaceSource,
  patches: Record<string, string>,
  run: (
    directory: string,
    entries: Record<string, JudgeWorkspace>,
  ) => Promise<T>,
) {
  const ids = Object.keys(patches);
  if (!ids.length || ids.some((id) => !/^[0-9a-f]{4}$/u.test(id)))
    throw new CodexSecurityError(
      "Expected candidates with four-hex patch IDs.",
    );
  return temporary(source, async (directory) => {
    const base = await reuse(source, directory, undefined, "baseline");
    const checks = [base.verify];
    const entries: Record<string, JudgeWorkspace> = {};
    for (const [id, patch] of Object.entries(patches)) {
      const name = `patch-${id}`;
      const workspace = await reuse(
        source,
        join(directory, name),
        patch,
        `review:${sha256Text(patch)}`,
      );
      checks.push(workspace.verify);
      // A read-only judge can inspect a commit but cannot lock the index for write-tree.
      const ref = (
        await workspace.git(
          "-c",
          "user.name=Codex Security",
          "-c",
          "user.email=patch@example.invalid",
          "commit-tree",
          workspace.tree,
          "-p",
          source.commit,
          "-m",
          "Review candidate",
        )
      ).trim();
      entries[id] = {
        path: workspace.repo,
        patch_path: workspace.patchPath,
        tree: workspace.tree,
        inspection_command: `git --no-pager --no-replace-objects -C ${name}/repo show --no-ext-diff --no-textconv --no-color --stat=100,50,12 --format=MULTI_PASS_PATCH_TREE%x20${id}%x20%T ${ref} --`,
      };
    }
    const result = await run(directory, entries);
    for (const check of checks) await check();
    if (source.retained) {
      source.retained.ready = "baseline";
      // Only the baseline survives the decision.
      for (const id of ids)
        await rm(join(directory, "patch-" + id), {
          recursive: true,
          force: true,
        });
    }
    return result;
  });
}
