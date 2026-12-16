import { execFile as execFileCallback } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { type BigIntStats, constants, createReadStream } from "node:fs";
import {
  cp,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readdir,
  readFile,
  readlink,
  rename,
  rm,
  utimes,
  writeFile,
} from "node:fs/promises";
import { basename, extname, join, relative } from "node:path";
import { promisify } from "node:util";
import { localToolEnvironment } from "../codex-sdk-environment.js";
import { safeRelativePath } from "../contract-values.js";
import { CodexSecurityError } from "../errors.js";
import { executablePathForSpawn } from "../executable-path.js";
import { nullIfMissingFile } from "../targets.js";

// The worker ships beside this module in source, the SDK and the bundled plugin.
const snapshotPath = join(
  import.meta.dirname,
  "snapshot" + extname(import.meta.filename),
);

export interface WorkspaceSource {
  repository: string;
  commit: string;
  root: string;
  snapshotObjects?: string;
  alternates?: () => Promise<string>;
  submodules?: SubmoduleSnapshot;
  pool?: Record<string, RetainedWorkspace>;
  retained?: RetainedWorkspace;
  git: string;
  environment: NodeJS.ProcessEnv;
  signal: AbortSignal;
}

export interface RetainedWorkspace {
  directory: string;
  snapshots: Record<string, { tree: string; submodules: string }>;
  ready?: "baseline";
}

// A role gets a fresh parent directory. Only a read-only judge baseline can
// move to another role; solver checkouts stay separate from reviewed candidates.
export function roleWorkspaces(source: WorkspaceSource) {
  const pool: Record<string, RetainedWorkspace> = {};
  // All copies of a pinned finding borrow the same immutable objects.
  let paths: Promise<string> | undefined;
  const alternates = () => (paths ??= gitAlternates(source));
  return (key: string) => {
    if (!pool[key]) {
      const directory = join(source.root, "work-" + randomUUID());
      pool[key] = { directory, snapshots: {} };
    }
    return { ...source, alternates, pool, retained: pool[key] };
  };
}

export class CandidateExportError extends CodexSecurityError {}

const execFile = promisify(execFileCallback);

// A solver can still replace its output between selection and open. Read only
// through the handle whose identity matches the selected regular file.
export async function readSelectedFile(
  path: string,
  selected: BigIntStats,
  label: string,
) {
  const handle = await open(
    path,
    constants.O_RDONLY |
      (constants.O_NOFOLLOW ?? 0) |
      (constants.O_NONBLOCK ?? 0),
  );
  try {
    const opened = await handle.stat({ bigint: true });
    // Windows can report different volume serial widths for a path and a handle.
    const current =
      process.platform === "win32"
        ? await lstat(path, { bigint: true })
        : opened;
    if (
      !opened.isFile() ||
      !current.isFile() ||
      selected.ino !== opened.ino ||
      selected.dev !== current.dev ||
      selected.ino !== current.ino
    )
      throw new CodexSecurityError(
        `The selected ${label} changed while opening it.`,
      );
    return await handle.readFile("utf8");
  } finally {
    await handle.close();
  }
}

// Keep the caller's index, hooks, filters and Git configuration out of role checkouts.
function localGit(source: WorkspaceSource, cwd: string, metadata?: string) {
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
    // Never replace invalid bytes in the diff we are about to review and apply.
    return new TextDecoder("utf8", { fatal: true, ignoreBOM: true }).decode(
      stdout,
    );
  };
}

type Git = ReturnType<typeof localGit>;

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
    } else
      throw new CandidateExportError(`Unsupported submodule file: ${path}`);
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

// Git's parent tree cannot represent source edits inside a submodule. Copy local
// dependency sources without metadata, and check their contents independently.
async function prepareSubmodules(
  source: WorkspaceSource,
  repo: string,
  git: Git,
  saved: string | undefined,
  patched: boolean,
) {
  const paths =
    source.submodules?.paths ??
    submodulePaths(await git("ls-tree", "-r", "-z", source.commit));
  if (saved === undefined)
    for (const name of paths) {
      const origin = await submoduleDirectory(source.repository, name);
      if (origin)
        await cp(origin, join(repo, name), {
          recursive: true,
          verbatimSymlinks: true,
          filter: (path) => basename(path).toLowerCase() !== ".git",
        });
    }
  const fingerprint = (directory = repo) =>
    fingerprintSubmodules(directory, paths, {
      signal: source.signal,
      omitGit: false,
    });
  const original =
    saved ?? source.submodules?.fingerprint ?? (await fingerprint());
  async function verify(directory = repo) {
    if ((await fingerprint(directory)) !== original)
      throw new CandidateExportError(
        "Submodule contents changed. Only edits tracked by the parent repository can be exported.",
      );
  }
  // A role must inspect the contents bound to the checkpoint, even if the
  // caller edits a submodule between generating and reviewing a patch.
  // Patched checkouts run verify("before") after applying the patch.
  if (!patched && source.submodules && saved === undefined) await verify();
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

// Only completed judge baselines are reusable. Rebuild a missing or changed
// checkout from the pinned source, including on checkpoint resume.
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
  let baseIndex: { bytes: Buffer; mtime: Date } | undefined;

  async function initializeGit(
    worktree = repo,
    metadata = join(worktree, ".git"),
  ) {
    const command = localGit(source, worktree, metadata);
    const alternates = await (source.alternates?.() ?? gitAlternates(source));
    // Borrow immutable Git objects only. Refs, index and working files are private.
    await command(
      "init",
      "--quiet",
      "--template=",
      `--object-format=${commit.length === 40 ? "sha1" : "sha256"}`,
    );
    await writeFile(join(metadata, "objects/info/alternates"), alternates);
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
      baseIndex = {
        bytes: await readFile(index),
        mtime: (await lstat(index)).mtime,
      };
    }
  }
  const submodules = await prepareSubmodules(
    source,
    repo,
    git,
    moved?.submodules,
    patch !== undefined,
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
  async function verify(phase: "before" | "after") {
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
    // A role may leave ignored test output. Never hand it to another role:
    // reuse() rebuilds the checkout if the incoming check fails.
    const exclusions = phase === "before" ? [] : ["--exclude-standard"];
    if (await git("ls-files", "--others", ...exclusions, "-z"))
      throw new CodexSecurityError(
        "Unexpected untracked files in the reviewed checkout.",
      );
    await submodules.verify();
  }
  if (patch !== undefined || previous) await verify("before");
  if (snapshots)
    snapshots[directory] = { tree, submodules: submodules.original };
  const identity = await lstat(repo, { bigint: true });
  async function capturePatch() {
    await checkDirectories(directory);
    if (!baseIndex) throw new CodexSecurityError("Missing base index.");
    // Surviving solver processes can still replace directories or files. Read
    // through checked handles into a private copy before running any host Git.
    const captureDirectory = await mkdtemp(join(source.root, "capture-"));
    const captureRepo = join(captureDirectory, "repo");
    const metadata = join(captureDirectory, "git");
    const capture = localGit(source, captureRepo, metadata);
    const captureIndex = join(metadata, "index");
    try {
      await execFile(
        process.execPath,
        [
          snapshotPath,
          repo,
          captureRepo,
          String(identity.dev),
          String(identity.ino),
        ],
        {
          cwd: captureDirectory,
          env: localToolEnvironment(source.environment),
          signal: source.signal,
          windowsHide: true,
        },
      ).catch((error: Error) => {
        source.signal.throwIfAborted();
        throw new CandidateExportError(error.message, { cause: error });
      });
      await submodules.verify(captureRepo);
      await initializeGit(captureRepo, metadata);
      await writeFile(captureIndex, baseIndex.bytes);
      // Preserve Git's racy-file detection for same-size edits in the same tick.
      await utimes(captureIndex, baseIndex.mtime, baseIndex.mtime);
      await capture("update-ref", "--no-deref", "HEAD", commit);
      await capture("add", "--all", "--", ".");
      const result = await diff(capture, commit);
      validatePatch(result);
      return result;
    } finally {
      await rm(captureDirectory, { recursive: true, force: true });
    }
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
  // Capture and the single correction share a checkout. The judge always
  // reconstructs proposals from their diffs, so only its baseline is reusable.
  source = { ...source, retained: undefined };
  return temporary(source, async (dir) => {
    const workspace = await checkout(source, dir, patch, {
      solver: role === "solver",
    });
    const result = await run(
      workspace.repo,
      workspace.capturePatch,
      workspace.tree,
    );
    if (role === "reviewer") await workspace.verify("after");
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
    baseline: Pick<JudgeWorkspace, "tree" | "inspection_command">,
  ) => Promise<T>,
) {
  const ids = Object.keys(patches);
  if (ids.some((id) => !/^[0-9a-f]{4}$/u.test(id)))
    throw new CodexSecurityError(
      "Expected candidates with four-hex patch IDs.",
    );
  return temporary(source, async (directory) => {
    const base = await reuse(source, directory, undefined, "baseline");
    const checks = [base.verify];
    const entries: Record<string, JudgeWorkspace> = {};
    for (const [id, patch] of Object.entries(patches)) {
      const name = `patch-${id}`;
      // Reconstruct candidates from their exported patch. A solver's writable
      // checkout must never become a judge's trusted Git repository.
      const workspace = await checkout(source, join(directory, name), patch);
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
    const result = await run(directory, entries, {
      tree: base.tree,
      inspection_command:
        "git --no-pager --no-replace-objects -C repo show --no-ext-diff --no-textconv --no-color --no-patch --format=MULTI_PASS_PATCH_TREE%x20base%x20%T HEAD --",
    });
    for (const check of checks) await check("after");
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
