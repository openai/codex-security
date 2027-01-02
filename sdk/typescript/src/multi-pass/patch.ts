import { lstat, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { z } from "zod";
import { VERSION } from "../version.js";
import { notify } from "../value.js";
import { sha256Text } from "../contract-values.js";
import { CodexSecurityError } from "../errors.js";
import { canonicalDigest } from "../record.js";
import { commandGitProtectionRoots } from "../local-git-metadata.js";
import { runController, type MultiPassProgress } from "./controller.js";
import type { MultiPassPatchResult } from "./contracts.js";
import { createBackend } from "./workers.js";
import {
  fingerprintSubmodules,
  withCheckout,
  snapshotSubmodules,
  type SubmoduleSnapshot,
} from "./workspace.js";
import { flow } from "./prompts.js";
import type { RunPatchTurn } from "./turn.js";
import {
  acquireSqliteExecutionLock,
  canonicalConfigPath,
  cleanupSdkDirectory,
  codexSecurityStateDirectory,
  prepareOutputDir,
  prepareScanRegistrationOutput,
  requireOutputOutsideRepositories,
  requirePrivateOutputDirectory,
} from "../runtime.js";
import { readRegularInputFile } from "../prompt-files.js";
import { writeAtomicJson } from "../publication-state.js";
import { nullIfMissingFile, trustedGitCommand } from "../targets.js";

interface PatchSettings {
  repository: string;
  autocrlf?: string;
  candidates?: number;
  allowNoPatch?: boolean;
  maxRounds?: number;
  signal: AbortSignal;
}

export interface MultiPassPatchInput extends PatchSettings {
  snapshotObjects?: string;
  commit: string;
  submodules: SubmoduleSnapshot;
  finding: string;
  onProgress?: (event: MultiPassProgress) => void;
  onCheckpoint?: (path: string) => void;
}

type PatchGit = (args: string[], input?: string) => Promise<string>;

// git add can run status (and configured filters) inside a
// submodule. Refresh gitlinks separately: update-index reads their commit
// IDs without inspecting the child worktrees. Workers bind those separately.
export async function refreshPatchFiles(
  worktree: PatchGit,
  paths: string[],
  mode: "--update" | "--all",
  links?: string[],
) {
  links ??= (
    await worktree(["ls-files", "--stage", "--full-name", "-z", "--", ...paths])
  )
    .split("\0")
    .filter((entry) => entry.startsWith("160000 "))
    .map((entry) => entry.slice(entry.indexOf("\t") + 1));
  if (!links.length) {
    await worktree(["add", mode, "--", ...paths]);
    return;
  }
  // Git accepts arbitrary filename bytes. A lossy UTF-8 decode would
  // silently exclude the wrong path and allow Git to inspect the child.
  if (links.some((name) => name.includes("\uFFFD")))
    throw new CodexSecurityError("Could not inspect the Git submodule path.");
  const source = [
    ...paths,
    ...links.map((name) => ":(top,exclude,literal)" + name),
  ];
  await worktree(
    ["add", mode, "--pathspec-from-file=-", "--pathspec-file-nul"],
    source.join("\0") + "\0",
  );
  // update-index reads names relative to the current directory.
  const root = await worktree(["rev-parse", "--show-cdup"]);
  await worktree(
    [
      ...(root ? ["-C", root] : []),
      "update-index",
      "--remove",
      "-z",
      "--stdin",
    ],
    links.join("\0") + "\0",
  );
}

async function pinTree(git: PatchGit, before: string, parent: string) {
  let commit = parent;
  if (!parent || (await git(["rev-parse", parent + "^{tree}"])) !== before) {
    // Pin local edits without moving a ref. Stable metadata lets a retry use the same checkpoint.
    const identity = "Codex Security <patch@example.invalid> 0 +0000";
    commit = await git(
      ["hash-object", "-w", "-t", "commit", "--stdin"],
      [
        "tree " + before,
        ...(parent ? ["parent " + parent] : []),
        "author " + identity,
        "committer " + identity,
        "",
        "Multi-pass patch baseline\n",
      ].join("\n"),
    );
  }
  return commit;
}

// Check the actual parent directories, including Windows junctions. Git's
// --numstat -z lists raw destination names even for binary or quoted paths.
async function checkPatchDirectories(repository: string, numstat: string) {
  const paths = new Set<string>();
  for (const row of numstat.split("\0")) {
    if (!row) continue;
    const [, , ...name] = row.split("\t");
    paths.add(name.join("\t"));
  }
  for (const path of paths) {
    let parent = "";
    for (const part of path.split("/").slice(0, -1)) {
      parent = parent ? parent + "/" + part : part;
      // git add on a replaced directory already covers deleted children.
      // Naming them again after a symlink replaces it would cross the link.
      if (paths.has(parent)) paths.delete(path);
      const entry = await lstat(join(repository, parent)).catch(
        nullIfMissingFile,
      );
      if (entry?.isSymbolicLink())
        throw new CodexSecurityError(
          "Patch destination crosses a symbolic link.",
        );
      if (!entry?.isDirectory()) break;
    }
  }
  return [...paths];
}

// The private index agrees with both trees outside the patch. Refresh only
// touched paths from disk, including deletions and names that look like globs.
async function matchesPatchPaths(
  worktree: PatchGit,
  paths: string[],
  expected: string,
) {
  await worktree(
    [
      "--literal-pathspecs",
      "add",
      "--force",
      "--pathspec-from-file=-",
      "--pathspec-file-nul",
    ],
    paths.join("\0") + "\0",
  );
  return (await worktree(["write-tree"])) === expected;
}

/** Apply a terminal winner using the caller's temporary Git index. */
export async function applyMultiPassWinner(
  repository: string,
  git: PatchGit,
  worktree: PatchGit,
  snapshot: (() => Promise<string>) | undefined,
  run: (
    commit: string,
    submodules: SubmoduleSnapshot,
  ) => Promise<MultiPassPatchResult>,
  signal: AbortSignal,
  onApplied: () => void,
  expectedBefore?: string,
) {
  signal.throwIfAborted();
  // A single local patch starts from one pinned commit. Snapshot-based
  // workflows can also operate on an unborn HEAD.
  const head = () =>
    git(["rev-parse", snapshot ? "--revs-only" : "--verify", "HEAD"]);
  const parent = await head();
  const before = snapshot
    ? await snapshot()
    : await git(["rev-parse", parent + "^{tree}"]);
  if (expectedBefore !== undefined && before !== expectedBefore)
    throw new CodexSecurityError(
      "The checkout changed between multi-pass findings. Local edits were kept for review.",
    );
  const commit = snapshot ? await pinTree(git, before, parent) : parent;
  const submodules = await snapshotSubmodules(
    repository,
    await git(["ls-tree", "-r", "-z", commit]),
    signal,
  );
  const unchanged = async (tree: string, checkSignal?: AbortSignal) =>
    (!snapshot || (await snapshot()) === tree) &&
    (await head()) === parent &&
    (await fingerprintSubmodules(repository, submodules.paths, {
      signal: checkSignal,
    })) === submodules.fingerprint;
  const result = await run(commit, submodules);
  signal.throwIfAborted();
  if (result.status === "failed") return result;
  // Without a winning patch, any tracked file may have informed the verdict.
  // Check the working copy once before reporting an existing fix.
  let current = before;
  if (result.status === "already_fixed" && !snapshot) {
    await worktree(["read-tree", before]);
    await refreshPatchFiles(worktree, [":/"], "--update", submodules.paths);
    current = await worktree(["write-tree"]);
  }
  if (current !== before || !(await unchanged(before, signal)))
    throw new CodexSecurityError(
      "The checkout changed during multi-pass review. No patch was applied.",
    );
  if (result.status === "already_fixed") return result;

  const { candidate_id, output } = result.candidate;
  if (sha256Text(output.patch) !== candidate_id)
    throw new CodexSecurityError(
      "Accepted output differs from the reviewed candidate.",
    );
  await worktree(["read-tree", before]);
  // Compute the reviewed tree separately. With --index, Git checks the index
  // for symlink ancestors and can write through an ignored worktree symlink.
  const apply = ["apply", "--binary", "--whitespace=nowarn"];
  const numstat = await worktree(
    [...apply, "--cached", "--numstat", "-z", "--apply", "-"],
    output.patch,
  );
  const after = await worktree(["write-tree"]);
  const paths = await checkPatchDirectories(repository, numstat);
  if (!snapshot && !(await matchesPatchPaths(worktree, paths, before)))
    throw new CodexSecurityError(
      "The checkout changed on a reviewed path. No patch was applied.",
    );
  signal.throwIfAborted();
  await worktree([...apply, "-"], output.patch);
  onApplied();
  if (
    !(await unchanged(after)) ||
    (!snapshot && !(await matchesPatchPaths(worktree, paths, after)))
  )
    throw new CodexSecurityError(
      "The checkout differs from the applied candidate. Local edits were kept for review.",
    );
  return { ...result, before, after, submodules };
}

export async function patchHost(
  repository: string,
  environment: NodeJS.ProcessEnv,
  signal: AbortSignal,
) {
  const roots = [
    repository,
    ...(await commandGitProtectionRoots(repository, environment, signal)),
  ];
  const outside = (path: string) =>
    requireOutputOutsideRepositories(roots, path);
  const git = await trustedGitCommand(
    repository,
    false,
    environment,
    roots,
    signal,
  );
  return {
    outside,
    git: git.executable,
    environment: git.environment,
    openRoot: () =>
      prepareOutputDir(undefined, "patch", tmpdir(), (path) =>
        requireOutputOutsideRepositories(roots, path, "temporary"),
      ),
    async checkpointDirectory(fingerprint: string) {
      const state = codexSecurityStateDirectory(environment);
      outside(await canonicalConfigPath(state));
      const checkpoint = await prepareScanRegistrationOutput(
        join(state, "multi-pass-patch", fingerprint),
        "patch",
        tmpdir(),
        outside,
        true,
      );
      requirePrivateOutputDirectory(await lstat(checkpoint), checkpoint);
      return checkpoint;
    },
  };
}

/** Verify fixes against exactly the final tree, including a
 * publication that excludes unrelated work from the original checkout. */
export async function withFinalPatch<T>(
  {
    repository,
    signal,
    submodules,
    snapshotObjects,
    autocrlf,
  }: Pick<
    MultiPassPatchInput,
    "repository" | "signal" | "submodules" | "snapshotObjects" | "autocrlf"
  >,
  tree: string,
  git: PatchGit,
  environment: NodeJS.ProcessEnv,
  run: (directory: string) => Promise<T>,
) {
  const host = await patchHost(repository, environment, signal);
  const commit = await pinTree(
    git,
    tree,
    await git(["rev-parse", "--revs-only", "HEAD"]),
  );
  const root = await host.openRoot();
  try {
    return await withCheckout(
      {
        repository,
        commit,
        submodules,
        snapshotObjects,
        autocrlf,
        signal,
        git: host.git,
        environment: host.environment,
        root,
      },
      undefined,
      run,
      "reviewer",
    );
  } finally {
    await cleanupSdkDirectory(root);
  }
}

/** Run one pinned finding. Only terminal acceptance authorizes application. */
export async function runMultiPassWorker(
  input: MultiPassPatchInput,
  runtimeDigest: string,
  environment: NodeJS.ProcessEnv,
  run: RunPatchTurn | undefined,
): Promise<MultiPassPatchResult> {
  const { signal, repository } = input;
  signal.throwIfAborted();
  const host = await patchHost(repository, environment, signal);
  const {
    commit,
    finding,
    candidates,
    allowNoPatch = false,
    maxRounds = flow.maxRounds,
    snapshotObjects,
    submodules,
    autocrlf,
  } = input;
  const fingerprint = canonicalDigest({
    version: VERSION,
    repository,
    commit,
    submodules: submodules.fingerprint,
    autocrlf,
    finding,
    runtimeDigest,
    candidates,
    allowNoPatch,
    maxRounds,
    flow,
  });
  const checkpoint = await host.checkpointDirectory(fingerprint);
  notify(() => input.onCheckpoint?.(checkpoint));
  const release = await acquireSqliteExecutionLock(
    join(checkpoint, "lock.sqlite3"),
    "This patch is already running.",
  );
  let root: string | undefined;
  try {
    const controller = {
      checkpoint,
      fingerprint,
      candidates,
      allowNoPatch,
      maxRounds,
      signal,
      onProgress: input.onProgress,
    };
    if (!run) return await runController(controller, undefined);
    root = await host.openRoot();
    const workspace = {
      repository,
      commit,
      root,
      snapshotObjects,
      submodules,
      autocrlf,
      git: host.git,
      environment: host.environment,
      signal,
    };
    return await runController(
      controller,
      createBackend(workspace, finding, run),
    );
  } finally {
    release();
    if (root) await cleanupSdkDirectory(root);
  }
}

// Keep only the pins needed to find the original decisions. The worker
// checkpoints own the reviewed patches and validate them again on resume.
const savedBatch = z.object({
  tree: z.string(),
  submodules: z.string(),
  commits: z.array(z.string()),
});

export async function openPatchBatch(
  input: PatchSettings & { findings: string[]; runtimeDigest: string },
  environment: NodeJS.ProcessEnv,
  git: PatchGit,
  worktree: PatchGit,
  snapshot: () => Promise<string>,
) {
  const { signal, ...settings } = input;
  const { repository, findings, runtimeDigest } = settings;
  const host = await patchHost(repository, environment, signal);
  const parent = await git(["rev-parse", "--revs-only", "HEAD"]);
  const directory = await host.checkpointDirectory(
    canonicalDigest({
      ...settings,
      version: VERSION,
      parent,
      flow,
    }),
  );
  const path = join(directory, "batch.json");
  const commits: string[] = [];
  const results: Awaited<ReturnType<typeof applyMultiPassWinner>>[] = [];
  const batch = {
    commits,
    results,
    save: (tree: string, submodules: string) =>
      writeAtomicJson(path, { tree, submodules, commits }),
    finish: () => rm(path, { force: true }),
  };

  const text = await readRegularInputFile(path, null).catch(nullIfMissingFile);
  if (text === null) return batch;
  const saved = savedBatch.parse(JSON.parse(text));
  if (saved.tree !== (await snapshot())) return batch;
  const submodules = await snapshotSubmodules(
    repository,
    await git(["ls-tree", "-r", "-z", saved.tree]),
    signal,
  );
  if (saved.submodules !== submodules.fingerprint) return batch;

  // Rebuild the temporary trees in the private index, leaving local edits
  // and staging alone. Each recovered tree must match its worker's pin.
  let after = saved.tree;
  await worktree(["read-tree", after]);
  for (let i = saved.commits.length - 1; i >= 0; i--) {
    const commit = saved.commits[i]!;
    const result = await runMultiPassWorker(
      { ...input, commit, submodules, finding: findings[i]! },
      runtimeDigest,
      environment,
      undefined,
    );
    if (result.status === "accepted") {
      await worktree(
        ["apply", "--reverse", "--cached", "--whitespace=nowarn", "-"],
        result.candidate.output.patch,
      );
    }
    const before = await worktree(["write-tree"]);
    if ((await pinTree(git, before, parent)) !== commit)
      throw new CodexSecurityError(
        "Saved batch differs from the reviewed tree.",
      );
    commits[i] = commit;
    results[i] =
      result.status === "accepted"
        ? { ...result, before, after, submodules }
        : result;
    after = before;
  }
  return batch;
}
