import { execFile as execFileCallback } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import {
  cp,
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
import { basename, dirname, extname, join, relative } from "node:path";
import { promisify } from "node:util";
import { localToolEnvironment } from "../codex-sdk-environment.js";
import { safeRelativePath } from "../contract-values.js";
import { CodexSecurityError } from "../errors.js";
import { executablePathForSpawn } from "../executable-path.js";
import { nullIfMissingFile } from "./host.js";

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
  submodules?: SubmoduleSnapshot;
  sequential?: boolean;
  dispatch?: {
    resume: boolean;
    correction?: object;
    judgeDirectory: string;
    entries: Record<string, JudgeWorkspace>;
    prepare(
      slot: number,
      patch: string | undefined,
      options: { solver?: boolean; selectedSlot?: number; judgePath?: string },
    ): Promise<Workspace>;
  };
  cache?: {
    alternates?: Promise<string>;
    slots?: Map<number, Promise<Workspace>>;
  };
  git: string;
  environment: NodeJS.ProcessEnv;
  signal: AbortSignal;
}

interface Reusable {
  directory: string;
  patch?: string;
  submodules: string;
  identity: { dev: bigint; ino: bigint };
  metadata: string;
  fromSolver?: boolean;
}

type Workspace = Awaited<ReturnType<typeof checkout>>;

export class CandidateExportError extends CodexSecurityError {}

const execFile = promisify(execFileCallback);

// Keep the caller's index, hooks, filters and Git configuration out of role checkouts.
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

export function localGit(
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

async function diff(git: Git, commit: string, cached = false) {
  // Canonicalize both new and tracked files independently of solver preferences.
  return git(
    "-c",
    "core.quotePath=true",
    "-c",
    "diff.suppressBlankEmpty=false",
    "diff",
    ...(cached ? ["--cached"] : []),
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
  const fingerprint = () =>
    fingerprintSubmodules(repo, paths, {
      signal: source.signal,
      omitGit: false,
    });
  const original =
    saved ?? source.submodules?.fingerprint ?? (await fingerprint());
  async function verify() {
    if ((await fingerprint()) !== original)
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

async function verifyPatchFile(path: string, patch: string) {
  if (
    !(await lstat(path)).isFile() ||
    !(await readFile(path)).equals(Buffer.from(patch))
  )
    throw new CodexSecurityError("Candidate patch file changed.");
}

function gitfile(metadata: string) {
  return "gitdir: " + metadata + "\n";
}

async function checkDirectories(directory: string, metadata?: string) {
  // Do not redirect a move or a Git index write through a replaced checkout.
  const repo = join(directory, "repo");
  for (const path of [directory, repo])
    if (!(await lstat(path)).isDirectory())
      throw new CodexSecurityError(
        "Candidate checkout directory was replaced.",
      );
  const path = join(repo, ".git");
  const entry = await lstat(path);
  if (
    metadata && metadata !== path
      ? !entry.isFile() || (await readFile(path, "utf8")) !== gitfile(metadata)
      : !entry.isDirectory()
  )
    throw new CodexSecurityError("Candidate Git metadata was replaced.");
}

export async function checkout(
  source: WorkspaceSource,
  directory: string,
  patch?: string,
  {
    previous,
    solver,
    keep,
    resume,
    savedIndex,
    moveMetadata,
  }: {
    previous?: Reusable;
    solver?: boolean;
    keep?: boolean;
    resume?: { dev: string; ino: string; tree: string; submodules: string };
    savedIndex?: string;
    moveMetadata?: boolean;
  } = {},
) {
  const { commit } = source;
  if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u.test(commit))
    throw new CodexSecurityError("Expected a full Git commit ID.");
  const repo = join(directory, "repo");
  // Never discover host Git configuration through a checkout once a solver
  // has had write access. Read-only roles get a gitfile for their own tools.
  const initial = solver ? repo : join(directory, "private");
  // A dispatched reviewer or judge can only read its assigned workspace.
  const metadata =
    previous && !moveMetadata ? previous.metadata : join(initial, ".git");
  const dotGit = join(repo, ".git");
  const git = localGit(source, repo, metadata);
  const patchPath = join(directory, "candidate.patch");
  const index = join(metadata, "index");
  let baseIndex: { bytes: Buffer; mtime: Date } | undefined;

  async function initializeGit(worktree: string) {
    const metadata = join(worktree, ".git");
    const command = localGit(source, worktree, metadata);
    const cache = source.cache ?? {};
    const alternates = await (cache.alternates ??= gitAlternates(source));
    // Borrow immutable Git objects only. Refs, index and working files are private.
    await command(
      "init",
      "--quiet",
      "--template=",
      `--object-format=${commit.length === 40 ? "sha1" : "sha256"}`,
    );
    await writeFile(join(metadata, "objects/info/alternates"), alternates);
  }

  const reusePatch = previous && !solver && patch === previous.patch;
  if (resume) {
    // A pending solver may have changed its Git config or index. Only use the
    // index saved outside its workspace and the original directory identity.
    await checkDirectories(directory, metadata);
    const entry = await lstat(repo, { bigint: true });
    if (String(entry.dev) !== resume.dev || String(entry.ino) !== resume.ino)
      throw new CandidateExportError(
        "Candidate checkout directory was replaced.",
      );
  } else if (previous) {
    const pointer = previous.fromSolver ? undefined : previous.metadata;
    await checkDirectories(previous.directory, pointer);
    if (previous.directory !== directory) {
      // Keep solver notes out of read-only sessions. Sequential reviews
      // keep a stable path for tools that key caches by workspace.
      await mkdir(directory, { recursive: true });
      await rename(join(previous.directory, "repo"), repo);
    }
    await checkDirectories(directory, pointer);
    const moved = await lstat(repo, { bigint: true });
    if (
      moved.dev !== previous.identity.dev ||
      moved.ino !== previous.identity.ino
    )
      throw new CandidateExportError(
        "Candidate checkout directory was replaced.",
      );
    if (previous.fromSolver) {
      // Reusing the solver's files skips the fresh submodule copy that used
      // to detect changes in the caller's checkout before review.
      if (
        source.submodules?.paths.length &&
        (await fingerprintSubmodules(
          source.repository,
          source.submodules.paths,
          {
            signal: source.signal,
          },
        )) !== source.submodules.fingerprint
      )
        throw new CandidateExportError(
          "Submodule contents changed before review.",
        );
    }
    if (moveMetadata) {
      await mkdir(initial);
      await rename(previous.metadata, metadata);
    }
    if (previous.fromSolver || moveMetadata) {
      await rm(dotGit, { recursive: true, force: true });
      await writeFile(dotGit, gitfile(metadata), { flag: "wx" });
    }
    // Remove ignored build output while the previous ignore rules still apply.
    await git("clean", "-fdX", "--", ".");
    if (!reusePatch)
      await git(
        "reset",
        "--quiet",
        "--hard",
        "--no-recurse-submodules",
        commit,
      );
    if (previous.directory === directory && !reusePatch)
      await rm(patchPath, { force: true });
  } else {
    await mkdir(repo, { recursive: true });
    if (!solver) await mkdir(initial);
    await initializeGit(initial);
    if (!solver) await writeFile(dotGit, gitfile(metadata), { flag: "wx" });
    await git("checkout", "--quiet", "--detach", commit);
  }
  // Bind external metadata to the current path for the CLI's worktree
  // ownership checks, including after moving from review to a new solver.
  if (!resume && metadata !== dotGit && previous?.directory !== directory)
    await git("config", "--local", "core.worktree", repo);
  if (solver) {
    // Save the trusted stat cache before the solver can modify its own index.
    const path = resume && savedIndex ? savedIndex : index;
    baseIndex = {
      bytes: await readFile(path),
      mtime: (await lstat(path)).mtime,
    };
    if (savedIndex && !resume) {
      await writeFile(savedIndex, baseIndex.bytes);
      await utimes(savedIndex, baseIndex.mtime, baseIndex.mtime);
    }
  }
  const submodules = await prepareSubmodules(
    source,
    repo,
    git,
    resume?.submodules ?? previous?.submodules,
    patch !== undefined,
  );
  if (patch !== undefined && !resume) {
    validatePatch(patch);
    if (!reusePatch || previous.directory !== directory)
      await writeFile(patchPath, patch, { flag: "wx" });
    if (!reusePatch)
      await git(
        "apply",
        "--binary",
        "--index",
        "--whitespace=nowarn",
        "--",
        patchPath,
      );
  }
  const tree = resume?.tree ?? (await git("write-tree")).trim();
  async function verify(phase: "before" | "after") {
    await checkDirectories(directory, metadata);
    if ((await git("rev-parse", "HEAD")).trim() !== commit)
      throw new CodexSecurityError("Candidate base commit changed.");
    if ((await diff(git, commit, true)) !== (patch ?? ""))
      throw new CodexSecurityError("Staged candidate tree changed.");
    if (patch !== undefined) await verifyPatchFile(patchPath, patch);
    if ((await diff(git, commit)) !== (patch ?? ""))
      throw new CodexSecurityError(
        "Working files differ from the reviewed patch.",
      );
    // Ignored test output is allowed only until the next checkout.
    const exclusions = phase === "before" ? [] : ["--exclude-standard"];
    if (await git("ls-files", "--others", ...exclusions, "-z"))
      throw new CodexSecurityError(
        "Unexpected untracked files in the reviewed checkout.",
      );
    await submodules.verify();
  }
  if (!resume && (patch !== undefined || previous)) await verify("before");
  if (solver && previous) {
    // Only hand off the index after the last trusted Git operation. Export
    // creates independent metadata outside this solver's writable parent.
    await rm(dotGit);
    await rename(metadata, dotGit);
  }
  const identity = await lstat(repo, { bigint: true });
  let exported: Reusable | undefined;
  async function capturePatch() {
    await checkDirectories(directory);
    if (!baseIndex) throw new CodexSecurityError("Missing base index.");
    // Only Git metadata lives outside the solver's workspace. Each retry
    // starts at the original checkout, regardless of the solver's own index.
    if (exported?.metadata)
      await rm(exported.metadata, { recursive: true, force: true });
    exported = undefined;
    const staging = await mkdtemp(join(source.root, "export-git-"));
    const metadata = join(staging, ".git");
    const capture = localGit(source, repo, metadata);
    const captureIndex = join(metadata, "index");
    try {
      await submodules.verify();
      await initializeGit(staging);
      await writeFile(captureIndex, baseIndex.bytes);
      // Preserve Git's racy-file detection for same-size edits in the same tick.
      await utimes(captureIndex, baseIndex.mtime, baseIndex.mtime);
      await capture("update-ref", "--no-deref", "HEAD", commit);
      await execFile(
        process.execPath,
        [
          snapshotPath,
          repo,
          metadata,
          String(identity.dev),
          String(identity.ino),
          executablePathForSpawn(source.git),
          String(commit.length),
        ],
        {
          cwd: metadata,
          env: gitEnvironment(source.environment),
          signal: source.signal,
          windowsHide: true,
        },
      ).catch((error: Error) => {
        source.signal.throwIfAborted();
        throw new CandidateExportError(error.message, { cause: error });
      });
      await checkDirectories(directory);
      await submodules.verify();
      // Later writes must never enter the diff after the checked reads.
      const result = await diff(capture, commit, true);
      validatePatch(result);
      if (keep)
        exported = {
          directory,
          patch: result || undefined,
          metadata,
          fromSolver: true,
          identity,
          submodules: submodules.original,
        };
      return result;
    } finally {
      if (!exported) await rm(staging, { recursive: true, force: true });
    }
  }
  return {
    directory,
    identity,
    metadata,
    patch,
    get exported() {
      return exported;
    },
    repo,
    git,
    tree,
    submodules: submodules.original,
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
    git: Git,
  ) => Promise<T>,
  role: "solver" | "reviewer" = patch === undefined ? "solver" : "reviewer",
  candidateSlot?: number,
  selectedSlot?: number,
) {
  source.signal.throwIfAborted();
  // Sequential turns always restore the requested diff into the one slot,
  // even when refining a candidate that originally came from another slot.
  const slot = source.sequential ? 1 : candidateSlot;
  if (source.dispatch && slot !== undefined) {
    const prepared = await source.dispatch.prepare(slot, patch, {
      solver: role === "solver",
      selectedSlot,
    });
    const result = await run(
      prepared.repo,
      prepared.capturePatch,
      prepared.tree,
      prepared.git,
    );
    if (role === "reviewer") await prepared.verify("after");
    return result;
  }
  const cache = source.cache;
  const slots =
    cache && (cache.slots ??= new Map<number, Promise<Workspace>>());
  if (slots && slot !== undefined && role === "reviewer") {
    // On resume, the first reviewer restores the checkpointed patch. All
    // three await that same preparation, then run separate read-only turns.
    if (source.sequential && slots.has(slot)) {
      const previous = await slots.get(slot)!;
      slots.set(
        slot,
        checkout(source, previous.directory, patch, { previous }),
      );
    } else if (!slots.has(slot))
      slots.set(
        slot,
        mkdtemp(join(source.root, "review-")).then((dir) =>
          checkout(source, dir, patch),
        ),
      );
    const prepared = await slots.get(slot)!;
    if (prepared.patch !== patch)
      throw new CodexSecurityError(
        "Candidate patch does not match its checkout.",
      );
    const result = await run(
      prepared.repo,
      prepared.capturePatch,
      prepared.tree,
      prepared.git,
    );
    await prepared.verify("after");
    return result;
  }
  return temporary(source, async (dir) => {
    const keep = slots !== undefined && slot !== undefined;
    const from = source.sequential ? slot : (selectedSlot ?? slot);
    const previous =
      keep && from !== undefined ? await slots.get(from) : undefined;

    const workspace = await checkout(source, dir, patch, {
      solver: role === "solver",
      previous,
      keep,
    });
    const result = await run(
      workspace.repo,
      workspace.capturePatch,
      workspace.tree,
      workspace.git,
    );
    if (keep) {
      const exported = workspace.exported;
      if (!exported)
        throw new CodexSecurityError("Missing exported candidate.");
      // After the repo moves to the solver, clear the old review files.
      const reuse = source.sequential && previous;
      const directory = reuse
        ? reuse.directory
        : await mkdtemp(join(source.root, "review-"));
      if (reuse) await rm(directory, { recursive: true, force: true });
      const ready = await checkout(source, directory, exported.patch, {
        previous: exported,
      });
      if (from !== undefined && from !== slot) slots.delete(from);
      slots.set(slot, Promise.resolve(ready));
    } else if (role === "reviewer") await workspace.verify("after");
    return result;
  });
}

export interface JudgeWorkspace {
  path: string;
  commit: string;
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
  slotNumbers: Record<string, number> = Object.fromEntries(
    Object.keys(patches).map((id, i) => [id, i + 1]),
  ),
  needsBase = !Object.keys(patches).length,
) {
  const ids = Object.keys(patches);
  if (ids.some((id) => !/^[0-9a-f]{4}$/u.test(id)))
    throw new CodexSecurityError(
      "Expected candidates with four-hex patch IDs.",
    );

  const inspectBase =
    "git --no-pager --no-replace-objects -C repo show --no-ext-diff --no-textconv --no-color --no-patch --format=MULTI_PASS_PATCH_TREE%x20base%x20%T HEAD --";
  // The judge can inspect a commit without taking a write lock on the index.
  async function judgeEntry(
    name: string,
    id: string,
    tree: string,
    path: string,
    repo: string,
    git: Git,
  ): Promise<JudgeWorkspace> {
    const commit = (
      await git(
        "-c",
        "user.name=Codex Security",
        "-c",
        "user.email=patch@example.invalid",
        "commit-tree",
        tree,
        "-p",
        source.commit,
        "-m",
        "Review candidate",
      )
    ).trim();
    return {
      path: repo,
      commit,
      patch_path: path,
      tree,
      inspection_command: `git --no-pager --no-replace-objects -C ${name} show --no-ext-diff --no-textconv --no-color --stat=100,50,12 --format=MULTI_PASS_PATCH_TREE%x20${id}%x20%T ${commit} --`,
    };
  }

  if (source.sequential) {
    // The judge sees the pinned base on disk and addresses every reviewed
    // proposal by commit. Build each tree in the private index only.
    return withCheckout(
      source,
      undefined,
      async (repo, _, baseTree, git) => {
        const directory = dirname(repo);
        const entries: Record<string, JudgeWorkspace> = {};
        for (const id of ids) {
          const patch = patches[id]!;
          validatePatch(patch);
          const path = join(directory, id + ".patch");
          await writeFile(path, patch, { flag: "wx" });
          const apply = (...options: string[]) =>
            git(
              "apply",
              "--cached",
              "--binary",
              "--whitespace=nowarn",
              ...options,
              "--",
              path,
            );
          await apply();
          if ((await diff(git, source.commit, true)) !== patch)
            throw new CodexSecurityError("Staged candidate tree changed.");
          const tree = (await git("write-tree")).trim();
          entries[id] = await judgeEntry("repo", id, tree, path, repo, git);
          await apply("--reverse");
        }
        if ((await git("write-tree")).trim() !== baseTree)
          throw new CodexSecurityError("Judge baseline changed.");
        const result = await run(directory, entries, {
          tree: baseTree,
          inspection_command: inspectBase,
        });
        for (const id of ids) {
          const entry = entries[id]!;
          await verifyPatchFile(entry.patch_path, patches[id]!);
          if (
            (await git("rev-parse", entry.commit + "^{tree}")).trim() !==
            entry.tree
          )
            throw new CodexSecurityError("Judge candidate tree changed.");
          await rm(entry.patch_path);
        }
        return result;
      },
      "reviewer",
    );
  }

  const directory =
    source.dispatch?.judgeDirectory ??
    (await mkdtemp(join(source.root, "judge-")));
  const cache = source.cache;
  const slots =
    cache && (cache.slots ??= new Map<number, Promise<Workspace>>());
  try {
    const checks: Workspace["verify"][] = [];
    const entries: Record<string, JudgeWorkspace> =
      source.dispatch?.entries ?? {};
    async function prepare(slot: number, dir: string, patch?: string) {
      const previous = await slots?.get(slot);
      const current = source.dispatch
        ? await source.dispatch.prepare(slot, patch, { judgePath: dir })
        : await checkout(source, dir, patch, { previous });
      slots?.set(slot, Promise.resolve(current));
      checks.push(current.verify);
      return current;
    }
    // A no-patch report already owns an unchanged slot. Otherwise the first
    // candidate exposes the pinned base through HEAD without a fourth checkout.
    let baseSlot = 1;
    const occupied = new Set(Object.values(slotNumbers));
    while (occupied.has(baseSlot)) baseSlot++;
    const base = needsBase ? await prepare(baseSlot, directory) : undefined;
    let baseTree = base?.tree;
    for (const id of ids) {
      const patch = patches[id]!;
      const first = !base && id === ids[0];
      const name = first ? "repo" : "patch-" + id + "/repo";
      const workspace = await prepare(
        slotNumbers[id]!,
        first ? directory : join(directory, "patch-" + id),
        patch,
      );
      baseTree ??= (await workspace.git("rev-parse", "HEAD^{tree}")).trim();
      if (source.dispatch?.resume) continue;
      entries[id] = await judgeEntry(
        name,
        id,
        workspace.tree,
        workspace.patchPath,
        workspace.repo,
        workspace.git,
      );
    }
    if (!baseTree) throw new CodexSecurityError("Missing judge baseline.");
    const result = await run(directory, entries, {
      tree: baseTree,
      inspection_command: inspectBase,
    });
    for (const check of checks) await check("after");
    return result;
  } finally {
    if (!slots) await rm(directory, { recursive: true, force: true });
  }
}
