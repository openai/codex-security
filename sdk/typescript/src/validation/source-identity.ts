import { createHash, hash } from "node:crypto";
import { realpath } from "node:fs/promises";
import { basename, join, relative, sep } from "node:path";
import { z } from "zod";
import { portableRelativePath } from "../contract-values.js";
import { CodexSecurityError, InvalidTargetError } from "../errors.js";
import { parseGitRemote } from "../git-remote.js";
import { readRegularInputFileBytes } from "../prompt-files.js";
import { gitOutput, verifyTrackedFiles } from "../targets.js";

export const dependencyGitCommitSchema = z
  .string()
  .regex(/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u, "Expected a full Git commit ID.");

export const dependencyTargetSchema = z.strictObject({
  repository: z.string().min(1),
  sha: dependencyGitCommitSchema,
});
export type DependencyTarget = z.infer<typeof dependencyTargetSchema>;

const localObjects = {
  GIT_NO_LAZY_FETCH: "1",
  GIT_NO_REPLACE_OBJECTS: "1",
  GIT_ALLOW_PROTOCOL: "",
  GIT_LITERAL_PATHSPECS: "1",
};

function repositoryLabel(directory: string, origin?: string) {
  const checkout = basename(directory);
  if (!origin || /^[A-Za-z]:[\\/]/u.test(origin)) return checkout;
  try {
    const remote = parseGitRemote(origin);
    if (!remote?.url.hostname || remote.url.protocol === "file:")
      return checkout;
    // Record only the repository path, excluding URL credentials and query.
    return (
      remote.path.replace(/^\/+|\/+$/gu, "").replace(/\.git$/u, "") || checkout
    );
  } catch {
    return checkout;
  }
}

/** Capture once, before discovery, so all advisories analyze the same commit. */
export async function readDependencyTarget(
  directory: string,
  signal?: AbortSignal,
): Promise<DependencyTarget | undefined> {
  const read = (args: string[]) =>
    gitOutput(directory, args, signal, { overrides: localObjects }).catch(
      () => {
        signal?.throwIfAborted();
        return undefined;
      },
    );
  const [sha, origin] = await Promise.all([
    read(["rev-parse", "--verify", "HEAD^{commit}"]),
    read(["remote", "get-url", "--", "origin"]),
  ]);
  const repository = repositoryLabel(directory, origin);
  return sha && repository ? { repository, sha } : undefined;
}

/** A negative worktree search cannot clear a changed scope at the pinned commit. */
export async function dependencyScopeChanged(
  repository: string,
  revision: string,
  paths: string[],
  signal?: AbortSignal,
  rejectSparse = false,
) {
  // In sparse mode Git clears skip-worktree for files on disk, so diff sees
  // their edits and ls-files tags only omitted paths. Leave the index intact.
  const scope = paths.length ? paths : ["."];
  async function git(...args: string[]) {
    const output = await gitOutput(
      repository,
      [
        "-c",
        "core.sparseCheckout=true",
        "-c",
        "sparse.expectFilesOutsideOfPatterns=false",
        "-c",
        "diff.autoRefreshIndex=false",
        ...args,
        "--",
        ...scope,
      ],
      signal,
      { overrides: localObjects, encoding: "buffer" },
    );
    // Preserve raw Git names when selecting records for the private index.
    return output.toString("latin1");
  }
  const files = await git("ls-files", "--full-name", "-v", "-z");
  if (/(?:^|\0)[Ss] /u.test(files)) {
    if (rejectSparse)
      throw new CodexSecurityError(
        "The search scope omits tracked files. Restore them with `git sparse-checkout disable` or run validation from a fully checked out directory that the finding paths refer to.",
      );
    return true;
  }
  // Without auto-refresh Git also lists timestamp-only differences. Compare
  // these and assume-unchanged files to the pinned tree in a private index.
  const changes = await git(
    "diff",
    "--name-only",
    "--no-ext-diff",
    "--no-textconv",
    "--no-renames",
    "--no-relative",
    "-z",
    revision,
  );
  const check = new Set(changes.split("\0").filter(Boolean));
  for (const [, path] of files.matchAll(/(?:^|\0)h ([^\0]+)/gu))
    check.add(path!);
  if (!check.size) return false;
  const tree = await git("ls-tree", "-rz", "--full-name", revision);
  const entries = tree
    .split("\0")
    .filter((row) => check.has(row.slice(row.indexOf("\t") + 1)));
  // An added file has no entry. A gitlink cannot verify edits inside its checkout.
  if (
    entries.length !== check.size ||
    entries.some((row) => row.startsWith("160000 "))
  )
    return true;
  try {
    await verifyTrackedFiles(
      repository,
      Buffer.from(entries.join("\0") + "\0", "latin1"),
      "Tracked files have changed.",
      signal,
    );
    return false;
  } catch (error) {
    if (error instanceof InvalidTargetError) return true;
    throw error;
  }
}

/** Resolve the exact regular blob in the requested commit, including when the worktree is dirty. */
export async function readDependencyGitSource(
  repository: string,
  revision: string,
  relativePath: string,
  signal?: AbortSignal,
) {
  const commit = dependencyGitCommitSchema.parse(revision);
  const path = portableRelativePath(relativePath, "Git source path");
  const repositoryRoot = await realpath(repository);
  const git = (args: string[]) =>
    gitOutput(repositoryRoot, args, signal, { overrides: localObjects });
  if ((await git(["rev-parse", "--verify", commit + "^{commit}"])) !== commit)
    throw new CodexSecurityError(
      "Expected the complete ID of a Git commit object.",
    );
  // Let ls-tree resolve paths relative to the same directory used by tracing.
  const entry = await git(["ls-tree", "-z", commit, "--", path]);
  const match = /^100(?:644|755) blob ([0-9a-f]+)\t([^\0]+)\0$/u.exec(entry);
  if (!match || match[2] !== path)
    throw new CodexSecurityError(`No regular Git file at ${commit}:${path}.`);
  const blob = match[1]!;
  const bytes = await gitOutput(
    repositoryRoot,
    ["cat-file", "blob", blob],
    signal,
    { overrides: localObjects, encoding: "buffer" },
  );
  const actual = createHash(blob.length === 40 ? "sha1" : "sha256")
    .update(`blob ${bytes.length}\0`)
    .update(bytes)
    .digest("hex");
  if (actual !== blob)
    throw new CodexSecurityError(
      "Git file bytes do not match their object ID.",
    );
  return { bytes, path, commit, blob };
}

type SourceRange = { path: string; startLine: number; endLine: number };

function sourceLines(bytes: Buffer, range: SourceRange) {
  if (
    !Number.isSafeInteger(range.startLine) ||
    !Number.isSafeInteger(range.endLine) ||
    range.startLine < 1 ||
    range.endLine < range.startLine
  )
    throw new CodexSecurityError(
      "Expected a one-based source range in ascending order.",
    );
  // Git line boundaries are LF bytes. Other lines can use another source encoding.
  let start = 0;
  let end = 0;
  let endLine = 0;
  while (end < bytes.length && endLine < range.endLine) {
    endLine++;
    if (endLine === range.startLine) start = end;
    const newline = bytes.indexOf(0x0a, end);
    end = newline < 0 ? bytes.length : newline + 1;
  }
  if (range.startLine > endLine)
    throw new CodexSecurityError(
      "Source range starts past the end of the Git file.",
    );
  const excerpt = new TextDecoder("utf-8", {
    fatal: true,
    ignoreBOM: true,
  }).decode(bytes.subarray(start, end));
  return { startLine: range.startLine, endLine, excerpt };
}

export async function readDependencySourceCitation(
  repository: string,
  commit: string,
  range: SourceRange,
  signal?: AbortSignal,
) {
  const { bytes, path, blob } = await readDependencyGitSource(
    repository,
    commit,
    range.path,
    signal,
  );
  return {
    path,
    commit,
    blob,
    contentSha256: hash("sha256", bytes),
    ...sourceLines(bytes, range),
  };
}

/** Bind agent paths to its working directory and verify each cited file once per batch. */
export function createFindingSourceCheck(
  repository: string,
  sourceRoot: string,
  commit: string,
  signal: AbortSignal,
  nonSourcePaths: ReadonlySet<string>,
) {
  const prefix = relative(repository, sourceRoot).split(sep).join("/");
  if (prefix) portableRelativePath(prefix, "Finding source root");
  function gitPath(value: string) {
    const path = portableRelativePath(value, "Finding evidence path");
    return prefix ? `${prefix}/${path}` : path;
  }
  return {
    prefix,
    gitPath,
    async changed() {
      const scope = prefix || ".";
      if (
        await dependencyScopeChanged(repository, commit, [scope], signal, true)
      )
        return true;
      // The caller can keep inputs and progress logs alongside the source.
      // They cannot serve as evidence unless they also exist in the commit.
      const untracked = await gitOutput(
        repository,
        ["ls-files", "--others", "--exclude-standard", "-z", "--", scope],
        signal,
        { overrides: localObjects },
      );
      return untracked
        .split("\0")
        .some((path) => path && !nonSourcePaths.has(join(repository, path)));
    },
    async verify(ranges: SourceRange[]) {
      const files = Map.groupBy(ranges, (range) => gitPath(range.path));
      for (const [path, citations] of files) {
        const { bytes } = await readDependencyGitSource(
          repository,
          commit,
          path,
          signal,
        );
        const current = await readRegularInputFileBytes(
          join(repository, path),
          sourceRoot,
        );
        // Git can expand LF to CRLF on checkout. Latin-1 maps each byte
        // one-to-one, so no other changes disappear during comparison.
        if (
          !current.equals(bytes) &&
          current.toString("latin1").replaceAll("\r\n", "\n") !==
            bytes.toString("latin1")
        )
          throw new CodexSecurityError(
            `Cited source ${path} differs from Git commit ${commit}.`,
          );
        for (const range of citations) {
          if (sourceLines(bytes, range).endLine !== range.endLine)
            throw new CodexSecurityError(
              `Citation extends past the end of ${path}.`,
            );
        }
      }
    },
  };
}

export function containsLine(range: SourceRange, path: string, line: number) {
  return (
    range.path === path && range.startLine <= line && line <= range.endLine
  );
}
