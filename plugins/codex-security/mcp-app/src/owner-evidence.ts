import { execFile as execFileCallback } from "node:child_process";
import { lstat, readdir, realpath } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import {
  CodexSecurityError,
  errorMessage,
  InvalidTargetError,
} from "./errors.js";
import { normalizedScanRelativePath } from "./contract-values.js";
import { isWithin } from "./windows-path.js";
import { gitObjectDirectories, nullIfMissingFile } from "./git-objects.js";
import type { OwnerFinding } from "./owner-report.js";
import {
  codeownersForPath,
  parseCodeowners,
  type CodeownerIdentity,
} from "./codeowners.js";

const execFile = promisify(execFileCallback);
export type OwnerRepository = Awaited<ReturnType<typeof readOwnerRepository>>;
export interface OwnerIdentity {
  name: string;
  email: string;
}

export interface OwnerEvidence {
  id: string;
  kind: "source" | "blame" | "history" | "codeowners";
  path: string;
  commit: string;
  /** Original blamed commit; blame citations keep commit at the checkout revision. */
  blameCommit?: string;
  commitTime?: number;
  startLine?: number;
  endLine?: number;
  rule?: string;
  matchedPath?: string;
  content: string;
  identityIndex: number | null;
}

export interface OwnerContext {
  identities: OwnerIdentity[];
  evidence: OwnerEvidence[];
  limitations: string[];
  declaredOwners: { owner: CodeownerIdentity; citation: OwnerEvidence }[];
}

export async function readOwnerRepository(
  executable: string,
  env: NodeJS.ProcessEnv,
  gitDirectory: string,
  commonDirectory: string,
  signal?: AbortSignal,
) {
  const run = async (cwd: string, args: string[], encoding: BufferEncoding) => {
    signal?.throwIfAborted();
    const { stdout } = await execFile(executable, args, {
      cwd,
      env,
      signal,
      maxBuffer: Infinity,
      encoding: "buffer",
    });
    return stdout.toString(encoding);
  };
  const metadataDirectories = [...new Set([gitDirectory, commonDirectory])];
  const objectDirectories = await gitObjectDirectories(
    metadataDirectories,
    signal,
    { includeLocalObjects: true },
  );
  if (
    objectDirectories.some((path) =>
      metadataDirectories.every((root) => !isWithin(root, path)),
    )
  ) {
    throw new InvalidTargetError(
      "Git objects are not bound to the selected checkout. Use a checkout that does not borrow external object stores.",
    );
  }
  await requireBoundMetadata(metadataDirectories, objectDirectories, signal);
  // Use the scanned objects and raw authors even when Git has local overrides.
  const gitOutput = (encoding: BufferEncoding, ...args: string[]) =>
    run(
      gitDirectory,
      [
        `--git-dir=${gitDirectory}`,
        "--literal-pathspecs",
        "--no-replace-objects",
        "-c",
        "core.bare=true",
        "-c",
        "mailmap.file=",
        "-c",
        "mailmap.blob=",
        "-c",
        "i18n.logOutputEncoding=UTF-8",
        ...args,
      ],
      encoding,
    );
  const git = (...args: string[]) => gitOutput("utf8", ...args);
  const revision = (await git("rev-parse", "--verify", "HEAD^{commit}")).trim();
  const files = new Set(
    (await gitOutput("latin1", "ls-tree", "-r", "-z", "--full-tree", revision))
      .split("\0")
      .filter((record) => /^100(?:644|755) blob /u.test(record))
      .map((record) => record.slice(record.indexOf("\t") + 1)),
  );
  const shallow =
    (await git("rev-parse", "--is-shallow-repository")).trim() === "true";
  // Latin-1 keys preserve Git's filename bytes, including unrelated non-UTF-8 names.
  const hasFile = (path: string) =>
    path.isWellFormed() && files.has(Buffer.from(path).toString("latin1"));
  const loadCodeowners = async () => {
    const path = [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"].find(
      hasFile,
    );
    if (path === undefined) return null;
    const source = await git("cat-file", "blob", `${revision}:${path}`);
    // GitHub requires CODEOWNERS to be under 3 MB.
    return {
      path,
      rules:
        Buffer.byteLength(source) >= 3_000_000 ? null : parseCodeowners(source),
    };
  };
  let codeowners: Awaited<ReturnType<typeof loadCodeowners>> | undefined;
  // Multiple findings may refer to the same file-only history window.
  const histories = new Map<string, string[]>();
  async function recentFileHistory(path: string) {
    let history = histories.get(path);
    if (!history) {
      history = (
        await git(
          "log",
          "-100",
          "--no-merges",
          "--no-use-mailmap",
          "--no-show-signature",
          "--no-notes",
          "--no-decorate",
          "-z",
          "--format=%H%x00%an%x00%ae%x00%ct",
          revision,
          "--",
          path,
        )
      ).split("\0");
      histories.set(path, history);
    }
    return history;
  }
  return {
    git,
    recentFileHistory,
    revision,
    hasFile,
    shallow,
    // Keep the load lazy so failures remain inside per-finding error handling.
    codeowners: async () => {
      if (codeowners === undefined) codeowners = await loadCodeowners();
      return codeowners;
    },
  };
}

/** Neither references nor objects may link into another checkout. */
async function requireBoundMetadata(
  metadataDirectories: string[],
  objectDirectories: string[],
  signal?: AbortSignal,
): Promise<void> {
  const pending = [
    ...objectDirectories,
    ...metadataDirectories.flatMap((directory) =>
      ["HEAD", "refs", "packed-refs", "reftable"].map((name) =>
        join(directory, name),
      ),
    ),
  ];
  const visited = new Set<string>();
  while (pending.length > 0) {
    signal?.throwIfAborted();
    const path = pending.pop()!;
    if (visited.has(path)) continue;
    visited.add(path);
    const entry = await lstat(path).catch(nullIfMissingFile);
    if (entry?.isSymbolicLink()) {
      const destination = await realpath(path);
      if (metadataDirectories.every((root) => !isWithin(root, destination))) {
        throw new InvalidTargetError(
          "Git metadata is not bound to the selected checkout. Select the intended checkout or repair its Git metadata.",
        );
      }
      pending.push(destination);
    } else if (entry?.isDirectory()) {
      for (const name of await readdir(path)) pending.push(join(path, name));
    }
  }
}

export async function collectOwnerEvidence(
  finding: OwnerFinding,
  repository: OwnerRepository,
  scan: boolean,
  warn?: (warning: string) => void,
) {
  const { revision, hasFile, shallow } = repository;
  const context: OwnerContext = {
    identities: [],
    evidence: [],
    declaredOwners: [],
    limitations: [
      "Git authors are not verified tracker accounts or proof of current employment.",
    ],
  };
  if (shallow)
    context.limitations.push(
      "This checkout has shallow history; earlier contributors may be missing.",
    );
  const stale =
    finding.sourceRevision !== undefined && finding.sourceRevision !== revision;
  if (stale)
    context.limitations.push(
      "The finding revision differs from HEAD; its line ranges were not used.",
    );
  if (finding.locations.length === 0)
    context.limitations.push("No source locations were supplied.");
  const locationsByPath = Map.groupBy(
    finding.locations,
    ({ path }) => normalizedScanRelativePath(path) ?? path,
  );
  const codeowners = await repository.codeowners();
  if (codeowners !== null) {
    if (codeowners.rules === null) {
      context.limitations.push(
        "CODEOWNERS meets or exceeds GitHub's 3 MB file-size limit and was ignored.",
      );
    } else {
      for (const path of locationsByPath.keys()) {
        if (!hasFile(path)) continue;
        const rule = codeownersForPath(codeowners.rules, path);
        if (rule === undefined) continue;
        if (rule.owners.length === 0) continue;
        const citation = addOwnerEvidence(context, {
          kind: "codeowners",
          path: codeowners.path,
          commit: revision,
          startLine: rule.line,
          endLine: rule.line,
          rule: rule.rule,
          matchedPath: path,
          content: rule.rule,
          identityIndex: null,
        });
        for (const owner of rule.owners)
          context.declaredOwners.push({ owner: { ...owner }, citation });
      }
    }
  }
  if (context.declaredOwners.length > 0)
    context.limitations.push(
      "CODEOWNERS identities are declarations; their existence and repository access are not verified.",
    );
  if (scan || !context.declaredOwners.length) {
    try {
      await collectGitOwnerEvidence(
        locationsByPath,
        repository,
        context,
        stale,
        scan,
      );
    } catch (error) {
      if (!context.declaredOwners.length) throw error;
      const warning = "Git owner lookup failed: " + errorMessage(error);
      context.limitations.push(warning);
      warn?.(warning);
      return { context, gitComplete: false };
    }
  }
  const gitComplete =
    scan &&
    new Set(
      context.evidence
        .filter((e) => e.commitTime !== undefined)
        .map((e) => e.path),
    ).size === locationsByPath.size;
  return { context, gitComplete };
}

function addOwnerEvidence(
  context: OwnerContext,
  item: Omit<OwnerEvidence, "id">,
): OwnerEvidence {
  const evidence = { id: `e${context.evidence.length + 1}`, ...item };
  context.evidence.push(evidence);
  return evidence;
}

async function collectGitOwnerEvidence(
  locationsByPath: Map<string, OwnerFinding["locations"]>,
  repository: OwnerRepository,
  context: OwnerContext,
  stale: boolean,
  scan: boolean,
): Promise<void> {
  const { git, revision, hasFile } = repository;
  const identityIndex = (name: string, email: string) => {
    const index = context.identities.findIndex(
      // Scans deduplicate by email after selecting the most recent citation.
      (identity) =>
        identity.email === email && (!scan || identity.name === name),
    );
    if (index !== -1) return index;
    return context.identities.push({ name, email }) - 1;
  };
  const add = (item: Omit<OwnerEvidence, "id">) =>
    addOwnerEvidence(context, item);
  for (const [path, matching] of locationsByPath) {
    if (!hasFile(path)) {
      context.limitations.push(`Not a regular file at HEAD: ${path}`);
      continue;
    }
    const locations = stale ? [{ path }] : matching;
    const lineLocations = locations.filter(
      (location) => location.startLine !== undefined,
    );
    if (scan && !lineLocations.length) {
      const history = await repository.recentFileHistory(path);
      for (let i = 0; i + 3 < history.length; i += 4) {
        const [commit, name, email, timestamp] = history.slice(i, i + 4) as [
          string,
          string,
          string,
          string,
        ];
        if (name && email.trim())
          add({
            kind: "history",
            path,
            commit,
            commitTime: Number(timestamp),
            content: "",
            identityIndex: identityIndex(name, email),
          });
      }
      continue;
    }
    const source = await git("cat-file", "blob", `${revision}:${path}`);
    if (!source || source.includes("\0")) {
      context.limitations.push(`Source is empty or binary: ${path}`);
      continue;
    }
    const lines = source.replace(/\n$/u, "").split("\n");
    for (const location of scan ? lineLocations : locations) {
      const start = location.startLine ?? 1;
      if (scan && (location.endLine ?? start) > lines.length)
        throw new CodexSecurityError(
          `Finding lines are outside the committed file: ${path}`,
        );
      if (start > lines.length) {
        context.limitations.push(
          `Finding line is outside the committed file: ${path}:${start}`,
        );
        continue;
      }
      // Include surrounding code for the model, but attribute only the affected lines.
      const end = Math.min(
        location.endLine ?? location.startLine ?? lines.length,
        lines.length,
      );
      const excerptStart = Math.max(1, start - 10);
      const excerptEnd = Math.min(lines.length, end + 10);
      if (!scan)
        add({
          kind: "source",
          path,
          commit: revision,
          startLine: excerptStart,
          endLine: excerptEnd,
          content: lines
            .slice(excerptStart - 1, excerptEnd)
            .map((line, index) => `${excerptStart + index}: ${line}`)
            .join("\n"),
          identityIndex: null,
        });
      const blame = await git(
        "blame",
        "--line-porcelain",
        "--no-textconv",
        "--ignore-revs-file=",
        "-L",
        `${start},${end}`,
        revision,
        "--",
        path,
      );
      let commit = "",
        name = "",
        email = "",
        line = 0,
        commitTime = 0;
      for (const value of blame.split("\n")) {
        const header = /^([a-f0-9]{40,64}) \d+ (\d+)(?: \d+)?$/u.exec(value);
        if (header) {
          commit = header[1]!;
          line = Number(header[2]);
        } else if (value.startsWith("author ")) name = value.slice(7);
        else if (value.startsWith("author-mail <")) email = value.slice(13, -1);
        else if (value.startsWith("committer-time "))
          commitTime = Number(value.slice(15));
        else if (value.startsWith("\t") && email.trim()) {
          const index = identityIndex(name, email);
          const previous = context.evidence.at(-1);
          if (
            previous?.kind === "blame" &&
            previous.path === path &&
            previous.blameCommit === commit &&
            previous.identityIndex === index &&
            previous.endLine === line - 1
          ) {
            previous.endLine = line;
          } else {
            add({
              kind: "blame",
              path,
              commit: revision,
              blameCommit: commit,
              ...(scan && { commitTime }),
              startLine: line,
              endLine: line,
              content: `Authored in ${commit}.`,
              identityIndex: index,
            });
          }
        }
      }
    }
    if (scan) continue;
    const history = (
      await git(
        "log",
        "--no-use-mailmap",
        "--no-show-signature",
        "--no-notes",
        "--no-decorate",
        "--format=%H%x00%an%x00%ae%x00%aI%x00%s",
        "-z",
        revision,
        "--",
        path,
      )
    ).split("\0");
    for (let index = 0; index + 4 < history.length; index += 5) {
      const [commit, name, email, date, subject] = history.slice(
        index,
        index + 5,
      ) as [string, string, string, string, string];
      if (email.trim())
        add({
          kind: "history",
          path,
          commit,
          content: `${date}: ${subject}`,
          identityIndex: identityIndex(name, email),
        });
    }
  }
}
