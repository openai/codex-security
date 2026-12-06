import { posix } from "node:path";
import {
  changedPaths,
  decodeGitPath,
  git,
  requireSuccess,
} from "./inventory-git";

const windows = process.platform === "win32";

export interface CandidateDiffTarget {
  kind: "working_tree" | "commit" | "range";
  baseRevision: string;
  headRevision: string;
}

export type CandidateSource =
  { path: string; lineCount?: number } | { error: "missing" | "not_file" };

export function candidateRelativePath(value: unknown): string {
  if (typeof value !== "string" || value === "" || value.includes("\0"))
    throw new Error("path: expected a non-empty repository-relative path");
  const raw = windows ? value.replaceAll("\\", "/") : value;
  if (
    raw.startsWith("/") ||
    raw.split("/").includes("..") ||
    (windows && /^[A-Za-z]:/u.test(raw))
  )
    throw new Error(
      "path: expected a repository-relative path without traversal",
    );
  return raw;
}

export function countSourceLines(bytes: Buffer): number {
  let count = 0;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0x0d) {
      count++;
      if (bytes[i + 1] === 0x0a) i++;
    } else if (bytes[i] === 0x0a || i === bytes.length - 1) {
      count++;
    }
  }
  return count;
}

/** Resolve committed sources. Live working-tree paths use filesystem normalization. */
export async function diffCandidateSources(
  repo: string,
  target: CandidateDiffTarget,
  paths: string[],
  locations: string[],
  caseInsensitive = windows,
): Promise<Map<string, CandidateSource>> {
  const { baseRevision, headRevision } = target;
  const local = target.kind === "working_tree";
  const changes = await changedPaths(
    repo,
    baseRevision,
    headRevision,
    local ? "local-patch" : "revisions",
  );
  const selected = new Map<string, "deleted" | "file" | "not_file">();
  for (const { path, status } of changes)
    selected.set(path, status === "D" ? "deleted" : "file");
  const readGit = async (args: string[]) =>
    requireSuccess(await git(repo, args));
  async function readTree(name?: string) {
    const args =
      name === undefined
        ? ["-r", "-t", headRevision, "--"]
        : [headRevision, "--", name];
    const tree = await readGit(["ls-tree", "-z", ...args]);
    for (const row of decodeGitPath(tree).split("\0")) {
      if (!row) continue;
      const path = row.slice(row.indexOf("\t") + 1);
      if (!selected.has(path))
        selected.set(path, row.startsWith("100") ? "file" : "not_file");
    }
  }
  const aliases = new Map<string, string | null>();
  if (caseInsensitive) {
    // Exact matches win. Aliases must be unique across changes and the selected tree.
    if (!local) await readTree();
    for (const name of selected.keys()) {
      const key = name.toLowerCase();
      aliases.set(key, aliases.has(key) ? null : name);
    }
  }
  const requested = new Set(locations.map(candidateRelativePath));
  const result = new Map<string, CandidateSource>();
  const counts = new Map<string, number>();
  for (const raw of new Set([
    ...paths.map(candidateRelativePath),
    ...requested,
  ])) {
    let name = posix.normalize(raw).replace(/\/$/u, "");
    if (caseInsensitive && !selected.has(name)) {
      const alias = aliases.get(name.toLowerCase());
      if (alias === null) {
        result.set(raw, { error: "missing" });
        continue;
      }
      name = alias ?? name;
    }
    if (!local && !caseInsensitive && !selected.has(name)) await readTree(name);
    const status = selected.get(name);
    if (local && status !== "deleted") continue;
    if (!status || status === "not_file") {
      result.set(raw, { error: status ?? "missing" });
      continue;
    }
    const source: CandidateSource = { path: name };
    if (requested.has(raw)) {
      if (!counts.has(name)) {
        const revision = status === "deleted" ? baseRevision : headRevision;
        const blob = await readGit(["cat-file", "blob", `${revision}:${name}`]);
        counts.set(name, countSourceLines(blob));
      }
      source.lineCount = counts.get(name)!;
    }
    result.set(raw, source);
  }
  return result;
}
