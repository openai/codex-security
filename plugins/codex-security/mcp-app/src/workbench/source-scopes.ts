import type { DatabaseSync } from "node:sqlite";
import { execFileSync } from "node:child_process";
import { lstatSync, readdirSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { isWithin } from "../trusted-executable";
import { fsPath, resolvedPathText } from "../helpers/helper-files";
import {
  checkoutGitFlags,
  offlineGitEnvironment,
} from "../helpers/inventory-git";
import { parseJson } from "../helpers/json";
import { decodePosixBytes } from "../helpers/posix-path";
import { isRecord } from "../record";
import { folded } from "./scan-text";

const objectId = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u;

export interface SourceScope {
  path: string;
  canonicalPath: string;
  kind: "file" | "directory";
  objectId: string;
}

export interface SourceScopes {
  version: number;
  revision: string;
  scopes: SourceScope[];
  targetTree?: string;
  diffPaths?: string[];
  reviewMethod?: "rust" | "unavailable";
}

export function registeredReviewMethod(db: DatabaseSync, scanId: string) {
  const method = db
    .prepare(
      "SELECT CASE WHEN json_valid(source_scopes_json) THEN json_extract(source_scopes_json, '$.reviewMethod') END AS method FROM scans WHERE id=?",
    )
    .get(scanId)?.method;
  return method === "rust" || method === "unavailable" ? method : undefined;
}

function parts(path: string) {
  if (
    path.startsWith("/") ||
    /[\\\0]/u.test(path) ||
    (process.platform === "win32" && path.includes(":"))
  )
    return;
  const names = path.split("/").filter((name) => name && name !== ".");
  if (!names.includes("..")) return names;
}

export function safeSourcePath(target: string, path: string) {
  if (!parts(path)) return;
  try {
    const resolved = resolvedPathText(join(target, path), false);
    if (isWithin(target, resolved)) return resolved;
  } catch {
    // A dangling or unreadable component cannot establish containment.
  }
}

type Entry = { name: string; kind: "file" | "directory" | "other"; id: string };

function ordinary(path: string) {
  const stat = lstatSync(fsPath(path), { bigint: true, throwIfNoEntry: false });
  if (stat?.isDirectory() || stat?.isFile()) return stat;
}

// Even an exact match in a colliding tree needs a filesystem witness for
// each sibling. A missing name or a link cannot establish which one was read.
function witnessed<T extends { name: string; kind: Entry["kind"] }>(
  selected: string,
  parent: string,
  name: string,
  entries: T[],
) {
  const info = ordinary(selected);
  if (!info) return;
  let match: T | undefined;
  for (const entry of entries) {
    const candidate = ordinary(join(parent, entry.name));
    if (!candidate) return;
    if (candidate.dev !== info.dev || candidate.ino !== info.ino) continue;
    if (entry.name !== name) {
      const key = folded(name);
      const aliases = readdirSync(fsPath(dirname(selected))).filter(
        (sibling) => folded(sibling) === key,
      );
      if (aliases.length !== 1) continue;
    }
    if (match) return;
    match = entry;
  }
  if (match && (match.kind === "directory") === info.isDirectory())
    return match;
}

// Keep distinct case-sensitive names separate. A differently spelled scope
// can select a snapshot file only when the filesystem confirms the alias.
export function directoryScopeResolver(
  target: string,
  files: Iterable<string>,
) {
  type Child = { name: string; kind: "file" | "directory" };
  const children = new Map<string, Map<string, Child>>();
  for (const path of files) {
    let parent = target;
    const parts = path.split("/");
    for (const [i, name] of parts.entries()) {
      const key = join(parent, folded(name));
      const group = children.get(key) ?? new Map<string, Child>();
      group.set(name, {
        name,
        kind: i === parts.length - 1 ? "file" : "directory",
      });
      children.set(key, group);
      parent = join(parent, name);
    }
  }
  return (scope: string) => {
    const names = scope.split("/");
    let parent = target;
    for (const [i, name] of names.entries()) {
      const group = children.get(join(parent, folded(name)));
      if (!group) return scope;
      const selected =
        group.get(name) ??
        witnessed(join(parent, name), parent, name, [...group.values()]);
      if (!selected) return scope;
      names[i] = selected.name;
      parent = join(parent, selected.name);
    }
    return names.join("/");
  };
}

// Each tree is indexed only once per request. No caller-provided path or
// revision expression is passed to Git. Replace refs and network I/O stay off.
export function gitTreeReader(git: string, root: string) {
  const env = { ...offlineGitEnvironment(), GIT_NO_REPLACE_OBJECTS: "1" };
  function read(...args: string[]) {
    return execFileSync(git, [...checkoutGitFlags(root), ...args], {
      env,
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: Infinity,
    });
  }
  const trees = new Map<string, Map<string, Entry[]>>();
  function tree(id: string) {
    const cached = trees.get(id);
    if (cached) return cached;
    const entries = new Map<string, Entry[]>();
    for (const line of decodePosixBytes(read("ls-tree", "-z", id)).split(
      "\0",
    )) {
      if (!line) continue;
      const match = /^(\d+ \w+) ([0-9a-f]+)\t(.+)$/su.exec(line);
      if (!match || !objectId.test(match[2])) return;
      const [, mode, hash, name] = match;
      const kind =
        mode === "040000 tree"
          ? "directory"
          : /^(?:100644|100755) blob$/u.test(mode)
            ? "file"
            : "other";
      const key = folded(name);
      const group = entries.get(key) ?? [];
      group.push({ name, id: hash, kind });
      entries.set(key, group);
    }
    trees.set(id, entries);
    return entries;
  }
  function select(
    id: string,
    path: string,
    base?: string,
  ): SourceScope | undefined {
    const names = parts(path);
    if (!names) return;
    const canonical: string[] = [];
    let kind: SourceScope["kind"] = "directory";
    for (const [index, name] of names.entries()) {
      if (kind !== "directory") return;
      const aliases = tree(id)?.get(folded(name));
      if (!aliases) return;
      const selected =
        base === undefined
          ? aliases.length === 1 && aliases[0].name === name
            ? aliases[0]
            : undefined
          : witnessed(
              join(base, ...names.slice(0, index + 1)),
              join(base, ...canonical),
              name,
              aliases,
            );
      if (!selected || selected.kind === "other") return;
      canonical.push(selected.name);
      kind = selected.kind;
      id = selected.id;
    }
    return {
      path: names.join("/") || ".",
      canonicalPath: canonical.join("/") || ".",
      kind,
      objectId: id,
    };
  }
  function targetTree(revision: string, target: string) {
    if (!objectId.test(revision) || read("replace", "--list").length) return;
    const tree = read("rev-parse", "--verify", revision + "^{tree}")
      .toString()
      .trim();
    if (!objectId.test(tree)) return;
    const selected = select(
      tree,
      relative(root, target).split(sep).join("/"),
      root,
    );
    if (selected?.kind === "directory") return selected.objectId;
  }
  return { read, select, targetTree };
}

export function captureSourceScopes(
  git: string,
  root: string,
  target: string,
  revision: string,
  paths: string[],
): SourceScopes {
  const result: SourceScopes = { version: 1, revision, scopes: [] };
  try {
    const reader = gitTreeReader(git, root);
    const tree = reader.targetTree(revision, target);
    if (!tree) return result;
    result.targetTree = tree;
    for (const path of paths) {
      if (!safeSourcePath(target, path)) continue;
      const scope = reader.select(tree, path, target);
      if (scope) result.scopes.push(scope);
    }
  } catch {
    // Excerpts are optional. Missing local objects never widen a scope.
  }
  return result;
}

export function savedScopes(
  json: string,
  revision: string,
  paths: Set<string>,
) {
  const saved = parseJson(json);
  if (
    !isRecord(saved) ||
    saved.version !== 1 ||
    saved.revision !== revision ||
    typeof saved.targetTree !== "string" ||
    !objectId.test(saved.targetTree) ||
    !Array.isArray(saved.scopes)
  )
    return;
  const scopes: SourceScope[] = [];
  for (const record of saved.scopes) {
    if (
      !isRecord(record) ||
      typeof record.path !== "string" ||
      !paths.has(record.path) ||
      typeof record.canonicalPath !== "string" ||
      !parts(record.canonicalPath) ||
      (record.kind !== "directory" && record.kind !== "file") ||
      typeof record.objectId !== "string" ||
      !objectId.test(record.objectId)
    )
      continue;
    scopes.push({
      path: record.path,
      canonicalPath: record.canonicalPath,
      kind: record.kind,
      objectId: record.objectId,
    });
  }
  return { targetTree: saved.targetTree, scopes };
}

export function sourceReader(
  checkout: { git: string; root: string },
  target: string,
  revision: string,
  requested: string[],
  saved: string | null,
  legacyFiles?: unknown,
) {
  const reader = gitTreeReader(checkout.git, checkout.root);
  const paths = new Set<string>();
  for (const path of requested) {
    const names = parts(path);
    if (names) paths.add(names.join("/") || ".");
  }
  function historicalScopes() {
    const targetTree = reader.targetTree(revision, target);
    if (!targetTree) return;
    const scopes: SourceScope[] = [];
    for (const path of paths) {
      // Historical scans can infer kinds only from exact, unique names.
      const scope = reader.select(targetTree, path);
      if (!scope) continue;
      if (
        Array.isArray(legacyFiles) &&
        legacyFiles.includes(path) !== (scope.kind === "file")
      )
        continue;
      scopes.push(scope);
    }
    return { targetTree, scopes };
  }
  const context =
    saved === null ? historicalScopes() : savedScopes(saved, revision, paths);
  if (!context?.scopes.length) return;
  const { targetTree, scopes } = context;
  const index = new Map<string, Set<SourceScope>>();
  const lengths = new Set<number>();
  for (const scope of scopes) {
    for (const prefix of [scope.path, scope.canonicalPath]) {
      const names = parts(prefix)!;
      lengths.add(names.length);
      const key = names.map(folded).join("/");
      const group = index.get(key) ?? new Set<SourceScope>();
      group.add(scope);
      index.set(key, group);
    }
  }

  const prefixLengths = [...lengths].sort((a, b) => a - b);
  function blob(path: string) {
    const names = parts(path);
    if (!names) return;
    const normalized = names.map(folded);
    for (const length of prefixLengths) {
      if (length > names.length) break;
      const group = index.get(normalized.slice(0, length).join("/"));
      if (!group) continue;
      const prefix = names.slice(0, length).join("/") || ".";
      for (const scope of group) {
        if (scope.kind === "file" && names.length !== length) continue;
        if (prefix !== scope.path && prefix !== scope.canonicalPath) {
          const selected = reader.select(targetTree, prefix, target);
          if (
            selected?.canonicalPath !== scope.canonicalPath ||
            selected.kind !== scope.kind ||
            selected.objectId !== scope.objectId
          )
            continue;
        }
        if (scope.kind === "file") return scope.objectId;
        const suffix = names.slice(length).join("/");
        let selected = reader.select(scope.objectId, suffix);
        if (!selected) {
          const root = safeSourcePath(target, scope.canonicalPath);
          if (root) selected = reader.select(scope.objectId, suffix, root);
        }
        if (selected?.kind === "file") return selected.objectId;
      }
    }
  }
  // Resolution needs the registered scope and its committed contents. A
  // broader parent selection cannot vouch for an unbound local-only child.
  function committedSelection() {
    if (!saved || reader.targetTree(revision, target) !== targetTree) return;
    const unbound = new Set(paths);
    for (const scope of scopes) unbound.delete(scope.path);
    function canonical(path: string) {
      return (
        reader.select(targetTree, path) ??
        reader.select(targetTree, path, target)
      );
    }
    return {
      canonical,
      file(path: string) {
        for (const prefix of unbound)
          if (
            prefix === "." ||
            path === prefix ||
            path.startsWith(prefix + "/")
          )
            return;
        const entry = canonical(path);
        if (entry?.kind === "file" && entry.objectId === blob(path))
          return entry.canonicalPath;
      },
    };
  }
  return {
    committedSelection,
    blob,
    read: (id: string) => reader.read("cat-file", "blob", id),
  };
}
