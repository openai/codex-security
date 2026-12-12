import { execFileSync } from "node:child_process";
import { statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { resolvedPathText } from "../helpers/helper-files";
import { offlineGitEnvironment } from "../helpers/inventory-git";
import { parseJson } from "../helpers/json";
import { truncateUtf8 } from "../helpers/source-preview";
import { isRecord } from "../record";
import { databaseEncoding } from "./database";
import { repositoryScope } from "./repository-scope";
import { caseFold } from "./scan-text";

// workbench_target.clean_worktree_content_digest(): the v1 empty tracked diff.
const clean =
  "codex-security-snapshot/v1:sha256:1d74df0bc5da366ec7aad16a4841552de3d91d1cb5319d4e849096130ccb54eb";
const objectId = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u;
const maxBytes = 16000;

export type Location = {
  path: string;
  role: string | null;
  startLine: number | bigint;
  endLine: number | bigint;
};

function parts(path: string) {
  if (path.startsWith("/") || /[\\\0]/u.test(path)) return;
  const names = path.split("/").filter((name) => name !== "" && name !== ".");
  if (!names.includes("..")) return names;
}

function folded(name: string) {
  return caseFold(name.normalize("NFD"))?.normalize("NFC");
}

function linesOf(bytes: Buffer) {
  const source =
    bytes[0] === 0xff && bytes[1] === 0xfe
      ? new TextDecoder("utf-16le").decode(bytes)
      : bytes[0] === 0xfe && bytes[1] === 0xff
        ? new TextDecoder("utf-16be").decode(bytes)
        : bytes.toString("utf8");
  if (!source || source.includes("\0")) return [];
  return source.replace(/\r\n?/gu, "\n").replace(/\n$/u, "").split("\n");
}

function numbered(lines: string[], location: Location) {
  const startLine = Number(location.startLine);
  if (!Number.isInteger(startLine) || startLine < 1 || startLine > lines.length)
    return null;
  const start = Math.max(1, startLine - 3);
  const end = Math.min(
    lines.length,
    Math.max(startLine, Number(location.endLine)) + 3,
    start + 59,
  );
  const width = String(end).length;
  const selected = lines
    .slice(start - 1, end)
    .map(
      (line, index) =>
        String(start + index).padStart(width) + "  " + line.slice(0, maxBytes),
    );
  let cited = startLine - start;
  while (
    cited &&
    Buffer.byteLength(selected.slice(0, cited + 1).join("\n")) > maxBytes
  ) {
    selected.shift();
    cited--;
  }
  return truncateUtf8(selected.join("\n"), maxBytes);
}

type Scope = { prefix: string[]; kind: "file" | "directory"; id: string };

function savedScopes(value: string, revision: string, requested: string[]) {
  const saved = parseJson(value);
  if (
    !isRecord(saved) ||
    saved.version !== 1 ||
    saved.revision !== revision ||
    !Array.isArray(saved.scopes)
  )
    return;
  if (!saved.scopes.length) return [];
  if (typeof saved.targetTree !== "string" || !objectId.test(saved.targetTree))
    return;
  const paths = new Set(
    requested.map((path) => {
      const names = parts(path);
      return names && (names.join("/") || ".");
    }),
  );
  const scopes: Scope[] = [];
  for (const record of saved.scopes) {
    if (
      !isRecord(record) ||
      typeof record.path !== "string" ||
      !paths.has(record.path)
    )
      continue;
    // Python can verify filesystem aliases for renamed or ambiguous paths.
    if (
      record.canonicalPath !== record.path ||
      (record.kind !== "directory" && record.kind !== "file") ||
      typeof record.objectId !== "string" ||
      !objectId.test(record.objectId)
    )
      return;
    scopes.push({
      prefix: parts(record.path)!,
      kind: record.kind,
      id: record.objectId,
    });
  }
  return scopes.sort((a, b) => a.prefix.length - b.prefix.length);
}

type Entry = { name: string; mode: string; id: string };

// Resolve only exact, unambiguous names in the captured scope. No user
// paths or revision expressions are passed to Git, only verified object IDs.
function objectReader(git: string, root: string, scopes: Scope[]) {
  const env = { ...offlineGitEnvironment(), GIT_NO_REPLACE_OBJECTS: "1" };
  function read(...args: string[]) {
    return execFileSync(
      git,
      [
        "-c",
        "core.fsmonitor=false",
        "-c",
        "i18n.logOutputEncoding=UTF-8",
        "-C",
        root,
        ...args,
      ],
      {
        env,
        stdio: ["ignore", "pipe", "ignore"],
        maxBuffer: Infinity,
      },
    );
  }
  const trees = new Map<string, Map<string, Entry | null>>();
  function tree(id: string) {
    const cached = trees.get(id);
    if (cached) return cached;
    const entries = new Map<string, Entry | null>();
    const data = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(read("ls-tree", "-z", id));
    for (const line of data.split("\0")) {
      if (!line) continue;
      const match = /^(\d+ \w+) ([0-9a-f]+)\t(.+)$/su.exec(line);
      if (!match || !objectId.test(match[2])) return;
      const [, mode, hash, name] = match;
      const key = folded(name);
      if (key === undefined) return;
      entries.set(key, entries.has(key) ? null : { name, mode, id: hash });
    }
    trees.set(id, entries);
    return entries;
  }
  function blob(names: string[]): string | null | undefined {
    scopes: for (const { prefix, kind, id } of scopes) {
      if (prefix.length > names.length) continue;
      for (let i = 0; i < prefix.length; i++) {
        if (names[i] === prefix[i]) continue;
        const a = folded(prefix[i]),
          b = folded(names[i]);
        if (a === undefined || b === undefined || a === b) return;
        continue scopes;
      }
      if (kind === "file") {
        if (names.length === prefix.length) return id;
        continue;
      }
      let current = id;
      for (let i = prefix.length; i < names.length; i++) {
        const key = folded(names[i]),
          entries = tree(current);
        if (key === undefined || !entries) return;
        const entry = entries.get(key);
        if (entry === undefined) continue scopes;
        if (!entry || entry.name !== names[i]) return;
        if (
          i === names.length - 1 &&
          (entry.mode === "100644 blob" || entry.mode === "100755 blob")
        )
          return entry.id;
        if (entry.mode !== "040000 tree") continue scopes;
        current = entry.id;
      }
    }
    return null;
  }
  let previous: string | undefined;
  let lines: string[] = [];
  return (location: Location) => {
    const id = blob(parts(location.path)!);
    if (id == null) return id;
    if (id !== previous) {
      lines = linesOf(read("cat-file", "blob", id));
      previous = id;
    }
    return numbered(lines, location);
  };
}

type Scan = {
  path: string;
  revision: string;
  generation: string | null;
  scope: string;
  mode: string;
  diff: string | null;
  snapshot: string | null;
  scopes: string | null;
  recipe: string | null;
};

function requestedPaths(scan: Scan) {
  if (scan.recipe !== null) {
    let recipe: unknown;
    try {
      recipe = parseJson(scan.recipe);
    } catch {
      return;
    }
    if (
      !isRecord(recipe) ||
      !isRecord(recipe.target) ||
      !("kind" in recipe.target)
    )
      return;
    if (recipe.target.kind === "paths") {
      const paths = recipe.target.paths;
      return Array.isArray(paths) && paths.every((p) => typeof p === "string")
        ? paths
        : undefined;
    }
  }
  return [scan.scope];
}

function priority(role: string | null) {
  return role === "root_control"
    ? 0
    : role?.toLowerCase().includes("root_control")
      ? 1
      : 2;
}

/** Source previews never read live file contents. Undefined requests Python's
 * legacy scope reconstruction, filesystem witness, or platform checkout checks. */
export function sourceForScan(database: DatabaseSync, scanId: string) {
  if (process.platform === "win32") return;
  const statement = database.prepare(`
    SELECT target_inode, CAST(json_object('path',target_path, 'revision',target_revision,
      'generation',repository_generation,'scope',scope,'mode',mode,'diff',diff_target_kind,
      'snapshot',target_snapshot_digest,'scopes',source_scopes_json,'recipe',recipe_json
    ) AS BLOB) AS data FROM scans WHERE id=?`);
  statement.setReadBigInts(true);
  const row = statement.get(scanId);
  if (!row) return;
  const decoder = new TextDecoder(databaseEncoding(database), {
    fatal: true,
    ignoreBOM: true,
  });
  let scan: Scan;
  try {
    scan = JSON.parse(decoder.decode(row.data as Uint8Array)) as Scan;
  } catch {
    return;
  }
  const requested = requestedPaths(scan);
  if (!requested || resolve(scan.path) !== scan.path) return;
  const unavailable = {
    absolutePath: (_path: string) => undefined,
    excerpt: (_locations: Location[]) => null,
  };
  if (row.target_inode === null) return unavailable;
  try {
    const metadata = statSync(scan.path, {
      bigint: true,
      throwIfNoEntry: false,
    });
    if (!metadata?.isDirectory() || resolvedPathText(scan.path) !== scan.path)
      return unavailable;
    const inode = BigInt.asUintN(64, metadata.ino);
    if (
      row.target_inode !==
      (inode < 1n << 63n ? inode : "stat:" + inode.toString(16))
    )
      return unavailable;
  } catch {
    return;
  }
  let uncertain = false;
  function absolutePath(path: string) {
    if (!parts(path)) return;
    try {
      const resolved = resolvedPathText(join(scan.path, path), false);
      const value = relative(scan.path, resolved);
      if (value === ".." || value.startsWith("../")) return;
      if (resolved.isWellFormed()) return resolved;
    } catch {
      // Python's non-strict resolver can follow dangling links.
    }
    uncertain = true;
  }
  let read: ReturnType<typeof objectReader> | undefined;
  function excerpt(locations: Location[]) {
    if (uncertain) return;
    if (
      !locations.length ||
      scan.revision === "unversioned" ||
      (scan.snapshot !== null && scan.snapshot !== clean) ||
      scan.diff === "working_tree" ||
      (scan.mode === "diff" && scan.diff !== "commit" && scan.diff !== "range")
    )
      return null;
    const candidates = locations.filter(
      (location) => absolutePath(location.path) !== undefined,
    );
    if (uncertain) return;
    if (!candidates.length) return null;
    if (!read) {
      if (!scan.scopes || !scan.generation) return;
      const scopes = savedScopes(scan.scopes, scan.revision, requested!);
      if (!scopes) return;
      if (!scopes.length) return null;
      const scope = repositoryScope(database, scan.path, decoder);
      if (!scope?.checkout || scope.generation !== scan.generation) return;
      read = objectReader(scope.checkout.git, scope.checkout.root, scopes);
    }
    candidates.sort((a, b) => priority(a.role) - priority(b.role));
    for (const location of candidates) {
      const result = read(location);
      if (result !== null) return result;
    }
    return null;
  }
  return {
    absolutePath,
    excerpt(locations: Location[]) {
      try {
        return excerpt(locations);
      } catch {
        return;
      }
    },
  };
}
