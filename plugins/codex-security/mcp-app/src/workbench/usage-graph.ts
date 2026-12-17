import { basename, dirname, join, sep, win32 } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { openSqliteDatabase } from "../sqlite";
import * as z from "zod/v4";
import { isWithin, relativeWithin } from "../trusted-executable";
import { compareCodePoints } from "../helpers/json";
import { iterateRows } from "./sqlite-rows";
import { rolloutLines, rolloutPath } from "./rollout-files";
import { sessionMetadata } from "./rollout-usage";
import {
  resolveScanId,
  scanThreads,
  threads,
  textColumn,
  scanTextReader,
  type SessionLinks,
} from "./scan-thread";
import { previousSibling } from "./scan-archive";
import { parseUsageJson, timestamp } from "./usage-values";

export type UsageScan = ReturnType<typeof usageScan>;

export interface Session {
  independent?: boolean;
  parentThreadId?: string;
  path: string;
}

export const usageRequest = z.object({
  scanId: z.string(),
  threadId: z.string(),
  validationThreadId: z.union([z.string(), z.array(z.string())]).optional(),
});
export type UsageRequest = z.infer<typeof usageRequest> & {
  sessionLinks?: SessionLinks;
};

export function usageScan(
  db: DatabaseSync,
  state: string,
  request: UsageRequest,
) {
  const id = resolveScanId(db, request.scanId);
  const row = db
    .prepare(
      `
    SELECT mode, ${textColumn("started_at")} AS started,
      ${textColumn("scan_dir")} AS scanDir, recipe_json FROM scans WHERE id = ?
  `,
    )
    .get(id);
  if (!row) throw new Error("Codex Security scan not found.");
  const mode = String(row.mode);
  const warnings = new Set<string>();
  const read = scanTextReader(db, warnings);
  const scanDir = read(row.scanDir);
  const { owners, workers, dedicated } = scanThreads(db, id, read);
  const [continuation, owner] = owners;
  // A live usage request can include threads outside the saved scan.
  if (request.sessionLinks)
    for (const thread of threads([...owners, ...workers]))
      request.sessionLinks.set(thread, null);
  // Explicit sessions are required even before their cwd is indexed.
  const additional = request.validationThreadId ?? [];
  const parents = threads([
    request.threadId,
    ...owners,
    ...(typeof additional === "string" ? [additional] : additional),
  ]);
  const roots = threads([...parents, ...workers]);
  const directories = new Map<string, boolean>();
  // Only a directory used for discovery can make the measurement incomplete.
  function addDirectory(path: string | null, required = false) {
    if (path) directories.set(path, required);
    else warnings.add("worker_directories_unavailable");
  }
  const artifacts = scanDir && join(scanDir, "artifacts");
  if (mode === "deep") {
    if (
      db
        .prepare(
          "SELECT 1 FROM deep_scan_runs WHERE scan_id=? AND worker_usage_gap=1",
        )
        .get(id)
    )
      warnings.add("worker_thread_unavailable");
    addDirectory(artifacts && join(artifacts, "deep_discovery"));
    for (const worker of db
      .prepare(
        `
        SELECT kind, ${textColumn("artifact_dir")} AS directory, attempt,
          started_at IS NOT NULL AND started_at != '' AS started,
          sdk_thread_id IS NOT NULL AND sdk_thread_id != '' AS identified
        FROM deep_scan_workers WHERE scan_id = ? AND kind IN ('discovery', 'dedup')
      `,
      )
      .all(id)) {
      const missing = !!worker.started && !worker.identified;
      if (missing && Number(worker.attempt) > 1)
        warnings.add("worker_thread_unavailable");
      if (worker.kind === "dedup") addDirectory(artifacts);
      else if (!worker.identified || worker.attempt !== 1)
        addDirectory(read(worker.directory), missing);
    }
  } else if (
    typeof row.recipe_json === "string" &&
    row.recipe_json.includes('"leadSources"')
  ) {
    const recipe = JSON.parse(row.recipe_json);
    if (Array.isArray(recipe.leadSources) && recipe.leadSources.length) {
      // Independent review and validation attempts have no spawn edges.
      if (recipe.leadSources.includes("dependencies"))
        addDirectory(join(state, "lead-review-" + id));
      if (recipe.validationMode === "custom") addDirectory(artifacts);
    }
  }
  return {
    id,
    mode,
    startedAt: read(row.started),
    scanDir,
    owner,
    continuation,
    dedicated,
    sharedOwners: owners.filter((id) => !dedicated || id !== continuation),
    parents,
    roots,
    directories,
    warnings,
  };
}

const descendantQuery = `
  WITH RECURSIVE children(depth, parent, child, ancestry, cycle) AS (
    SELECT 1, parent_thread_id, child_thread_id,
      '|' || parent_thread_id || '|' || child_thread_id || '|', parent_thread_id = child_thread_id
    FROM thread_spawn_edges WHERE parent_thread_id = ?
    UNION ALL
    SELECT depth+1, e.parent_thread_id, e.child_thread_id, ancestry || e.child_thread_id || '|',
      instr(ancestry, '|' || e.child_thread_id || '|') > 0
    FROM children JOIN thread_spawn_edges e ON e.parent_thread_id = child WHERE NOT cycle
  )
  SELECT ${textColumn("parent")} AS parentId, ${textColumn("child")} AS childId,
    cycle, ${textColumn("rollout_path")} AS path
  FROM children LEFT JOIN threads ON threads.id = child ORDER BY depth, child`;

async function sessionCreatedAt(path: string, id: string) {
  for await (const line of rolloutLines(path, false))
    return timestamp(sessionMetadata(parseUsageJson(line), id)?.timestamp);
  throw new Error("Missing session header.");
}

// The archive moved, but a rollout's recorded working directory did not.
// Admit the original sibling only if a bound session or worker identifies it.
function directorySources(
  db: DatabaseSync,
  { directories, roots, scanDir }: UsageScan,
  read: ReturnType<typeof scanTextReader>,
) {
  const sources = new Map(
    [...directories.keys()].map((dir) => [dir, new Set([dir])]),
  );
  if (!scanDir || !basename(scanDir).includes(".previous-")) return sources;
  const bound = new Set<string>();
  for (const row of db
    .prepare(
      `SELECT DISTINCT ${textColumn("cwd")} AS cwd FROM threads
     WHERE id IN (SELECT value FROM json_each(?))`,
    )
    .all(JSON.stringify([...roots]))) {
    const cwd = read(row.cwd, "worker_directories_unavailable");
    if (cwd && !cwd.includes("\0")) bound.add(workerPath(cwd));
  }
  const boundPaths = new Set([...bound].map(workerDirectory));
  const parent = dirname(scanDir);
  const candidates = new Set<string>();
  for (const path of [...bound, ...directories.keys()]) {
    if (path.split(sep).includes("..")) continue;
    const name = relativeWithin(parent, path)?.split(sep)[0];
    if (name === undefined) continue;
    const original = join(parent, name);
    // Keep the original spelling for archives named with a basename hash.
    if (
      previousSibling(original, scanDir) ||
      (process.platform === "win32" &&
        previousSibling(workerDirectory(original), workerDirectory(scanDir)))
    )
      candidates.add(original);
  }
  for (const original of candidates) {
    const aliases = new Map<string, string>();
    for (const path of directories.keys()) {
      const local = relativeWithin(scanDir, path);
      if (local !== undefined) aliases.set(join(original, local), path);
    }
    if (
      !boundPaths.has(workerDirectory(original)) &&
      ![...aliases.keys()].some((path) =>
        boundPaths.has(workerDirectory(path)),
      ) &&
      ![...directories.keys()].some((path) => isWithin(original, path))
    )
      continue;
    for (const [alias, path] of aliases) {
      const owners = sources.get(alias) ?? new Set<string>();
      owners.add(path);
      sources.set(alias, owners);
    }
  }
  return sources;
}

function workerPath(path: string) {
  if (process.platform !== "win32") return path;
  const normalized = win32.normalize(path);
  const value = normalized.toLowerCase().startsWith("\\\\?\\unc\\")
    ? "\\\\" + normalized.slice(8)
    : normalized.startsWith("\\\\?\\")
      ? normalized.slice(4)
      : normalized;
  return value.endsWith("\\") && value !== win32.parse(value).root
    ? value.slice(0, -1)
    : value;
}

function workerDirectory(path: string) {
  return process.platform === "win32" ? workerPath(path).toLowerCase() : path;
}

export async function discoverRollouts(
  path: string,
  scan: UsageScan,
  started: bigint,
  ended: bigint,
) {
  const { directories, roots, warnings } = scan;
  const db = openSqliteDatabase(path, { readOnly: true });
  try {
    db.exec("PRAGMA busy_timeout=1000; PRAGMA query_only=ON");
    const read = scanTextReader(db, warnings);
    const session = db.prepare(
      `SELECT ${textColumn("rollout_path")} AS path FROM threads WHERE id=?`,
    );
    const children = db.prepare(descendantQuery);
    const rootIds = new Map<string, string | undefined>(
      Array.from(roots, (id) => [id, undefined]),
    );
    const unmatched = new Set<string>();
    let sources = new Map<string, Set<string>>();
    if (directories.size) {
      const columns = db
        .prepare("PRAGMA table_info(threads)")
        .all()
        .map(({ name }) => name);
      if (!columns.includes("cwd") || !columns.includes("created_at"))
        warnings.add("worker_directories_unavailable");
      else {
        let column = "cwd";
        if (process.platform === "win32") {
          db.function("worker_directory", { deterministic: true }, (value) => {
            const cwd = read(value);
            return cwd && !cwd.includes("\0") ? workerDirectory(cwd) : null;
          });
          column = `worker_directory(${textColumn("cwd")})`;
        }
        const byDirectory = db.prepare(`
          SELECT ${textColumn("id")} AS id FROM threads WHERE ${column} = ?
            AND created_at >= ? AND created_at <= ? ORDER BY threads.id
        `);
        sources = directorySources(db, scan, read);
        for (const cwd of [...sources.keys()].sort(compareCodePoints)) {
          if (directories.get(cwd)) unmatched.add(cwd);
          for (const row of byDirectory.all(
            workerDirectory(cwd),
            started / 1_000_000n,
            ended / 1_000_000n,
          )) {
            const id = read(row.id, "worker_thread_unavailable");
            if (id !== null) rootIds.set(id, cwd);
          }
        }
      }
    }
    const sessions = new Map<string, Session>();
    const missing = new Set<string>();
    function unavailable(id: string, warning: string) {
      missing.add(id);
      warnings.add(warning);
    }
    const millisecond = started - (((started % 1000n) + 1000n) % 1000n);
    for (const [id, cwd] of rootIds) {
      const row = session.get(id);
      if (!row) {
        unavailable(id, "scan_root_unavailable");
        continue;
      }
      const path = rolloutPath(read(row.path));
      if (!path) {
        unavailable(id, "rollout_unavailable");
        continue;
      }
      if (!roots.has(id)) {
        try {
          const created = await sessionCreatedAt(path, id);
          if (
            created !== undefined &&
            (created < millisecond || created > ended)
          )
            continue;
        } catch {
          unavailable(id, "rollout_unavailable");
          continue;
        }
      }
      if (cwd !== undefined)
        for (const source of sources.get(cwd) ?? []) unmatched.delete(source);
      // A directory match is independently measurable. Preserve the spawn
      // edge for history whichever lookup encounters this session first.
      sessions.set(id, { ...sessions.get(id), path, independent: true });
      for (const row of iterateRows(children, [id])) {
        const parent = read(row.parentId);
        const child = read(row.childId);
        if (child === null || parent === null) {
          warnings.add("thread_lineage_incomplete");
          continue;
        }
        const known = sessions.get(child);
        if (row.cycle) unavailable(child, "thread_lineage_cycle");
        else if (known) known.parentThreadId ??= parent;
        else {
          const path = rolloutPath(read(row.path));
          if (!path) unavailable(child, "rollout_unavailable");
          else sessions.set(child, { parentThreadId: parent, path });
        }
      }
    }
    if (unmatched.size) warnings.add("worker_thread_unavailable");
    return { sessions, missing };
  } finally {
    db.close();
  }
}
