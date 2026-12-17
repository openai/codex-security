import {
  basename,
  dirname,
  join,
  relative,
  isAbsolute,
  sep,
  win32,
} from "node:path";
import { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { compareCodePoints } from "../helpers/json";
import { isRecord } from "../record";
import { iterateRows } from "./sqlite-rows";
import { rolloutLines, rolloutPath } from "./rollout-files";
import { resolveScanId, scanThreads, threads } from "./scan-thread";
import { previousSibling } from "./scan-archive";
import { parseUsageJson, timestamp } from "./usage-values";

export interface UsageScan {
  id: string;
  mode: string;
  startedAt: string;
  completedAt: string | null;
  dedicated: boolean;
  scanDir: string;
  owner: string | null;
  continuation: string | null;
  parents: Set<string>;
  roots: Set<string>;
  directories: Map<string, boolean>;
  warnings: Set<string>;
}

export interface Session {
  threadId: string;
  parentThreadId?: string;
  path: string;
}

export const usageRequest = z.object({
  scanId: z.string(),
  threadId: z.string(),
  validationThreadId: z.union([z.string(), z.array(z.string())]).optional(),
});
export type UsageRequest = z.infer<typeof usageRequest>;

export function usageScan(
  db: DatabaseSync,
  state: string,
  request: UsageRequest,
): UsageScan {
  const id = resolveScanId(db, request.scanId);
  const row = db
    .prepare(
      `
    SELECT json_object('mode', mode, 'scanDir', scan_dir, 'startedAt', started_at,
      'completedAt', completed_at) AS scan, recipe_json FROM scans WHERE id = ?
  `,
    )
    .get(id);
  if (!row) throw new Error("Codex Security scan not found.");
  const data = JSON.parse(String(row.scan));
  const { owners, workers, dedicated } = scanThreads(db, id);
  const [continuation, owner] = owners;
  // Explicit sessions are required even before their cwd is indexed.
  const additional = request.validationThreadId ?? [];
  const parents = threads([
    request.threadId,
    ...owners,
    ...(typeof additional === "string" ? [additional] : additional),
  ]);
  const roots = threads([...parents, ...workers]);
  const warnings = new Set<string>();
  const directories = new Map<string, boolean>();
  if (data.mode === "deep") {
    if (
      db
        .prepare(
          "SELECT 1 FROM deep_scan_runs WHERE scan_id=? AND worker_usage_gap=1",
        )
        .get(id)
    )
      warnings.add("worker_thread_unavailable");
    const artifacts = join(data.scanDir, "artifacts");
    directories.set(join(artifacts, "deep_discovery"), false);
    for (const worker of db
      .prepare(
        `
        SELECT kind, json_quote(artifact_dir) AS directory, attempt,
          started_at IS NOT NULL AND started_at != '' AS started,
          sdk_thread_id IS NOT NULL AND sdk_thread_id != '' AS identified
        FROM deep_scan_workers WHERE scan_id = ? AND kind IN ('discovery', 'dedup')
      `,
      )
      .all(id)) {
      const missing = !!worker.started && !worker.identified;
      if (missing && Number(worker.attempt) > 1)
        warnings.add("worker_thread_unavailable");
      if (worker.kind === "dedup") directories.set(artifacts, false);
      else if (!worker.identified || worker.attempt !== 1)
        directories.set(JSON.parse(String(worker.directory)), missing);
    }
  } else if (
    typeof row.recipe_json === "string" &&
    row.recipe_json.includes('"leadSources"')
  ) {
    const recipe = JSON.parse(row.recipe_json);
    if (recipe.leadSources?.length) {
      // Independent review and validation attempts have no spawn edges.
      directories.set(join(state, "lead-review-" + id), false);
      if (recipe.validationMode === "custom")
        directories.set(join(data.scanDir, "artifacts"), false);
    }
  }
  return {
    id,
    ...data,
    owner,
    continuation,
    dedicated,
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
  SELECT json_array(parent, child, cycle, rollout_path) AS session
  FROM children LEFT JOIN threads ON threads.id = child ORDER BY depth, child`;

async function sessionCreatedAt(path: string, id: string) {
  for await (const line of rolloutLines(path, false)) {
    const event = parseUsageJson(line);
    if (
      !isRecord(event) ||
      event.type !== "session_meta" ||
      !isRecord(event.payload)
    )
      return;
    const meta = event.payload;
    if ((meta.id || meta.session_id) === id) return timestamp(meta.timestamp);
    return;
  }
  throw new Error("Missing session header.");
}

// The archive moved, but a rollout's recorded working directory did not.
// Admit the original sibling only if a bound session or worker identifies it.
function directorySources(
  db: DatabaseSync,
  { directories, roots, scanDir }: UsageScan,
) {
  const sources = new Map(
    [...directories.keys()].map((dir) => [dir, new Set([dir])]),
  );
  if (!basename(scanDir).includes(".previous-")) return sources;
  const bound = new Set(
    db
      .prepare(
        "SELECT DISTINCT cwd FROM threads WHERE cwd IS NOT NULL AND id IN (SELECT value FROM json_each(?))",
      )
      .all(JSON.stringify([...roots]))
      .map((row) => workerPath(String(row.cwd))),
  );
  const inside = (base: string, path: string) => {
    const suffix = relative(base, path);
    return (
      !isAbsolute(suffix) && suffix !== ".." && !suffix.startsWith(".." + sep)
    );
  };
  const boundPaths = new Set([...bound].map(workerDirectory));
  const candidates = new Set<string>();
  for (const path of [...bound, ...directories.keys()]) {
    if (path.split(sep).includes("..") || !inside(dirname(scanDir), path))
      continue;
    const name = relative(dirname(scanDir), path).split(sep)[0];
    const original = join(dirname(scanDir), name);
    // Keep the original spelling for archives named with a basename hash.
    if (
      previousSibling(original, scanDir) ||
      (process.platform === "win32" &&
        previousSibling(workerDirectory(original), workerDirectory(scanDir)))
    )
      candidates.add(original);
  }
  for (const original of candidates) {
    const aliases = new Map(
      [...directories.keys()]
        .filter((path) => inside(scanDir, path))
        .map((path) => [join(original, relative(scanDir, path)), path]),
    );
    if (
      !boundPaths.has(workerDirectory(original)) &&
      ![...aliases.keys()].some((path) =>
        boundPaths.has(workerDirectory(path)),
      ) &&
      ![...directories.keys()].some((path) => inside(original, path))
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
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    db.exec("PRAGMA busy_timeout=1000; PRAGMA query_only=ON");
    const session = db.prepare(
      "SELECT json_quote(rollout_path) AS path FROM threads WHERE id=?",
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
          db.function("worker_directory", { deterministic: true }, (value) =>
            typeof value === "string" ? workerDirectory(value) : null,
          );
          // Older Node SQLite versions truncate text at embedded NULs.
          column = "instr(cwd, char(0)) = 0 AND worker_directory(cwd)";
        }
        const byDirectory = db.prepare(`
          SELECT json_quote(id) AS id FROM threads WHERE ${column} = ?
            AND created_at >= ? AND created_at <= ? ORDER BY id
        `);
        sources = directorySources(db, scan);
        for (const cwd of [...sources.keys()].sort(compareCodePoints)) {
          if (directories.get(cwd)) unmatched.add(cwd);
          for (const row of byDirectory.all(
            workerDirectory(cwd),
            started / 1_000_000n,
            ended / 1_000_000n,
          ))
            rootIds.set(JSON.parse(String(row.id)), cwd);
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
      const path = rolloutPath(JSON.parse(String(row.path)));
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
      sessions.set(id, { threadId: id, path });
      for (const row of iterateRows(children, [id])) {
        const [parent, child, cycle, file] = JSON.parse(String(row.session));
        if (typeof child !== "string" || typeof parent !== "string") {
          warnings.add("thread_lineage_incomplete");
          continue;
        }
        if (cycle) unavailable(child, "thread_lineage_cycle");
        else if (!sessions.has(child)) {
          const path = rolloutPath(file);
          if (!path) unavailable(child, "rollout_unavailable");
          else
            sessions.set(child, {
              threadId: child,
              parentThreadId: parent,
              path,
            });
        }
      }
    }
    if (unmatched.size) warnings.add("worker_thread_unavailable");
    return { sessions, missing };
  } finally {
    db.close();
  }
}
