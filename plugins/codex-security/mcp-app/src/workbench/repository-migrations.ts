import { macOwner } from "./mac-history.ts";
import { hash } from "node:crypto";
import { parse, sep, resolve } from "node:path";
import { statSync } from "node:fs";
import { resolvedPathText } from "../helpers/helper-files.ts";
import {
  checkoutBoundaries,
  gitGeneration,
  filesystemId,
  launchBoundary,
  pluginLaunch,
  repositoryTools,
} from "./git-generation.ts";
import { historicalTime } from "./completion-time.ts";
import type { DatabaseSync } from "node:sqlite";

function hasColumn(database: DatabaseSync, table: string, column: string) {
  return !!database
    .prepare("SELECT 1 FROM pragma_table_info(?) WHERE name = ?")
    .get(table, column);
}

function validatedWorkspace(database: DatabaseSync): string {
  return hasColumn(database, "workspaces", "target_path_unvalidated")
    ? " AND target_path_unvalidated = 0"
    : "";
}

// A missing historical checkout boundary prevents safe PATH discovery.
// Explicitly selected tools are still verified against live checkout roots.
function migrationTools(database: DatabaseSync) {
  const configured = process.env.CODEX_SECURITY_GIT;
  const known = hasColumn(database, "security_targets", "git_checkout_root");
  if (!configured && !known) return;
  const targets = database
    .prepare(
      `SELECT current_path, ${known ? "git_checkout_root" : "NULL"} AS root FROM security_targets`,
    )
    .all();
  const roots = new Set<string>();
  const paths = new Set<string>(launchBoundary());
  for (const target of targets) {
    if (target.root) roots.add(String(target.root));
    else if (!configured) return;
    paths.add(String(target.current_path));
  }
  if (hasColumn(database, "workspaces", "rejected_checkout_roots_json")) {
    for (const row of database
      .prepare(
        "SELECT DISTINCT value FROM workspaces, json_each(rejected_checkout_roots_json)",
      )
      .all()) {
      if (typeof row.value !== "string") return;
      roots.add(row.value);
    }
  }
  for (const row of database
    .prepare(
      "SELECT target_path FROM workspaces WHERE target_path IS NOT NULL UNION SELECT target_path FROM scans",
    )
    .all()) {
    if (!configured && !paths.has(String(row.target_path))) return;
    paths.add(String(row.target_path));
  }
  try {
    for (const path of new Set([...paths, ...roots]))
      for (const spelling of new Set([
        resolve(path),
        resolvedPathText(path, false),
      ]))
        for (const root of checkoutBoundaries(spelling)) roots.add(root);
    // Not its enclosing checkouts, which can hold the installed Git.
    for (const root of pluginLaunch()) roots.add(root);
    return repositoryTools(roots, false);
  } catch {
    // No generation can be authenticated without a trusted tool chain.
  }
}

type Generation = NonNullable<ReturnType<typeof gitGeneration>>;

export function historyPredates(identity: Generation, timestamps: unknown[]) {
  return timestamps.every((value) => {
    const time = historicalTime(value);
    return (
      time !== null &&
      identity.predates(
        BigInt(time.second) * 1_000_000_000n +
          BigInt(time.fraction.slice(0, 9).padEnd(9, "0")),
      )
    );
  });
}

function repositoryEvidence(database: DatabaseSync, preview: boolean) {
  const tools = migrationTools(database);
  const scans = database.prepare(
    `SELECT target_device, target_inode, started_at, created_at, target_revision, ${preview ? "NULL" : "repository_generation"} AS generation FROM scans WHERE target_id = ? OR target_path = ?`,
  );
  scans.setReadBigInts(true);
  return (id: string, path: string) => {
    if (!tools) return;
    const metadata = statSync(path, { bigint: true, throwIfNoEntry: false });
    if (!metadata?.isDirectory()) return;
    const identity = gitGeneration(path, tools.git, tools.stat, false);
    if (!identity) return;
    const rows = scans.all(id, path);
    const strict = rows.every(
      (row) =>
        row.target_device === filesystemId(metadata.dev) &&
        row.target_inode === filesystemId(metadata.ino),
    );
    const generations = new Set(
      rows.map((row) => row.generation).filter((g) => g !== null),
    );
    const timestamps = rows.flatMap((row) => [row.started_at, row.created_at]);
    return { identity, strict, generations, timestamps, rows };
  };
}

/** Early previews recorded a path digest without an object-directory generation.
 * Authenticate the original binding before adding the generation column. */
export function normalizePreviewIdentities(database: DatabaseSync) {
  if (
    !hasColumn(database, "security_targets", "repository_identity") ||
    hasColumn(database, "scans", "repository_generation") ||
    !database
      .prepare(
        "SELECT 1 FROM schema_migrations WHERE version=67 AND name='persist repository identities'",
      )
      .get()
  )
    return;
  const read = repositoryEvidence(database, true);
  const targets = database
    .prepare(
      "SELECT id,current_path,created_at,repository_identity FROM security_targets WHERE repository_identity IS NOT NULL",
    )
    .all();
  const anchors = new Map<string, Generation>();
  const states = targets.map((target) => {
    const stored = String(target.repository_identity);
    const evidence = read(String(target.id), String(target.current_path));
    if (evidence?.strict) {
      const { identity } = evidence;
      if (
        [identity.generation, identity.previous, identity.legacy].includes(
          stored,
        )
      )
        anchors.set(stored, identity);
    }
    return { target, stored, evidence };
  });
  const update = database.prepare(
    "UPDATE security_targets SET repository_identity=? WHERE id=? AND repository_identity=?",
  );
  for (const { target, stored, evidence } of states) {
    const anchor = anchors.get(stored);
    const identity = anchor ?? evidence?.identity;
    const timestamps =
      evidence?.timestamps ??
      database
        .prepare(
          "SELECT started_at,created_at FROM scans WHERE target_id=? OR target_path=?",
        )
        .all(target.id, target.current_path)
        .flatMap((row) => [row.started_at, row.created_at]);
    let replacement: string | null = null;
    if (
      identity &&
      historyPredates(
        identity,
        timestamps.length ? timestamps : [target.created_at],
      )
    ) {
      if (anchor) replacement = stored;
      else if (evidence?.strict && identity.matchesPreview(stored))
        replacement = identity.legacy;
    }
    if (replacement !== stored) update.run(replacement, target.id, stored);
  }
}

/** Convert a v2 digest only when the live checkout and its strict scan owners
 * authenticate the old device and inode evidence. A verified digest also
 * identifies matching linked worktrees with the same repository scope. */
export function upgradeRepositoryGenerations(database: DatabaseSync) {
  const targets = database
    .prepare(
      `SELECT id,current_path,repository_identity FROM security_targets
    WHERE repository_identity GLOB 'repository_sha256_*' OR EXISTS (
      SELECT 1 FROM scans WHERE (scans.target_id=security_targets.id OR scans.target_path=security_targets.current_path)
      AND repository_generation GLOB 'repository_sha256_*')`,
    )
    .all();
  if (!targets.length) return;
  const read = repositoryEvidence(database, false);
  for (const target of targets) {
    const evidence = read(String(target.id), String(target.current_path));
    if (!evidence?.strict) continue;
    const { identity, generations, rows } = evidence;
    if (identity.generation === identity.previous) continue;
    if (
      process.platform === "darwin" &&
      !generations.has(identity.previous) &&
      target.repository_identity !== identity.previous
    )
      continue;
    const known = [identity.previous, identity.generation];
    if (
      generations.size > 1 ||
      [...generations].some((generation) => !known.includes(String(generation)))
    )
      continue;
    if (
      target.repository_identity !== null &&
      !known.includes(String(target.repository_identity))
    )
      continue;
    if (
      target.repository_identity === null &&
      generations.size === 0 &&
      !historyPredates(
        identity,
        rows
          .filter((row) => row.target_revision !== "unversioned")
          .flatMap((row) => [row.started_at, row.created_at]),
      )
    )
      continue;
    database
      .prepare(
        "UPDATE security_targets SET repository_identity=? WHERE repository_identity=?",
      )
      .run(identity.generation, identity.previous);
    database
      .prepare(
        "UPDATE scans SET repository_generation=? WHERE repository_generation=?",
      )
      .run(identity.generation, identity.previous);
  }
}

export function upgradeMacVolumes(database: DatabaseSync) {
  const targets = database
    .prepare(
      `SELECT id,current_path,repository_identity FROM security_targets
       WHERE repository_identity GLOB 'repository_sha256_*' OR EXISTS (
         SELECT 1 FROM scans WHERE target_id=security_targets.id AND repository_generation GLOB 'repository_sha256_*')`,
    )
    .all();
  if (!targets.length) return;
  const tools = migrationTools(database);
  if (!tools) return;
  for (const target of targets) {
    const path = String(target.current_path);
    const live = gitGeneration(path, tools.git, tools.stat);
    if (live?.volumes)
      macOwner(
        database,
        String(target.id),
        path,
        target.repository_identity as string | null,
        live,
      )?.upgrade?.();
  }
}

export function stableTargetId(path: string): string {
  return "target_sha256_" + hash("sha256", "local-workspace\0" + path);
}

// Match str(Path(path)) when hashing old rows. Resolving '..' could silently
// reassign scans beneath a symlink to a different checkout.
export function legacyTargetPath(path: string): string {
  if (sep === "\\") path = path.replaceAll("/", sep);
  const root =
    sep === "/" && /^\/\/(?!\/)/u.test(path) ? "//" : parse(path).root;
  const parts = path
    .slice(root.length)
    .split(sep)
    .filter((part) => part && part !== ".");
  // pathlib gives a UNC share root a trailing separator even when omitted.
  if (root.startsWith("\\\\") && !root.endsWith(sep)) return root + sep;
  return root + parts.join(sep) || ".";
}

// WindowsPath equality is case-insensitive, but the stable ID hashes the
// original spelling. Use this comparison only after a primary-key conflict.
function samePath(left: string, right: string): boolean {
  return sep === "\\"
    ? left.toLowerCase() === right.toLowerCase()
    : left === right;
}

export function backfillTargets(database: DatabaseSync): void {
  const validated = validatedWorkspace(database);
  const targets = database
    .prepare(
      "SELECT target_path FROM workspaces WHERE target_path IS NOT NULL" +
        validated +
        " UNION SELECT target_path FROM scans",
    )
    .all();
  const lookup = database.prepare(
    "SELECT id FROM security_targets WHERE current_path = ?",
  );
  const insert = database.prepare(
    "INSERT OR IGNORE INTO security_targets (id, current_path, display_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
  );
  const updateWorkspaces = database.prepare(
    "UPDATE workspaces SET target_id = ? WHERE target_path = ? AND target_id IS NULL" +
      validated,
  );
  const updateScans = database.prepare(
    "UPDATE scans SET target_id = ? WHERE target_path = ? AND target_id IS NULL",
  );
  const identities = hasColumn(
    database,
    "security_targets",
    "repository_identity",
  );
  const bind = identities
    ? database.prepare(
        "UPDATE security_targets SET repository_identity=? WHERE id=?",
      )
    : undefined;
  const unscanned = identities
    ? database.prepare(
        "SELECT current_path FROM security_targets WHERE id=? AND NOT EXISTS (SELECT 1 FROM scans WHERE target_id=security_targets.id OR target_path=security_targets.current_path)",
      )
    : undefined;
  const touched = new Set<string>();
  for (const row of targets) {
    const path = String(row.target_path);
    let id = lookup.get(path)?.id;
    if (id === undefined) {
      const canonical = legacyTargetPath(path);
      id = stableTargetId(canonical);
      const timestamp = new Date().toISOString();
      const name = canonical === "." ? "" : parse(canonical).base;
      if (!insert.run(id, path, name, timestamp, timestamp).changes) {
        const existing = database
          .prepare("SELECT current_path FROM security_targets WHERE id = ?")
          .get(id);
        if (
          !existing ||
          !samePath(legacyTargetPath(String(existing.current_path)), canonical)
        )
          throw new Error(
            "The repository target changed while it was being registered.",
          );
      }
    }
    // Check the historical spelling before assigning a previously unbound scan.
    if (unscanned?.get(id)) touched.add(String(id));
    updateWorkspaces.run(id, path);
    updateScans.run(id, path);
  }
  if (!bind) return;
  const tools = migrationTools(database);
  const rows = database
    .prepare("SELECT id,current_path,repository_identity FROM security_targets")
    .all();
  for (const row of rows) {
    if (
      !touched.has(String(row.id)) &&
      (row.repository_identity !== null || !unscanned?.get(row.id))
    )
      continue;
    const generation =
      tools && gitGeneration(String(row.current_path), tools.git, tools.stat);
    bind.run(generation?.generation ?? null, row.id);
  }
}
