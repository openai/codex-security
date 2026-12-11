import { hash } from "node:crypto";
import { parse, sep } from "node:path";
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

/** A Linux v3 digest needs statvfs().f_fsid and both Git directory birth times.
 * Leave v2 -> v3 conversions to the workbench that can verify that evidence.
 */
export function canUpgradeLinuxGenerations(database: DatabaseSync): boolean {
  if (process.platform !== "linux") return true;
  for (const [table, column] of [
    ["security_targets", "repository_identity"],
    ["scans", "repository_generation"],
  ]) {
    if (
      hasColumn(database, table, column) &&
      database
        .prepare(
          `SELECT 1 FROM ${table} WHERE ${column} GLOB 'repository_sha256_*' LIMIT 1`,
        )
        .get()
    )
      return false;
  }
  return true;
}

/** Decide before adding repository_generation. Its absence tells the Python
 * workbench which pre-release identities still require authentication.
 */
export function canRepairRepositoryIdentities(
  database: DatabaseSync,
  backfill: boolean,
): boolean {
  if (
    !hasColumn(database, "scans", "repository_generation") &&
    hasColumn(database, "security_targets", "repository_identity") &&
    database
      .prepare(
        "SELECT 1 FROM schema_migrations WHERE version = 67 AND name = 'persist repository identities'",
      )
      .get() &&
    database
      .prepare(
        "SELECT 1 FROM security_targets WHERE repository_identity IS NOT NULL LIMIT 1",
      )
      .get()
  )
    return false;
  if (!backfill) return true;
  // Registration during backfill can also upgrade generations.
  if (!canUpgradeLinuxGenerations(database)) return false;

  // Python can bind or replace an unscanned target's identity, even when
  // registering a scan under another spelling of its current_path. Only
  // history by exact path or target ID prevents that checkout discovery.
  return !database
    .prepare(
      `
    WITH candidates(path) AS (
      SELECT target_path FROM workspaces WHERE target_path IS NOT NULL${validatedWorkspace(database)}
      UNION ALL
      SELECT current_path FROM security_targets
    )
    SELECT 1 FROM candidates
    LEFT JOIN security_targets AS target ON target.current_path = candidates.path
    WHERE NOT EXISTS (SELECT 1 FROM scans WHERE target_id = target.id)
      AND candidates.path NOT IN (SELECT target_path FROM scans)
    LIMIT 1
  `,
    )
    .get();
}

export function stableTargetId(path: string): string {
  return "target_sha256_" + hash("sha256", "local-workspace\0" + path);
}

// Match str(Path(path)) when hashing old rows. Resolving '..' could silently
// reassign scans beneath a symlink to a different checkout.
function targetPath(path: string): string {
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
  for (const row of targets) {
    const path = String(row.target_path);
    let id = lookup.get(path)?.id;
    if (id === undefined) {
      const canonical = targetPath(path);
      id = stableTargetId(canonical);
      const timestamp = new Date().toISOString();
      const name = canonical === "." ? "" : parse(canonical).base;
      if (!insert.run(id, path, name, timestamp, timestamp).changes) {
        const existing = database
          .prepare("SELECT current_path FROM security_targets WHERE id = ?")
          .get(id);
        if (
          !existing ||
          !samePath(targetPath(String(existing.current_path)), canonical)
        )
          throw new Error(
            "The repository target changed while it was being registered.",
          );
      }
    }
    updateWorkspaces.run(id, path);
    updateScans.run(id, path);
  }
}
