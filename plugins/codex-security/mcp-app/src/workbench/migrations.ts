import type { DatabaseSync } from "node:sqlite";
import history from "../../../shared/workbench-migrations.json" with { type: "json" };
import repairPlan from "../../../shared/workbench-history-repairs.json" with { type: "json" };
import { parseJson, stringifyJson } from "../helpers/json.ts";
import { transaction } from "./transaction.ts";
import {
  backfillTargets,
  canRepairRepositoryIdentities,
  canUpgradeLinuxGenerations,
} from "./repository-migrations.ts";
export { stableTargetId } from "./repository-migrations.ts";

const repairHistory = JSON.stringify(history);

export interface Migration {
  version: number;
  name: string;
  statements: readonly string[];
}

// A new shared migration can require a Python backfill in addition to its SQL.
// Review each version before letting Node record that it was applied.
export const migrations: readonly Migration[] = history.filter(
  ({ version }) => version <= 72 || (version >= 81 && version <= 83),
);
const migration = (version: number) =>
  migrations.find((item) => item.version === version)!;

function columns(database: DatabaseSync, table: string): Set<string> {
  return new Set(
    database
      .prepare(`PRAGMA table_info(${table})`)
      .all()
      .map((row) => String(row.name)),
  );
}

function addColumn(database: DatabaseSync, statement: string): boolean {
  const [, table, column] = /^ALTER TABLE\s+(\w+)\s+ADD COLUMN\s+(\w+)/u.exec(
    statement,
  )!;
  if (columns(database, table).has(column)) return false;
  database.exec(statement);
  return true;
}

function applyRepairStatement(database: DatabaseSync, statement: string): void {
  if (statement.startsWith("ALTER TABLE ")) addColumn(database, statement);
  else
    database.exec(
      statement.replace(
        /^CREATE (UNIQUE INDEX|INDEX|TABLE|TRIGGER) /u,
        "CREATE $1 IF NOT EXISTS ",
      ),
    );
}

function repairSchema(database: DatabaseSync, version: number): void {
  for (const statement of migration(version).statements)
    applyRepairStatement(database, statement);
}

function normalizeHistory(database: DatabaseSync): void {
  for (const query of repairPlan) {
    for (const { operation, value } of database
      .prepare(query.join("\n"))
      .all({ ":history": repairHistory })) {
      if (operation === "error") throw new Error(String(value));
      if (operation === "additive") repairSchema(database, Number(value));
      else if (operation === "column") addColumn(database, String(value));
      else if (operation === "timestamp")
        database.prepare(String(value)).run(new Date().toISOString());
      else database.exec(String(value));
    }
  }
}

function repairDeepScan(database: DatabaseSync): void {
  const scanColumns = columns(database, "scans");
  const missingOwner = !scanColumns.has("deep_scan_owner_thread_id");
  const existing = new Set(
    database
      .prepare(
        "SELECT name FROM sqlite_master WHERE name LIKE 'deep_scan_%' OR name = 'scans_one_running_deep_per_owner_target'",
      )
      .all()
      .map((row) => row.name),
  );
  const expected = [
    "scans_one_running_deep_per_owner_target",
    "deep_scan_runs",
    "deep_scan_workers",
    "deep_scan_workers_completion_sequence",
    "deep_scan_workers_by_scan_status",
    "deep_scan_dedup_inputs",
  ];
  if (!missingOwner && expected.every((name) => existing.has(name))) return;
  for (const statement of migration(11).statements) {
    if (statement.startsWith("UPDATE scans") && !missingOwner) continue;
    applyRepairStatement(database, statement);
    if (
      statement.startsWith("UPDATE scans") &&
      scanColumns.has("continuation_thread_id")
    ) {
      database.exec(
        "UPDATE scans SET deep_scan_owner_thread_id = continuation_thread_id WHERE mode = 'deep' AND status = 'running' AND continuation_thread_id IS NOT NULL",
      );
    }
  }
}

function repairStableTargets(
  database: DatabaseSync,
  recordedRepository: boolean,
): boolean {
  const existing = database
    .prepare(
      "SELECT name FROM sqlite_master WHERE name IN ('security_targets', 'scans_by_target')",
    )
    .all();
  const workspaceColumns = columns(database, "workspaces");
  if (
    workspaceColumns.has("target_id") &&
    columns(database, "scans").has("target_id") &&
    existing.length === 2
  ) {
    const validated = workspaceColumns.has("target_path_unvalidated")
      ? "target_path_unvalidated = 0 AND "
      : "";
    return Boolean(
      database
        .prepare(
          `
          SELECT EXISTS (
            SELECT 1 FROM workspaces
            WHERE (target_id IS NOT NULL OR (${validated}target_path IS NOT NULL))
              AND NOT EXISTS (SELECT 1 FROM security_targets WHERE id = workspaces.target_id)
          ) OR EXISTS (
            SELECT 1 FROM (SELECT DISTINCT target_id FROM scans) AS scans
            WHERE NOT EXISTS (SELECT 1 FROM security_targets WHERE id = scans.target_id)
          ) AS missing`,
        )
        .get()!.missing,
    );
  }
  for (const statement of migration(16).statements) {
    // A missing index or workspace column may be Python's only signal to
    // backfill an already recorded 67. Restore just what later SQL needs.
    if (
      recordedRepository &&
      !statement.startsWith("CREATE TABLE ") &&
      !statement.startsWith("ALTER TABLE scans")
    )
      continue;
    applyRepairStatement(database, statement);
  }
  return true;
}

type CompletionTime = { second: number; fraction: string };

function completionTime(value: unknown): CompletionTime | "legacy" | null {
  if (typeof value !== "string") return null;
  const match =
    /^(\d{4}-\d\d-\d\d)[Tt ](\d\d:\d\d:\d\d)(?:\.(\d+))?([Zz]|[+-]\d\d:\d\d)$/u.exec(
      value,
    );
  if (!match) {
    // Older datetime.fromisoformat inputs can have compact or fractional
    // offsets. Leave their order to Python instead of guessing with Date.parse.
    return /^\d{4}.{6,}(?:[Zz]|[+-][\d:.,]+)$/su.test(value) ? "legacy" : null;
  }
  const [, date, clock, fraction = "", zone] = match;
  const local = date + "T" + clock;
  const millis = Date.parse(local + "Z");
  if (
    !Number.isFinite(millis) ||
    date.startsWith("0000") ||
    !new Date(millis).toISOString().startsWith(local)
  )
    return null;
  const minutes =
    zone.length === 1
      ? 0
      : Number(zone.slice(1, 3)) * 60 + Number(zone.slice(4));
  if (minutes >= 24 * 60) return null;
  return {
    second: millis / 1000 + (zone[0] === "-" ? minutes : -minutes) * 60,
    fraction: fraction.replace(/0+$/u, ""),
  };
}

type Completion = CompletionTime & { id: string };

function compareCompletion(left: Completion, right: Completion) {
  return (
    left.second - right.second ||
    (left.fraction < right.fraction
      ? -1
      : left.fraction > right.fraction
        ? 1
        : 0) ||
    Buffer.compare(Buffer.from(left.id), Buffer.from(right.id))
  );
}

function completionOrder(database: DatabaseSync): string[] | undefined {
  const sequence = columns(database, "scans").has("completion_sequence");
  const select =
    "SELECT id, started_at, completed_at FROM scans WHERE status='complete'";
  const pending = database
    .prepare(select + (sequence ? " AND completion_sequence IS NULL" : ""))
    .all();
  if (!pending.length) return [];
  const recorded = sequence
    ? database
        .prepare(
          select +
            " AND completion_sequence IS NOT NULL ORDER BY completion_sequence",
        )
        .all()
    : [];
  const times = (rows: typeof pending) => {
    const result: Completion[] = [];
    for (const row of rows) {
      const time = completionTime(row.completed_at) ??
        completionTime(row.started_at) ?? { second: 0, fraction: "" };
      if (time === "legacy") return;
      result.push({ ...time, id: String(row.id) });
    }
    return result;
  };
  const sorted = times(pending)?.sort(compareCompletion);
  const ordered = times(recorded);
  if (!sorted || !ordered) return;
  // Preserve recorded order even across a clock rollback. Merge unsequenced
  // completions before the first recorded scan with a later completion time.
  const ids: string[] = [];
  let at = 0;
  for (const row of ordered) {
    while (at < sorted.length && compareCompletion(sorted[at], row) <= 0)
      ids.push(sorted[at++].id);
    ids.push(row.id);
  }
  while (at < sorted.length) ids.push(sorted[at++].id);
  return ids;
}

function repairRepositorySchema(
  database: DatabaseSync,
  backfill: boolean,
): boolean {
  if (!canRepairRepositoryIdentities(database, backfill)) return false;
  const order = completionOrder(database);
  if (!order) return false;
  repairSchema(database, 67);
  if (order.length) {
    database.exec(
      "UPDATE scans SET completion_sequence = NULL WHERE status='complete'",
    );
    const maximum = database.prepare(
      "SELECT COALESCE(MAX(completion_sequence), 0) AS value FROM scans",
    );
    maximum.setReadBigInts(true);
    let sequence = maximum.get()!.value as bigint;
    const update = database.prepare(
      "UPDATE scans SET completion_sequence=? WHERE id=?",
    );
    update.setReadBigInts(true);
    for (const id of order) update.run(++sequence, id);
  }
  return true;
}

function migrateWorkflowResults(database: DatabaseSync): void {
  const update = database.prepare(
    `UPDATE finding_workflows SET scan_error = ?, publish_error = ?, dedupe_error = ?,
    results_json = ? WHERE rowid = ?`,
  );
  const rows = database.prepare(
    "SELECT rowid, results_json FROM finding_workflows",
  );
  rows.setReadBigInts(true);
  // run() also returns the connection's last inserted row ID after an UPDATE.
  update.setReadBigInts(true);
  for (const row of rows.all()) {
    const { stages } = parseJson(String(row.results_json)) as {
      stages: Record<
        string,
        { error?: string; result?: unknown; pendingWrite?: unknown }
      >;
    };
    const results: Record<string, unknown> = {};
    for (const [stage, value] of Object.entries(stages)) {
      if ("result" in value) results[stage] = value.result;
    }
    if ("pendingWrite" in stages.dedupe)
      results.dedupePendingWrite = stages.dedupe.pendingWrite;
    // Keep diagnostic strings intact on older SQLite runtimes.
    update.run(
      stages.scan.error ?? null,
      stages.publish.error ?? null,
      stages.dedupe.error ?? null,
      stringifyJson(results),
      row.rowid,
    );
  }
}

export function applyMigrations(
  database: DatabaseSync,
  selected: readonly Migration[] = migrations,
  immediate = false,
): void {
  transaction(database, immediate ? "BEGIN IMMEDIATE" : "BEGIN", () => {
    database.exec(
      "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)",
    );
    normalizeHistory(database);
    const applied = new Set(
      database
        .prepare("SELECT version FROM schema_migrations")
        .all()
        .map((row) => Number(row.version)),
    );
    const record = (item: Migration) => {
      if (!applied.has(item.version)) {
        database
          .prepare(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
          )
          .run(item.version, item.name, new Date().toISOString());
      }
    };
    let deferredTargets: Migration | undefined;
    let backfill = false;
    let repositoryReady = applied.has(67);
    for (const item of selected) {
      if (item.version === 6) {
        // Preserve the original one-line index declaration in sqlite_schema.
        for (const statement of migration(6).statements)
          applyRepairStatement(database, statement.replaceAll("\n", " "));
      } else if (item.version === 16) {
        backfill = repairStableTargets(database, applied.has(67));
        if (backfill && applied.has(67)) {
          deferredTargets = item;
          continue;
        }
      } else if (item.version === 67) {
        backfill ||=
          !applied.has(67) ||
          !columns(database, "security_targets").has("repository_identity") ||
          !database
            .prepare(
              "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'security_targets_by_repository_identity'",
            )
            .get();
        repositoryReady = repairRepositorySchema(database, backfill);
        if (!repositoryReady) {
          // A missing receipt, column or dangling target tells Python which
          // historical state still requires its repository discovery.
          backfill = false;
          continue;
        }
      } else if (item.version === 68 && !applied.has(68)) {
        if (!repositoryReady || !canUpgradeLinuxGenerations(database)) continue;
      } else if ([69, 70, 71, 81, 82, 83].includes(item.version)) {
        // These releases only add columns. Keep partially recorded previews.
        repairSchema(database, item.version);
      } else if (applied.has(item.version)) {
        if (
          [
            2, 12, 13, 26, 28, 31, 32, 42, 47, 50, 54, 55, 58, 59, 60, 61,
          ].includes(item.version)
        )
          repairSchema(database, item.version);
        else if (item.version === 11) repairDeepScan(database);
      } else {
        database.exec(item.statements.join("\n"));
        if (item.version === 38) migrateWorkflowResults(database);
      }
      record(item);
    }
    if (applied.has(27)) {
      const [threshold, count, backfillThreshold] = migration(27).statements;
      if (addColumn(database, threshold)) database.exec(backfillThreshold);
      addColumn(database, count);
    }
    if (backfill) {
      if (deferredTargets) {
        repairSchema(database, 16);
        record(deferredTargets);
      }
      for (const table of ["workspaces", "scans"]) {
        database.exec(`UPDATE ${table} SET target_id = NULL WHERE target_id IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM security_targets WHERE id = ${table}.target_id)`);
      }
      backfillTargets(database);
    }
  });
}
