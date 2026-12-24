import type { DatabaseSync } from "node:sqlite";
import history from "../../../shared/workbench-migrations.json" with { type: "json" };
import repairPlan from "../../../shared/workbench-history-repairs.json" with { type: "json" };
import {
  parseJson,
  requireFiniteNumbers,
  stringifyJson,
} from "../helpers/json.ts";
import { transaction } from "./transaction.ts";
import {
  backfillTargets,
  normalizePreviewIdentities,
  upgradeRepositoryGenerations,
  upgradeMacVolumes,
} from "./repository-migrations.ts";
import { tableColumns } from "./sqlite-rows.ts";
import { completionKey } from "./scan-summary.ts";

const repairHistory = JSON.stringify(history, ["version", "name"]);

export interface Migration {
  version: number;
  name: string;
  statements: readonly string[];
}

// A new shared migration can require a data backfill in addition to its SQL.
// Review each version before letting Node record that it was applied.
export const migrations: readonly Migration[] = history.filter(
  ({ version }) =>
    version <= 72 ||
    version === 78 ||
    (version >= 81 && version <= 87) ||
    version === 89 ||
    version === 90 ||
    version === 91 ||
    version === 92 ||
    version === 93 ||
    version === 94,
);
const migration = (version: number) =>
  migrations.find((item) => item.version === version)!;

function addColumn(database: DatabaseSync, statement: string): boolean {
  const [, table, column] = /^ALTER TABLE\s+(\w+)\s+ADD COLUMN\s+(\w+)/u.exec(
    statement,
  )!;
  if (tableColumns(database, table).has(column)) return false;
  database.exec(statement);
  return true;
}

function applyRepairStatement(database: DatabaseSync, statement: string): void {
  if (statement.startsWith("ALTER TABLE ")) addColumn(database, statement);
  else
    database.exec(
      statement.replace(
        /^CREATE (UNIQUE INDEX|INDEX|TABLE|TRIGGER) (?!IF NOT EXISTS )/u,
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
      if (operation === "repair") repairSchema(database, Number(value));
      else if (operation === "column") addColumn(database, String(value));
      else if (operation === "timestamp")
        database.prepare(String(value)).run(new Date().toISOString());
      else database.exec(String(value));
    }
  }
}

function repairDeepScan(database: DatabaseSync): void {
  const [owner, assign, ...schema] = migration(11).statements;
  if (addColumn(database, owner)) {
    database.exec(assign);
    if (tableColumns(database, "scans").has("continuation_thread_id"))
      database.exec(
        "UPDATE scans SET deep_scan_owner_thread_id = continuation_thread_id WHERE mode = 'deep' AND status = 'running' AND continuation_thread_id IS NOT NULL",
      );
  }
  for (const statement of schema) applyRepairStatement(database, statement);
}

function repairStableTargets(database: DatabaseSync): boolean {
  const existing = database
    .prepare(
      "SELECT name FROM sqlite_master WHERE name IN ('security_targets', 'scans_by_target')",
    )
    .all();
  const workspaceColumns = tableColumns(database, "workspaces");
  if (
    workspaceColumns.has("target_id") &&
    tableColumns(database, "scans").has("target_id") &&
    existing.length === 2
  ) {
    const validated = workspaceColumns.has("target_path_unvalidated")
      ? "target_path_unvalidated = 0 AND "
      : "";
    const missing = database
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
      .get()!.missing;
    if (!missing) return false;
  } else {
    repairSchema(database, 16);
  }
  // Migration 34 copies scan target IDs into finding_repositories.
  database.exec(`UPDATE scans SET target_id = NULL WHERE target_id IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM security_targets WHERE id = scans.target_id)`);
  return true;
}

function completionOrder(database: DatabaseSync): string[] {
  function completions(filter: string) {
    return database
      .prepare(
        "SELECT id, started_at, completed_at FROM scans WHERE status='complete' AND completion_sequence " +
          filter,
      )
      .all()
      .map((row) => ({
        id: String(row.id),
        time: completionKey(row.completed_at, row.started_at),
      }));
  }
  const pending = completions("IS NULL");
  if (!pending.length) return [];
  const recorded = completions("IS NOT NULL ORDER BY completion_sequence");
  type Completion = (typeof pending)[number];
  function compareCompletion(a: Completion, b: Completion) {
    if (a.time !== b.time) return a.time < b.time ? -1 : 1;
    return Buffer.compare(Buffer.from(a.id), Buffer.from(b.id));
  }
  pending.sort(compareCompletion);
  // Preserve recorded order even across a clock rollback. Merge unsequenced
  // completions before the first recorded scan with a later completion time.
  const ids: string[] = [];
  let at = 0;
  for (const row of recorded) {
    while (at < pending.length && compareCompletion(pending[at], row) <= 0)
      ids.push(pending[at++].id);
    ids.push(row.id);
  }
  while (at < pending.length) ids.push(pending[at++].id);
  return ids;
}

function repairRepositorySchema(
  database: DatabaseSync,
  needsTargets: boolean,
): boolean {
  const backfill =
    needsTargets ||
    !tableColumns(database, "security_targets").has("repository_identity") ||
    !database
      .prepare(
        "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'security_targets_by_repository_identity'",
      )
      .get();
  normalizePreviewIdentities(database);
  repairSchema(database, 67);
  const order = completionOrder(database);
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
  return backfill;
}

function migrateWorkflowResults(database: DatabaseSync): void {
  type LegacyStage = { error?: string; result?: unknown };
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
      stages: {
        scan: LegacyStage;
        publish: LegacyStage;
        dedupe: LegacyStage & { pendingWrite?: unknown };
      };
    };
    const results = Object.create(null) as Record<string, unknown>;
    // Migration 38 requires the three named stages. Preserve any extra results too.
    for (const [stage, value] of Object.entries(stages)) {
      if ("result" in value) results[stage] = value.result;
    }
    if ("pendingWrite" in stages.dedupe)
      results.dedupePendingWrite = stages.dedupe.pendingWrite;
    requireFiniteNumbers(results);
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
    let repairTargets = false;
    for (const item of selected) {
      if (item.version === 6) {
        // Preserve the original one-line index declaration in sqlite_schema.
        for (const statement of migration(6).statements)
          applyRepairStatement(database, statement.replaceAll("\n", " "));
      } else if (item.version === 16) {
        repairTargets = repairStableTargets(database);
      } else if (item.version === 67) {
        repairTargets = repairRepositorySchema(
          database,
          repairTargets || !applied.has(67),
        );
      } else if (
        !applied.has(item.version) &&
        ((item.version === 68 && process.platform === "linux") ||
          (item.version === 84 && process.platform === "darwin"))
      ) {
        upgradeRepositoryGenerations(database);
      } else if (item.version === 89 || item.version === 90) {
        // Restore missing columns before the one-time backfill. Older
        // clients also need the trigger to invalidate superseded evidence.
        if (item.version === 89 || !applied.has(90))
          repairSchema(database, item.version);
        else applyRepairStatement(database, item.statements[1]);
      } else if (item.version === 91) {
        repairSchema(database, item.version);
        if (!applied.has(91) && process.platform === "darwin")
          upgradeMacVolumes(database);
      } else if (
        [69, 70, 71, 81, 82, 83, 85, 86, 87, 92, 93, 94].includes(item.version)
      ) {
        // These migrations are additive. Keep partially recorded previews.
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
    if (repairTargets) {
      database.exec(`UPDATE workspaces SET target_id = NULL WHERE target_id IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM security_targets WHERE id = workspaces.target_id)`);
      backfillTargets(database);
    }
  });
}
