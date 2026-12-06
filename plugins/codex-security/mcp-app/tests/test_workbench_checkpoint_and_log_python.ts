import assert from "node:assert/strict";
import { copyFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import workbenchMigrations from "../../shared/workbench-migrations.json" with { type: "json" };
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import {
  applyMigrations,
  migrations,
  migrationsThrough,
  openRaw,
} from "./workbench-database-fixture.ts";
import { pythonMigrations } from "./support/python-migrations.ts";

interface HistoricalLayout {
  through: number;
  checkpoint?: number;
  logBoundary?: number;
  gaps?: number[];
  restoredContext?: boolean;
}

const historicalLayouts: HistoricalLayout[] = [
  { through: 56 },
  { through: 56, checkpoint: 57 },
  { through: 46, checkpoint: 47 },
  { through: 46, checkpoint: 47, restoredContext: true },
  { through: 47, checkpoint: 48 },
  { through: 49, checkpoint: 50 },
  { through: 51, checkpoint: 52 },
  { through: 51, checkpoint: 53 },
  { through: 53, checkpoint: 54 },
  { through: 46, checkpoint: 47, gaps: [43] },
  { through: 46, checkpoint: 47, gaps: [44, 45, 46] },
  { through: 49 },
  { through: 63 },
  { through: 47, logBoundary: 48 },
  { through: 49, logBoundary: 50 },
  { through: 62, logBoundary: 63 },
];

function storedRecords(db: DatabaseSync) {
  return {
    scans: db.prepare("SELECT * FROM scans ORDER BY id").all(),
    run: db.prepare("SELECT * FROM deep_scan_runs").get()!,
  };
}

const originalTime = "2026-07-01T00:00:00Z";
const sourceDigests = `{"workers/review/result.json": "${"b".repeat(64)}"}`;
const checkpointHeads = `{"workers/review": "workers/review/checkpoints/${"a".repeat(64)}.json"}`;

function saveHeads(db: DatabaseSync) {
  db.prepare(
    "UPDATE scans SET retained_checkpoint_heads_json = ? WHERE id = 'failed' AND retained_checkpoint_heads_json IS NULL",
  ).run(checkpointHeads);
}

function seedHistory(
  path: string,
  { through, checkpoint, logBoundary, gaps, restoredContext }: HistoricalLayout,
) {
  const selected = migrationsThrough(through).filter(
    (item) => !gaps?.includes(item.version),
  );
  if (checkpoint)
    selected.push({
      version: checkpoint,
      name: "freeze stopped scan checkpoint selections",
      statements: [
        "ALTER TABLE scans ADD COLUMN retained_checkpoint_heads_json TEXT;",
      ],
    });
  if (logBoundary)
    selected.push({
      version: logBoundary,
      name: "persist scan log completion boundaries",
      statements: ["ALTER TABLE scans ADD COLUMN log_completed_at TEXT;"],
    });
  const db = new DatabaseSync(path);
  try {
    applyMigrations(db, selected);
    // Some readers restored the v47 column without replacing the preview receipt.
    if (restoredContext)
      db.exec(
        "ALTER TABLE deep_scan_runs ADD COLUMN discovery_user_context_json TEXT",
      );
    db.exec(`
      UPDATE schema_migrations SET applied_at = '${originalTime}';
      INSERT INTO security_targets (id, current_path, display_name, created_at, updated_at)
        VALUES ('target', 'target', 'Target', '${originalTime}', '${originalTime}');
      INSERT INTO workspaces (id, created_at, updated_at)
        VALUES ('deep', '${originalTime}', '${originalTime}'), ('standard', 'created', 'created');
      WITH rows(id, mode, status, directory, completed, canceled, edited) AS (VALUES
        ('running', 'deep', 'running', '/legacy/scan', NULL, NULL, '${originalTime}'),
        ('failed', 'deep', 'failed', 'failed', NULL, NULL, '${originalTime}'),
        ('deep-complete', 'deep', 'complete', '/deep/complete', 'artifact-time', NULL, 'later-edit'),
        ('standard-running', 'standard', 'running', '/legacy/running', NULL, NULL, 'later-edit'),
        ('complete', 'standard', 'complete', '/legacy/complete', 'artifact-time', NULL, 'later-edit'),
        ('failed-with-artifacts', 'standard', 'failed', '/legacy/failed', 'artifact-time', NULL, 'later-edit'),
        ('canceled', 'standard', 'failed', '/legacy/canceled', 'artifact-time', 'cancel-time', 'later-edit')
      )
      INSERT INTO scans (id, workspace_id, target_id, target_path, target_revision, scope,
        mode, scan_dir, status, phase, started_at, completed_at, canceled_at, created_at, updated_at)
        SELECT id, mode, 'target', '/legacy/target', 'legacy-revision', '.',
          mode, directory, status, 'discovery', '${originalTime}', completed, canceled, '${originalTime}', edited
        FROM rows;
      INSERT INTO deep_scan_runs (scan_id, schema_version, workflow_version, status, phase,
        workers, subagents, stop_after_no_new, max_discovery_runs, created_at, updated_at)
        VALUES ('failed', 1, 'v1', 'failed', 'terminal', 1, 0, 7, 10, '${originalTime}', '${originalTime}');
    `);
    db.prepare(
      "UPDATE scans SET failure_message = 'Original stop reason.', retained_source_digests_json = ? WHERE id = 'failed'",
    ).run(sourceDigests);
    if (through >= 47 || restoredContext)
      db.prepare(
        "UPDATE deep_scan_runs SET discovery_user_context_json = ?",
      ).run(JSON.stringify("Original discovery context"));
    if (checkpoint || through >= 57) saveHeads(db);
    if (logBoundary)
      db.exec(
        "UPDATE scans SET log_completed_at = 'saved-boundary' WHERE status = 'running'",
      );

    const expected = storedRecords(db);
    for (const scan of expected.scans) {
      scan.log_completed_at ??= null;
      scan.retained_checkpoint_heads_json ??= null;
    }
    expected.run.discovery_user_context_json ??= null;
    expected.run.terminal_reviewed_surface_count = null;
    expected.run.worker_usage_gap = 0;
    return {
      expected,
      originalNames: selected.map((item) => item.name),
    };
  } finally {
    db.close();
  }
}

function checkHistory(
  db: DatabaseSync,
  ledger: typeof migrations,
  fixture: ReturnType<typeof seedHistory>,
) {
  const history = db
    .prepare("SELECT * FROM schema_migrations ORDER BY version")
    .all();
  assert.deepEqual(
    history.map(({ version, name }) => [version, name]),
    ledger.map(({ version, name }) => [version, name]),
  );
  const times = new Map(
    history.map(({ name, applied_at }) => [name, applied_at]),
  );
  for (const name of fixture.originalNames)
    assert.equal(times.get(name), originalTime, name);
  const actual = storedRecords(db);
  assert.equal(actual.scans.length, fixture.expected.scans.length);
  // Node 22.13 compares array elements strictly even in a partial assertion.
  for (const [index, row] of fixture.expected.scans.entries())
    assert.partialDeepStrictEqual(actual.scans[index], row);
  assert.partialDeepStrictEqual(actual.run, fixture.expected.run);
  assert.deepEqual(db.prepare("PRAGMA foreign_key_check").all(), []);
}

test("checkpoint and log migrations preserve historical records", async (t) => {
  const temporary = createTemporaryDirectories();
  t.after(() => temporary.cleanup());
  const directory = await temporary.create("workbench-history-");
  const fixtures = [];
  for (const [index, layout] of historicalLayouts.entries()) {
    const node = join(directory, `${index}-node.sqlite3`);
    const python = join(directory, `${index}-python.sqlite3`);
    const initial = seedHistory(node, layout);
    await copyFile(node, python);
    fixtures.push({ node, python, layout, ...initial });
  }
  for (const pass of [1, 2]) {
    pythonMigrations(fixtures.map(({ python }) => python));
    for (const fixture of fixtures) {
      const name = `${JSON.stringify(fixture.layout)}, pass ${pass}`;
      for (const engine of ["python", "node"] as const) {
        await t.test(`${engine} ${name}`, (t) => {
          const db = openRaw(t, fixture[engine]);
          if (engine === "node") applyMigrations(db);
          const ledger = engine === "node" ? migrations : workbenchMigrations;
          checkHistory(db, ledger, fixture);
          if (pass === 1) saveHeads(db);
        });
      }
      const failed = fixture.expected.scans.find(
        (scan) => scan.id === "failed",
      )!;
      failed.retained_checkpoint_heads_json = checkpointHeads;
    }
  }
});
