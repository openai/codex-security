import { fixtureGit } from "./support/git-fixture.mjs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { replaceEnvironment } from "./support/environment.ts";
import { workbenchPath } from "./support/commands.ts";
import { backfillTargets } from "../src/workbench/repository-migrations.ts";
import { createHash } from "node:crypto";
import { statSync } from "node:fs";
import { chmod, mkdir, readFile, stat, symlink } from "node:fs/promises";
import { join, normalize } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { bundledMcpDefine, importSource } from "./import-module.ts";
import {
  applyMigrations,
  migrations,
  migrationsThrough,
  openRaw,
} from "./workbench-database-fixture.ts";
import { upgradeFile } from "./support/upgrade.ts";
import { testDirectories } from "./support/temporary-directories.ts";
import workbenchMigrations from "../../shared/workbench-migrations.json" with { type: "json" };
import type * as Database from "../src/workbench/database.ts";
import type * as Migrations from "../src/workbench/migrations.ts";

const { gitGeneration } = await importSource("src/workbench/git-generation.ts");
const { openWorkbenchDatabase, databaseInfo } = (await importSource(
  "src/workbench/database.ts",
  {
    define: bundledMcpDefine("server"),
  },
)) as typeof Database;
// Frozen from 7fa0980411d89d7d1f2aafd5b2cbae941f539724, before severity migration 43.
const historicalRepositoryMigrations: readonly Migrations.Migration[] =
  JSON.parse(
    await readFile(
      new URL(
        "./fixtures/pre-severity-repository-migrations.json",
        import.meta.url,
      ),
      "utf8",
    ),
  );
const temporary = testDirectories(test);

function memory(t: TestContext, version?: number) {
  const database = openRaw(t);
  if (version !== undefined)
    applyMigrations(database, migrationsThrough(version));
  return database;
}

test("adding instruction measurements preserves existing scan and worker previews", (t) => {
  const db = memory(t, 91);
  db.exec("ALTER TABLE scans ADD COLUMN instruction_digest TEXT;");
  applyMigrations(db);
  applyMigrations(db);
  assertMigrationNames(db, 92);
  for (const table of ["scans", "deep_scan_workers"])
    assert.equal(
      db
        .prepare(
          "SELECT count(*) AS n FROM pragma_table_info(?) WHERE name='instruction_digest'",
        )
        .get(table)!.n,
      1,
    );
});

function schema(database: DatabaseSync) {
  return database
    .prepare("SELECT name, sql FROM sqlite_master ORDER BY name")
    .all();
}

function storedValue(database: DatabaseSync, table: string, column: string) {
  return database.prepare(`SELECT ${column} FROM ${table}`).get()?.[column];
}

function rowCount(database: DatabaseSync, table: string) {
  return database.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get()!
    .count;
}

function assertRow(
  db: DatabaseSync,
  table: string,
  values: Record<string, unknown>,
) {
  const fields = Object.keys(values).join(",");
  assert.deepEqual(
    { ...db.prepare(`SELECT ${fields} FROM ${table}`).get() },
    values,
  );
}

function migrationHistory(database: DatabaseSync) {
  return database
    .prepare("SELECT * FROM schema_migrations ORDER BY version")
    .all();
}

function migrationRecord(db: DatabaseSync, version: number) {
  return db
    .prepare("SELECT name, applied_at FROM schema_migrations WHERE version=?")
    .get(version);
}

function assertMigrationNames(database: DatabaseSync, ...versions: number[]) {
  const history = migrationHistory(database);
  const names = new Map(history.map(({ version, name }) => [version, name]));
  if (!versions.length) versions = migrations.map((item) => item.version);
  for (const version of versions)
    assert.equal(
      names.get(version),
      workbenchMigrations.find((item) => item.version === version)!.name,
    );
  return history;
}

function insertScan(
  database: DatabaseSync,
  target = "/synthetic/repository",
  id = "scan",
  workspace = "workspace",
) {
  database
    .prepare(
      "INSERT INTO workspaces (id, target_path, created_at, updated_at) VALUES (?, ?, 'created', 'updated')",
    )
    .run(workspace, target);
  database
    .prepare(
      `INSERT INTO scans (id, workspace_id, target_path, target_revision,
    scope, mode, scan_dir, status, phase, started_at, created_at, updated_at)
    VALUES (?, ?, ?, 'revision', '.', 'deep', '/synthetic/' || ?,
      'running', 'discovery', 'started', 'created', 'updated')`,
    )
    .run(id, workspace, target, id);
}

for (const [version, reader] of [
  [58, 57],
  [58, 72],
  [73, 72],
] as const) {
  test(`observed file preview ${version} survives a version ${reader} database upgrade`, (t) => {
    const db = memory(t, reader);
    db.prepare("DELETE FROM schema_migrations WHERE version = ?").run(version);
    const observation = migrations.find((item) => item.version === 97)!;
    db.exec(observation.statements.join("\n"));
    db.prepare(
      "INSERT INTO schema_migrations VALUES (?, ?, 'preview-time')",
    ).run(version, observation.name);
    insertScan(db);
    db.exec(`
      UPDATE scans SET observed_files_read_at = 'observed';
      INSERT INTO scan_observed_files VALUES ('scan', 'example.py', 'worker', 'call');
    `);
    applyMigrations(db);
    applyMigrations(db);
    assertMigrationNames(db, 58, 97);
    assert.equal(migrationRecord(db, 97)?.applied_at, "preview-time");
    assert.equal(
      storedValue(db, "scans", "observed_files_read_at"),
      "observed",
    );
    assert.deepEqual(
      { ...db.prepare("SELECT * FROM scan_observed_files").get() },
      {
        scan_id: "scan",
        path: "example.py",
        thread_id: "worker",
        call_id: "call",
      },
    );
    db.prepare(
      "SELECT terminal_reviewed_surface_count FROM deep_scan_runs",
    ).get();
  });
}

test("preview fix decisions keep their original migration receipts across upgrades", (t) => {
  const db = memory(t, 90);
  const history = [89, 90].map((v) => migrationRecord(db, v));
  db.exec(`
    DROP TRIGGER retain_finding_decision_revision;
    DELETE FROM schema_migrations WHERE version IN (81,83);
    UPDATE schema_migrations SET version=83 WHERE version=89;
    UPDATE schema_migrations SET version=81 WHERE version=90;
  `);
  applyMigrations(db);
  applyMigrations(db);
  assertMigrationNames(db);
  assert.ok(
    db
      .prepare(
        "SELECT 1 FROM sqlite_master WHERE name='retain_finding_decision_revision'",
      )
      .get(),
  );
  assert.deepEqual(
    [89, 90].map((v) => migrationRecord(db, v)),
    history,
  );
});

test("thread binding resolves full scan IDs and unambiguous prefixes", async (t) => {
  const { bindScanThread } = (await importSource(
    "src/workbench/scan-thread.ts",
  )) as typeof import("../src/workbench/scan-thread.ts");
  const database = memory(t);
  applyMigrations(database, migrations);
  const id = "abcdef01-2345-4678-9abc-0123456789ab";
  insertScan(database, "/synthetic/repository", id);
  const bind = (scanId: string, threadId: string) =>
    bindScanThread(database, { scanId, threadId });

  for (const value of [
    id,
    id.toUpperCase(),
    id.replaceAll("-", ""),
    "urn:uuid:" + id,
    "uuid:" + id,
    "{" + id + "}",
    "ABCDEF01",
  ]) {
    assert.deepEqual(bind(value, "first"), { scanId: id, threadId: "first" });
  }
  for (const invalid of [
    "{{" + id + "}}",
    "{" + id,
    id.replace("-", "uuid:"),
    "uuid:uuid:" + id,
    id.replace("-", "urn:"),
    id.replace("-", "--"),
    "urn:uuid:{" + id + "}",
  ]) {
    assert.throws(() => bind(invalid, "second"), /not found/);
  }
  const { claimToken } = await importSource("src/workbench/scan-owner.ts");
  assert.throws(() => claimToken("uuid:" + id), /claim-token must be a UUID/);
  assert.throws(() => bind("abcdef0", "second"), /at least eight/);
  assert.throws(() => bind("ffffffff", "second"), /not found/);
  insertScan(
    database,
    "/synthetic/repository",
    "abcdef01-6789-4678-9abc-0123456789ab",
    "another",
  );
  assert.throws(() => bind("ABCDEF01", "second"), /multiple scans/);
  assert.deepEqual(
    database
      .prepare("SELECT continuation_thread_id FROM scans ORDER BY id")
      .all()
      .map((row) => row.continuation_thread_id),
    ["first", null],
  );

  // Node 22 truncates raw SQLite text at NUL, including legacy IDs.
  const legacy = "deadbeef\0legacy";
  insertScan(database, "/synthetic/repository", legacy, "legacy");
  assert.deepEqual(bind("deadbeef", "saved"), {
    scanId: legacy,
    threadId: "saved",
  });
});

test("retains SQLite open errors and recovery guidance", async () => {
  const directory = await temporary.create("workbench-database-error-");
  const databasePath = join(directory, "workbench.sqlite3");
  await mkdir(databasePath);
  await assert.rejects(
    openWorkbenchDatabase(databasePath),
    (error: unknown) => {
      assert.ok(error instanceof Error);
      const resultCode = (error as Error & { errcode: number }).errcode;
      assert.equal(resultCode & 0xff, 14);
      assert.throws(() => new DatabaseSync(databasePath).close(), {
        errcode: resultCode,
      });
      assert.equal(
        (error as Error & { code: string }).code,
        "ERR_SQLITE_ERROR",
      );
      assert.ok(error.message.includes("unable to open database file"));
      assert.ok(error.message.includes(databasePath));
      assert.ok(error.message.includes("CODEX_SECURITY_STATE_DIR"));
      return true;
    },
  );
});

test("opens a private WAL database at the configured state path", async () => {
  const directory = await temporary.create("workbench-database-");
  const home = join(directory, "codex-home");
  const { databasePath } = await databaseInfo(
    join(home, "state/plugins/codex-security"),
  );
  assert.equal(
    databasePath,
    join(home, "state/plugins/codex-security/workbench.sqlite3"),
  );
  const database = await openWorkbenchDatabase(databasePath);
  try {
    assert.equal(
      database.prepare("PRAGMA foreign_keys").get()?.foreign_keys,
      1,
    );
    assert.equal(database.prepare("PRAGMA busy_timeout").get()?.timeout, 5000);
    assert.equal(
      database.prepare("PRAGMA journal_mode").get()?.journal_mode,
      "wal",
    );
    assertMigrationNames(database);
    assert.deepEqual(database.prepare("PRAGMA foreign_key_check").all(), []);
    if (process.platform !== "win32") {
      assert.equal((await stat(databasePath)).mode & 0o777, 0o600);
      for (const part of [
        "",
        "state",
        "state/plugins",
        "state/plugins/codex-security",
      ])
        assert.equal((await stat(join(home, part))).mode & 0o777, 0o700);
    }
  } finally {
    database.close();
  }
  const override = join(directory, "existing-state");
  await mkdir(override);
  if (process.platform !== "win32") await chmod(override, 0o755);
  assert.equal(
    (await databaseInfo(override)).databasePath,
    join(override, "workbench.sqlite3"),
  );
  if (process.platform !== "win32")
    assert.equal((await stat(override)).mode & 0o777, 0o755);
});

test(
  "a new workbench database is private when SQLite first opens it",
  { skip: process.platform === "win32" },
  async (t) => {
    const state = await temporary.create("workbench-creation-");
    await chmod(state, 0o755);
    const mask = process.umask(0o022);
    t.after(() => process.umask(mask));
    t.mock.method(
      process.getBuiltinModule("node:sqlite"),
      "DatabaseSync",
      function (path: string) {
        assert.equal(statSync(path).mode & 0o777, 0o600);
        throw new Error("connection failed");
      },
    );
    await assert.rejects(databaseInfo(state), /connection failed/);
    assert.equal(
      statSync(join(state, "workbench.sqlite3")).mode & 0o777,
      0o600,
    );
  },
);

test("log completion migration leaves legacy terminal boundaries unknown", (t) => {
  const database = memory(t, 49);
  insertScan(database);
  database.exec(
    "UPDATE scans SET status = 'complete', completed_at = 'artifact-time', updated_at = 'later-edit'",
  );

  applyMigrations(database);

  assertRow(database, "scans", {
    completed_at: "artifact-time",
    updated_at: "later-edit",
    log_completed_at: null,
  });
});

for (const version of [74, 79, 92]) {
  test(`preserves the stopped phase preview receipt from migration ${version}`, (t) => {
    const db = memory(t, 91);
    const phase = migrations.find((item) => item.version === 93)!;
    applyMigrations(db, [{ ...phase, version }]);
    const preview = migrationRecord(db, version);
    applyMigrations(db);
    applyMigrations(db);
    assert.deepEqual(migrationRecord(db, 93), preview);
    assert.equal(
      migrationRecord(db, version)?.name,
      migrations.find((item) => item.version === version)?.name,
    );
  });
}

test("the stopped phase migration leaves the instruction digest receipt intact", (t) => {
  const db = memory(t, 92);
  const digest = migrationRecord(db, 92);
  applyMigrations(db);
  assert.deepEqual(migrationRecord(db, 92), digest);
  assertMigrationNames(db, 86, 93);
});

for (const version of [48, 50, 63]) {
  test(`preserves terminal logs from preview migration ${version}`, (t) => {
    const database = memory(t, version - 1);
    const boundary = migrations.find((item) => item.version === 64)!;
    applyMigrations(database, [{ ...boundary, version }]);
    insertScan(database);
    database.exec("UPDATE scans SET log_completed_at = 'saved-boundary'");
    applyMigrations(database);
    applyMigrations(database);
    assertMigrationNames(database, version, 63, 64);
    assert.equal(
      storedValue(database, "scans", "log_completed_at"),
      "saved-boundary",
    );
  });
}

for (const previewVersion of [58, 59]) {
  test(`preserves the saved rubric from preview migration ${previewVersion}`, (t) => {
    const database = memory(t, previewVersion - 1);
    const rubricMigration = migrations.find((item) => item.version === 60)!;
    applyMigrations(database, [
      { ...rubricMigration, version: previewVersion },
    ]);
    const rubric = JSON.stringify({ sha256: "a".repeat(64), revision: 2 });
    database
      .prepare(
        "INSERT INTO scan_severity_classifications (scan_id, finding_ids_json, assessed_at, rubric_binding_json) VALUES ('scan', '[]', 'assessed', ?)",
      )
      .run(rubric);

    applyMigrations(database);
    assertMigrationNames(database, 58, 59, 60);
    assert.equal(
      database
        .prepare(
          "SELECT rubric_binding_json FROM scan_severity_classifications WHERE scan_id = 'scan'",
        )
        .get()?.rubric_binding_json,
      rubric,
    );
  });
}

for (const { missingVersions, legacyCheckpoint, mainReader } of [
  { missingVersions: [57], legacyCheckpoint: 0, mainReader: false },
  { missingVersions: [], legacyCheckpoint: 47, mainReader: false },
  { missingVersions: [], legacyCheckpoint: 47, mainReader: true },
  { missingVersions: [], legacyCheckpoint: 48, mainReader: false },
  { missingVersions: [], legacyCheckpoint: 50, mainReader: false },
  { missingVersions: [], legacyCheckpoint: 52, mainReader: false },
  { missingVersions: [], legacyCheckpoint: 53, mainReader: false },
  { missingVersions: [], legacyCheckpoint: 54, mainReader: false },
  { missingVersions: [43], legacyCheckpoint: 47, mainReader: false },
  { missingVersions: [44, 45, 46], legacyCheckpoint: 47, mainReader: false },
]) {
  test(`retains checkpoint preview ${legacyCheckpoint} (missing ${missingVersions}, main reader ${mainReader})`, (t) => {
    const sources = JSON.stringify({ "results.json": "retained-digest" });
    const heads = JSON.stringify({ worker: "accepted-checkpoint" });
    const context = JSON.stringify("Original discovery context");
    let originalDiscoveryMigration: Record<string, unknown> | undefined;
    let originalCheckpointMigration: Record<string, unknown> | undefined;
    // The preview with checkpoint migration 53 also lacked migration 52.
    const firstMissing = legacyCheckpoint === 53 ? 52 : legacyCheckpoint;
    const old = memory(t);
    applyMigrations(
      old,
      migrations
        .filter(
          ({ version }) =>
            version <= 57 &&
            !missingVersions.includes(version) &&
            !(firstMissing && version >= firstMissing && version <= 56),
        )
        .map((item) =>
          legacyCheckpoint && item.version === 57
            ? { ...item, version: legacyCheckpoint }
            : item,
        ),
    );
    if (mainReader)
      old.exec(
        migrations.find((item) => item.version === 47)!.statements.join("\n"),
      );
    insertScan(old);
    old.exec(`INSERT INTO deep_scan_runs (scan_id, schema_version, workflow_version, status, phase,
        workers, subagents, stop_after_no_new, max_discovery_runs, created_at, updated_at)
        VALUES ('scan', 1, 'v1', 'failed', 'terminal', 1, 0, 7, 10, 'created', 'updated')`);
    if (legacyCheckpoint !== 47 || mainReader) {
      old
        .prepare("UPDATE deep_scan_runs SET discovery_user_context_json = ?")
        .run(context);
      originalDiscoveryMigration = migrationRecord(old, 47);
    }
    old
      .prepare(
        "UPDATE scans SET status = 'failed', retained_source_digests_json = ?",
      )
      .run(sources);
    if (!missingVersions.includes(57)) {
      old
        .prepare("UPDATE scans SET retained_checkpoint_heads_json = ?")
        .run(heads);
    }
    originalCheckpointMigration = migrationRecord(old, legacyCheckpoint || 57);

    applyMigrations(old);
    assertRow(old, "scans", {
      retained_checkpoint_heads_json: missingVersions.includes(57)
        ? null
        : heads,
      retained_source_digests_json: sources,
      status: "failed",
    });
    assertRow(old, "deep_scan_runs", {
      discovery_user_context_json:
        legacyCheckpoint !== 47 || mainReader ? context : null,
      terminal_reviewed_surface_count: null,
    });
    if (originalCheckpointMigration)
      assert.deepEqual(migrationRecord(old, 57), originalCheckpointMigration);
    if (legacyCheckpoint !== 47)
      assert.deepEqual(migrationRecord(old, 47), originalDiscoveryMigration);
    assertMigrationNames(old);
  });
}

function insertRunningWorker(database: DatabaseSync) {
  insertScan(database);
  database.exec(`
    INSERT INTO deep_scan_runs (
      scan_id, schema_version, workflow_version, status, phase, workers,
      subagents, stop_after_no_new, max_discovery_runs, created_at, updated_at
    ) VALUES ('scan', 1, 'fixture', 'running', 'discovery', 1, 0, 3, 10, 'created', 'updated');
    INSERT INTO deep_scan_workers (
      id, scan_id, kind, status, prompt_path, artifact_dir, attempt,
      sdk_thread_id, created_at, updated_at
    ) VALUES ('worker', 'scan', 'discovery', 'running', '/synthetic/prompt.md',
      '/synthetic/output', 1, 'first-thread', 'created', 'updated');
  `);
}

function legacyRetry(t: TestContext, attempt: number, thread: string | null) {
  const database = memory(t, 62);
  insertRunningWorker(database);
  database
    .prepare(
      "UPDATE deep_scan_workers SET attempt = ?, started_at = 'started', sdk_thread_id = ?",
    )
    .run(attempt, thread);
  if (thread === null) database.exec("DELETE FROM deep_scan_worker_threads");
  return database;
}

test("legacy retries can reuse a recorded thread and still verify usage", (t) => {
  for (const thread of ["first-thread", "retry-thread", null]) {
    const database = legacyRetry(t, 3, thread);
    applyMigrations(database);
    assert.equal(
      storedValue(database, "deep_scan_runs", "worker_usage_gap"),
      thread === null ? 1 : 0,
    );
  }
});

test("the allowance preview keeps its data and receives canonical usage accounting", (t) => {
  const database = legacyRetry(t, 2, null);
  database.exec(`
    ALTER TABLE scans ADD COLUMN investigation_policy TEXT;
    UPDATE scans SET investigation_policy = 'saved policy';
    INSERT INTO schema_migrations (version, name, applied_at)
      VALUES (63, 'retain native investigation time allowances', 'preview');
  `);
  applyMigrations(database);
  assertMigrationNames(database, 63, 81);
  assert.equal(storedValue(database, "deep_scan_runs", "worker_usage_gap"), 1);
  database.exec("UPDATE deep_scan_runs SET worker_usage_gap = 0");
  database.exec("UPDATE deep_scan_workers SET attempt = 3");
  assert.equal(storedValue(database, "deep_scan_runs", "worker_usage_gap"), 1);
  const history = migrationHistory(database);
  applyMigrations(database);
  assert.deepEqual(migrationHistory(database), history);
  assert.equal(
    storedValue(database, "scans", "investigation_policy"),
    "saved policy",
  );
});

test("worker thread history survives retry, replay, and worker retirement", (t) => {
  const database = memory(t, 49);
  insertRunningWorker(database);
  applyMigrations(database);
  database.exec(`
    UPDATE deep_scan_workers SET sdk_thread_id = 'retry-thread', attempt = 2;
    UPDATE deep_scan_workers SET sdk_thread_id = 'retry-thread', attempt = 2;
    DELETE FROM deep_scan_workers;
  `);
  applyMigrations(database);
  assert.deepEqual(
    database
      .prepare(
        "SELECT sdk_thread_id FROM deep_scan_worker_threads ORDER BY sdk_thread_id",
      )
      .all()
      .map((row) => row.sdk_thread_id),
    ["first-thread", "retry-thread"],
  );
  database.exec("DELETE FROM scans");
  assert.deepEqual(
    database.prepare("SELECT * FROM deep_scan_worker_threads").all(),
    [],
  );
});

test("configured state paths use native parent traversal semantics", async () => {
  const directory = await temporary.create("workbench-symlink-");
  const actual = join(directory, "actual");
  const child = join(actual, "child");
  await mkdir(child, { recursive: true });
  const alias = join(directory, "alias");
  await symlink(
    child,
    alias,
    process.platform === "win32" ? "junction" : "dir",
  );
  const parent = process.platform === "win32" ? directory : actual;
  assert.equal(
    (await databaseInfo(alias + "/../state")).databasePath,
    join(parent, "state", "workbench.sqlite3"),
  );
  assert.equal(
    (await databaseInfo(alias + "/../state/plugins/codex-security"))
      .databasePath,
    join(parent, "state/plugins/codex-security/workbench.sqlite3"),
  );
});

test("configured directory links create missing destinations privately", async () => {
  const directory = await temporary.create("workbench-dangling-");
  for (const nested of [false, true]) {
    const destination = join(directory, `destination-${nested}`, "state");
    const alias = join(directory, `alias-${nested}`);
    await symlink(
      destination,
      alias,
      process.platform === "win32" ? "junction" : "dir",
    );
    const result = await databaseInfo(nested ? join(alias, "nested") : alias);
    assert.equal(
      result.databasePath,
      join(destination, ...(nested ? ["nested"] : []), "workbench.sqlite3"),
    );
    assert.equal((await stat(result.databasePath)).isFile(), true);
    if (process.platform !== "win32")
      assert.equal((await stat(destination)).mode & 0o777, 0o700);
  }
  if (process.platform !== "win32") {
    const state = join(directory, "trailing-state");
    const alias = join(directory, "trailing-alias");
    const destination = join(directory, "trailing-destination");
    await symlink("trailing-alias/", state);
    await symlink("trailing-destination", alias);
    const result = await databaseInfo(state);
    assert.equal(result.databasePath, join(destination, "workbench.sqlite3"));
    assert.equal((await stat(result.databasePath)).isFile(), true);
    assert.equal((await stat(destination)).mode & 0o777, 0o700);
    const cycle = join(directory, "cycle");
    await symlink(cycle, cycle);
    await assert.rejects(databaseInfo(cycle), { code: "ELOOP" });
  }
});

test(
  "an ASCII state alias opens its raw-byte POSIX target without changing a sibling database",
  { skip: process.platform === "win32" },
  async (t) => {
    const directory = await temporary.create("workbench-raw-target-");
    const target = Buffer.concat([
      Buffer.from(directory + "/state-"),
      Buffer.from([0xff]),
    ]);
    try {
      await mkdir(target);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EILSEQ")
        return t.skip("Filesystem rejects non-UTF-8 directory names");
      throw error;
    }
    const alias = join(directory, "alias");
    await symlink(target, alias);
    const sibling = join(directory, "state-\ufffd");
    await mkdir(sibling);
    const existing = new DatabaseSync(join(alias, "workbench.sqlite3"));
    existing.exec(
      "CREATE TABLE retained (value TEXT); INSERT INTO retained VALUES ('original')",
    );
    existing.close();
    const result = await databaseInfo(alias);
    assert.equal(
      result.databasePath,
      directory + "/state-\udcff/workbench.sqlite3",
    );
    const database = new DatabaseSync(join(alias, "workbench.sqlite3"));
    try {
      assert.equal(storedValue(database, "retained", "value"), "original");
      assertMigrationNames(database);
    } finally {
      database.close();
    }
    await assert.rejects(stat(join(sibling, "workbench.sqlite3")), {
      code: "ENOENT",
    });
  },
);

for (const previewVersion of [34, 40, 41, 42, 43, 44, 48]) {
  test(`retains source-scope preview ${previewVersion} with its original timestamp`, (t) => {
    const old = memory(t);
    applyMigrations(
      old,
      migrations.filter(
        (item) => item.version <= (previewVersion === 43 ? 42 : 32),
      ),
    );
    insertScan(old);
    const sourceScope = migrations.find((item) => item.version === 50)!;
    old.exec(sourceScope.statements.join("\n"));
    old
      .prepare("INSERT INTO schema_migrations VALUES (?, ?, 'original')")
      .run(previewVersion, sourceScope.name);
    const scopes = JSON.stringify({
      "synthetic/repository": ["src/original.ts"],
    });
    old.prepare("UPDATE scans SET source_scopes_json = ?").run(scopes);
    if (previewVersion === 43)
      old.exec("UPDATE scans SET name='retained name'");
    applyMigrations(old);
    assertMigrationNames(old, previewVersion, 42, 50);
    assert.equal(migrationRecord(old, 50)?.applied_at, "original");
    assert.equal(storedValue(old, "scans", "source_scopes_json"), scopes);
    assert.equal(
      storedValue(old, "scans", "name"),
      previewVersion === 43 ? "retained name" : null,
    );
  });
}

test("database-info repairs recorded scan-name and source-scope columns", async () => {
  const directory = await temporary.create("workbench-source-repair-");
  const databasePath = join(directory, "workbench.sqlite3");
  const old = new DatabaseSync(databasePath);
  applyMigrations(old);
  insertScan(old);
  const history = migrationHistory(old);
  old.exec(
    "ALTER TABLE scans DROP COLUMN name; ALTER TABLE scans DROP COLUMN source_scopes_json",
  );
  old.close();
  await databaseInfo(directory);
  const repaired = new DatabaseSync(databasePath);
  try {
    assertRow(repaired, "scans", {
      name: null,
      source_scopes_json: null,
      target_revision: "revision",
    });
    assert.deepEqual(migrationHistory(repaired), history);
  } finally {
    repaired.close();
  }
});

async function assertRejectedUpgrade(
  t: TestContext,
  selected: readonly Migrations.Migration[],
  setup: string,
  error: RegExp,
) {
  const directory = await temporary.create("workbench-rejected-upgrade-");
  const path = join(directory, "workbench.sqlite3");
  const db = new DatabaseSync(path);
  applyMigrations(db, selected);
  db.exec(setup);
  const before = schema(db);
  const history = migrationHistory(db);
  db.close();
  await assert.rejects(databaseInfo(directory), error);
  const after = openRaw(t, path);
  assert.deepEqual(schema(after), before);
  assert.deepEqual(migrationHistory(after), history);
}

for (const version of [43, 50]) {
  test(`database-info rejects unsupported source-scope history ${version} without changing it`, (t) =>
    assertRejectedUpgrade(
      t,
      migrations,
      `UPDATE schema_migrations SET name = 'unknown source history' WHERE version = ${version}`,
      /unsupported source-scope migration history/u,
    ));
}

test("preview index history does not skip findings, embedding or checkpoint migrations", (t) => {
  const database = memory(t);
  applyMigrations(database, [
    ...migrationsThrough(32),
    { ...migrations.find((item) => item.version === 40)!, version: 33 },
  ]);
  database.exec(
    "INSERT INTO findings (id, fingerprint, rule_id, identity_anchor, created_at, updated_at) VALUES ('finding', 'fingerprint', 'rule', 'anchor', 'created', 'updated')",
  );
  const indexes = database
    .prepare(
      "SELECT name, rootpage FROM sqlite_master WHERE name IN ('finding_occurrences_by_finding', 'scan_comparisons_by_after_scan') ORDER BY name",
    )
    .all();
  applyMigrations(database);
  assert.equal(
    database
      .prepare("SELECT details_json FROM findings WHERE id = 'finding'")
      .get()?.details_json,
    null,
  );
  assert.equal(rowCount(database, "finding_embeddings"), 0);
  assert.equal(rowCount(database, "finding_workflow_reviews"), 0);
  assert.deepEqual(
    database
      .prepare(
        "SELECT name, rootpage FROM sqlite_master WHERE name IN ('finding_occurrences_by_finding', 'scan_comparisons_by_after_scan') ORDER BY name",
      )
      .all(),
    indexes,
  );
  assertMigrationNames(database, 33);
});

test("repairs mirror migration numbers without losing publication fields", (t) => {
  const database = memory(t, 28);
  for (const [version, from] of [
    [29, 31],
    [30, 32],
  ]) {
    const item = migrations.find((item) => item.version === from)!;
    database.exec(item.statements.join("\n"));
    database
      .prepare("INSERT INTO schema_migrations VALUES (?, ?, 'original')")
      .run(version, item.name);
  }
  applyMigrations(database);
  assertMigrationNames(database, 29, 30, 31, 32);
  assert.equal(migrationRecord(database, 31)?.applied_at, "original");
});

test("legacy execution profiles retain values while allowing independent model settings", (t) => {
  for (const version of [11, 12]) {
    const database = memory(t);
    applyMigrations(
      database,
      migrations.filter(
        (item) => item.version < 25 && item.version !== version,
      ),
    );
    for (const table of ["workspaces", "scans"]) {
      database.exec(`ALTER TABLE ${table} ADD COLUMN execution_model TEXT;
        ALTER TABLE ${table} ADD COLUMN reasoning_effort TEXT;`);
    }
    database
      .prepare(
        "INSERT INTO schema_migrations VALUES (?, 'scan execution profiles', 'original')",
      )
      .run(version);
    insertScan(database);
    database.exec(
      "UPDATE scans SET execution_model = 'synthetic-model', reasoning_effort = 'future-effort'",
    );
    applyMigrations(database, []);
    assertRow(database, "scans", {
      model: "synthetic-model",
      reasoning_effort: "future-effort",
      legacy_execution_model: "synthetic-model",
      legacy_reasoning_effort: "future-effort",
    });
    database.exec("UPDATE scans SET model = NULL, reasoning_effort = 'high'");
    applyMigrations(database);
    assertMigrationNames(database, version);
  }
});

test("rejects unsupported history without partially changing its schema or rows", (t) => {
  const database = memory(t, 24);
  database.exec(
    "UPDATE schema_migrations SET name = 'scan execution profiles' WHERE version = 11",
  );
  const before = schema(database);
  const history = migrationHistory(database);
  assert.throws(
    () => applyMigrations(database),
    /unsupported execution-profile migration history/u,
  );
  assert.deepEqual(schema(database), before);
  assert.deepEqual(migrationHistory(database), history);
});

test("repairs pre-release numbering and shadowed migrations without repeating data cleanup", (t) => {
  const database = memory(t);
  applyMigrations(
    database,
    migrations.filter((item) => item.version <= 5 && item.version !== 2),
  );
  database.exec(
    "UPDATE schema_migrations SET version = version - 1 WHERE version BETWEEN 3 AND 5",
  );
  database.exec(
    "INSERT INTO schema_migrations VALUES (5, 'scan target snapshot digests', 'original')",
  );
  applyMigrations(database, migrationsThrough(22));
  insertScan(database);
  database.exec(`UPDATE scans SET handoff_status = 'delivered', handoff_claimed_at = 'old', handoff_claim_token = 'old';
    UPDATE schema_migrations SET name = 'scan target summaries' WHERE version = 18;
    UPDATE schema_migrations SET name = 'idempotent scan lifecycle requests' WHERE version = 19;
    UPDATE schema_migrations SET name = 'threat model publication receipts' WHERE version = 20;
    UPDATE schema_migrations SET name = 'deep coordinator manifest receipts' WHERE version = 21;
    UPDATE schema_migrations SET name = 'dynamic scan execution profiles' WHERE version = 22;
    DROP TABLE setup_preferences;
    ALTER TABLE scan_progress DROP COLUMN phase_items_completed;
    ALTER TABLE scan_progress DROP COLUMN phase_items_total;
    ALTER TABLE scan_progress DROP COLUMN phase_progress_unit;
    ALTER TABLE scan_progress DROP COLUMN preflight_issues_json;
    ALTER TABLE scans DROP COLUMN recipe_json;`);
  applyMigrations(database);
  assert.equal(storedValue(database, "scans", "handoff_claim_token"), null);
  assert.equal(rowCount(database, "setup_preferences"), 0);
  assertMigrationNames(database, 2, 3, 4, 5, 18, 19, 20, 21, 22);
  database.exec("UPDATE scans SET handoff_claim_token = 'current'");
  applyMigrations(database);
  assert.equal(
    storedValue(database, "scans", "handoff_claim_token"),
    "current",
  );
});

test("relocates released warning and progress histories while retaining their data", (t) => {
  const database = memory(t);
  applyMigrations(database);
  insertScan(database);
  database.exec(`UPDATE scans SET completion_warnings_json = '["retained warning"]';
    DELETE FROM schema_migrations WHERE version IN (12, 13, 25);
    ALTER TABLE scans DROP COLUMN continuation_thread_id;
    ALTER TABLE scan_progress DROP COLUMN scope_file_count;
    ALTER TABLE scans DROP COLUMN model;
    ALTER TABLE scans DROP COLUMN reasoning_effort;
    UPDATE schema_migrations SET version = 12 WHERE version = 20;
    UPDATE schema_migrations SET version = 13 WHERE version = 21;
    UPDATE schema_migrations SET version = 25 WHERE version = 26;`);
  applyMigrations(database);
  assert.equal(
    storedValue(database, "scans", "completion_warnings_json"),
    '["retained warning"]',
  );
  assertMigrationNames(database, 12, 13, 20, 21, 25, 26);
});

test("repairs recorded Deep Scan and target migrations and restores missing stable identities on reopen", (t) => {
  const database = memory(t);
  applyMigrations(
    database,
    migrations.filter((item) => item.version < 16 && item.version !== 11),
  );
  database.exec(
    "ALTER TABLE scans ADD COLUMN target_id TEXT; INSERT INTO schema_migrations VALUES (11, 'stable scan target identities', 'original')",
  );
  insertScan(database);
  database.exec(
    `UPDATE workspaces SET thread_id = 'owner';
     UPDATE scans SET continuation_thread_id = 'continuation', target_id = 'obsolete-id';
     INSERT INTO findings (id, fingerprint, rule_id, identity_anchor, created_at, updated_at)
       VALUES ('finding', 'fingerprint', 'rule', 'anchor', 'created', 'updated');
     INSERT INTO finding_occurrences
       (id, finding_id, scan_id, title, summary, severity, confidence, remediation, created_at)
       VALUES ('occurrence', 'finding', 'scan', 'title', 'summary', 'high', 'high', 'fix', 'created');`,
  );
  applyMigrations(database);
  assert.deepEqual(
    database
      .prepare(
        "SELECT * FROM finding_repositories WHERE repository_id='obsolete-id'",
      )
      .all(),
    [],
  );
  const targetId =
    "target_sha256_" +
    createHash("sha256")
      .update("local-workspace\0" + normalize("/synthetic/repository"))
      .digest("hex");
  assert.equal(storedValue(database, "workspaces", "target_id"), targetId);
  const scan = database
    .prepare("SELECT target_id, deep_scan_owner_thread_id FROM scans")
    .get()!;
  assert.equal(scan.target_id, targetId);
  assert.equal(scan.deep_scan_owner_thread_id, "continuation");
  assert.deepEqual(database.prepare("PRAGMA foreign_key_check").all(), []);
  database.exec(
    "UPDATE workspaces SET target_id = NULL; UPDATE scans SET target_id = NULL",
  );
  applyMigrations(database);
  assert.equal(storedValue(database, "scans", "target_id"), targetId);
  assert.equal(storedValue(database, "workspaces", "target_id"), targetId);
});

test("stable target repairs leave unvalidated setup paths unbound", (t) => {
  const database = memory(t, 53);
  insertScan(database);
  database.exec(`
    ALTER TABLE workspaces ADD COLUMN target_path_unvalidated INTEGER NOT NULL
      DEFAULT 0 CHECK (target_path_unvalidated IN (0, 1));
    INSERT INTO workspaces (
      id, target_path, target_path_unvalidated, created_at, updated_at
    ) VALUES
      ('unvalidated', '/synthetic/missing', 1, 'created', 'updated'),
      ('unvalidated-shared', '/synthetic/repository', 1, 'created', 'updated');
  `);
  for (let attempt = 0; attempt < 2; attempt++) {
    database.exec("DROP INDEX scans_by_target");
    applyMigrations(database);
    const targetId = database
      .prepare(
        "SELECT id FROM security_targets WHERE current_path = '/synthetic/repository'",
      )
      .get()?.id;
    assert.equal(typeof targetId, "string");
    assert.equal(storedValue(database, "scans", "target_id"), targetId);
    assert.deepEqual(
      database
        .prepare(
          "SELECT id, target_id, target_path_unvalidated FROM workspaces ORDER BY id",
        )
        .all()
        .map((row) => ({ ...row })),
      [
        { id: "unvalidated", target_id: null, target_path_unvalidated: 1 },
        {
          id: "unvalidated-shared",
          target_id: null,
          target_path_unvalidated: 1,
        },
        { id: "workspace", target_id: targetId, target_path_unvalidated: 0 },
      ],
    );
    assert.equal(rowCount(database, "security_targets"), 1);
    assert.deepEqual(database.prepare("PRAGMA foreign_key_check").all(), []);
  }
});

test("recorded additive migrations restore missing columns and configured error thresholds", (t) => {
  const database = memory(t, 26);
  insertScan(database);
  database.exec(`INSERT INTO deep_scan_runs (scan_id, schema_version, workflow_version, status, phase,
    workers, subagents, stop_after_no_new, max_discovery_runs, created_at, updated_at)
    VALUES ('scan', 1, 'v1', 'running', 'discovery', 1, 0, 7, 10, 'created', 'updated')`);
  database.exec(`INSERT INTO deep_scan_workers (id, scan_id, kind, status,
    prompt_path, artifact_dir, error_message, created_at, updated_at)
    VALUES ('worker', 'scan', 'discovery', 'canceled', 'prompt', 'dir',
      'coordinator_shutdown: cli_interrupted', 'created', 'updated')`);
  for (const version of [27, 28, 31, 32, 47, 54, 55, 58, 59, 60, 61, 94])
    database
      .prepare("INSERT INTO schema_migrations VALUES (?, ?, 'original')")
      .run(
        version,
        workbenchMigrations.find((item) => item.version === version)!.name,
      );
  applyMigrations(database);
  assertRow(database, "scans", {
    launch_surface: null,
    launch_package_version: null,
    launch_plugin_version: null,
    launch_kind: null,
  });
  assert.ok(
    database
      .prepare("PRAGMA table_info(scan_severity_classifications)")
      .all()
      .some((column) => column.name === "rubric_binding_json"),
  );
  assertRow(database, "workspaces", { deep_scan_config_json: null });
  assertRow(database, "deep_scan_workers", {
    error_message: "coordinator_shutdown: cli_interrupted",
    stop_reason: null,
    recovered_at: null,
  });
  assertRow(database, "deep_scan_runs", {
    service_tier: null,
    terminal_reviewed_surface_count: null,
    pending_target_project_path: null,
    stop_after_consecutive_errors: 7,
    discovery_user_context_json: null,
  });
  database.exec(`UPDATE deep_scan_runs SET stop_after_consecutive_errors = 2,
    discovery_user_context_json = '"Original discovery context"'`);
  applyMigrations(database);
  assertRow(database, "deep_scan_runs", {
    stop_after_consecutive_errors: 2,
    discovery_user_context_json: '"Original discovery context"',
  });
});

const reviewBinding = {
  version: 1,
  codexVersion: "1.0.0",
  source: {
    repository: "/synthetic/repository",
    revision: "revision",
    refsDigest: "refs",
    content: "content",
  },
  scope: { repositoryId: "repository", allRepositories: false },
  model: "synthetic-model",
  effort: "high",
  settingsDigest: "settings",
  promptDigest: "prompt",
  contractDigest: "contract",
};

test("workflow and review checkpoints upgrade atomically with their preserved result data", (t) => {
  const database = memory(t, 37);
  const state = {
    repositoryPath: "/synthetic/repository",
    scanRequestDigest: "request",
    scanId: "scan",
    scanDir: "/synthetic/scan",
    artifactDigest: "artifact",
    destination: "local",
    scope: { allRepositories: true },
    stages: {
      ["__proto__"]: { result: "retained" },
      scan: { status: "complete", result: { findings: 2 } },
      publish: { status: "failed", error: "diagnostic\0retained tail" },
      dedupe: { status: "running", pendingWrite: { digest: "pending" } },
    },
  };
  const workflowIds = ["workflow", "workflow\0one"];
  const reviewKeys = ["review", "review\0one"];
  const states = workflowIds.map((_, index) =>
    JSON.stringify({
      ...state,
      repositoryPath: `${state.repositoryPath}/${index}`,
      stages: {
        ...state.stages,
        scan: { ...state.stages.scan, result: { findings: index } },
      },
    }).replace(
      `"findings":${index}`,
      `"findings":${index},"opaqueId":9007199254740993`,
    ),
  );
  const insertWorkflow = database.prepare(
    "INSERT INTO finding_workflows (rowid, id, state_json, created_at, updated_at) VALUES (?, ?, ?, 'created', 'updated')",
  );
  const insertReview = database.prepare(
    "INSERT INTO finding_workflow_reviews (rowid, workflow_id, review_key, binding_json, result_json, created_at) VALUES (?, ?, ?, ?, ?, 'created')",
  );
  // run() returns the inserted row ID even when the fixture ignores the result.
  insertWorkflow.setReadBigInts(true);
  insertReview.setReadBigInts(true);
  for (const [index, id] of workflowIds.entries()) {
    insertWorkflow.run(9007199254740993n + BigInt(index), id, states[index]);
    for (const [keyIndex, key] of reviewKeys.entries()) {
      insertReview.run(
        9007199254740993n + BigInt(index * reviewKeys.length + keyIndex),
        id,
        key,
        JSON.stringify({
          ...reviewBinding,
          promptDigest: `prompt-${index}-${keyIndex}`,
        }),
        JSON.stringify({ retained: `${index}-${keyIndex}` }),
      );
    }
  }
  const before = schema(database);
  assert.throws(
    () =>
      applyMigrations(database, [
        ...migrations,
        {
          version: 999,
          name: "failing migration",
          statements: ["SELECT * FROM missing_table;"],
        },
      ]),
    /missing_table/u,
  );
  assert.deepEqual(schema(database), before);
  for (const [index, id] of workflowIds.entries()) {
    assert.equal(
      database
        .prepare("SELECT state_json FROM finding_workflows WHERE id = ?")
        .get(id)?.state_json,
      states[index],
    );
  }
  applyMigrations(database);
  for (const [index, id] of workflowIds.entries()) {
    const workflow = database
      .prepare(
        "SELECT *, json_quote(publish_error) AS publish_error_json FROM finding_workflows WHERE id = ?",
      )
      .get(id)!;
    assert.equal(workflow.repository_path, `${state.repositoryPath}/${index}`);
    assert.equal(workflow.scope_all_repositories, 1);
    assert.equal(
      JSON.parse(String(workflow.publish_error_json)),
      state.stages.publish.error,
    );
    const resultsJson = String(workflow.results_json);
    assert.match(resultsJson, /"opaqueId":\s*9007199254740993/u);
    assert.deepEqual(
      JSON.parse(
        resultsJson.replace(/,\s*"opaqueId":\s*9007199254740993/u, ""),
      ),
      {
        ["__proto__"]: "retained",
        scan: { findings: index },
        dedupePendingWrite: { digest: "pending" },
      },
    );
    for (const [keyIndex, key] of reviewKeys.entries()) {
      const review = database
        .prepare(
          "SELECT * FROM finding_workflow_reviews WHERE workflow_id = ? AND review_key = ?",
        )
        .get(id, key)!;
      assert.equal(review.settings_digest, "settings");
      assert.equal(review.prompt_digest, `prompt-${index}-${keyIndex}`);
      assert.equal(review.source_revision, "revision");
      assert.equal(review.scope_all_repositories, 0);
      assert.equal(
        review.result_json,
        JSON.stringify({ retained: `${index}-${keyIndex}` }),
      );
    }
  }
  assert.deepEqual(database.prepare("PRAGMA foreign_key_check").all(), []);
});

test("a non-finite workflow result rolls back without replacing the original value with null", (t) => {
  const db = memory(t, 37);
  const value =
    '{"stages":{"scan":{"status":"complete","result":1e999},"publish":{"status":"pending"},"dedupe":{"status":"pending"}}}';
  db.prepare(
    "INSERT INTO finding_workflows(id,state_json,created_at,updated_at) VALUES ('row',?,'then','then')",
  ).run(value);
  assert.throws(() => applyMigrations(db), /non-finite/);
  assert.equal(storedValue(db, "finding_workflows", "state_json"), value);
  assert.equal(
    db.prepare("SELECT 1 FROM schema_migrations WHERE version=38").get(),
    undefined,
  );
});

test("a storage failure preserves its error and the original migration state", (t) => {
  const database = memory(t, 37);
  const state = JSON.stringify({
    stages: {
      scan: { status: "completed", result: { data: Array(3000).fill("x") } },
      publish: { status: "pending" },
      dedupe: { status: "pending" },
    },
  });
  database
    .prepare(
      "INSERT INTO finding_workflows (id, state_json, created_at, updated_at) VALUES ('workflow', ?, 'created', 'updated')",
    )
    .run(state);
  const pages = Number(database.prepare("PRAGMA page_count").get()!.page_count);
  database.exec(`PRAGMA max_page_count = ${pages + 5}`);
  assert.throws(() => applyMigrations(database), { errcode: 13 });
  assert.equal(
    database
      .prepare("SELECT MAX(version) AS version FROM schema_migrations")
      .get()!.version,
    37,
  );
  assert.equal(
    database
      .prepare("SELECT state_json FROM finding_workflows WHERE id = 'workflow'")
      .get()!.state_json,
    state,
  );
});

test("database info and workflow reviews read during a WAL write, and review saves retry", async (t) => {
  const { workbenchCommand } = (await importSource(
    "src/workbench/commands.ts",
    { define: bundledMcpDefine("server") },
  )) as typeof import("../src/workbench/commands.ts");
  const stateDirectory = await temporary.create("workbench-review-");
  const info = await databaseInfo(stateDirectory);
  const writer = openRaw(t, info.databasePath);
  writer.exec(`
    BEGIN IMMEDIATE;
    INSERT INTO finding_workflows (id, results_json, created_at, updated_at)
    VALUES ('workflow', '{}', 'created', 'updated');
  `);
  // Surface contention immediately so the retry can yield to this writer.
  const exec = DatabaseSync.prototype.exec;
  function noWait(this: DatabaseSync, sql: string) {
    exec.call(this, sql);
    exec.call(this, "PRAGMA busy_timeout = 0");
  }
  t.mock.method(DatabaseSync.prototype, "exec", noWait);
  function request(action: string, fields = {}) {
    const payload = { id: "workflow", key: "key", action, ...fields };
    return workbenchCommand(
      "finding-workflow-review",
      JSON.stringify({ stateDirectory, payload }),
    );
  }
  assert.deepEqual(await databaseInfo(stateDirectory), info);
  assert.deepEqual(await request("get-review"), { review: null });
  const result = { outcome: "distinct" };
  const saving = request("save-review", { binding: reviewBinding, result });
  queueMicrotask(() => writer.exec("COMMIT"));
  await saving;
  assert.deepEqual(await request("get-review"), { review: result });
});

test("retries a blocked schema upgrade after the active WAL writer commits", async () => {
  const directory = await temporary.create("workbench-retry-");
  const writer = new DatabaseSync(join(directory, "workbench.sqlite3"));
  try {
    writer.exec("PRAGMA journal_mode=WAL");
    applyMigrations(
      writer,
      migrations.filter((item) => item.version < 16),
    );
    insertScan(writer);
    writer.exec("BEGIN IMMEDIATE");
    // database-info tries a deferred migration synchronously while this writer holds the lock.
    const opening = databaseInfo(directory);
    writer.exec("COMMIT");
    await opening;
    assertMigrationNames(writer, 16);
    assert.equal(
      storedValue(writer, "scans", "target_id"),
      storedValue(writer, "security_targets", "id"),
    );
    assert.equal(typeof storedValue(writer, "scans", "target_id"), "string");
  } finally {
    writer.close();
  }
});

test("repairs completion sequences without losing recorded order or fractional precision", (t) => {
  const database = memory(t, 67);
  const add = (id: string, completed: string | null) => {
    insertScan(database, "/synthetic/repository", id, id);
    database
      .prepare(
        "UPDATE scans SET status='complete', completed_at=?, started_at='2026-10-01T00:25:00Z' WHERE id=?",
      )
      .run(completed, id);
  };
  add("first", "2026-10-01T00:20:00Z");
  add("second", "2026-10-01T00:10:00Z");
  add("before", "2026-10-01T01:15:00+01:00");
  add("fallback", null);
  add("a", "2026-10-01T00:30:00.0000000002z");
  add("b", "2026-10-01T02:30:00.0000000001+02:00");
  database.exec(
    "UPDATE scans SET completion_sequence=NULL WHERE id NOT IN ('first', 'second'); DROP TRIGGER scans_assign_updated_completion_sequence",
  );
  insertScan(database, "/synthetic/repository", "running", "running");
  database.exec(
    "UPDATE scans SET completion_sequence=9007199254740993 WHERE id='running'",
  );
  applyMigrations(database);
  add("next", "2026-10-01T00:00:00Z");
  applyMigrations(database);
  assert.deepEqual(
    database
      .prepare("SELECT id FROM scans ORDER BY completion_sequence")
      .all()
      .map((row) => row.id),
    ["running", "before", "first", "second", "fallback", "b", "a", "next"],
  );
  const next = database.prepare(
    "SELECT completion_sequence FROM scans WHERE id='next'",
  );
  next.setReadBigInts(true);
  assert.equal(next.get()!.completion_sequence, 9007199254741000n);
});

test("history repairs a lost workspace column and a dangling target without the checkout", (t) => {
  const database = memory(t, 72);
  database.exec(`
    INSERT INTO security_targets (id, current_path, display_name, created_at, updated_at)
      VALUES ('unscanned','/synthetic/repository','repository','created','updated');
    INSERT INTO workspaces (id, target_path, created_at, updated_at)
      VALUES ('workspace','/synthetic/repository','created','updated');
    ALTER TABLE workspaces DROP COLUMN target_id;
    DROP INDEX scans_by_target;
    DELETE FROM schema_migrations WHERE version=16;
  `);
  applyMigrations(database);
  assertMigrationNames(database, 16, 67);
  const binding =
    "workspaces JOIN security_targets ON target_id=security_targets.id";
  assertRow(database, binding, { target_id: "unscanned" });
  assertRow(database, "pragma_index_info('scans_by_target') WHERE seqno=0", {
    name: "target_id",
  });

  database.exec(
    "PRAGMA foreign_keys=OFF; DELETE FROM security_targets; PRAGMA foreign_keys=ON",
  );
  applyMigrations(database);
  assertRow(database, binding, { current_path: "/synthetic/repository" });
});

test("Node installs additive evidence columns without overwriting partially recorded values", (t) => {
  const database = memory(t, 72);
  insertScan(database);
  database.exec(`ALTER TABLE scans ADD COLUMN finalized_review_json TEXT;
    UPDATE scans SET finalized_review_json = 'saved review';`);
  // The replay-path preview predates the macOS identity backfill. An
  // out-of-order additive upgrade must not skip that backfill.
  applyMigrations(
    database,
    migrations.filter(({ version }) => version !== 84),
  );
  assertMigrationNames(database, 85);
  applyMigrations(database);
  assertMigrationNames(database, 81, 82, 83, 84, 85);
  assertRow(database, "scans", {
    finalized_review_json: "saved review",
    investigation_policy: null,
    completed_scope_file_count: null,
  });
  assert.throws(
    () => database.exec("UPDATE scans SET completed_scope_file_count=-1"),
    /CHECK constraint failed/u,
  );
  assert.equal(
    database
      .prepare(
        "SELECT dflt_value FROM pragma_table_info('finding_issue_receipts') WHERE name='handoff_only'",
      )
      .get()?.dflt_value,
    "0",
  );
});

test("Python session previews free slots 83 and 84 and retain only explicit links", (t) => {
  const db = memory(t, 82);
  insertScan(db);
  db.exec(`
    INSERT INTO schema_migrations VALUES (83,'retain scan rollout session identities','preview'),
      (84,'retain scan rollout session identities','preview');
    CREATE TABLE scan_rollout_sessions (scan_id, thread_id, parent_thread_id, recorded);
    INSERT INTO scan_rollout_sessions VALUES ('scan','inferred','owner',0);
    CREATE TABLE scan_session_links (
      scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
      thread_id TEXT NOT NULL, parent_thread_id TEXT,
      validator INTEGER NOT NULL CHECK (validator IN (0, 1)),
      PRIMARY KEY (scan_id, thread_id)
    );
    INSERT INTO scan_session_links VALUES ('scan','child','owner',1);
  `);
  applyMigrations(db);
  db.exec("INSERT INTO scan_session_links VALUES ('scan','next','owner')");
  applyMigrations(db);
  assertMigrationNames(db, 83, 84, 87, 94, 95);
  assert.equal(storedValue(db, "legacy_scan_session_links", "validator"), 1);
  const links = db.prepare(
    "SELECT scan_id, thread_id, parent_thread_id FROM scan_session_links ORDER BY thread_id",
  );
  assert.deepEqual(links.all().map(Object.values), [
    ["scan", "child", "owner"],
    ["scan", "next", "owner"],
  ]);
});

for (const preview of [86, 92, 94]) {
  test(`session preview ${preview} coexists with worker recovery and instruction digests`, (t) => {
    const db = memory(t, preview === 94 ? 93 : 94);
    insertScan(db);
    db.exec("UPDATE scans SET instruction_digest='original'");
    const sessions = migrations.find(({ version }) => version === 95)!;
    db.exec(sessions.statements.join("\n"));
    db.exec("INSERT INTO scan_session_links VALUES ('scan','worker','owner')");
    db.prepare(
      "INSERT OR REPLACE INTO schema_migrations VALUES (?, ?, 'preview')",
    ).run(preview, sessions.name);
    // Reopening with the earlier preview could leave both receipts.
    if (preview === 92)
      db.exec(
        "UPDATE schema_migrations SET name='retain scan session relationships' WHERE version=86",
      );
    applyMigrations(db);
    applyMigrations(db);
    assertMigrationNames(db, 86, 92, 93, 94, 95);
    assert.equal(migrationRecord(db, 95)?.applied_at, "preview");
    db.prepare("SELECT stop_reason, recovered_at FROM deep_scan_workers");
    assert.equal(storedValue(db, "scans", "instruction_digest"), "original");
    assert.equal(
      storedValue(db, "scan_session_links", "parent_thread_id"),
      "owner",
    );
    db.exec("DELETE FROM scans WHERE id='scan'");
    assert.equal(rowCount(db, "scan_session_links"), 0);
  });
}

test("dependency review previews preserve the opt-in without skipping the macOS backfill", (t) => {
  const database = memory(t, 83);
  insertScan(database);
  database.exec(`
    ALTER TABLE scans ADD COLUMN include_dependencies INTEGER NOT NULL DEFAULT 0 CHECK (include_dependencies IN (0, 1));
    UPDATE scans SET include_dependencies = 1;
    INSERT INTO schema_migrations VALUES (84, 'remember native dependency review opt-in', 'preview');
  `);
  applyMigrations(database);
  assertMigrationNames(database, 84, 85, 86);
  assert.equal(migrationRecord(database, 86)?.applied_at, "preview");
  assertRow(database, "scans", { include_dependencies: 1 });
});

test("Repeated upgrades migrate repository previews without losing receipts or history", async () => {
  // Published schema version, followed by the historical identity migration range if installed.
  const fixtures: [string, number, number?, number?][] = [
    ["main53", 53],
    ["preview64MainReader", 60, 61, 64],
    ["legacy30", 29],
    ["legacy31", 30],
    ["partial43", 42],
    ["current44", 42, 43, 44],
    ["current49", 47, 48, 49],
    ["current51", 49, 50, 51],
    ["preview52and53", 51, 52, 53],
    ["current54", 52, 53, 54],
    ["current56", 53, 54, 56],
  ];
  for (const [
    fixture,
    publishedVersion,
    identityVersion,
    currentVersion,
  ] of fixtures) {
    const directory = await temporary.create(
      "workbench-upgrade-" + fixture + "-",
    );
    const databasePath = join(directory, "workbench.sqlite3");
    const database = new DatabaseSync(databasePath);
    applyMigrations(database, migrationsThrough(publishedVersion));
    insertScan(database);
    database.exec(`INSERT INTO security_targets (id,current_path,display_name,created_at,updated_at)
        VALUES ('target','/synthetic/repository','Synthetic repository','created','updated');
        UPDATE workspaces SET target_id='target'; UPDATE scans SET target_id='target';
        UPDATE scans SET status='complete', started_at='2026-01-01T00:00:00Z',
          completed_at='2026-01-01T00:00:01.123456789123z';`);
    if (fixture === "main53")
      database.exec(`INSERT INTO external_source_reports
          (id,repository,provider,source_key,source_finding_id,evidence_json,version,created_at,updated_at)
          VALUES ('report','/synthetic/repository','synthetic','source','finding','{"title":"Saved report"}',1,'created','updated')`);
    if (["legacy30", "legacy31", "partial43"].includes(fixture)) {
      database.exec(
        "ALTER TABLE security_targets ADD COLUMN repository_identity TEXT",
      );
      database.exec(
        "UPDATE security_targets SET repository_identity='unestablished-legacy-identity'",
      );
    }
    if (fixture === "legacy30" || fixture === "legacy31")
      database
        .prepare(
          "INSERT INTO schema_migrations VALUES(?,'persist repository identities','original')",
        )
        .run(fixture === "legacy30" ? 30 : 31);
    if (identityVersion !== undefined && currentVersion !== undefined) {
      applyMigrations(
        database,
        historicalRepositoryMigrations
          .map((item) => ({
            ...item,
            version: item.version - 43 + identityVersion,
          }))
          .filter((item) => item.version <= currentVersion),
      );
      if (currentVersion === 56)
        database.exec(`ALTER TABLE workspaces ADD COLUMN target_path_unvalidated INTEGER
            NOT NULL DEFAULT 0 CHECK (target_path_unvalidated IN (0, 1));
            INSERT INTO schema_migrations VALUES (56, 'distinguish unvalidated workspace targets', 'original');`);
      if (fixture === "preview64MainReader")
        database.exec(`ALTER TABLE workspaces ADD COLUMN target_path_unvalidated INTEGER
            NOT NULL DEFAULT 0 CHECK (target_path_unvalidated IN (0, 1));
            ALTER TABLE security_targets ADD COLUMN git_checkout_root TEXT;
            INSERT INTO schema_migrations VALUES (63, 'distinguish unvalidated workspace targets', 'original');
            INSERT INTO schema_migrations VALUES (64, 'retain checkout roots for Git discovery', 'original');
            ALTER TABLE scans ADD COLUMN launch_surface TEXT;`);
      database.exec(
        "UPDATE scans SET completion_sequence=77,repository_generation='synthetic-generation'; UPDATE security_targets SET repository_identity='synthetic-generation'",
      );
    }
    const originalReports =
      fixture === "main53"
        ? database.prepare("SELECT * FROM external_source_reports").all()
        : [];
    const originalHistory = database
      .prepare(
        "SELECT name, applied_at FROM schema_migrations WHERE name IN ('persist repository identities', 'stabilize Linux repository generations', 'distinguish unvalidated workspace targets') ORDER BY name",
      )
      .all();
    database.close();
    await databaseInfo(directory);
    const db = new DatabaseSync(databasePath);
    const generation =
      currentVersion === undefined ? null : "synthetic-generation";
    function check() {
      const history = assertMigrationNames(db);
      assertRow(db, "scans", {
        target_id: "target",
        completed_at: "2026-01-01T00:00:01.123456789123z",
        completion_sequence: currentVersion !== undefined ? 77 : 1,
        repository_generation: generation,
      });
      assert.equal(
        storedValue(db, "security_targets", "repository_identity"),
        fixture === "partial43" ? "unestablished-legacy-identity" : generation,
        fixture,
      );
      assert.deepEqual(
        db.prepare("SELECT * FROM external_source_reports").all(),
        originalReports,
      );
      for (const row of originalHistory)
        assert.equal(
          history.find((item) => item.name === row.name)?.applied_at,
          row.applied_at,
        );
      assert.equal(
        history.at(-1)?.version,
        workbenchMigrations.at(-1)!.version,
      );
      assert.deepEqual(db.prepare("PRAGMA foreign_key_check").all(), []);
    }
    try {
      check();
      upgradeFile(databasePath);
      check();
    } finally {
      db.close();
    }
  }
});

test("Node repository migration-label collisions roll back without changing stored rows", async (t) => {
  for (const [name, setup] of [
    [
      "identity destination",
      "UPDATE schema_migrations SET name='persist repository identities' WHERE version=31; INSERT INTO schema_migrations VALUES(67,'persist repository identities','original')",
    ],
    [
      "generation destination",
      "UPDATE schema_migrations SET name='stabilize Linux repository generations' WHERE version=44; INSERT INTO schema_migrations VALUES(68,'occupied destination','retained')",
    ],
    [
      "identity collision after generation relocation",
      "UPDATE schema_migrations SET name='persist repository identities' WHERE version IN (31,43); UPDATE schema_migrations SET name='stabilize Linux repository generations' WHERE version=44",
    ],
  ] as const)
    await t.test(name, (t) =>
      assertRejectedUpgrade(
        t,
        migrationsThrough(66),
        setup,
        /UNIQUE constraint failed/u,
      ),
    );
});

test("database-info upgrades a linked repository's stored43 history without losing scan visibility", async (t) => {
  const git =
    process.platform === "win32"
      ? join(process.env.ProgramFiles!, "Git", "cmd", "git.exe")
      : "/usr/bin/git";
  t.after(replaceEnvironment({ CODEX_SECURITY_GIT: git }));
  const directory = await temporary.create("workbench-linked-upgrade-");
  const databasePath = join(directory, "workbench.sqlite3");
  const repository = join(directory, "repository");
  const linked = join(directory, "linked");
  const database = new DatabaseSync(databasePath);
  applyMigrations(database, migrationsThrough(42));
  insertScan(database, repository);
  database.exec(
    "INSERT INTO scan_progress (scan_id,updated_at) VALUES ('scan','updated')",
  );
  fixtureGit(directory, ["init", "-q", repository]);
  fixtureGit(repository, ["commit", "--allow-empty", "-qm", "fixture"]);
  fixtureGit(repository, ["worktree", "add", "-q", "--detach", linked]);
  const timestamp = new Date().toISOString();
  const metadata = await stat(repository, { bigint: true });
  database
    .prepare(
      "UPDATE scans SET started_at=?,created_at=?,updated_at=?,target_device=?,target_inode=?",
    )
    .run(
      timestamp,
      timestamp,
      timestamp,
      String(metadata.dev),
      String(metadata.ino),
    );
  database.prepare("UPDATE scan_progress SET updated_at=?").run(timestamp);
  const migration = historicalRepositoryMigrations[0];
  assert.equal(migration.version, 43);
  assert.equal(migration.name, "persist repository identities");
  database.exec(migration.statements.join("\n"));
  database
    .prepare("INSERT INTO schema_migrations VALUES (?,?,?)")
    .run(migration.version, migration.name, "original");
  backfillTargets(database);
  const details = gitGeneration(
    repository,
    git,
    process.platform === "linux" ? "/usr/bin/stat" : undefined,
  );
  assert.ok(details);
  database
    .prepare("UPDATE security_targets SET repository_identity=?")
    .run(details.previous);
  database
    .prepare("UPDATE scans SET repository_generation=?")
    .run(details.previous);
  database.close();
  const before = new DatabaseSync(databasePath);
  const generation = storedValue(before, "scans", "repository_generation");
  assert.equal(typeof generation, "string");
  before.close();
  assert.equal((await databaseInfo(directory)).databasePath, databasePath);
  const initialized = new DatabaseSync(databasePath);
  assert.equal(
    storedValue(initialized, "scans", "repository_generation"),
    details.generation,
  );
  assert.equal(
    storedValue(initialized, "security_targets", "repository_identity"),
    details.generation,
  );
  assertMigrationNames(initialized, 53, 67, 68);
  initialized.close();
  for (const checkout of [repository, linked]) {
    const result = JSON.parse(
      execFileSync(
        process.execPath,
        [workbenchPath, "list-scans", "--repository", checkout],
        {
          encoding: "utf8",
          env: { ...process.env, CODEX_SECURITY_STATE_DIR: directory },
        },
      ),
    );
    assert.deepEqual(
      result.scans.map((row: { scanId: string }) => row.scanId),
      ["scan"],
    );
  }
  // Reopening a fully migrated checkout must preserve its identity and receipts.
  const upgraded = new DatabaseSync(databasePath);
  try {
    const binding = () =>
      upgraded
        .prepare(
          "SELECT repository_identity, repository_generation FROM scans JOIN security_targets ON security_targets.id = scans.target_id",
        )
        .get()!;
    const identified = binding();
    assert.equal(typeof identified.repository_identity, "string");
    const receipts = migrationHistory(upgraded);
    upgradeFile(databasePath);
    assert.deepEqual(binding(), identified);
    assert.deepEqual(migrationHistory(upgraded), receipts);
  } finally {
    upgraded.close();
  }
});

for (const preview of ["original", "reopened", "missing table"]) {
  test(`imports explicit Standard reviews from the ${preview} preview`, async (t) => {
    const directory = await temporary.create("standard-review-upgrade-");
    const path = join(directory, "workbench.sqlite3");
    const old = new DatabaseSync(path);
    applyMigrations(old, migrationsThrough(preview === "reopened" ? 72 : 41));
    insertScan(old);
    old.exec("UPDATE scans SET mode='standard' WHERE id='scan'");
    if (preview === "reopened")
      old.exec("UPDATE scans SET name='Saved title' WHERE id='scan'");
    const previewName = "bind Standard review progress to per-file receipts";
    old
      .prepare(
        "INSERT OR REPLACE INTO schema_migrations VALUES (42, ?, 'original')",
      )
      .run(previewName);
    const digest = "a".repeat(64);
    if (preview !== "missing table") {
      old.exec(`CREATE TABLE standard_review_receipts (
          scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
          relative_path TEXT NOT NULL, content_sha256 TEXT NOT NULL CHECK(length(content_sha256) = 64),
          closed_at TEXT, PRIMARY KEY (scan_id, relative_path))`);
      const add = old.prepare(
        "INSERT INTO standard_review_receipts VALUES ('scan', ?, ?, ?)",
      );
      add.run("reviewed", digest, "first review");
      add.run("unread", digest, null);
    }
    old.close();

    await databaseInfo(directory);
    await databaseInfo(directory);
    const current = openRaw(t, path);
    const reviewed = current
      .prepare(
        "SELECT relative_path, content_sha256, closed_at FROM standard_reviewed_files WHERE scan_id = 'scan'",
      )
      .all();
    assert.deepEqual(
      reviewed.map(Object.values),
      preview === "missing table" ? [] : [["reviewed", digest, "first review"]],
    );
    const receipt = migrationRecord(current, 42);
    assert.equal(receipt?.name, previewName);
    assert.equal(receipt?.applied_at, "original");
    assert.equal(
      storedValue(current, "scans", "name"),
      preview === "reopened" ? "Saved title" : null,
    );
    if (preview !== "missing table")
      assert.equal(rowCount(current, "standard_review_receipts"), 2);
    assert.deepEqual(current.prepare("PRAGMA foreign_key_check").all(), []);
  });
}
