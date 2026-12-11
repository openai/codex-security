import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { after, test, type TestContext } from "node:test";
import { stableTargetId } from "../src/workbench/repository-migrations.ts";
import {
  pythonMigrations,
  runWorkbenchPython,
} from "./support/python-migrations.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import {
  applyMigrations,
  migrationsThrough,
  open,
  openRaw,
} from "./workbench-database-fixture.ts";

const temporary = createTemporaryDirectories(true);
after(() => temporary.cleanup());

test("unscanned Git targets are bound only by the repository-aware migration", async (t) => {
  const root = await temporary.create("unscanned-workspace-");
  const repo = join(root, "repo");
  execFileSync("git", ["init", "-q", repo]);
  const mixed = join(root, "mixed.sqlite3");
  const control = join(root, "python.sqlite3");
  const database = open(t, mixed, migrationsThrough(66));
  database
    .prepare(
      "INSERT INTO workspaces (id,target_path,created_at,updated_at) VALUES ('ws',?,'created','updated')",
    )
    .run(repo);
  database.prepare("VACUUM INTO ?").run(control);
  applyMigrations(database);
  applyMigrations(database);
  assert.equal(
    database
      .prepare("SELECT 1 FROM schema_migrations WHERE version IN (67,68)")
      .get(),
    undefined,
  );
  pythonMigrations([mixed, control]);
  applyMigrations(database);
  const expected = openRaw(t, control);
  const bound = (db: DatabaseSync) =>
    db
      .prepare(
        `SELECT target_id, current_path, repository_identity, git_checkout_root
      FROM workspaces JOIN security_targets ON security_targets.id = workspaces.target_id`,
      )
      .get();
  assert.equal(bound(expected)?.current_path, repo);
  assert.deepEqual(bound(database), bound(expected));
  // A missing target index is itself a repair signal. Recreating it here
  // would leave no trace of the deferred identity backfill for Python.
  for (const db of [database, expected]) {
    // Unlike a legacy target, a recorded checkout boundary permits ambient Git.
    db.exec(
      "DROP INDEX scans_by_target; UPDATE security_targets SET repository_identity = NULL, git_checkout_root = current_path",
    );
  }
  const index = database.prepare(
    "SELECT 1 FROM sqlite_master WHERE name = 'scans_by_target'",
  );
  applyMigrations(database);
  assert.equal(index.get(), undefined);
  pythonMigrations([mixed, control]);
  assert.ok(index.get());
  assert.equal(typeof bound(expected)?.repository_identity, "string");
  assert.deepEqual(bound(database), bound(expected));
  assert.deepEqual(database.prepare("PRAGMA foreign_key_check").all(), []);
});

test("historical scan paths preserve parent components and rejected workspaces remain unbound", async (t) => {
  const root = await temporary.create("historical-target-");
  const mixed = join(root, "mixed.sqlite3");
  const control = join(root, "python.sqlite3");
  const database = open(
    t,
    mixed,
    migrationsThrough(69).filter(
      (item) => item.version < 67 || item.version === 69,
    ),
  );
  database.exec(`
      INSERT INTO workspaces (id, target_path, target_path_unvalidated, created_at, updated_at)
        VALUES ('ws','/old/./link/../repo/',0,'created','updated'),
               ('rejected','/old/./link/../repo/',1,'created','updated'),
               ('invalid','/other',1,'created','updated');
      INSERT INTO scans (id,workspace_id,target_path,target_revision,scope,mode,scan_dir,status,phase,
        started_at,created_at,updated_at) VALUES ('s','ws','/old/./link/../repo/','revision','.','deep',
        '/output','running','discovery','started','created','updated');`);
  database.prepare("VACUUM INTO ?").run(control);
  applyMigrations(database);
  assert.equal(
    database
      .prepare(
        "SELECT count(*) AS n FROM schema_migrations WHERE version IN (67,68)",
      )
      .get()?.n,
    2,
  );
  pythonMigrations([control]);
  const expected = openRaw(t, control);
  for (const query of [
    "SELECT id,target_id FROM workspaces ORDER BY id",
    "SELECT target_id,repository_generation FROM scans",
    "SELECT id,display_name,current_path,repository_identity FROM security_targets",
  ]) {
    assert.deepEqual(
      database.prepare(query).all(),
      expected.prepare(query).all(),
    );
  }
});

// Use a missing checkout so the old identity cannot be authenticated.
async function oldTarget(t: TestContext) {
  const root = await temporary.create("target-repair-");
  const mixed = join(root, "mixed.sqlite3");
  const control = join(root, "python.sqlite3");
  const path = join(root, "missing");
  const database = open(t, mixed);
  database
    .prepare(
      `INSERT INTO security_targets
    (id,current_path,display_name,created_at,updated_at,repository_identity)
    VALUES (?,?,'original','created','updated','old-identity')`,
    )
    .run(stableTargetId(path), path);
  database.exec(`
    INSERT INTO workspaces (id,created_at,updated_at) VALUES ('w','created','updated');
    INSERT INTO scans (id,workspace_id,target_path,target_revision,scope,mode,scan_dir,status,phase,
      started_at,created_at,updated_at)
      SELECT 's','w',current_path,'revision','.','deep','/output','running','discovery',
             'started','created','updated' FROM security_targets;
  `);
  return { database, mixed, control };
}

test("re-registering another path spelling must recheck an unscanned identity", async (t) => {
  const { database, mixed, control } = await oldTarget(t);
  database.exec("UPDATE scans SET target_path = target_path || '/.'");
  database.prepare("VACUUM INTO ?").run(control);
  applyMigrations(database);
  assert.equal(
    database.prepare("SELECT target_id FROM scans").get()?.target_id,
    null,
  );
  pythonMigrations([mixed, control]);
  const binding = (db: DatabaseSync) =>
    db
      .prepare(
        "SELECT target_id,repository_identity FROM scans JOIN security_targets ON target_id=security_targets.id",
      )
      .get();
  const expected = binding(openRaw(t, control));
  assert.equal(expected?.repository_identity, null);
  assert.deepEqual(binding(database), expected);
});

test("backfill rolls back when the stable ID belongs to a moved target", async (t) => {
  const { database, control } = await oldTarget(t);
  database.exec(`
    UPDATE scans SET target_id = (SELECT id FROM security_targets);
    UPDATE security_targets SET current_path = current_path || '-moved';
    DROP INDEX scans_by_target;
  `);
  database.prepare("VACUUM INTO ?").run(control);
  assert.throws(() => applyMigrations(database), /target changed/u);
  runWorkbenchPython(
    `
import sqlite3, unittest, workbench_db
with sqlite3.connect(sys.argv[1]) as db:
    db.row_factory = sqlite3.Row
    with unittest.TestCase().assertRaisesRegex(SystemExit, "target changed"):
        workbench_db.apply_migrations(db)
`,
    [control],
  );
  const expected = openRaw(t, control);
  for (const query of [
    "SELECT target_id FROM scans",
    "SELECT * FROM security_targets",
    "SELECT name FROM sqlite_master WHERE name='scans_by_target'",
  ])
    assert.deepEqual(
      database.prepare(query).all(),
      expected.prepare(query).all(),
    );
});

test("stable IDs and display names preserve platform-specific double-slash roots", (t) => {
  // Migration 16 uses only path spellings. It never contacts the share.
  const selected = migrationsThrough(16);
  const db = open(t, ":memory:", selected);
  db.exec(`INSERT INTO workspaces (id,target_path,created_at,updated_at)
    VALUES ('ws','//host/share','created','updated')`);
  applyMigrations(db, selected);
  const windows = process.platform === "win32";
  const id = stableTargetId(windows ? "\\\\host\\share\\" : "//host/share");
  const target = db
    .prepare("SELECT id, display_name FROM security_targets")
    .get();
  assert.equal(target?.id, id);
  assert.equal(target?.display_name, windows ? "" : "share");
  db.exec(
    "UPDATE workspaces SET target_id = NULL; UPDATE security_targets SET current_path = '//HOST/share/'",
  );
  if (windows) {
    applyMigrations(db, selected);
    assert.equal(
      db.prepare("SELECT target_id FROM workspaces").get()?.target_id,
      id,
    );
  } else assert.throws(() => applyMigrations(db, selected), /target changed/u);
});
