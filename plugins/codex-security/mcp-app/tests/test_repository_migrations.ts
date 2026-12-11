import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, test } from "node:test";
import { pythonMigrations } from "./support/python-migrations.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import {
  applyMigrations,
  migrationsThrough,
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
  const setup = new DatabaseSync(mixed);
  try {
    applyMigrations(setup, migrationsThrough(66));
    setup
      .prepare(
        "INSERT INTO workspaces (id,target_path,created_at,updated_at) VALUES ('ws',?,'created','updated')",
      )
      .run(repo);
  } finally {
    setup.close();
  }
  await copyFile(mixed, control);
  const database = openRaw(t, mixed);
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
  const setup = new DatabaseSync(mixed);
  try {
    applyMigrations(
      setup,
      migrationsThrough(69).filter(
        (item) => item.version < 67 || item.version === 69,
      ),
    );
    setup.exec(`
      INSERT INTO workspaces (id, target_path, target_path_unvalidated, created_at, updated_at)
        VALUES ('ws','/old/./link/../repo/',0,'created','updated'),
               ('invalid','/other',1,'created','updated');
      INSERT INTO scans (id,workspace_id,target_path,target_revision,scope,mode,scan_dir,status,phase,
        started_at,created_at,updated_at) VALUES ('s','ws','/old/./link/../repo/','revision','.','deep',
        '/output','running','discovery','started','created','updated');`);
  } finally {
    setup.close();
  }
  await copyFile(mixed, control);
  const database = openRaw(t, mixed);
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
