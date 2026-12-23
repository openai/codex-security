import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { statSync } from "node:fs";
import { delimiter, isAbsolute, join, parse, sep } from "node:path";
import { test, type TestContext } from "node:test";
import { stableTargetId } from "../src/workbench/repository-migrations.ts";
import { replaceEnvironment } from "./support/environment.ts";
import { testDirectories } from "./support/temporary-directories.ts";
import {
  applyMigrations,
  migrationsThrough,
  open,
} from "./workbench-database-fixture.ts";

const temporary = testDirectories(test);

// The migration discovers Git on PATH. A root launch only hides it when the
// launch directory shares the installed Git's drive, so start from that
// executable's own drive root rather than the test runner's.
function installedGitRoot() {
  // POSIX has a single filesystem root, which is also every executable's root.
  if (process.platform !== "win32") return "/";
  // On Windows, follow the same PATH order the migration uses to find Git and
  // launch from that executable's drive. Skip relative entries: they have no
  // stable drive root and would chdir to "".
  for (const entry of (process.env.PATH ?? "").split(delimiter)) {
    const directory = entry.replace(/^"|"$/gu, "");
    if (!directory || !isAbsolute(directory)) continue;
    const candidate = join(directory, "git.exe");
    if (statSync(candidate, { throwIfNoEntry: false })?.isFile())
      return parse(candidate).root;
  }
  return parse(process.cwd()).root;
}

test("repairing an unscanned target uses ambient Git only with a recorded checkout boundary", async (t) => {
  const repo = await temporary.create("unscanned-workspace-");
  execFileSync("git", ["init", "-q", repo]);
  t.after(replaceEnvironment({ CODEX_SECURITY_GIT: undefined }));
  const database = open(t, ":memory:", migrationsThrough(66));
  database
    .prepare(
      "INSERT INTO workspaces (id,target_path,created_at,updated_at) VALUES ('ws',?,'created','updated')",
    )
    .run(repo);
  applyMigrations(database);
  const bound = database.prepare(`
    SELECT target_id, current_path, repository_identity, git_checkout_root
    FROM workspaces JOIN security_targets ON security_targets.id = workspaces.target_id`);
  const id = stableTargetId(repo);
  assert.deepEqual(
    { ...bound.get() },
    {
      target_id: id,
      current_path: repo,
      repository_identity: null,
      git_checkout_root: null,
    },
  );

  database.exec(`
    DROP INDEX scans_by_target;
    UPDATE security_targets SET git_checkout_root = current_path;
  `);
  applyMigrations(database);
  assert.ok(
    database
      .prepare("SELECT 1 FROM sqlite_master WHERE name = 'scans_by_target'")
      .get(),
  );
  const repaired = bound.get()!;
  assert.equal(repaired.target_id, id);
  assert.equal(repaired.git_checkout_root, repo);
  assert.equal(typeof repaired.repository_identity, "string");
  applyMigrations(database);
  assert.deepEqual(bound.get(), repaired);
  assert.deepEqual(database.prepare("PRAGMA foreign_key_check").all(), []);
});

test("history repair started from the filesystem root still uses the installed Git", async (t) => {
  const repo = await temporary.create("root-launch-");
  execFileSync("git", ["init", "-q", repo]);
  t.after(replaceEnvironment({ CODEX_SECURITY_GIT: undefined }));
  const database = open(t);
  database
    .prepare(
      `INSERT INTO security_targets
    (id,current_path,display_name,created_at,updated_at,git_checkout_root)
    VALUES (?,?,'repo','created','updated',?)`,
    )
    .run(stableTargetId(repo), repo, repo);
  database
    .prepare(
      "INSERT INTO workspaces (id,target_path,created_at,updated_at) VALUES ('ws',?,'created','updated')",
    )
    .run(repo);
  const cwd = process.cwd();
  t.after(() => process.chdir(cwd));
  process.chdir(installedGitRoot());
  database.exec("DROP INDEX scans_by_target");
  applyMigrations(database);
  const { identity } = database
    .prepare("SELECT repository_identity AS identity FROM security_targets")
    .get()!;
  assert.equal(typeof identity, "string");
});

test("historical scan paths preserve parent components and rejected workspaces remain unbound", (t) => {
  const database = open(
    t,
    ":memory:",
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
  applyMigrations(database);
  const id = stableTargetId(["", "old", "link", "..", "repo"].join(sep));
  const rows = (query: string) =>
    database.prepare(query).all().map(Object.values);
  assert.deepEqual(rows("SELECT id,target_id FROM workspaces ORDER BY id"), [
    ["invalid", null],
    ["rejected", null],
    ["ws", id],
  ]);
  assert.deepEqual(rows("SELECT target_id,repository_generation FROM scans"), [
    [id, null],
  ]);
  assert.deepEqual(
    rows(
      "SELECT id,display_name,current_path,repository_identity FROM security_targets",
    ),
    [[id, "repo", "/old/./link/../repo/", null]],
  );
  assert.deepEqual(
    rows(
      "SELECT version FROM schema_migrations WHERE version IN (67,68) ORDER BY version",
    ),
    [[67], [68]],
  );
});

// Use a missing checkout so the old identity cannot be authenticated.
async function oldTarget(t: TestContext) {
  const path = join(await temporary.create("target-repair-"), "missing");
  const database = open(t);
  const id = stableTargetId(path);
  database
    .prepare(
      `INSERT INTO security_targets
    (id,current_path,display_name,created_at,updated_at,repository_identity)
    VALUES (?,?,'original','created','updated','old-identity')`,
    )
    .run(id, path);
  database.exec(`
    INSERT INTO workspaces (id,created_at,updated_at) VALUES ('w','created','updated');
    INSERT INTO scans (id,workspace_id,target_path,target_revision,scope,mode,scan_dir,status,phase,
      started_at,created_at,updated_at)
      SELECT 's','w',current_path,'revision','.','deep','/output','running','discovery',
             'started','created','updated' FROM security_targets;
  `);
  return { database, id };
}

test("re-registering another path spelling must recheck an unscanned identity", async (t) => {
  const { database, id } = await oldTarget(t);
  database.exec("UPDATE scans SET target_path = target_path || '/.'");
  applyMigrations(database);
  const binding = database
    .prepare(
      "SELECT target_id,repository_identity FROM scans JOIN security_targets ON target_id=security_targets.id",
    )
    .get();
  assert.deepEqual(
    { ...binding },
    { target_id: id, repository_identity: null },
  );
});

test("backfill rolls back when the stable ID belongs to a moved target", async (t) => {
  const { database } = await oldTarget(t);
  database.exec(`
    UPDATE scans SET target_id = (SELECT id FROM security_targets);
    UPDATE security_targets SET current_path = current_path || '-moved';
    DROP INDEX scans_by_target;
  `);
  const state = () => ({
    scans: database.prepare("SELECT target_id FROM scans").all(),
    targets: database.prepare("SELECT * FROM security_targets").all(),
    index: database
      .prepare("SELECT name FROM sqlite_master WHERE name='scans_by_target'")
      .get(),
  });
  const before = state();
  assert.throws(() => applyMigrations(database), /target changed/u);
  assert.deepEqual(state(), before);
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
