import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { after, test, type TestContext } from "node:test";
import { stringifyJson } from "../src/helpers/json.ts";
import { importSource } from "./import-module.ts";
import { fixturePython } from "./support/python.ts";
import { runWorkbenchPython } from "./support/python-migrations.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import { open, openRaw } from "./workbench-database-fixture.ts";

const { readScanRecipe, renameScan, setScanCostLimit } = (await importSource(
  "src/workbench/scan-metadata.ts",
)) as typeof import("../src/workbench/scan-metadata.ts");
const temporary = createTemporaryDirectories(true);
after(() => temporary.cleanup());
const id = "abcdef01-0001-4000-8000-000000000001";
const parent = "abcdef01-0002-4000-8000-000000000002";

function fixture(t: TestContext, path?: string) {
  const db = open(t, path);
  db.exec(
    "INSERT INTO workspaces (id,created_at,updated_at) VALUES ('w','created','updated')",
  );
  const add =
    db.prepare(`INSERT INTO scans (id,workspace_id,target_path,target_revision,scope,mode,scan_dir,status,phase,
    started_at,created_at,updated_at,parent_scan_id) VALUES (?,'w','/synthetic','r','.','deep',?,
    'complete','reporting','started','created','updated',?)`);
  add.run(parent, "/parent", null);
  add.run(id, "/child", parent);
  return db;
}

test("Node and Python return the public recipe and rename only the requested scan", async (t) => {
  const path = join(
    await temporary.create("scan-metadata-"),
    "workbench.sqlite3",
  );
  const db = fixture(t, path);
  const recipe = {
    target: { kind: "paths", paths: ["src/a.ts"] },
    custom: { count: 9007199254740993n, note: "a\u0000b" },
  };
  const saved = stringifyJson({
    ...recipe,
    _codexSecurityFileScopes: ["private/scope"],
    _codexSecurityHostedScanId: "private-id",
  });
  db.prepare("UPDATE scans SET recipe_json = ? WHERE id = ?").run(saved, id);
  const prefix = "ABCDEF01-0001";
  const publicRecipe = readScanRecipe(db, prefix);
  assert.deepEqual(publicRecipe, { scanId: id, parentScanId: parent, recipe });
  const label = "\ufeffScan" + " ".repeat(100_000) + "1 🐛";
  const name = "\u001c\u0085  " + label + "\u3000";
  const renamed = renameScan(db, "urn:uuid:" + id, name);
  assert.deepEqual(renamed, { scanId: id, name: label });
  runWorkbenchPython(
    `
import json, sqlite3, sys
from workbench_db import require_scan
from workbench_scan_history import rename_scan, scan_recipe

saved, public, name, renamed = json.load(sys.stdin)
with sqlite3.connect(sys.argv[1]) as db:
    db.row_factory = sqlite3.Row
    scan = require_scan(db, sys.argv[2])
    assert scan["recipe_json"] == saved
    assert scan["name"] == renamed["name"] and scan["updated_at"] == "updated"
    assert require_scan(db, scan["parent_scan_id"])["name"] is None
    assert scan_recipe(scan) == public
    assert rename_scan(db, scan, name) == renamed
`,
    [path, prefix],
    stringifyJson([saved, publicRecipe, name, renamed]),
  );
});

test("scan metadata rejects missing, ambiguous and invalid input without changing the name", (t) => {
  const db = fixture(t);
  renameScan(db, id, "original");
  assert.throws(() => readScanRecipe(db, "abcdef01"), /multiple scans/);
  assert.throws(() => renameScan(db, "123456🐛", "new"), /at least eight/);
  assert.throws(() => renameScan(db, "ffffffff", "new"), /not found/);
  assert.throws(() => renameScan(db, id, " \u0085\u001c"), /cannot be empty/);
  assert.throws(() => renameScan(db, id, "\ud800"), /valid Unicode/);
  assert.equal(
    db.prepare("SELECT name FROM scans WHERE id=?").get(id)?.name,
    "original",
  );
  assert.throws(
    () => readScanRecipe(db, parent),
    /does not have a saved launch recipe/,
  );
  const save = db.prepare("UPDATE scans SET recipe_json=? WHERE id=?");
  for (const invalid of [
    "null",
    "[]",
    "{}\u0000",
    '{"n":1e999}',
    '{"n":NaN}',
  ]) {
    save.run(invalid, id);
    assert.throws(() => readScanRecipe(db, id));
  }
  save.run('{"_codexSecurityHostedScanId":private-id}', id);
  assert.throws(
    () => readScanRecipe(db, id),
    (error: Error) => !error.message.includes("private-id"),
  );
});

test("UTF-16 databases decode recipe text in the database encoding and keep UTF-8 blobs readable", (t) => {
  const json = JSON.stringify({ label: "λ 🚀" });
  for (const encoding of ["UTF-16le", "UTF-16be"]) {
    const db = openRaw(t);
    db.exec(`PRAGMA encoding='${encoding}';
      CREATE TABLE scans (id TEXT PRIMARY KEY, parent_scan_id TEXT, recipe_json TEXT, status TEXT)`);
    const write = db.prepare(
      "INSERT OR REPLACE INTO scans (id, recipe_json) VALUES (?, ?)",
    );
    for (const data of [json, Buffer.from(json)]) {
      write.run(id, data);
      assert.deepEqual(readScanRecipe(db, id).recipe, JSON.parse(json));
    }
  }
});

const skip = process.platform !== "linux" || !existsSync("/usr/bin/flock");

test(
  "budget increases retain private recipe data and reject invalid updates",
  { skip },
  async (t) => {
    const state = await temporary.create("budget-");
    const db = fixture(t, join(state, "workbench.sqlite3"));
    const update = (maxCostUsd: number, scanId = id.toUpperCase()) =>
      setScanCostLimit(db, state, { scanId, maxCostUsd });
    await assert.rejects(update(5, id.slice(0, 8)), /scan-id must be a UUID/);
    await assert.rejects(update(5), /Only a running CLI scan/);
    const save = db.prepare(
      "UPDATE scans SET status = 'running', recipe_json = ? WHERE id = ?",
    );
    for (const invalid of ["{}", '{"maxCostUsd":true}', '{"maxCostUsd":"3"}']) {
      save.run(invalid, id);
      await assert.rejects(update(5), /must exceed the current limit/);
    }
    const recipe = {
      maxCostUsd: 3,
      _codexSecurityFileScopes: ["private/λ"],
      _codexSecurityHostedScanId: "private",
      config: { large: 9007199254740993n },
    };
    const stored = stringifyJson(recipe, 0);
    save.run(stored, id);
    for (const value of [0, -1, Infinity, NaN])
      await assert.rejects(update(value), /positive finite USD amount/);
    await assert.rejects(update(3), /must exceed the current limit/);
    const row = () =>
      db
        .prepare("SELECT updated_at, recipe_json FROM scans WHERE id = ?")
        .get(id)!;
    assert.equal(row().recipe_json, stored);
    assert.equal(row().updated_at, "updated");
    assert.deepEqual(await update(4.25), { scanId: id, maxCostUsd: 4.25 });
    assert.notEqual(row().updated_at, "updated");
    assert.equal(
      row().recipe_json,
      stringifyJson({ ...recipe, maxCostUsd: 4.25 }, 0),
    );
  },
);

test(
  "budget updates share Python's completion lock and see its committed changes",
  { skip },
  async (t) => {
    const { withScanCompletionLock } = await importSource(
      "src/workbench/completion-lock.ts",
    );
    const state = await temporary.create("budget-lock-");
    const db = fixture(t, join(state, "workbench.sqlite3"));
    db.prepare(
      `UPDATE scans SET status = 'running', recipe_json = '{"maxCostUsd":1}' WHERE id = ?`,
    ).run(id);
    const python = spawn(
      fixturePython,
      [
        "-I",
        "-B",
        "-c",
        `
import sys, sqlite3
sys.path.insert(0, sys.argv[1])
from workbench_db import scan_completion_lock, database_path
with scan_completion_lock(sys.argv[2]), sqlite3.connect(database_path()) as db:
    print("locked", flush=True)
    sys.stdin.read()
    db.execute("UPDATE scans SET status = 'complete' WHERE id = ?", (sys.argv[2],))
`,
        join(import.meta.dirname, "../../scripts"),
        id,
      ],
      {
        env: { ...process.env, CODEX_SECURITY_STATE_DIR: state },
        stdio: ["pipe", "pipe", "inherit"],
      },
    );
    const exited = once(python, "close");
    t.after(() => {
      python.kill();
    });
    const [ready] = await Promise.race([once(python.stdout, "data"), exited]);
    assert.equal(String(ready).trim(), "locked");
    const update = assert.rejects(
      setScanCostLimit(db, state, { scanId: id, maxCostUsd: 2 }),
      /Only a running CLI scan/,
    );
    // While the update waits, a different scan's lock is available and
    // remains exclusive after the flock subprocess exits.
    await withScanCompletionLock(state, parent.toUpperCase(), () => {
      runWorkbenchPython(
        `
import fcntl
with open(sys.argv[1], "r+") as lock:
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        pass
    else:
        raise AssertionError("Node did not retain the lock")
`,
        [join(state, "completion-locks", parent + ".lock")],
      );
    });
    python.stdin.end();
    assert.equal((await exited)[0], 0);
    await update;
    assert.equal(readScanRecipe(db, id).recipe.maxCostUsd, 1);
  },
);
