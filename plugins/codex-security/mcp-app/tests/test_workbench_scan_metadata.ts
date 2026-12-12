import assert from "node:assert/strict";
import { join } from "node:path";
import { after, test, type TestContext } from "node:test";
import { stringifyJson } from "../src/helpers/json.ts";
import { importSource } from "./import-module.ts";
import { runWorkbenchPython } from "./support/python-migrations.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import { open, openRaw } from "./workbench-database-fixture.ts";

const { readScanRecipe, renameScan } = (await importSource(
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
      CREATE TABLE scans (id TEXT PRIMARY KEY, parent_scan_id TEXT, recipe_json TEXT)`);
    const write = db.prepare(
      "INSERT OR REPLACE INTO scans VALUES (?, NULL, ?)",
    );
    for (const data of [json, Buffer.from(json)]) {
      write.run(id, data);
      assert.deepEqual(readScanRecipe(db, id).recipe, JSON.parse(json));
    }
  }
});
