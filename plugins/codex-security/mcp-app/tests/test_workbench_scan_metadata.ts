import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { existsSync, linkSync, mkdirSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { stringifyJson } from "../src/helpers/json.ts";
import { importSource } from "./import-module.ts";
import { testDirectories } from "./support/temporary-directories.ts";
import { open, openRaw } from "./workbench-database-fixture.ts";

const { readScanRecipe, renameScan, setScanCostLimit } = (await importSource(
  "src/workbench/scan-metadata.ts",
)) as typeof import("../src/workbench/scan-metadata.ts");
const native = (await importSource(
  "src/workbench/completion-lock.ts",
)) as typeof import("../src/workbench/completion-lock.ts");
const temporary = testDirectories(test);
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

test("registered targets determine the required coverage mode", async () => {
  const { expectedCoverageMode } = (await importSource(
    "src/workbench/scan-contract.ts",
  )) as typeof import("../src/workbench/scan-contract.ts");
  const scan = {
    mode: "standard",
    scope: ".",
    recipe_json: null,
    diff_target_kind: null,
  };
  assert.equal(expectedCoverageMode(scan), "repository");
  assert.equal(
    expectedCoverageMode({ ...scan, mode: "deep" }),
    "deep_repository",
  );
  assert.equal(expectedCoverageMode({ ...scan, scope: "src" }), "scoped_path");
  const paths = {
    ...scan,
    mode: "deep",
    recipe_json: '{"target":{"kind":"paths","paths":["src"]}}',
  };
  assert.equal(expectedCoverageMode(paths), "scoped_path");
  const diff = { ...paths, mode: "diff" };
  for (const [kind, expected] of [
    ["commit", "commit"],
    ["range", "branch_diff"],
    ["working_tree", "working_tree"],
  ] as const) {
    assert.equal(
      expectedCoverageMode({ ...diff, diff_target_kind: kind }),
      expected,
    );
  }
  assert.throws(() => expectedCoverageMode(diff), /validated change set/u);
});

test("Metadata updates return the public recipe and rename only the requested scan", async (t) => {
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
  const reader = openRaw(t, path);
  const savedRow = reader
    .prepare("SELECT recipe_json,name,updated_at FROM scans WHERE id=?")
    .get(id)!;
  assert.equal(savedRow.recipe_json, saved);
  assert.equal(savedRow.name, label);
  assert.equal(savedRow.updated_at, "updated");
  assert.equal(
    reader.prepare("SELECT name FROM scans WHERE id=?").get(parent)?.name,
    null,
  );
  assert.deepEqual(readScanRecipe(reader, prefix), publicRecipe);
  assert.deepEqual(renameScan(reader, id, name), renamed);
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

test("portable completion locks serialize callers and release on failure", async () => {
  const { withScanCompletionLock } = (await importSource(
    "src/workbench/completion-lock.ts",
    { define: { "process.platform": JSON.stringify("darwin") } },
  )) as typeof import("../src/workbench/completion-lock.ts");
  const state = await temporary.create("portable-lock-");
  await assert.rejects(
    withScanCompletionLock(state, id.toUpperCase(), async () => {
      const contender = spawnSync(process.execPath, [
        "-e",
        `
        const db = new (require("node:sqlite").DatabaseSync)(process.argv[1]);
        db.exec("PRAGMA busy_timeout = 0");
        try {
          db.exec("BEGIN EXCLUSIVE");
        } catch (error) {
          if (error.errcode === 5) process.exit(5);
          throw error;
        }
        db.close();
        `,
        join(state, "completion-locks", id + ".lock.sqlite"),
      ]);
      assert.equal(contender.status, 5, contender.stderr.toString());
      assert.equal(await withScanCompletionLock(state, parent, () => 42), 42);
      throw new Error("interrupted");
    }),
    /interrupted/,
  );
  let active = false;
  const publish = (lock: typeof withScanCompletionLock) =>
    lock(state, id, async () => {
      assert.equal(active, false);
      active = true;
      await delay(20);
      active = false;
    });
  await Promise.all([
    publish(withScanCompletionLock),
    publish(native.withScanCompletionLock),
  ]);
});

test("draft locks isolate scans, cancel waiters and release on error", async () => {
  const state = await temporary.create("draft-lock-");
  const { withScanDraftLock } = native;
  await assert.rejects(
    withScanDraftLock(state, id, async () => {
      const controller = new AbortController();
      const pending = withScanDraftLock(
        state,
        id.toUpperCase(),
        () => assert.fail("canceled draft ran"),
        controller.signal,
      );
      assert.equal(await withScanDraftLock(state, parent, () => 42), 42);
      controller.abort();
      await assert.rejects(pending, { name: "AbortError" });
      throw new Error("interrupted draft");
    }),
    /interrupted draft/,
  );
  assert.equal(await withScanDraftLock(state, id, () => 43), 43);
  await assert.rejects(
    withScanDraftLock(state, "../scan", () => 0),
    /UUID/,
  );
});

test("draft locks reject aliases of the completion lock", async () => {
  const state = await temporary.create("draft-alias-");
  const completions = join(state, "completion-locks");
  await native.withScanCompletionLock(state, id, () => {});
  linkSync(
    join(completions, id + ".lock.sqlite"),
    join(completions, id + ".draft.lock.sqlite"),
  );
  await assert.rejects(
    native.withScanDraftLock(state, id, () => {}),
    /regular, unshared file/,
  );
  const alias = await temporary.create("draft-directory-");
  symlinkSync(completions, join(alias, "completion-locks"), "junction");
  await assert.rejects(
    native.withScanDraftLock(alias, parent, () => {}),
    /non-symlink scan lock directory/,
  );
});

test("budget increases retain private recipe data and reject invalid updates", async (t) => {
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
});

test(
  "budget updates share the completion lock with another process and see its committed changes",
  { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
  async (t) => {
    const state = await temporary.create("budget-lock-");
    const db = fixture(t, join(state, "workbench.sqlite3"));
    db.prepare(
      `UPDATE scans SET status = 'running', recipe_json = '{"maxCostUsd":1}' WHERE id = ?`,
    ).run(id);
    const locks = join(state, "completion-locks");
    mkdirSync(locks, { mode: 0o700 });
    const writer = spawn(
      "/usr/bin/flock",
      [
        "-x",
        join(locks, id + ".lock"),
        process.execPath,
        "-e",
        `
      const db = new (require("node:sqlite").DatabaseSync)(process.argv[1]);
      console.log("locked");
      require("node:fs").readFileSync(0);
      db.prepare("UPDATE scans SET status = 'complete' WHERE id = ?").run(process.argv[2]);
      db.close();
    `,
        join(state, "workbench.sqlite3"),
        id,
      ],
      { stdio: ["pipe", "pipe", "inherit"] },
    );
    const exited = once(writer, "close");
    t.after(() => {
      writer.kill();
    });
    const [ready] = await Promise.race([once(writer.stdout, "data"), exited]);
    assert.equal(String(ready).trim(), "locked");
    const update = assert.rejects(
      setScanCostLimit(db, state, { scanId: id, maxCostUsd: 2 }),
      /Only a running CLI scan/,
    );
    // While the update waits, a different scan's lock is available and
    // remains exclusive after the flock subprocess exits.
    await native.withScanCompletionLock(state, parent.toUpperCase(), () => {
      const contender = spawnSync("/usr/bin/flock", [
        "-n",
        join(locks, parent + ".lock"),
        "true",
      ]);
      assert.equal(
        contender.status,
        1,
        "The process did not retain the exclusive lock",
      );
    });
    writer.stdin.end();
    assert.equal((await exited)[0], 0);
    await update;
    assert.equal(readScanRecipe(db, id).recipe.maxCostUsd, 1);
  },
);
