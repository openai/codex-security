import assert from "node:assert/strict";
import {
  linkSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { importSource } from "./import-module.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const { snapshotSqlite } = await importSource("src/helpers/snapshot-sqlite.ts");
test("SQLite snapshots preserve committed WAL rows and never overwrite the source through an alias", async (t) => {
  const dir = await temporaryDirectory("backup-", true);
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const source = join(dir, "source?#%.db");
  const writer = new DatabaseSync(source);
  t.after(() => writer.close());
  writer.exec(
    "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE records(value); INSERT INTO records VALUES(42)",
  );
  const output = join(dir, "nested", "snapshot.db");
  await snapshotSqlite(source, output);
  const read = new DatabaseSync(output, { readOnly: true });
  try {
    assert.equal(read.prepare("SELECT value FROM records").get()?.value, 42);
  } finally {
    read.close();
  }
  if (process.platform !== "win32") {
    assert.equal(statSync(output).mode & 0o777, 0o600);
    linkSync(source, join(dir, "hard"));
    symlinkSync(source, join(dir, "link"));
    for (const path of [source, join(dir, "hard"), join(dir, "link")])
      await assert.rejects(snapshotSqlite(source, path), /same file as source/);
  }
});

test("failed SQLite snapshots preserve the old database, permissions and links for retry", async (t) => {
  const dir = await temporaryDirectory("backup-", true);
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const source = join(dir, "source"),
    target = join(dir, "target");
  const db = new DatabaseSync(target);
  db.exec("CREATE TABLE original(x)");
  db.close();
  const alias = join(dir, "alias");
  linkSync(target, alias);
  const original = statSync(target);
  writeFileSync(source, "corrupt");
  await assert.rejects(snapshotSqlite(source, alias), /not a database/);
  assert.equal(statSync(target).mode, original.mode);
  const saved = new DatabaseSync(target, { readOnly: true });
  saved.prepare("SELECT * FROM original").all();
  saved.close();
  rmSync(source);
  const fresh = new DatabaseSync(source);
  fresh.exec("CREATE TABLE replacement(y)");
  fresh.close();
  await snapshotSqlite(source, alias);
  assert.equal(statSync(target).ino, original.ino);
  const result = new DatabaseSync(target, { readOnly: true });
  result.prepare("SELECT * FROM replacement").all();
  result.close();
});
