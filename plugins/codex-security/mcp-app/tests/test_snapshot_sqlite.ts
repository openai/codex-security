import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  linkSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test, { type TestContext } from "node:test";
import { importSource } from "./import-module.ts";
import { helpersPath } from "./support/commands.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const { snapshotSqlite } = await importSource("src/helpers/snapshot-sqlite.ts");

async function directory(t: TestContext) {
  const dir = await temporaryDirectory("backup-", true);
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("SQLite snapshots preserve committed WAL rows and never overwrite the source through an alias", async (t) => {
  const dir = await directory(t);
  const source = join(
    dir,
    process.platform === "win32" ? "source#%.db" : "source?#%.db",
  );
  const writer = new DatabaseSync(source);
  t.after(() => writer.close());
  writer.exec(
    "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE records(value); INSERT INTO records VALUES(42)",
  );
  const output = join(dir, "nested", "snapshot.db");
  await snapshotSqlite(source, output);
  checkSnapshot(output);
  if (process.platform !== "win32") {
    assert.equal(statSync(output).mode & 0o777, 0o600);
    linkSync(source, join(dir, "hard"));
    symlinkSync(source, join(dir, "link"));
    for (const path of [source, join(dir, "hard"), join(dir, "link")])
      await assert.rejects(snapshotSqlite(source, path), /same file as source/);
  }
});

test("failed SQLite snapshots preserve the old database, permissions and links for retry", async (t) => {
  const dir = await directory(t);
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
  createSource(source);
  await snapshotSqlite(source, alias);
  assert.equal(statSync(target).ino, original.ino);
  checkSnapshot(target);
});

test(
  "SQLite snapshot retries preserve a chain of links to a new file",
  { skip: process.platform === "win32" },
  async (t) => {
    const dir = await directory(t);
    const source = join(dir, "source");
    const target = join(dir, "target");
    const alias = join(dir, "alias");
    const second = join(dir, "second");
    symlinkSync("target", alias);
    symlinkSync("alias", second);
    const identities = () => [lstatSync(alias).ino, lstatSync(second).ino];
    const before = identities();
    writeFileSync(source, "corrupt");
    await assert.rejects(snapshotSqlite(source, second), /not a database/);
    assert.equal(statSync(target).mode & 0o777, 0o600);
    assert.equal(statSync(target).size, 0);
    rmSync(source);
    createSource(source);
    await snapshotSqlite(source, second);
    checkSnapshot(target);
    assert.deepEqual(identities(), before);
    await assert.rejects(snapshotSqlite(target, second), /same file as source/);
    // The trailing slash requires a directory. A regular file would be
    // unreachable through this link even if the backup itself succeeded.
    const directoryLink = join(dir, "directory-link");
    symlinkSync("directory/", directoryLink);
    await assert.rejects(snapshotSqlite(source, directoryLink), /ENOENT/);
    assert.equal(
      lstatSync(join(dir, "directory"), { throwIfNoEntry: false }),
      undefined,
    );
    const outside = join(dir, "other");
    symlinkSync("missing/target", outside);
    await assert.rejects(snapshotSqlite(source, outside), /ENOENT/);
    assert.equal(
      lstatSync(join(dir, "missing"), { throwIfNoEntry: false }),
      undefined,
    );
  },
);

function createSource(source: string) {
  const db = new DatabaseSync(source);
  db.exec("CREATE TABLE records(value); INSERT INTO records VALUES(42)");
  db.close();
}

function checkSnapshot(output: string | Buffer) {
  const db = new DatabaseSync(output, { readOnly: true });
  try {
    assert.equal(db.prepare("SELECT value FROM records").get()?.value, 42);
  } finally {
    db.close();
  }
}

test(
  "SQLite snapshots open a literal :memory: source as a file",
  { skip: process.platform === "win32" },
  async (t) => {
    const dir = await directory(t);
    createSource(join(dir, ":memory:"));
    const output = join(dir, "copy");
    const cwd = process.cwd();
    try {
      process.chdir(dir);
      await snapshotSqlite(":memory:", output);
    } finally {
      process.chdir(cwd);
    }
    checkSnapshot(output);
  },
);

test(
  "SQLite snapshots follow directory links before resolving ..",
  { skip: process.platform === "win32" },
  async (t) => {
    const dir = await directory(t);
    const child = join(dir, "outside", "child");
    mkdirSync(child, { recursive: true });
    symlinkSync(child, join(dir, "link"));
    const source = join(dir, "outside", "source");
    createSource(source);
    const unrelated = join(dir, "copy");
    writeFileSync(unrelated, "unrelated");
    const parent = join(dir, "link") + "/..";
    await snapshotSqlite(source, parent + "/copy");
    assert.equal(readFileSync(unrelated, "utf8"), "unrelated");
    checkSnapshot(join(dir, "outside", "copy"));
    await assert.rejects(
      snapshotSqlite(source, parent + "/source"),
      /same file as source/,
    );
  },
);

test(
  "SQLite snapshots expand ~ using the original HOME bytes",
  { skip: process.platform !== "linux" },
  async (t) => {
    const dir = await directory(t);
    createSource(join(dir, "source"));
    // Resolve the byte path to a Unicode destination that also works on Node 22.
    symlinkSync(
      dir,
      Buffer.concat([Buffer.from(join(dir, "home")), Buffer.of(0xff)]),
    );
    execFileSync(
      "/bin/sh",
      [
        "-c",
        String.raw`export HOME="$PWD/home$(printf '\377')"
exec "$@"`,
        "sh",
        process.execPath,
        helpersPath,
        "snapshot-sqlite",
        "~/source",
        "~/snapshot",
      ],
      { cwd: dir, stdio: "pipe" },
    );
    checkSnapshot(join(dir, "snapshot"));
  },
);

test(
  "SQLite snapshots never replace undecodable path bytes with U+FFFD",
  { skip: process.platform !== "linux" },
  async (t) => {
    const dir = await directory(t);
    const source = join(dir, "source");
    createSource(source);
    const unrelated = join(dir, "copy\ufffd");
    writeFileSync(unrelated, "unrelated");
    const output = join(dir, "copy\udcff");
    const path = Buffer.concat([
      Buffer.from(join(dir, "copy")),
      Buffer.from([0xff]),
    ]);
    if (process.versions.node.startsWith("22.")) {
      await assert.rejects(snapshotSqlite(source, output), /UTF-8 destination/);
      assert.equal(statSync(path, { throwIfNoEntry: false }), undefined);
    } else {
      await snapshotSqlite(source, output);
      checkSnapshot(path);
    }
    assert.equal(readFileSync(unrelated, "utf8"), "unrelated");
  },
);

test("SQLite snapshots refresh a live WAL destination in place", async (t) => {
  const dir = await directory(t);
  const source = join(dir, "source");
  const target = join(dir, "target");
  createSource(source);
  const writer = new DatabaseSync(target);
  try {
    writer.exec(
      "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE original(value); INSERT INTO original VALUES (123)",
    );
    await snapshotSqlite(source, target);
    assert.equal(writer.prepare("SELECT value FROM records").get()?.value, 42);
    checkSnapshot(target);
  } finally {
    writer.close();
  }
});
