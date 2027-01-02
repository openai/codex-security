import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { testDirectories } from "./support/temporary-directories.ts";

const { openArtifactRoot } = await importSource("src/scan-read-root.ts");

test("artifact reads and writes hold the selected directory through file lookup", async (t) => {
  const dirs = testDirectories(t);
  const base = await dirs.create("publication-");
  const root = join(base, "scan");
  fs.mkdirSync(root);
  const parent = join(root, "artifacts");
  const nested = join(parent, "notes");
  const name = "artifacts/notes/worker.md";
  const reader = openArtifactRoot(root);
  t.after(() => reader.close());
  const publish = (text: string) =>
    reader.publishFile(name, Buffer.from(text), false, undefined, "parent");
  for (const text of ["first", ""]) {
    publish(text);
    assert.deepEqual(fs.readdirSync(nested), ["worker.md"]);
    assert.equal(fs.readFileSync(join(root, name), "utf8"), text);
  }
  const sibling = join(base, "other-scan");
  let checked = false;
  if (process.platform === "win32") {
    fs.mkdirSync(sibling);
    const other = openArtifactRoot(sibling);
    t.after(() => other.close());
    const rename = fs.renameSync;
    function assertPinned() {
      for (const dir of [base, root, parent, nested])
        assert.throws(() => rename(dir, dir + ".moved"), {
          code: /^(EBUSY|EPERM|EACCES)$/,
        });
    }
    t.mock.method(fs, "renameSync", (from: string, to: string) => {
      if (to === join(sibling, "report.md")) return rename(from, to);
      other.publishFile("report.md", Buffer.from("independent"));
      assertPinned();
      rename(from, to);
    });
    const open = fs.openSync;
    t.mock.method(fs, "openSync", (...args: Parameters<typeof open>) => {
      if (String(args[0]).endsWith("worker.md")) {
        assertPinned();
        checked = true;
      }
      return open(...args);
    });
    syncBuiltinESMExports();
  }
  try {
    publish("updated");
    const file = reader.openFile(name, "parent");
    assert.equal((await file.readAndClose()).toString(), "updated");
  } finally {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  }
  if (process.platform === "win32") {
    assert.ok(checked);
    assert.equal(
      fs.readFileSync(join(sibling, "report.md"), "utf8"),
      "independent",
    );
  }
  reader.renameFile(name, "artifacts/notes/backup");
  reader.publishFile("artifacts/notes/backup", null);
  assert.deepEqual(fs.readdirSync(nested), []);
  fs.renameSync(parent, parent + ".moved");
});

test("publication errors name the blocked file without internal details", async (t) => {
  const root = await testDirectories(t).create("publication-error-");
  fs.mkdirSync(join(root, "artifacts", "report.html"), { recursive: true });
  const reader = openArtifactRoot(root);
  t.after(() => reader.close());
  for (const contents of [Buffer.alloc(4 << 20), null])
    assert.throws(() => reader.publishFile("artifacts/report.html", contents), {
      message: "artifacts/report.html: expected a regular non-symlink file",
    });
  if (process.platform === "darwin")
    assert.throws(
      () => reader.renameFile("artifacts/report.html", "artifacts/backup"),
      {
        message:
          "artifacts/backup: expected a regular non-symlink source: artifacts/report.html",
      },
    );
});
