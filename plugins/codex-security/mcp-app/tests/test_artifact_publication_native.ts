import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

const { openArtifactRoot } = await importSource("src/scan-read-root.ts");

test("artifact reads and writes hold the selected directory through file lookup", async (t) => {
  const dirs = createTemporaryDirectories(true);
  t.after(() => dirs.cleanup());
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
  publish("first");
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
