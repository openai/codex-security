import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

const { openArtifactRoot } = await importSource("src/scan-read-root.ts");

test("artifact publication holds the destination until replacement completes", async (t) => {
  const dirs = createTemporaryDirectories(true);
  t.after(() => dirs.cleanup());
  const root = await dirs.create("publication-");
  const parent = join(root, "artifacts");
  const nested = join(parent, "notes");
  const name = "artifacts/notes/worker.md";
  const reader = openArtifactRoot(root);
  t.after(() => reader.close());
  const publish = (text: string) =>
    reader.publishFile(name, Buffer.from(text), false, undefined, "parent");
  publish("first");
  if (process.platform === "win32") {
    const rename = fs.renameSync;
    const replace = t.mock.method(
      fs,
      "renameSync",
      (from: string, to: string) => {
        for (const dir of [root, parent, nested])
          assert.throws(() => rename(dir, dir + ".moved"), {
            code: /^(EBUSY|EPERM|EACCES)$/,
          });
        rename(from, to);
      },
    );
    syncBuiltinESMExports();
    try {
      publish("updated");
      assert.equal(replace.mock.callCount(), 1);
    } finally {
      replace.mock.restore();
      syncBuiltinESMExports();
    }
  } else publish("updated");
  assert.equal(fs.readFileSync(join(root, name), "utf8"), "updated");
  reader.renameFile(name, "artifacts/notes/backup");
  reader.publishFile("artifacts/notes/backup", null);
  assert.deepEqual(fs.readdirSync(nested), []);
  fs.renameSync(parent, parent + ".moved");
});
