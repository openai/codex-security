import assert from "node:assert/strict";
import {
  mkdirSync,
  lstatSync,
  renameSync,
  symlinkSync,
  readFileSync,
  readdirSync,
} from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, test } from "node:test";
import { importSource } from "./import-module.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

// Exercise the Windows branches even on POSIX test hosts. Keep the native
// filesystem and path separators so these tests also run on Windows itself.
const options = {
  define: { "process.platform": '"win32"', "process.geteuid": "undefined" },
};
const { archiveTransaction } = await importSource(
  "src/workbench/scan-archive.ts",
  options,
);
const { verifyResumeIdentity } = await importSource(
  "src/workbench/scan-resume-identity.ts",
  options,
);
const { checkedPath } = await importSource(
  "src/workbench/deep-workers.ts",
  options,
);
const { scanWriteCommand } = await importSource(
  "src/workbench/scan-draft.ts",
  options,
);
const tmp = createTemporaryDirectories(true);
after(() => tmp.cleanup());

test("Windows output registration preserves pre-checkpoint identity and rolls back an uncommitted guard", async (t) => {
  const dir = await tmp.create("scan-identity-");
  const scanDir = join(dir, "out"),
    repository = join(dir, "repository");
  mkdirSync(scanDir);
  mkdirSync(repository);
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  db.exec(`PRAGMA foreign_keys=ON;
    CREATE TABLE scans(id TEXT PRIMARY KEY, scan_dir TEXT, status TEXT,
      windows_resume_target_identity TEXT, windows_resume_output_identity TEXT);
    CREATE TABLE child(id TEXT REFERENCES scans(id) DEFERRABLE INITIALLY DEFERRED);`);
  const original = lstatSync(repository, { bigint: true });
  const register = (fail = false) =>
    archiveTransaction(
      db,
      { scanDir },
      "now",
      (archive: () => void) => {
        archive();
        db.prepare(
          "INSERT INTO scans(id,scan_dir,status) VALUES ('s',?,'running')",
        ).run(scanDir);
        if (fail) db.exec("INSERT INTO child(id) VALUES ('missing')");
      },
      { scanId: "s", repository, original },
    );
  assert.throws(() => register(true), /FOREIGN KEY/);
  assert.deepEqual(readdirSync(scanDir), []);
  register();
  const saved = db.prepare("SELECT * FROM scans").get();
  const verify = () => verifyResumeIdentity(saved, repository, scanDir);
  verify();
  const guard = join(scanDir, ".codex-security-resume");
  renameSync(guard, guard + ".old");
  mkdirSync(guard);
  assert.throws(verify, /original Windows output directory was replaced/);
  renameSync(repository, repository + ".old");
  mkdirSync(repository);
  assert.throws(verify, /original checkout/);
});

test("Windows worker paths and artifact output reject junctions, streams and sibling prefixes", async () => {
  const dir = await tmp.create("scan-worker-");
  const output = join(dir, "output"),
    sibling = output + "-other";
  mkdirSync(output);
  mkdirSync(sibling);
  const save = (artifactPath: string) =>
    scanWriteCommand(dir, "save-artifact", {
      artifactRoot: output,
      artifactPath,
      content: Buffer.from("saved").toString("base64"),
    });
  const { path } = await save("workers/one/prompt.md");
  assert.equal(readFileSync(path, "utf8"), "saved");
  checkedPath(output, path, "Worker prompt");
  checkedPath(output, join(output, "workers/one"), "Worker directory", true);
  assert.throws(
    () => checkedPath(output, sibling, "Worker directory", true),
    /inside the scan directory/,
  );
  await assert.rejects(save("workers/prompt:stream"), /safe scan-relative/);
  symlinkSync(sibling, join(output, "alias"), "junction");
  await assert.rejects(save("alias/new.md"), /non-symlink|canonical/);
  assert.throws(
    () => checkedPath(output, join(output, "alias"), "Worker directory", true),
    /inside the scan directory/,
  );
  assert.deepEqual(readdirSync(sibling), []);
});
