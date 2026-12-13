import assert from "node:assert/strict";
import fs, {
  mkdirSync,
  lstatSync,
  renameSync,
  symlinkSync,
  readFileSync,
  readdirSync,
} from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { basename, join, resolve, win32 } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, test } from "node:test";
import { importSource } from "./import-module.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import { open } from "./workbench-database-fixture.ts";

// Exercise the Windows branches even on POSIX test hosts. Keep the native
// filesystem and path separators so these tests also run on Windows itself.
const options = {
  define: { "process.platform": '"win32"', "process.geteuid": "undefined" },
};
const { archiveTransaction, restoreArchive } = await importSource(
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

test("Windows archives and restores only into vacant destinations", async (t) => {
  const dir = await tmp.create("windows-archive-");
  const scanDir = join(dir, "x".repeat(237));
  mkdirSync(scanDir);
  fs.writeFileSync(join(scanDir, "original"), "kept");
  const db = open(t);
  const rename = fs.renameSync;
  if (process.platform !== "win32") t.mock.method(win32, "resolve", resolve);
  t.mock.method(fs, "mkdtempSync", () => {
    throw new Error("Windows mkdtemp does not accept long archive names");
  });
  let collision: string | undefined;
  t.mock.method(fs, "renameSync", (from: string, to: string) => {
    assert.equal(
      fs.existsSync(to),
      false,
      "Windows requires an absent destination",
    );
    if (!collision) {
      collision = to;
      mkdirSync(to);
      throw Object.assign(new Error("Destination occupied"), { code: "EPERM" });
    }
    rename(from, to);
  });
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });
  const archive = () =>
    archiveTransaction(
      db,
      { scanDir, archiveExisting: true },
      "now",
      (move: () => string) => move(),
    );
  assert.throws(archive, /Destination occupied/);
  assert.ok(collision && fs.existsSync(collision));
  const archivedScanDir = archive();
  assert.equal(basename(archivedScanDir).length, 255);
  assert.equal(readFileSync(join(archivedScanDir, "original"), "utf8"), "kept");
  const restore = () => restoreArchive(db, { scanDir, archivedScanDir });
  fs.writeFileSync(join(scanDir, "new"), "retain");
  assert.throws(restore);
  assert.equal(readFileSync(join(scanDir, "new"), "utf8"), "retain");
  fs.unlinkSync(join(scanDir, "new"));
  assert.equal(restore().disposition, "restored");
  assert.equal(readFileSync(join(scanDir, "original"), "utf8"), "kept");
});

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

test(
  "Windows locks the artifact directory chain during publication",
  {
    skip: process.platform !== "win32",
  },
  async (t) => {
    const root = await tmp.create("windows-publication-");
    const parent = join(root, "artifacts");
    const nested = join(parent, "notes");
    const target = join(nested, "worker.md");
    const rename = fs.renameSync;
    const publish = t.mock.method(
      fs,
      "renameSync",
      (from: string, to: string) => {
        assert.equal(to, target);
        for (const dir of [root, parent, nested])
          assert.throws(() => rename(dir, dir + ".moved"), {
            code: /^(EBUSY|EPERM|EACCES)$/,
          });
        rename(from, to);
      },
    );
    syncBuiltinESMExports();
    t.after(() => {
      publish.mock.restore();
      syncBuiltinESMExports();
    });
    await scanWriteCommand(root, "save-artifact", {
      artifactRoot: root,
      artifactPath: "artifacts/notes/worker.md",
      content: Buffer.from("saved").toString("base64"),
    });
    assert.equal(publish.mock.callCount(), 1);
    assert.equal(readFileSync(target, "utf8"), "saved");
    rename(parent, parent + ".moved");
  },
);
