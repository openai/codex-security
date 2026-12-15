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

test("Windows tracks only the output it installed", async () => {
  const { openScanReadRoot, ScanOutputChanged } = await importSource(
    "src/scan-read-root.ts",
    options,
  );
  const root = await tmp.create("tracked-publication-");
  const name = "notes/result";
  const file = join(root, name);
  const tracked = openScanReadRoot(root, true, new Map([[name, undefined]]));
  try {
    tracked.publishFile(name, Buffer.from("original"));
    tracked.verifyOutputs();
    tracked.publishFile(name, Buffer.from("updated"));
    tracked.verifyOutputs();
    fs.writeFileSync(file, "another writer");
    assert.throws(() => tracked.publishFile(name, null), ScanOutputChanged);
    assert.equal(readFileSync(file, "utf8"), "another writer");
  } finally {
    tracked.close();
  }
});

test("a file replacing a checkout ancestor is distinct from a missing checkout", async () => {
  const { checkoutFailure } = await importSource(
    "src/workbench/scan-target.ts",
  );
  const parent = join(await tmp.create("checkout-"), "parent");
  const inspect = () =>
    checkoutFailure(join(parent, "nested", "checkout"), 1, 1);
  assert.match(inspect(), /accessible/);
  fs.writeFileSync(parent, "file");
  assert.match(inspect(), /replaced/);
});

test(
  "Windows resume across Node versions preserves the full volume ID",
  { skip: process.platform !== "win32" },
  async (t) => {
    const { createWorkbenchFixture, pluginRoot } =
      await import("./workbench-command-fixture.ts");
    const { execFileSync } = await import("node:child_process");
    const { parseJson, stringifyJson } = await importSource(
      "src/helpers/json.ts",
    );
    const { resumeCliScan } = await importSource(
      "src/workbench/scan-resume.ts",
    );
    const {
      targetPath: repository,
      state,
      scanRoot,
      openDatabase,
    } = await createWorkbenchFixture(t);
    const scanDir = join(scanRoot, "output");
    mkdirSync(scanDir, { recursive: true });
    const recipe = {
      repository,
      mode: "deep",
      config: {},
      target: { kind: "repository", paths: [] },
    };
    const scanId = execFileSync(
      process.env.PREVIOUS_NODE ?? process.execPath,
      [
        "--experimental-strip-types",
        "--input-type=module",
        "-e",
        `
    import { importSource } from "./import-module.ts";
    const { registerCliScan } = await importSource("src/workbench/scan-registration.ts");
    console.log((await registerCliScan(...JSON.parse(process.argv[1]))).scanId);
  `,
        JSON.stringify([
          join(state, "workbench.sqlite3"),
          { repository, scanDir, registration: JSON.stringify({ recipe }) },
          pluginRoot,
        ]),
      ],
      { encoding: "utf8", cwd: import.meta.dirname },
    ).trim();
    const db = openDatabase();
    const [volume, inode] = parseJson(
      db
        .prepare(
          "SELECT windows_resume_target_identity AS ids FROM scans WHERE id=?",
        )
        .get(scanId)!.ids,
    );
    db.prepare(
      "UPDATE scans SET target_device=?,continuation_thread_id='owner' WHERE id=?",
    ).run(BigInt.asUintN(32, BigInt(volume)), scanId);
    assert.equal((await resumeCliScan(db, scanId)).threadId, "owner");
    db.prepare(
      "UPDATE scans SET windows_resume_target_identity=? WHERE id=?",
    ).run(stringifyJson([BigInt(volume) ^ (1n << 32n), inode], 0), scanId);
    await assert.rejects(resumeCliScan(db, scanId), /original checkout/);
  },
);
