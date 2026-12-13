import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  mkdir,
  readFile,
  readdir,
  open,
  rename,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { mock } from "node:test";
import { CodexSecurity } from "../../src/api.ts";
import { importScan } from "../../src/import-scan.ts";
import { resolveScanPython, runWorkbench } from "../../src/runtime.ts";

const [root, pluginRoot, cli] = process.argv.slice(2);
const repository = join(root, "repository");
const outputDir = join(root, "results");
const state = process.env.CODEX_SECURITY_STATE_DIR;
const environment = process.env;
const options = { environment, protectedRoot: repository };
const python = await resolveScanPython(options, pluginRoot);
const client = new CodexSecurity({}, { environment });
const run = (dir = outputDir, observers = {}) =>
  client.run(repository, {
    mock: true,
    outputDir: dir,
    archiveExisting: true,
    ...observers,
  });

const mockScan = (...args) =>
  JSON.parse(
    execFileSync(
      process.execPath,
      [
        cli,
        "scan",
        repository,
        "--mock",
        "--json",
        "--output-dir",
        outputDir,
        ...args,
      ],
      { encoding: "utf8" },
    ),
  );
assert.equal(mockScan().scanDir, outputDir);
const manifestPath = join(outputDir, "scan-manifest.json");
const original = await readFile(manifestPath);
const firstId = JSON.parse(original).scan.id;
const db = new DatabaseSync(join(state, "workbench.sqlite3"));
const location = db.prepare("SELECT scan_dir FROM scans WHERE id=?");
const firstLocation = () => location.get(firstId).scan_dir;
const checkOriginal = async () => {
  assert.equal(firstLocation(), outputDir);
  assert.deepEqual(await readFile(manifestPath), original);
  assert.equal(
    (await readdir(root)).some((name) => name.startsWith("results.previous-")),
    false,
  );
};
try {
  const alias = join(root, "alias");
  await symlink(outputDir, alias);
  await assert.rejects(run(alias), /not a directory/);
  await assert.rejects(run(state), /workbench state or active database/);
  await checkOriginal();

  // A legacy checkout boundary cannot be verified natively.
  db.exec("UPDATE workspaces SET rejected_checkout_roots_json='[]'");
  await assert.rejects(run(), /requires a trusted Python/);
  db.exec("UPDATE workspaces SET rejected_checkout_roots_json=NULL");
  await checkOriginal();

  const events = [];
  const observers = {
    onOutputArchived: (path) => events.push(["archive", path]),
    onOutputDirReady: (path) => events.push(["ready", path]),
  };
  db.exec(
    "CREATE TRIGGER reject_replacement BEFORE INSERT ON scans BEGIN SELECT RAISE(ABORT,'replacement failed'); END",
  );
  await assert.rejects(run(outputDir, observers), /replacement failed/);
  db.exec("DROP TRIGGER reject_replacement");
  await checkOriginal();
  assert.deepEqual(events, []);

  const second = await run(outputDir, observers);
  const archive = firstLocation();
  assert.notEqual(archive, outputDir);
  assert.deepEqual(events, [
    ["archive", archive],
    ["ready", outputDir],
  ]);
  assert.deepEqual(
    await readFile(join(archive, "scan-manifest.json")),
    original,
  );
  assert.equal(location.get(second.manifest.scan.id).scan_dir, outputDir);

  const previous = await readFile(second.manifestPath);
  const importOptions = {
    format: "json",
    sourcePath: join(pluginRoot, "examples/completed-scan/findings.json"),
    outputDir,
    archiveExisting: true,
  };
  // Interrupt the second draft write after a partial write to disk.
  const handle = await open(manifestPath);
  const prototype = Object.getPrototypeOf(handle);
  await handle.close();
  const write = prototype.writeFile;
  const interrupt = mock.method(
    prototype,
    "writeFile",
    async function (data, options) {
      if (typeof data === "string" && data.startsWith('{\n  "findings":')) {
        await write.call(this, "{");
        throw new Error("interrupted import");
      }
      return write.call(this, data, options);
    },
  );
  try {
    await assert.rejects(
      importScan(importOptions, { environment }),
      /interrupted import/,
    );
  } finally {
    interrupt.mock.restore();
  }
  assert.deepEqual((await readdir(outputDir)).sort(), [
    "artifacts",
    "scan-manifest.json",
  ]);
  assert.equal(
    db.prepare("SELECT status FROM scans WHERE scan_dir=?").get(outputDir)
      .status,
    "failed",
  );
  const imported = await importScan(importOptions, { environment });
  const importedArchive = location.get(second.manifest.scan.id).scan_dir;
  assert.deepEqual(
    await readFile(join(importedArchive, "scan-manifest.json")),
    previous,
  );
  const importedLocation = () =>
    location.get(imported.manifest.scan.id).scan_dir;
  assert.equal(importedLocation(), outputDir);
  const before = await readFile(manifestPath);
  assert.equal(mockScan("--archive-existing").scanDir, outputDir);
  assert.notEqual(importedLocation(), outputDir);
  assert.deepEqual(
    await readFile(join(importedLocation(), "scan-manifest.json")),
    before,
  );

  // A legacy client may request restoration after another writer has filled the destination.
  const restored = join(root, "restore");
  const sibling = restored + ".previous-client";
  await mkdir(sibling, { mode: 0o700 });
  await writeFile(join(sibling, "saved"), "old");
  await mkdir(restored, { mode: 0o700 });
  await writeFile(join(restored, "active"), "new");
  const restore = () =>
    runWorkbench({ ...options, pluginRoot, python }, [
      "restore-cli-scan-archive",
      "--scan-dir",
      restored,
      "--archived-scan-dir",
      sibling,
      "--previous-scan-absent",
    ]);
  await assert.rejects(restore(), /not empty|ENOTEMPTY|EEXIST/);
  assert.equal(await readFile(join(restored, "active"), "utf8"), "new");
  assert.equal(await readFile(join(sibling, "saved"), "utf8"), "old");
  await rename(restored, join(root, "moved"));
  assert.equal((await restore()).disposition, "restored");
  assert.equal(await readFile(join(restored, "saved"), "utf8"), "old");
} finally {
  db.close();
  await client.close();
}
