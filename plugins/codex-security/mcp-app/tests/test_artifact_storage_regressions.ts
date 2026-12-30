import assert from "node:assert/strict";
import childProcess, { execFileSync } from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import syncFs, { promises as fs } from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { applicationRoot } from "./build-server.ts";
import { importSource } from "./import-module.ts";
import { workbenchPath } from "./support/commands.ts";
import { testDirectories } from "./support/temporary-directories.ts";

function importStorage(pluginRoot = "") {
  return importSource("src/artifact-storage.ts", {
    define: {
      __dirname: JSON.stringify(applicationRoot),
      "process.env.CODEX_SECURITY_PLUGIN_ROOT": JSON.stringify(pluginRoot),
    },
  });
}

const {
  readCodexSecurityArtifact: read,
  saveCodexSecurityArtifact: save,
  standaloneArtifactContext,
} = await importStorage();

test(
  "Linux scan storage refuses unbound paths without procfs",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { openArtifactRoot } = await importSource("src/scan-read-root.ts");
    const exists = syncFs.existsSync;
    const mock = t.mock.method(syncFs, "existsSync", (name: syncFs.PathLike) =>
      name === "/proc/self/fd" ? false : exists(name),
    );
    syncBuiltinESMExports();
    try {
      assert.throws(() => openArtifactRoot("."), /requires \/proc\/self\/fd/);
    } finally {
      mock.mock.restore();
      syncBuiltinESMExports();
    }
  },
);

test(
  "publication, rollback and recovery stay in the opened scan directory",
  { skip: process.platform === "win32" },
  async (t) => {
    // Exercise the cwd-based publisher on both POSIX CI platforms.
    const {
      openArtifactRoot,
      openScanReadRoot,
      ScanOutputChanged,
      restoreScanArtifact,
      scanRestorationIdentity,
    } = await importSource("src/scan-read-root.ts", {
      define: { "process.platform": JSON.stringify("darwin") },
    });
    const dirs = testDirectories(t);
    const root = await dirs.create("publication-");
    const outside = await dirs.create("other-directory-");
    const parent = path.join(root, "artifacts");
    const reader = openArtifactRoot(root);
    t.after(() => reader.close());
    const name = "artifacts/-note";
    const bytes = Buffer.from([0, 255, 1]);
    const save = () =>
      reader.publishFile(name, bytes, false, undefined, "parent");
    const identity = scanRestorationIdentity(root);
    const restore = () => restoreScanArtifact(identity, name, bytes);
    const backup = "artifacts/backup";
    const rename = () => reader.renameFile(name, backup);
    const remove = () => reader.publishFile(name, null);
    save();
    assert.deepEqual(await fs.readFile(path.join(root, name)), bytes);
    rename();
    await restore();
    assert.deepEqual(await fs.readFile(path.join(root, name)), bytes);
    remove();
    assert.equal(syncFs.existsSync(path.join(root, name)), false);
    const modified = 1_700_000_000_000_000_000n;
    reader.publishFile(name, Buffer.from("changed"), true, modified);
    const info = await fs.stat(path.join(root, name), { bigint: true });
    assert.equal(info.mtimeNs, modified);
    assert.equal(info.mode & 0o777n, 0o600n);
    assert.throws(
      () => reader.renameFile(name, "other/backup"),
      /destination directory/,
    );
    const versions = new Map([
      [name, info],
      [backup, reader.statFile(backup)],
    ]);
    const tracked = openScanReadRoot(root, true, versions);
    t.after(() => tracked.close());
    const source = reader.openFile(name);
    try {
      tracked.publishFile(backup, source);
    } finally {
      source.close();
    }
    tracked.verifyOutputs();
    assert.equal(await fs.readFile(path.join(root, backup), "utf8"), "changed");
    tracked.publishFile(backup, null);
    tracked.verifyOutputs();
    // An output created after the read must not be overwritten or removed.
    await fs.writeFile(path.join(root, backup), bytes);
    assert.throws(
      () => tracked.publishFile(backup, Buffer.alloc(1024 * 1024)),
      ScanOutputChanged,
    );
    assert.throws(() => tracked.publishFile(backup, null), ScanOutputChanged);

    await fs.rename(parent, parent + ".old");
    await fs.symlink(outside, parent);
    assert.throws(save, /non-symlink/);
    await fs.unlink(parent);
    await fs.rename(parent + ".old", parent);

    const spawn = childProcess.spawnSync;
    const { mock } = t.mock.method(
      childProcess,
      "spawnSync",
      (...args: Parameters<typeof spawn>) => {
        syncFs.renameSync(root, root + ".old");
        syncFs.symlinkSync(outside, root);
        try {
          return spawn(...args);
        } finally {
          syncFs.unlinkSync(root);
          syncFs.renameSync(root + ".old", root);
        }
      },
    );
    syncBuiltinESMExports();
    try {
      for (const action of [save, remove, rename])
        assert.throws(action, /Scan path changed/);
      await assert.rejects(restore, /Scan path changed/);

      // On FAT a new empty file has a placeholder inode until the first write.
      const fat = `
        const fs = require("node:fs");
        const stat = fs.fstatSync;
        fs.fstatSync = (...args) => {
          const file = stat(...args);
          if (file.isFile() && file.size === 0n) file.ino = 999999999n;
          return file;
        };
      `;
      mock.mockImplementationOnce((...args: Parameters<typeof spawn>) => {
        args[1] = args[1]?.map((arg, i, argv) =>
          argv[i - 1] === "-e" ? fat + arg : arg,
        );
        return spawn(...args);
      });
      save();
      assert.deepEqual(await fs.readFile(path.join(root, name)), bytes);
    } finally {
      mock.restore();
      syncBuiltinESMExports();
    }
    assert.deepEqual(await fs.readdir(outside), []);
  },
);

const noWorkbench = () => assert.fail("unexpected workbench invocation");

test(
  "a bundled read propagates an I/O failure after opening a document whose name is reused",
  { skip: process.platform !== "linux" },
  async (t) => {
    const dirs = testDirectories(t);
    const root = await dirs.create("saved-document-");
    const input = {
      storage: "persistent",
      path: "threatmodel.md",
      encoding: "utf8",
    };
    const name = path.join(root, input.path);
    await fs.writeFile(name, "original");
    await fs.writeFile(name + ".next", "replacement");
    const failure = new Error("read failed");
    const mock = t.mock.method(
      syncFs,
      "read",
      (...args: Parameters<typeof syncFs.read>) => {
        syncFs.renameSync(name + ".next", name);
        const done = args.at(-1) as (error: Error) => void;
        setImmediate(() => done(failure));
      },
    );
    await assert.rejects(read({ root }, input, noWorkbench), failure);
    mock.mock.restore();
    const result = await read({ root }, input, noWorkbench);
    assert.equal(result.content, "replacement");
  },
);

test("scan writes reject unsafe names and host-owned documents before dispatch", async () => {
  const context = { scanId: "scan" };
  const write = (name: string) =>
    save(
      context,
      { storage: "persistent", path: name, content: "bad" },
      noWorkbench,
    );
  for (const name of [
    "artifacts/../outside.txt",
    "/outside.txt",
    "C:/outside.txt",
    "artifacts/file:stream",
    "artifacts/coN.txt",
    "artifacts/name.",
    "artifacts/name ",
  ])
    await assert.rejects(write(name), /portable relative file path/, name);

  for (const name of [
    "scan-manifest.json",
    "findings.json",
    "coverage.json",
    "report.md",
    "threatmodel.md",
    "drafts/checkpoint.json",
    "artifacts/deep_discovery/result.json",
    "artifacts/02_discovery/CANDIDATE_LEDGER.JSONL",
    "artifacts/02_discovery/in_scope_files.txt",
    "artifacts/01_context/false_positive_feedback.json",
  ])
    await assert.rejects(write(name), /canonical artifacts/, name);
});

test("a separately selected workbench resolves canonical standalone targets", async (t) => {
  const root = await fs.realpath(applicationRoot);
  const dirs = testDirectories(t);
  const alternate = await dirs.create("alternate-workbench-");
  const child = path.join(alternate, "child");
  await fs.symlink(root, child, "junction");
  const throughParent = child + path.sep + "..";
  const redirected = path.dirname(root);
  const redirect = async () => ({ targetPath: redirected });
  async function loadResolver(plugin: string) {
    const { standaloneArtifactContext: select } = await importStorage(plugin);
    return async (target = root) =>
      (await select(target, redirect, false, root, "temporary")).repoRoot;
  }

  for (const plugin of [alternate, throughParent]) {
    const inspect = await loadResolver(plugin);
    assert.equal(await inspect(), redirected);
  }
  const alias = path.join(alternate, "selected");
  await fs.symlink(redirected, alias, "junction");
  const inspect = await loadResolver(alias);
  assert.equal(await inspect(), root);
  assert.equal(await inspect(throughParent), redirected);
  await fs.unlink(alias);
  await fs.symlink(root, alias, "junction");
  assert.equal(await inspect(), redirected);
});

test("a repository can store persistent artifacts in a sibling, including one sharing its name prefix", async (t) => {
  const dirs = testDirectories(t);
  const root = await dirs.create("storage-paths-");
  const repo = path.join(root, "repository");
  await fs.mkdir(repo);
  const context = (target: string, scanRoot: string, storage = "persistent") =>
    standaloneArtifactContext(target, noWorkbench, true, scanRoot, storage);
  const sibling = repo + "-scans";
  const result = await context(repo, sibling);
  for (const spelling of [repo + path.sep, repo + path.sep + "." + path.sep])
    assert.deepEqual(await context(spelling, sibling), result);
  assert.equal(path.dirname(path.dirname(result.root)), sibling);
  const filesystemRoot = path.parse(repo).root;
  const nested = path.join(repo, "scans");
  for (const [target, dir] of [
    [filesystemRoot, nested],
    [repo, repo],
    [repo, nested],
  ])
    await assert.rejects(context(target, dir), /must be outside the target/);
  const contained = await context(filesystemRoot, nested, "temporary");
  await assert.rejects(
    save(contained, { storage: "temporary" }, noWorkbench),
    /must be outside the target/,
  );
  const temporary = await context(repo, nested, "temporary");
  const scratch = await save(temporary, { storage: "temporary" }, noWorkbench);
  dirs.track(scratch.directory);
  assert.deepEqual(await fs.readdir(repo), []);
});

test(
  "temporary storage verifies the effective uid on the selected directory for all operations",
  { skip: typeof process.geteuid !== "function" },
  async (t) => {
    const dirs = testDirectories(t);
    const context = {
      root: await dirs.create("storage-owner-"),
      repoRoot: await dirs.create("storage-repo-"),
    };
    const otherUid = process.geteuid!() + 1;
    t.mock.method(
      process as typeof process & { getuid: () => number },
      "getuid",
      () => otherUid,
    );
    const temporary = { storage: "temporary" };
    const { directory } = await save(context, temporary, noWorkbench);
    dirs.track(directory);
    const selected = { ...temporary, path: "proof.txt" };
    const sourcePath = path.join(directory, selected.path);
    await fs.writeFile(sourcePath, "retained");

    // Only the selected directory has changed owner. Its resolved path still appears safe.
    const resolved = await dirs.create("resolved-owner-");
    const { lstat, realpath } = fs;
    t.mock.method(
      fs,
      "realpath",
      async (...args: Parameters<typeof realpath>) =>
        String(args[0]) === directory ? resolved : realpath(...args),
    );
    t.mock.method(fs, "lstat", async (...args: Parameters<typeof lstat>) => {
      const result = await lstat(...args);
      if (String(args[0]) === directory) result.uid = otherUid;
      return result;
    });
    for (const operation of [
      () => save(context, temporary, noWorkbench),
      () => save(context, { ...selected, content: "bad" }, noWorkbench),
      () => read(context, selected, noWorkbench),
      () =>
        save(
          context,
          { storage: "persistent", path: "artifacts/input", sourcePath },
          noWorkbench,
        ),
    ])
      await assert.rejects(operation, /owned by the current user/);
    assert.equal(await fs.readFile(sourcePath, "utf8"), "retained");
    assert.deepEqual(await fs.readdir(resolved), []);
  },
);

// Exercise the external workbench's own file operations in the swap tests.
const externalStorage = await importStorage(applicationRoot);
const replaceOnOpen = `
import fs from "node:fs";
import path from "node:path";
import {syncBuiltinESMExports} from "node:module";
const {parent,outside,marker,replacement}=process.env;
const open=fs.openSync;
fs.openSync=(file,...options)=>{
  const fd=open(file,...options);
  if(!fs.existsSync(marker)&&String(file).endsWith("/nested")&&fs.realpathSync(file)===parent){
    if(replacement==="file"){
      fs.unlinkSync(path.join(parent,"proof.bin"));
      fs.symlinkSync(path.join(outside,"proof.bin"),path.join(parent,"proof.bin"));
    }else{
      fs.renameSync(parent,path.join(path.dirname(parent),"moved"));
      fs.symlinkSync(outside,parent);
    }
    fs.writeFileSync(marker,"");
  }
  return fd;
};
syncBuiltinESMExports();
`;

for (const [operation, storage, replacement] of [
  ["read", "persistent", "file"],
  ["import", "temporary", "parent"],
  ["write", "temporary", "parent"],
]) {
  test(
    `${operation} stays bound when the ${replacement} is replaced after opening the parent`,
    { skip: process.platform === "win32" },
    async (t) => {
      const dirs = testDirectories(t);
      const {
        readCodexSecurityArtifact: read,
        saveCodexSecurityArtifact: save,
      } = externalStorage;
      const root = await dirs.create("storage-swap-");
      const context = { root, repoRoot: await dirs.create("storage-repo-") };
      const artifact = { storage, path: "artifacts/nested/proof.bin" };
      const { directory } = await save(context, { storage }, noWorkbench);
      if (storage === "temporary") dirs.track(directory);
      const sourcePath = path.join(directory, artifact.path);
      const parent = path.dirname(sourcePath);
      const outside = await dirs.create("storage-outside-");
      const marker = path.join(root, "swapped");
      await fs.mkdir(parent, { recursive: true });
      await fs.writeFile(sourcePath, "original");
      await fs.writeFile(path.join(outside, "proof.bin"), "outside");
      function workbench(args: string[], input?: Buffer) {
        return JSON.parse(
          execFileSync(
            process.execPath,
            [
              "--import",
              "data:text/javascript," + encodeURIComponent(replaceOnOpen),
              workbenchPath,
              ...args,
            ],
            {
              encoding: "utf8",
              input,
              stdio: "pipe",
              env: {
                ...process.env,
                CODEX_SECURITY_STATE_DIR: root,
                replacement,
                parent,
                outside,
                marker,
              },
            },
          ),
        );
      }
      switch (operation) {
        case "read":
          await assert.rejects(
            read(context, { ...artifact, encoding: "utf8" }, workbench),
            /expected a (?:regular|file inside)/i,
          );
          break;
        case "import": {
          const imported = await save(
            context,
            { storage: "persistent", path: "artifacts/copied.bin", sourcePath },
            workbench,
          );
          assert.equal(await fs.readFile(imported.path, "utf8"), "original");
          break;
        }
        case "write":
          await save(context, { ...artifact, content: "published" }, workbench);
          assert.equal(
            await fs.readFile(
              path.join(directory, "artifacts/moved/proof.bin"),
              "utf8",
            ),
            "published",
          );
      }
      assert.ok((await fs.stat(marker)).isFile());
      assert.equal(
        await fs.readFile(path.join(outside, "proof.bin"), "utf8"),
        "outside",
      );
    },
  );
}
