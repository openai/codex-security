import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { promises as fs } from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { applicationRoot } from "./build-server.ts";
import { importSource } from "./import-module.ts";
import { fixturePython } from "./support/python.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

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

const noWorkbench = () => assert.fail("unexpected workbench invocation");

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
  const dirs = createTemporaryDirectories(true);
  t.after(() => dirs.cleanup());
  const alternate = await dirs.create("alternate-workbench-");
  const child = path.join(alternate, "child");
  await fs.symlink(root, child, "junction");
  const redirect = async () => ({ targetPath: alternate });
  for (const plugin of [alternate, child + path.sep + ".."]) {
    const { standaloneArtifactContext: selected } = await importStorage(plugin);
    const context = await selected(root, redirect, false, root, "temporary");
    assert.equal(context.repoRoot, alternate);
  }
  const alias = path.join(alternate, "selected");
  await fs.symlink(path.dirname(root), alias, "junction");
  const { standaloneArtifactContext: selected } = await importStorage(alias);
  const inspect = () => selected(root, redirect, false, root, "temporary");
  assert.equal((await inspect()).repoRoot, root);
  await fs.unlink(alias);
  await fs.symlink(root, alias, "junction");
  assert.equal((await inspect()).repoRoot, alternate);
  const throughParent = await standaloneArtifactContext(
    child + path.sep + "..",
    async () => ({ targetPath: path.dirname(root) }),
    false,
    root,
    "temporary",
  );
  assert.equal(throughParent.repoRoot, path.dirname(root));
});

test("a repository can store persistent artifacts in a sibling, including one sharing its name prefix", async (t) => {
  const dirs = createTemporaryDirectories(true);
  t.after(() => dirs.cleanup());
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
  const temporary = await context(filesystemRoot, nested, "temporary");
  const scratch = await save(temporary, { storage: "temporary" }, noWorkbench);
  dirs.track(scratch.directory);
  assert.deepEqual(await fs.readdir(repo), []);
});

test(
  "temporary storage verifies the effective uid on the selected directory for all operations",
  { skip: typeof process.geteuid !== "function" },
  async (t) => {
    const dirs = createTemporaryDirectories(true);
    t.after(() => dirs.cleanup());
    const context = { root: await dirs.create("storage-owner-") };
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

const replaceOnOpen = `
import os, runpy, sys
from pathlib import Path

replacement, parent, outside, marker = sys.argv[1:5]
parent, outside = Path(parent), Path(outside)
sys.argv = sys.argv[5:]
sys.path.insert(0, str(Path(sys.argv[0]).parent))
import finalize_scan_contract as finalizer

original_open = finalizer._open_scan_local_directory
def open_then_replace(root_fd, parts, **options):
    handle = original_open(root_fd, parts, **options)
    if parts == ("artifacts", "nested"):
        if replacement == "file":
            (parent / "proof.bin").unlink()
            (parent / "proof.bin").symlink_to(outside / "proof.bin")
        else:
            parent.rename(parent.with_name("moved"))
            parent.symlink_to(outside)
        Path(marker).touch()
    return handle

finalizer._open_scan_local_directory = open_then_replace
runpy.run_path(sys.argv[0], run_name="__main__")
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
      const dirs = createTemporaryDirectories(true);
      t.after(() => dirs.cleanup());
      const root = await dirs.create("storage-swap-");
      const context = { root };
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
        const script = path.join(applicationRoot, "../scripts/workbench_db.py");
        return JSON.parse(
          execFileSync(
            fixturePython,
            [
              "-c",
              replaceOnOpen,
              replacement,
              parent,
              outside,
              marker,
              script,
              ...args,
            ],
            {
              encoding: "utf8",
              input,
              stdio: "pipe",
              env: { ...process.env, CODEX_SECURITY_STATE_DIR: root },
            },
          ),
        );
      }
      switch (operation) {
        case "read":
          await assert.rejects(
            read(context, { ...artifact, encoding: "utf8" }, workbench),
            /expected a (?:regular|file inside)/,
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
