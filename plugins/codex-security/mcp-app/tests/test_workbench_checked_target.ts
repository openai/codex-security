import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { pluginRoot } from "./workbench-command-fixture.ts";
import {
  createRepositoryHistory,
  gitPath,
} from "./workbench-repository-fixture.ts";

const { getScan } = await importSource("src/workbench/scan-context.ts");
const { registerCliScan } = await importSource(
  "src/workbench/scan-registration.ts",
);

test(
  "committed and working-tree scans verify the registered checkout before validation",
  { skip: process.platform !== "linux" },
  async (t) => {
    const {
      git,
      targetPath: repository,
      scanRoot,
      state,
      command,
    } = await createRepositoryHistory(t);
    const db = join(state, "workbench.sqlite3");
    async function register(kind: string) {
      const scanDir = join(scanRoot, kind);
      await mkdir(scanDir, { recursive: true, mode: 0o700 });
      const target = { kind, paths: [], base: "HEAD", head: "HEAD" };
      const recipe = { repository, mode: "standard", target, config: {} };
      const { scanId } = await registerCliScan(
        db,
        { repository, scanDir, registration: JSON.stringify({ recipe }) },
        pluginRoot,
      );
      assert.ok(scanId);
      const request = { scanId, checkTarget: true };
      return {
        native: () => getScan(db, request, pluginRoot),
        reference: () => command("get-scan", request),
      };
    }
    const committed = await register("refs");
    assert.deepEqual(await committed.native(), await committed.reference());
    git("update-index", "--skip-worktree", "fixture.py");
    await assert.rejects(committed.native(), /full repository checkout/);
    await assert.rejects(committed.reference(), /full repository checkout/);
    git("update-index", "--no-skip-worktree", "fixture.py");
    git("update-index", "--assume-unchanged", "fixture.py");
    assert.deepEqual(await committed.native(), await committed.reference());
    const tracked = join(repository, "fixture.py");
    const original = await readFile(tracked);
    await writeFile(tracked, "edited despite the index flag\n");
    await assert.rejects(committed.native(), /assume-unchanged changed/);
    await assert.rejects(committed.reference(), /assume-unchanged changed/);
    assert.equal(
      execFileSync(gitPath, ["ls-files", "-v", "fixture.py"], {
        cwd: repository,
        encoding: "utf8",
      }),
      "h fixture.py\n",
    );
    await writeFile(tracked, original);
    git("update-index", "--no-assume-unchanged", "fixture.py");
    const untracked = join(repository, "new.txt");
    await writeFile(untracked, "first");
    await assert.rejects(committed.native(), /contents changed/);
    const local = await register("working_tree");
    assert.deepEqual(await local.native(), await local.reference());
    await writeFile(untracked, "other");
    await assert.rejects(local.native(), /contents changed/);
    await assert.rejects(local.reference(), /contents changed/);
    git("add", "new.txt");
    git(
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=test@example.invalid",
      "commit",
      "--no-gpg-sign",
      "-qm",
      "changed HEAD",
    );
    await assert.rejects(local.native(), /Repository HEAD changed/);
  },
);
