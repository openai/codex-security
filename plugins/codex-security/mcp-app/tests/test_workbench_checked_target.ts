import assert from "node:assert/strict";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { importPluginSource } from "./import-module.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const { getScan } = await importPluginSource("src/workbench/scan-context.ts");
const { registerCliScan } = await importPluginSource(
  "src/workbench/scan-registration.ts",
);

test(
  "committed and working-tree scans verify the registered checkout before validation",
  { skip: process.platform !== "linux" },
  async (t) => {
    const {
      git,
      commit,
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
      const { scanId } = await registerCliScan(db, {
        repository,
        scanDir,
        registration: JSON.stringify({ recipe }),
      });
      assert.ok(scanId);
      const request = { scanId, checkTarget: true };
      const check = async () => {
        const { scan } = await getScan(db, request);
        assert.equal(scan.scanId, scanId);
        assert.equal(scan.targetPath, repository);
      };
      return { check, cli: () => command("get-scan", request) };
    }
    const committed = await register("refs");
    await committed.check();
    git("update-index", "--skip-worktree", "fixture.py");
    await assert.rejects(committed.cli(), /full repository checkout/);
    git("update-index", "--no-skip-worktree", "fixture.py");
    git("update-index", "--assume-unchanged", "fixture.py");
    await committed.check();
    const tracked = join(repository, "fixture.py");
    const original = await readFile(tracked);
    await writeFile(tracked, "edited despite the index flag\n");
    await assert.rejects(committed.check(), /assume-unchanged changed/);
    assert.equal(git("ls-files", "-v", "fixture.py"), "h fixture.py\n");
    await writeFile(tracked, original);
    git("update-index", "--no-assume-unchanged", "fixture.py");
    const untracked = join(repository, "new.txt");
    await writeFile(untracked, "first");
    await assert.rejects(committed.check(), /contents changed/);
    const local = await register("working_tree");
    await local.check();
    await writeFile(untracked, "other");
    // The bundled CLI must also forward --check-target.
    await assert.rejects(local.cli(), /contents changed/);
    git("add", "new.txt");
    commit("-qm", "changed HEAD");
    await assert.rejects(local.check(), /Repository HEAD changed/);
  },
);
