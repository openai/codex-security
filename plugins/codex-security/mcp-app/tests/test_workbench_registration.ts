import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { mkdir, readFile, rename, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { bundledMcpDefine, importSource } from "./import-module.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

// Both registration paths must measure the same installed instructions.
const { registerCliScan } = (await importSource(
  "src/workbench/scan-registration.ts",
  { define: bundledMcpDefine("helpers") },
)) as typeof import("../src/workbench/scan-registration.ts");
const linux = { skip: process.platform !== "linux" };

function standardRecipe(repository: string) {
  return {
    repository,
    mode: "standard",
    config: {},
    target: { kind: "repository", paths: [] },
  };
}

test(
  "overlapping CLI registrations share a target without losing either scan",
  linux,
  async (t) => {
    const {
      targetPath: repository,
      scanRoot,
      state,
      openDatabase,
    } = await createWorkbenchFixture(t);
    const outputs = ["first", "second"].map((name) => join(scanRoot, name));
    for (const dir of outputs)
      await mkdir(dir, { recursive: true, mode: 0o700 });
    const registration = JSON.stringify({
      recipe: standardRecipe(repository),
    });
    const [first, second] = await Promise.all(
      outputs.map((scanDir) =>
        registerCliScan(join(state, "workbench.sqlite3"), {
          repository,
          scanDir,
          registration,
        }),
      ),
    );
    assert.equal(first.targetId, second.targetId);
    assert.equal(first.canSaveTimeBudgetStart, undefined);
    assert.notEqual(first.scanId, second.scanId);
    assert.equal(
      openDatabase().prepare("SELECT count(*) AS n FROM scans").get()!.n,
      2,
    );
  },
);

test(
  "SDK registration rejects a changed HEAD after waiting for a writer",
  linux,
  async (t) => {
    const {
      targetPath: repository,
      scanRoot,
      state,
      command,
      openDatabase,
      commit,
    } = await createRepositoryHistory(t);
    await command("database-info", {});
    const scanDir = join(scanRoot, "fresh");
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    const writer = openDatabase();
    writer.exec("BEGIN IMMEDIATE");
    let locked = true;
    const { exec } = DatabaseSync.prototype;
    t.mock.method(
      DatabaseSync.prototype,
      "exec",
      function (this: DatabaseSync, sql: string) {
        if (sql === "BEGIN IMMEDIATE" && locked) {
          // Change HEAD without changing any files or database rows.
          commit("--allow-empty", "-qm", "new revision");
          exec.call(writer, "COMMIT");
          locked = false;
        }
        return exec.call(this, sql);
      },
    );
    await assert.rejects(
      registerCliScan(join(state, "workbench.sqlite3"), {
        repository,
        scanDir,
        registration: JSON.stringify({
          surface: "sdk",
          recipe: standardRecipe(repository),
        }),
      }),
      /changed while the scan was starting/,
    );
    assert.equal(writer.prepare("SELECT 1 FROM scans").get(), undefined);
  },
);

test(
  "fresh Git registrations preserve scope, provenance and lifecycle",
  linux,
  async (t) => {
    const {
      targetPath: repository,
      scanRoot,
      command,
      openDatabase,
      git,
      commit,
      state,
    } = await createRepositoryHistory(t);
    const { inspectTarget } = await importSource(
      "src/workbench/setup-inspection.ts",
    );
    const { captureTarget } = await importSource(
      "src/workbench/registration-target.ts",
    );
    const raw = Buffer.concat([
      Buffer.from(repository + "/"),
      Buffer.from("source-\xff.ts", "latin1"),
    ]);
    await writeFile(raw, "initial");
    git("add", ".");
    const inspected = inspectTarget(repository);
    git("mv", "fixture.py", "renamed.py");
    commit("-qm", "rename");
    await assert.rejects(
      captureTarget(inspected, []),
      /changed while the scan was starting/,
    );
    const revision = git("rev-parse", "HEAD").trim();
    const cases = [
      { target: { kind: "paths", paths: ["renamed.py"] } },
      { mode: "deep" },
      { hosted: true },
      { mock: true },
      { import: { format: "json" } },
      { target: { kind: "refs", base: "HEAD~1", head: "HEAD", paths: [] } },
      {
        target: {
          kind: "working_tree",
          base: "HEAD~1",
          head: "HEAD",
          paths: [],
        },
      },
    ];
    for (const [index, entry] of cases.entries()) {
      const workingTree = entry.target?.kind === "working_tree";
      if (workingTree) {
        await writeFile(raw, "edited");
        await writeFile(join(repository, "renamed.py"), "local changes");
        await writeFile(join(repository, "new-λ.py"), "untracked");
      }
      const registration = {
        recipe: {
          ...standardRecipe(repository),
          config: { model: "configured" },
          maxTimeMinutes: 5,
          scopeFilePaths: ["invented"],
          excludePaths: ["ignored"],
          _codexSecurityHostedScanId: "old",
          ...entry,
        },
        ...(entry.hosted ? { hosted: true } : {}),
        userContext: "context é",
        surface: "sdk",
        reasoningEffort: "high",
        packageVersion: "22.0",
      };
      const scanDir = join(scanRoot, String(index));
      await mkdir(scanDir, { recursive: true, mode: 0o700 });
      const scanId = randomUUID();
      const payload = JSON.stringify({ ...registration, scanId });
      const diff = workingTree || entry.target?.kind === "refs";
      // Keep the packaged stdin boundary for the dirty tree with a non-UTF-8 path.
      const actual = workingTree
        ? await command(
            "register-cli-scan",
            { repository, scanDir, registrationJsonStdin: true },
            payload,
          )
        : await registerCliScan(join(state, "workbench.sqlite3"), {
            repository,
            scanDir,
            registration: payload,
          });
      assert.ok("scanId" in actual);
      const query = openDatabase()
        .prepare(`SELECT s.model, s.reasoning_effort, s.user_context, s.target_id, s.instruction_digest,
        s.diff_content_digest, s.recipe_json, s.source_scopes_json, w.thread_id AS workspace_owner,
        w.user_context AS workspace_context, w.diff_content_digest AS workspace_digest
        FROM scans s JOIN workspaces w ON w.id=s.workspace_id WHERE s.id=?`);
      const row = query.get(scanId)!;
      const importedOrMock = entry.import || entry.mock;
      assert.equal(row.model, importedOrMock ? null : "configured");
      assert.equal(row.reasoning_effort, "high");
      assert.equal(row.user_context, "context é");
      assert.equal(row.workspace_owner, null);
      assert.equal(row.workspace_context, null);
      assert.equal(row.workspace_digest, row.diff_content_digest);
      if (workingTree) assert.ok(row.workspace_digest);
      if (importedOrMock) assert.equal(row.instruction_digest, null);
      else
        assert.match(String(row.instruction_digest), /^sha256:[a-f0-9]{64}$/);

      const recipe = JSON.parse(String(row.recipe_json));
      assert.equal(
        recipe._codexSecurityHostedScanId ?? null,
        entry.hosted ? scanId : null,
      );
      const paths = entry.target?.kind === "paths" ? ["renamed.py"] : [];
      assert.deepEqual(recipe.scopeFilePaths ?? [], paths);
      const mode = diff ? "diff" : (entry.mode ?? "standard");
      assert.partialDeepStrictEqual(actual, {
        scanId,
        targetId: row.target_id,
        targetRevision: revision,
        lifecycle: {
          scanId,
          status: "running",
          mode: entry.import ? "import" : mode,
          surface: "sdk",
          packageVersion: "22.0",
        },
      });
      const standardPhase = paths.length ? "threat_model" : "preflight";
      assert.equal(
        actual.phase,
        mode === "standard" ? standardPhase : undefined,
      );
      assert.equal(
        actual.canSaveTimeBudgetStart,
        mode === "deep" ? undefined : true,
      );
      assert.deepEqual(actual.contract.scope.filePaths, paths);
      assert.deepEqual(actual.contract.scope.requiredExcludePaths, ["ignored"]);
      if (diff) {
        const { diffPaths } = JSON.parse(String(row.source_scopes_json));
        assert.deepEqual(diffPaths.sort(), [
          "fixture.py",
          ...(workingTree ? ["new-λ.py"] : []),
          "renamed.py",
          "source-\udcff.ts",
        ]);
        await command("get-scan", { scanId, checkTarget: true });
      }
    }
  },
);

test(
  "invalid recipes, occupied outputs and unsupported launches leave existing history intact",
  linux,
  async (t) => {
    const {
      targetPath: repository,
      scanRoot,
      openDatabase,
      state,
    } = await createWorkbenchFixture(t);
    const scanDir = join(scanRoot, "fresh");
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    const recipe = standardRecipe(repository);
    const register = (value: unknown, output = scanDir) =>
      registerCliScan(join(state, "workbench.sqlite3"), {
        repository,
        scanDir: output,
        registration: JSON.stringify(value),
      });
    await symlink(scanRoot, join(repository, "outside"));
    for (const [edit, message] of [
      [{ mode: "unsupported" }, /mode must be/],
      [{ config: [] }, /config must be/],
      [{ excludePaths: ["./bad"] }, /exclusions must be/],
      [
        { target: { kind: "paths", paths: ["outside"] } },
        /inside the repository/,
      ],
      [{ target: { kind: "refs", paths: [] } }, /base and head/],
    ] as const)
      await assert.rejects(
        register({ recipe: { ...recipe, ...edit } }),
        message,
      );
    await assert.rejects(
      register({ recipe, workflowId: "workflow" }),
      /workflow must be started/,
    );
    const db = openDatabase();
    const count = () => db.prepare("SELECT count(*) AS n FROM scans").get()!.n;
    assert.equal(count(), 0);
    await assert.rejects(
      registerCliScan(join(state, "workbench.sqlite3"), {
        repository,
        scanDir,
        registration: JSON.stringify({ recipe }),
        parentScanId: "",
      }),
      /parent-scan-id must be a UUID/,
    );
    assert.equal(count(), 0);
    const requested = randomUUID();
    const result = await register({
      recipe,
      scanId: requested.replaceAll("-", ""),
    });
    assert.ok("targetRevision" in result);
    assert.equal(result.scanId, requested);
    assert.equal(result.targetRevision, "unversioned");
    assert.equal(count(), 1);
    await assert.rejects(
      register({ recipe }),
      /already|belongs to an existing scan/,
    );
    const other = join(scanRoot, "duplicate");
    await mkdir(other, { mode: 0o700 });
    const workspaces = () =>
      db.prepare("SELECT count(*) AS n FROM workspaces").get()!.n;
    const before = workspaces();
    await assert.rejects(
      register({ recipe, scanId: result.scanId }, other),
      /UNIQUE/,
    );
    assert.equal(workspaces(), before);
    assert.equal(count(), 1);
  },
);

test(
  "archive restoration protects ownership and leaves nonempty placeholders intact",
  linux,
  async (t) => {
    const {
      targetPath: repository,
      scanRoot,
      command,
      openDatabase,
    } = await createWorkbenchFixture(t);
    const scanDir = join(scanRoot, "result");
    const archivedScanDir = scanDir + ".previous-client";
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    const recipeJson = JSON.stringify(standardRecipe(repository));
    const args = { repository, scanDir, recipeJson };
    const { scanId } = await command("register-cli-scan", args);
    openDatabase()
      .prepare("UPDATE scans SET status='failed' WHERE id=?")
      .run(scanId);
    await writeFile(join(scanDir, "report.md"), "retained");
    await rename(scanDir, archivedScanDir);
    await mkdir(scanDir, { mode: 0o700 });
    const restore = (previousScanId: string) =>
      command("restore-cli-scan-archive", {
        scanDir,
        archivedScanDir,
        previousScanId,
      });
    assert.equal(
      (await restore(randomUUID())).disposition,
      "ownership-changed",
    );
    await writeFile(join(scanDir, "placeholder"), "new");
    await assert.rejects(restore(scanId), /not empty|ENOTEMPTY|EEXIST/);
    assert.equal(await readFile(join(scanDir, "placeholder"), "utf8"), "new");
    await rename(join(scanDir, "placeholder"), join(scanRoot, "placeholder"));
    assert.equal((await restore(scanId)).disposition, "restored");
    assert.equal(
      await readFile(join(scanDir, "report.md"), "utf8"),
      "retained",
    );
    await rename(scanDir, archivedScanDir);
    await mkdir(scanDir, { mode: 0o700 });
    const current = await command("register-cli-scan", {
      ...args,
      archivedScanDir,
      archiveExisting: true,
    });
    assert.equal(current.archivedScanDir, archivedScanDir);
    assert.equal((await restore(scanId)).disposition, "already-recorded");
    assert.equal(
      await readFile(join(archivedScanDir, "report.md"), "utf8"),
      "retained",
    );
  },
);

for (const changed of ["fixture.py", "new.txt", "a.txt"]) {
  test(
    "SDK registration rejects changes to " +
      changed +
      " during its final digest",
    linux,
    async (t) => {
      const {
        targetPath: repository,
        scanRoot,
        state,
        command,
        openDatabase,
      } = await createRepositoryHistory(t);
      await command("database-info", {});
      const scanDir = join(scanRoot, "fresh");
      await mkdir(scanDir, { recursive: true, mode: 0o700 });
      const untracked = join(repository, "log.txt");
      await writeFile(join(repository, "a.txt"), "original");
      await writeFile(untracked, "log");
      const { readSync } = fs;
      let reads = 0;
      t.mock.method(
        fs,
        "readSync",
        (
          fd: number,
          buffer: Buffer,
          offset: number,
          length: number,
          position: number | null,
        ) => {
          const count = readSync(fd, buffer, offset, length, position);
          // The second inspection runs after the writer wait. Modify another
          // file while hashing the untracked file, leaving HEAD unchanged.
          if (
            count &&
            fs.readlinkSync("/proc/self/fd/" + fd) === untracked &&
            ++reads === 2
          )
            fs.writeFileSync(join(repository, changed), "changed");
          return count;
        },
      );
      syncBuiltinESMExports();
      t.after(() => {
        t.mock.restoreAll();
        syncBuiltinESMExports();
      });
      await assert.rejects(
        registerCliScan(join(state, "workbench.sqlite3"), {
          repository,
          scanDir,
          registration: JSON.stringify({
            surface: "sdk",
            recipe: standardRecipe(repository),
          }),
        }),
        /changed while the scan was starting|Could not snapshot/,
      );
      assert.equal(reads, 2);
      assert.equal(
        openDatabase().prepare("SELECT 1 FROM scans").get(),
        undefined,
      );
    },
  );
}
