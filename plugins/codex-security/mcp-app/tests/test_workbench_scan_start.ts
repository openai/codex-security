import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { chmod, mkdir, readdir, rm, stat, writeFile } from "node:fs/promises";
import { basename, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { importPluginSource, importSource } from "./import-module.ts";
import {
  createWorkbenchFixture,
  writePrivateFile,
} from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const { startScan } = await importPluginSource("src/workbench/scan-start.ts");
const linux = { skip: process.platform !== "linux" };

test(
  "progress from another scan cannot starve prompt or Deep Scan launches",
  linux,
  async (t) => {
    const { state, request, registerStandard, openDatabase } =
      await createWorkbenchFixture(t);
    const { scanId } = await registerStandard("other");
    const writer = openDatabase();
    const progress = writer.prepare(
      "UPDATE scan_progress SET scope_file_count=coalesce(scope_file_count,0)+1 WHERE scan_id=?",
    );
    const { deepScanCommand } = await importPluginSource(
      "src/workbench/deep-state.ts",
    );
    const { exec } = DatabaseSync.prototype;
    t.mock.method(
      DatabaseSync.prototype,
      "exec",
      function (this: DatabaseSync, sql: string) {
        if (sql === "BEGIN IMMEDIATE") progress.run(scanId);
        return exec.call(this, sql);
      },
    );
    await startScan(
      join(state, "workbench.sqlite3"),
      "start-prompt-only-scan",
      { ...request, mode: "standard" },
    );
    const launch = () =>
      deepScanCommand("begin-deep-scan", state, {
        ...request,
        workflowVersion: "deep-scan-mcp/v1",
      });
    const started = await launch();
    assert.equal(started.startDisposition, "created");
    assert.equal((await launch()).deepScan.scanId, started.deepScan.scanId);
    assert.ok(
      Number(
        writer
          .prepare("SELECT scope_file_count FROM scan_progress WHERE scan_id=?")
          .get(scanId)!.scope_file_count,
      ) > 0,
    );
  },
);

test(
  "prompt and headless launches join the same selection as the CLI",
  linux,
  async (t) => {
    const { state, command, targetPath, scanRoot, openDatabase } =
      await createRepositoryHistory(t);
    const dbPath = join(state, "workbench.sqlite3");
    const prompt = "start-prompt-only-scan",
      headless = "start-headless-standard-scan";
    const fields = {
      threadId: "thread",
      targetPath,
      scanRoot,
      scope: ".",
      model: "  model  ",
      userContext: "User context",
    };
    for (const [name, settings] of [
      [prompt, { mode: "standard" }],
      [headless, {}],
      [
        prompt,
        { mode: "diff", diffTargetKind: "commit", diffHeadRevision: "HEAD" },
      ],
      [prompt, { mode: "diff", diffTargetKind: "working_tree" }],
    ] as const) {
      if (
        "diffTargetKind" in settings &&
        settings.diffTargetKind === "working_tree"
      )
        await writeFile(join(targetPath, "new.py"), "changes");
      const args = { ...fields, ...settings };
      const start = (joinOnly: boolean) =>
        startScan(dbPath, name, { ...args, joinOnly });
      assert.deepEqual(await start(true), { newScanTarget: targetPath });
      const created = await start(false);
      assert.equal(created.startDisposition, "created");
      if (
        "diffTargetKind" in settings &&
        settings.diffTargetKind === "working_tree"
      ) {
        const row = openDatabase()
          .prepare("SELECT source_scopes_json AS scope FROM scans WHERE id=?")
          .get(created.scan.scanId);
        assert.deepEqual(JSON.parse(String(row!.scope)).diffPaths, ["new.py"]);
      }
      assert.equal(created.scan.model, "model");
      assert.equal(Boolean(created.scan.handoffClaimToken), name === headless);
      assert.equal((await stat(created.scan.scanDir)).mode & 0o777, 0o700);
      const joined = await start(true);
      assert.equal(joined.startDisposition, "joined");
      const expected = await command(name, { ...args, joinOnly: true });
      assert.deepEqual(joined, expected);
      assert.deepEqual(created, { ...expected, startDisposition: "created" });
      assert.deepEqual(
        await startScan(dbPath, name, {
          ...args,
          threadId: "other",
          joinOnly: true,
        }),
        { newScanTarget: targetPath },
      );
    }
    assert.equal(
      openDatabase().prepare("SELECT count(*) AS n FROM scans").get()!.n,
      4,
    );
  },
);

// Earlier Node workbenches sorted a/x before a.txt in Git inventories.
async function legacyCheckout(t: TestContext, nested: boolean) {
  const fixture = await createRepositoryHistory(t);
  const repo = join(fixture.targetPath, "nested");
  fixture.git("init", "-q", repo);
  await chmod(repo, 0o700);
  await mkdir(join(repo, "a"));
  const file = join(repo, "a/x");
  await writePrivateFile(file, "before\n");
  await writePrivateFile(join(repo, "a.txt"), "sibling\n");
  const hash = nested
    ? "8233072d94f84378157ec653b8ef504064919168b86dd5310997aa067457a73d"
    : "4df038724fb04322ce9718457cce682d5dfc3fd0b7249d7fbbfaaaa12b63a341";
  return {
    ...fixture,
    file,
    target: nested ? fixture.targetPath : repo,
    legacy: "codex-security-snapshot/v1:sha256:" + hash,
  };
}

for (const nested of [false, true])
  test(
    `rejoin an earlier Node scan with a ${nested ? "nested" : "new"} Git checkout`,
    linux,
    async (t) => {
      const { state, target, scanRoot, openDatabase, legacy, file } =
        await legacyCheckout(t, nested);
      const start = (joinOnly: boolean) =>
        startScan(
          join(state, "workbench.sqlite3"),
          nested ? "start-prompt-only-scan" : "start-headless-standard-scan",
          {
            threadId: "owner",
            scanRoot,
            targetPath: target,
            scope: ".",
            ...(nested ? { mode: "diff", diffTargetKind: "working_tree" } : {}),
            joinOnly,
          },
        );
      const first = await start(false);
      const db = openDatabase();
      db.prepare(
        "UPDATE scans SET  target_snapshot_digest=?, diff_content_digest=? WHERE id=?",
      ).run(nested ? null : legacy, nested ? legacy : null, first.scan.scanId);
      if (nested)
        db.prepare(
          "UPDATE workspaces SET diff_content_digest=? WHERE active_scan_id=?",
        ).run(legacy, first.scan.scanId);
      const joined = await start(false);
      assert.equal(joined.startDisposition, "joined");
      assert.equal(joined.scan.scanId, first.scan.scanId);
      assert.equal(joined.scan.handoffClaimToken, first.scan.handoffClaimToken);
      if (nested) {
        const update = db.prepare(
          "UPDATE scans SET diff_content_digest=? WHERE id=?",
        );
        update.run("different", first.scan.scanId);
        assert.deepEqual(await start(true), { newScanTarget: target });
        update.run(legacy, first.scan.scanId);
      }
      await writeFile(file, "changed\n");
      assert.deepEqual(await start(true), { newScanTarget: target });
    },
  );

test(
  "Deep launch rejoins a pending Node result with a component-ordered Git snapshot",
  linux,
  async (t) => {
    const { state, target, request, openDatabase, legacy, file } =
      await legacyCheckout(t, false);
    const { deepScanCommand } = await importPluginSource(
      "src/workbench/deep-state.ts",
    );
    const start = (joinOnly: boolean) =>
      deepScanCommand("begin-deep-scan", state, {
        ...request,
        targetPath: target,
        workflowVersion: "deep-scan-mcp/v1",
        ...(joinOnly ? { joinOnly } : {}),
      });
    const { deepScan } = await start(false);
    const db = openDatabase();
    db.prepare(
      "UPDATE deep_scan_runs SET status='succeeded',phase='terminal',terminal_reason='capped',completed_at=updated_at,manifest_path=?",
    ).run(join(deepScan.scanDir, "scan-manifest.json"));
    db.prepare(
      "UPDATE scans SET status='complete',completed_at=updated_at,target_snapshot_digest=?",
    ).run(legacy);
    const replay = await start(true);
    assert.equal(replay.startDisposition, "joined");
    assert.equal(replay.deepScan.scanId, deepScan.scanId);
    await writePrivateFile(file, "changed\n");
    assert.deepEqual(await start(true), { newScanTarget: target });
  },
);

test(
  "saved workspaces preserve pending handoff and configuration, and failures roll back",
  linux,
  async (t) => {
    const { state, command, targetPath, scanRoot, openDatabase } =
      await createWorkbenchFixture(t);
    const fields = {
      workspaceId: randomUUID(),
      targetPath,
      scope: ".",
      mode: "standard",
    };
    const validation = {
      provider: "continuum",
      continuum: { environment_id: "test" },
    };
    await command("create-workspace", { ...fields, threadId: "thread" });
    await command("save-workspace", {
      ...fields,
      validationProjectJson: JSON.stringify({ validation }),
    });
    const args = { workspaceId: fields.workspaceId, scanRoot };
    const start = () =>
      startScan(join(state, "workbench.sqlite3"), "start-scan", args);
    const db = openDatabase();
    db.exec(
      "CREATE TRIGGER reject_start BEFORE INSERT ON scans BEGIN SELECT RAISE(ABORT, 'stop launch'); END",
    );
    await assert.rejects(start(), /stop launch/);
    assert.deepEqual(await readdir(join(scanRoot, basename(targetPath))), []);
    db.exec("DROP TRIGGER reject_start");
    const created = await start();
    assert.equal(created.results.handoffStatus, "pending");
    assert.deepEqual(created.validationProviderConfiguration, validation);
    assert.deepEqual(await start(), created);
    assert.deepEqual(await command("start-scan", args), created);
  },
);

test("a saved scan keeps its dependency review choice on retry", async (t) => {
  const { command, targetPath, scanRoot } = await createWorkbenchFixture(t);
  for (const selected of [true, false]) {
    const workspaceId = randomUUID();
    const fields = { workspaceId, targetPath, scope: ".", mode: "standard" };
    await command("create-workspace", fields);
    await command("save-workspace", fields);
    const launch = (includeDependencies: boolean) =>
      command("start-scan", { workspaceId, scanRoot, includeDependencies });
    const { results } = await launch(selected);
    assert.equal(results.includeDependencies, selected || undefined);
    assert.equal((await launch(selected)).results.scanId, results.scanId);
    await assert.rejects(launch(!selected), /different dependency review/);
  }
});

test("native dependency review requires full Standard scope", async (t) => {
  const { command, targetPath, scanRoot } = await createWorkbenchFixture(t);
  await writePrivateFile(join(targetPath, "src", "fixture.ts"), "export {}");
  for (const [mode, scope] of [
    ["deep", "."],
    ["standard", "src"],
  ]) {
    const workspaceId = randomUUID();
    const fields = { workspaceId, targetPath, scope, mode };
    await command("create-workspace", fields);
    await command("save-workspace", fields);
    await assert.rejects(
      command("start-scan", {
        workspaceId,
        scanRoot,
        includeDependencies: true,
      }),
      /full-repository Standard/,
    );
  }
});

test(
  "concurrent Deep admission binds consent to saved setup and live coordinator activity",
  linux,
  async (t) => {
    const { state, request, command, targetPath, scanRoot, openDatabase } =
      await createWorkbenchFixture(t);
    const {
      deepScan: { scanId, scanDir },
    } = await command("begin-deep-scan", request);
    const fields = {
      workspaceId: randomUUID(),
      targetPath,
      scope: ".",
      mode: "deep",
    };
    await command("create-workspace", { ...fields, threadId: "second" });
    await command("save-workspace", { ...fields, userContext: "é 🏠" });
    const db = openDatabase();
    db.exec(`UPDATE scans SET updated_at='2000-01-01T00:00:00Z';
   UPDATE deep_scan_runs SET updated_at='2000-01-01T00:00:00Z',coordinator_generation=2`);
    const heartbeat = join(
      scanDir,
      "artifacts/deep_discovery/coordinator-heartbeat-2.json",
    );
    await writePrivateFile(
      heartbeat,
      JSON.stringify({
        coordinatorGeneration: 2,
        updatedAt: "2099-01-01T00:00:00Z",
      }),
    );
    const args = { workspaceId: fields.workspaceId, scanRoot };
    const start = (more: Record<string, unknown> = {}) =>
      startScan(join(state, "workbench.sqlite3"), "start-scan", {
        ...args,
        ...more,
      });
    const pending = await start();
    assert.equal(pending.confirmationRequired, true);
    assert.deepEqual(pending, await command("start-scan", args));
    const consent = {
      confirmedConcurrentScanId: [scanId],
      workspaceVersion: pending.workspaceVersion,
    };
    await command("save-workspace", { ...fields, userContext: "updated" });
    await assert.rejects(start(consent), /current workspace setup/);
    consent.workspaceVersion = (await start()).workspaceVersion;
    const launched = await start(consent);
    assert.ok(launched.results.scanId);
    assert.deepEqual(
      await start(consent),
      await command("start-scan", { ...args, ...consent }),
    );
    await rm(heartbeat);
    const { otherRunningDeepScans } = await importSource(
      "src/workbench/deep-admission.ts",
    );
    assert.deepEqual(otherRunningDeepScans(db, launched.results.scanId), []);
  },
);

test(
  "Git submodules must match the recorded commit and have a clean worktree",
  linux,
  async (t) => {
    const { git, commit, targetPath, request, command } =
      await createRepositoryHistory(t);
    commit("-qm", "test", "--allow-empty");
    git(
      "-c",
      "protocol.file.allow=always",
      "submodule",
      "add",
      "-q",
      targetPath,
      "vendor/dependency",
    );
    commit("-qm", "test", "-a");
    const workspaceId = randomUUID();
    const options = {
      workspaceId,
      targetPath,
      scope: ".",
      mode: "standard",
      threadId: request.threadId,
    };
    await command("create-workspace", options);
    const { threadId: _, ...save } = options;
    await command("save-workspace", save);
    const start = () =>
      command("start-scan", { workspaceId, scanRoot: request.scanRoot });
    const submodule = join(targetPath, "vendor/dependency");
    await writeFile(join(submodule, "fixture.py"), "dirty");
    await assert.rejects(start(), /Dirty Git submodules/);
    git("-C", submodule, "checkout", "-fq", "HEAD~");
    git("config", "submodule.vendor/dependency.ignore", "all");
    await assert.rejects(start(), /revision recorded by the parent repository/);
    git("submodule", "deinit", "-q", "-f", "--", "vendor/dependency");
    assert.equal((await start()).results.progress.status, "running");
  },
);

test(
  "concurrent prompt launches join the winner without a duplicate workspace",
  linux,
  async (t) => {
    const { command, request, openDatabase } = await createWorkbenchFixture(t);
    const start = () =>
      command("start-prompt-only-scan", { ...request, mode: "standard" });
    const results = await Promise.all([start(), start()]);
    assert.deepEqual(results.map((r) => r.startDisposition).sort(), [
      "created",
      "joined",
    ]);
    assert.equal(results[0].scan.scanId, results[1].scan.scanId);
    assert.equal(
      openDatabase().prepare("SELECT COUNT(*) n FROM workspaces").get()?.n,
      1,
    );
  },
);

test(
  "saved working-tree launch rechecks edits made by the previous writer",
  linux,
  async (t) => {
    const { state, command, targetPath, scanRoot, openDatabase } =
      await createRepositoryHistory(t);
    const fields = {
      workspaceId: randomUUID(),
      targetPath,
      scope: ".",
      mode: "diff",
      diffTargetKind: "working_tree",
    };
    const file = join(targetPath, "fixture.py");
    await writeFile(file, "selected");
    await command("create-workspace", { ...fields, threadId: "thread" });
    await command("save-workspace", fields);
    const db = openDatabase();
    const { exec } = DatabaseSync.prototype;
    db.exec("BEGIN IMMEDIATE");
    let locked = true;
    // Hand off the writer lock exactly when launch first asks for it.
    t.mock.method(
      DatabaseSync.prototype,
      "exec",
      function (this: DatabaseSync, sql: string) {
        if (sql === "BEGIN IMMEDIATE" && locked) {
          writeFileSync(file, "changed");
          exec.call(db, "COMMIT");
          locked = false;
        }
        return exec.call(this, sql);
      },
    );
    await assert.rejects(
      startScan(join(state, "workbench.sqlite3"), "start-scan", {
        workspaceId: fields.workspaceId,
        scanRoot,
      }),
      /changed/,
    );
    assert.equal(db.prepare("SELECT 1 FROM scans").get(), undefined);
    await assert.rejects(stat(join(scanRoot, basename(targetPath))), {
      code: "ENOENT",
    });
  },
);

test(
  "invalid saved Deep Scan counts leave setup editable without launching",
  linux,
  async (t) => {
    const { state, command, targetPath, scanRoot, openDatabase } =
      await createWorkbenchFixture(t);
    const fields = {
      workspaceId: randomUUID(),
      targetPath,
      scope: ".",
      mode: "deep",
    };
    await command("create-workspace", { ...fields, threadId: "thread" });
    await command("save-workspace", fields);
    const db = openDatabase();
    const count = db.prepare(
      "UPDATE workspaces SET deep_scan_config_json=json_set(deep_scan_config_json,'$.settings.maxDiscoveryRuns',?)",
    );
    const start = () =>
      startScan(join(state, "workbench.sqlite3"), "start-scan", {
        workspaceId: fields.workspaceId,
        scanRoot,
      });
    count.run(9007199254740992n);
    await assert.rejects(start(), /maxDiscoveryRuns/);
    assert.equal(db.prepare("SELECT 1 FROM scans").get(), undefined);
    await assert.rejects(stat(join(scanRoot, basename(targetPath))), {
      code: "ENOENT",
    });
    await command("save-workspace", fields);
    count.run(9007199254740991n);
    const created = await start();
    assert.equal(created.results.handoffStatus, "pending");
    count.run(9007199254740992n);
    assert.equal((await start()).results.scanId, created.results.scanId);
  },
);

test(
  "Deep Scan validates legacy settings before registration and allows project corrections",
  linux,
  async (t) => {
    const { writeConfig, command, targetPath, scanRoot, openDatabase } =
      await createWorkbenchFixture(t);
    const workspaceId = randomUUID();
    const fields = { workspaceId, targetPath, scope: ".", mode: "deep" };
    await command("create-workspace", { ...fields, threadId: "thread" });
    await command("save-workspace", fields);
    const db = openDatabase();
    // Migrated v53 workspaces have no settings snapshot until setup is saved.
    db.exec("UPDATE workspaces SET deep_scan_config_json=NULL");
    await writeConfig(
      "[deep_scan]\nworkers = 2\nmax_discovery_runs = 9007199254740992\n",
    );
    const start = () => command("start-scan", { workspaceId, scanRoot });
    await assert.rejects(start(), /max_discovery_runs/);
    assert.equal(db.prepare("SELECT 1 FROM scans").get(), undefined);
    await assert.rejects(stat(join(scanRoot, basename(targetPath))), {
      code: "ENOENT",
    });

    await command("save-workspace", {
      ...fields,
      deepScanProjectJson: JSON.stringify({
        path: join(targetPath, "security.yaml"),
        settings: { maxDiscoveryRuns: 5 },
      }),
    });
    // A saved project snapshot stays authoritative on future launches.
    await writeConfig("[deep_scan]\nworkers = -1\n");
    const { results } = await start();
    assert.equal(results.handoffStatus, "pending");
    db.exec("UPDATE scans SET handoff_status='delivered'");
    const { deepScan } = await command("begin-deep-scan", {
      scanId: results.scanId,
      threadId: "thread",
    });
    assert.equal(deepScan.config.maxDiscoveryRuns, 5);
    assert.equal(deepScan.config.workers, 2);
  },
);
