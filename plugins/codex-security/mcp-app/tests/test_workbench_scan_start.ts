import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readdir, rm, stat, writeFile } from "node:fs/promises";
import { basename, join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import {
  createWorkbenchFixture,
  pluginRoot,
  writePrivateFile,
} from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const { startScan } = await importSource("src/workbench/scan-start.ts");
const linux = { skip: process.platform !== "linux" };

test(
  "prompt and headless launches join the same selection as Python",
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
        await writeFile(join(targetPath, "fixture.py"), "changes");
      const args = { ...fields, ...settings };
      const start = (joinOnly: boolean) =>
        startScan(dbPath, name, { ...args, joinOnly }, pluginRoot);
      assert.deepEqual(await start(true), { newScanTarget: targetPath });
      const created = await start(false);
      assert.equal(created.startDisposition, "created");
      assert.equal(created.scan.model, "model");
      assert.equal(Boolean(created.scan.handoffClaimToken), name === headless);
      assert.equal((await stat(created.scan.scanDir)).mode & 0o777, 0o700);
      const joined = await start(true);
      assert.equal(joined.startDisposition, "joined");
      const python = await command(name, { ...args, joinOnly: true });
      assert.deepEqual(joined, python);
      assert.deepEqual(created, { ...python, startDisposition: "created" });
      assert.deepEqual(
        await startScan(
          dbPath,
          name,
          { ...args, threadId: "other", joinOnly: true },
          pluginRoot,
        ),
        { newScanTarget: targetPath },
      );
    }
    assert.equal(
      openDatabase().prepare("SELECT count(*) AS n FROM scans").get()!.n,
      4,
    );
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
      startScan(
        join(state, "workbench.sqlite3"),
        "start-scan",
        args,
        pluginRoot,
      );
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
      startScan(
        join(state, "workbench.sqlite3"),
        "start-scan",
        { ...args, ...more },
        pluginRoot,
      );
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
