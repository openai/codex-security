import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { rm } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";
import {
  createWorkerFixture,
  createWorkbenchFixture,
  writePrivateFile,
} from "./workbench-command-fixture.ts";

const { deepScanCommand } = await importSource("src/workbench/deep-state.ts");
const { WorkbenchDeepScanStore } = await importSource("src/deep-scan/store.ts");
const linux = { skip: process.platform !== "linux" };
const threadId = "owner";

test(
  "registered Git scans claim the delivered workspace and preserve saved settings",
  linux,
  async (t) => {
    const fixture = await createRepositoryHistory(t);
    const scanId = await fixture.start(fixture.targetPath);
    const db = fixture.openDatabase();
    const claimToken = randomUUID();
    // Recreate the delivered launch immediately before orchestration begins.
    db.exec(`DELETE FROM deep_scan_runs;
    UPDATE workspaces SET thread_id = NULL;
    UPDATE scans SET recipe_json = '{"target":{"kind":"paths","paths":["fixture.py"]}}',
      deep_scan_owner_thread_id=NULL,continuation_thread_id=NULL,handoff_status='delivered'`);
    db.prepare("UPDATE scans SET handoff_claim_token=?").run(claimToken);
    const begin = (claimToken: string) =>
      deepScanCommand("begin-deep-scan", fixture.state, {
        scanId,
        threadId,
        claimToken,
        model: " model ",
        reasoningEffort: "custom",
        serviceTier: "tier",
        workflowVersion: "deep-scan-mcp/v1",
      });
    await assert.rejects(begin(randomUUID()), /another continuation/);
    assert.equal(
      db.prepare("SELECT thread_id FROM workspaces").get()!.thread_id,
      null,
    );
    const created = await begin(claimToken);
    assert.equal(created.startDisposition, "created");
    const joined = await fixture.command("begin-deep-scan", {
      scanId,
      threadId,
      claimToken,
    });
    assert.deepEqual(await begin(claimToken), joined);
    assert.equal(created.deepScan.serviceTier, "tier");
    assert.deepEqual(created.deepScan.includePaths, ["fixture.py"]);
    assert.equal(
      db.prepare("SELECT reasoning_effort FROM scans").get()!.reasoning_effort,
      "custom",
    );
    const previous = process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH;
    process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH = join(
      fixture.state,
      "absent.toml",
    );
    t.after(() => {
      if (previous === undefined)
        delete process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH;
      else process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH = previous;
    });
    db.exec(
      "DELETE FROM deep_scan_runs; UPDATE workspaces SET deep_scan_config_json=NULL",
    );
    assert.equal((await begin(claimToken)).startDisposition, "created");
    assert.ok(
      db.prepare("SELECT deep_scan_config_json FROM workspaces").get()!
        .deep_scan_config_json,
    );
    db.exec("UPDATE scans SET repository_generation='replaced'");
    assert.deepEqual(await begin(claimToken), { requiresPython: true });
  },
);

test(
  "claim, adoption and failure coordinate with the Python workbench",
  linux,
  async (t) => {
    const fixture = await createWorkbenchFixture(t);
    const native = (name: string, payload: unknown) =>
      deepScanCommand(name, fixture.state, JSON.parse(JSON.stringify(payload)));
    const store = new WorkbenchDeepScanStore(fixture.runWorkbench, native);
    const run = await store.begin(fixture.request);
    const { scanId, scanDir } = run;
    const db = fixture.openDatabase();
    const owner = { scanId, threadId };
    const claim = () => native("claim-deep-scan-coordinator", owner);
    const pythonClaim = () =>
      fixture.command("claim-deep-scan-coordinator", owner);
    const [ts, py] = await Promise.all([claim(), pythonClaim()]);
    assert.deepEqual(
      [ts.coordinatorDisposition, py.coordinatorDisposition].sort(),
      ["claimed", "observing"],
    );
    assert.deepEqual(ts.deepScan, py.deepScan);
    const worker = await createWorkerFixture(run, "old", "discovery");
    await fixture.command("upsert-deep-scan-worker", {
      scanId,
      workerId: worker.id,
      kind: "discovery",
      status: "running",
      coordinatorGeneration: 2,
      promptPath: worker.promptPath,
      artifactDir: worker.artifactDir,
    });
    const expire = () =>
      db.exec("UPDATE deep_scan_runs SET updated_at='2000-01-01T00:00:00Z'");
    expire();
    const heartbeat = join(
      scanDir,
      "artifacts/deep_discovery/coordinator-heartbeat-2.json",
    );
    await writePrivateFile(
      heartbeat,
      JSON.stringify({
        coordinatorGeneration: 2,
        updatedAt: new Date().toISOString(),
      }),
    );
    assert.deepEqual(await claim(), await pythonClaim());
    await rm(heartbeat);
    const backup = join(
      scanDir,
      "artifacts/02_discovery/.candidate_ledger.jsonl.test.backup",
    );
    await writePrivateFile(backup, "");
    assert.deepEqual(await claim(), { requiresPython: true });
    assert.equal(
      db.prepare("SELECT status FROM deep_scan_workers").get()!.status,
      "running",
    );
    await rm(backup);
    const adopted = await store.claimCoordinator(owner);
    assert.equal(adopted.acquired, true);
    assert.equal(adopted.run.coordinatorGeneration, 3);
    assert.equal(adopted.run.dispatchedCount, 0);
    assert.equal(adopted.run.persistedWorkers[0].status, "canceled");
    const current = await createWorkerFixture(run, "new", "discovery");
    await store.updateWorker({ ...current, status: "running" });
    const request = {
      scanId,
      coordinatorGeneration: 3,
      message: "failure",
      deepStatus: "interrupted",
    };
    await assert.rejects(
      native("fail-deep-scan", { ...request, coordinatorGeneration: 2 }),
      /newer generation/,
    );
    await writePrivateFile(current.resultPath, "{}");
    assert.deepEqual(await native("fail-deep-scan", request), {
      requiresPython: true,
    });
    assert.equal(
      db.prepare("SELECT status FROM scans").get()!.status,
      "running",
    );
    await rm(current.resultPath);
    const stopped = await store.fail(scanId, request.message, "interrupted");
    assert.equal(stopped.status, "interrupted");
    const repeat = await fixture.command("fail-deep-scan", request);
    assert.deepEqual(await native("fail-deep-scan", request), repeat);
    assert.ok(
      stopped.persistedWorkers.every(
        (worker: { status: string }) => worker.status === "canceled",
      ),
    );
    await assert.rejects(
      store.fail(scanId, "another cause", "interrupted"),
      /immutable/,
    );
    await store.recordStoppedPublicationFailure(scanId, "publishing");
    const published = await native("get-deep-scan", owner);
    assert.deepEqual(published, await fixture.command("get-deep-scan", owner));
    assert.equal(
      published.deepScan.error,
      "publishing\nOriginal Deep Scan failure:\nfailure",
    );
  },
);

test(
  "legacy recovery refunds an interrupted discovery and keeps a worker's first failure",
  linux,
  async (t) => {
    const fixture = await createWorkbenchFixture(t);
    const store = new WorkbenchDeepScanStore(
      fixture.runWorkbench,
      (name: string, payload: unknown) =>
        deepScanCommand(
          name,
          fixture.state,
          JSON.parse(JSON.stringify(payload)),
        ),
    );
    const run = await store.begin(fixture.request);
    const owner = { scanId: run.scanId, threadId };
    const worker = await createWorkerFixture(run, "legacy", "discovery");
    await store.updateWorker({ ...worker, status: "running" });
    assert.equal((await store.claimCoordinator(owner)).acquired, false);
    fixture
      .openDatabase()
      .exec("UPDATE deep_scan_runs SET updated_at='2000-01-01T00:00:00Z'");
    const claim = await store.claimCoordinator(owner);
    assert.equal(claim.run.dispatchedCount, 0);
    assert.match(claim.run.persistedWorkers[0].error, /replacement attempt/);
    const setup = { ...worker, id: randomUUID(), kind: "setup" };
    await store.updateWorker({ ...setup, status: "running" });
    await store.updateWorker({
      ...setup,
      status: "failed",
      terminalFailure: true,
      error: "provider failure",
    });
    const failed = await store.fail(run.scanId, "cleanup failure");
    assert.equal(failed.error, "provider failure");
    const parent = fixture
      .openDatabase()
      .prepare(
        "SELECT status, failure_message, completed_at, log_completed_at FROM scans",
      )
      .get()!;
    assert.equal(parent.status, "failed");
    assert.equal(parent.failure_message, failed.error);
    assert.equal(parent.completed_at, parent.log_completed_at);
    const repeated = await fixture.command("fail-deep-scan", {
      scanId: run.scanId,
      message: failed.error,
      coordinatorGeneration: claim.run.coordinatorGeneration,
    });
    assert.deepEqual(
      await deepScanCommand("get-deep-scan", fixture.state, owner),
      repeated,
    );
  },
);
