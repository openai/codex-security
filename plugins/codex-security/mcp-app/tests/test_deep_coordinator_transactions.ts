import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { rm, symlink, readFile, utimes } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test, beforeEach } from "node:test";
import { replaceEnvironment } from "./support/environment.ts";
import { importPluginSource, importSource } from "./import-module.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";
import {
  createWorkerFixture,
  createWorkbenchFixture,
  writePrivateFile,
} from "./workbench-command-fixture.ts";

const { deepScanCommand } = await importPluginSource(
  "src/workbench/deep-state.ts",
);
const { WorkbenchDeepScanStore } = await importSource("src/deep-scan/store.ts");
const linux = { skip: process.platform !== "linux" };
const threadId = "owner";

function nativeCommand(state: string) {
  return (name: string, payload: unknown) =>
    deepScanCommand(name, state, JSON.parse(JSON.stringify(payload)));
}

beforeEach((t) => {
  if (!("after" in t)) return;
  t.after(
    replaceEnvironment({
      CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: join(
        import.meta.dirname,
        "absent.toml",
      ),
    }),
  );
});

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
    assert.equal(joined.startDisposition, "joined");
    assert.equal(joined.deepScan.serviceTier, "tier");
    assert.equal(created.deepScan.serviceTier, "tier");
    assert.deepEqual(created.deepScan.includePaths, ["fixture.py"]);
    assert.equal(
      db.prepare("SELECT reasoning_effort FROM scans").get()!.reasoning_effort,
      "custom",
    );
    db.exec(
      "DELETE FROM deep_scan_runs; UPDATE workspaces SET deep_scan_config_json=NULL",
    );
    assert.equal((await begin(claimToken)).startDisposition, "created");
    assert.ok(
      db.prepare("SELECT deep_scan_config_json FROM workspaces").get()!
        .deep_scan_config_json,
    );
    db.exec("UPDATE scans SET repository_generation='replaced'");
    await assert.rejects(begin(claimToken), /no longer matches/);
  },
);

test(
  "claim, adoption and failure coordinate with the workbench CLI",
  linux,
  async (t) => {
    const fixture = await createWorkbenchFixture(t);
    const native = nativeCommand(fixture.state);
    const store = new WorkbenchDeepScanStore(native);
    const run = await store.begin(fixture.request);
    const { scanId, scanDir } = run;
    const db = fixture.openDatabase();
    const owner = { scanId, threadId };
    const claim = () => native("claim-deep-scan-coordinator", owner);
    const cliClaim = () =>
      fixture.command("claim-deep-scan-coordinator", owner);
    const [direct, cli] = await Promise.all([claim(), cliClaim()]);
    assert.deepEqual(
      [direct.coordinatorDisposition, cli.coordinatorDisposition].sort(),
      ["claimed", "observing"],
    );
    assert.deepEqual(direct.deepScan, cli.deepScan);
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
    assert.equal((await cliClaim()).coordinatorDisposition, "observing");
    await rm(heartbeat);
    const backup = join(
      scanDir,
      "artifacts/02_discovery/.candidate_ledger.jsonl.test.backup",
    );
    const ledger = join(
      scanDir,
      "artifacts/02_discovery/candidate_ledger.jsonl",
    );
    await writePrivateFile(ledger, "new ledger");
    await symlink(ledger, backup);
    await assert.rejects(claim(), /saved Deep Scan state/);
    assert.equal(
      db.prepare("SELECT status FROM deep_scan_workers").get()!.status,
      "running",
    );
    await rm(backup);
    const stale = backup.replace(".test.backup", ".stale.backup");
    await writePrivateFile(stale, "stale ledger");
    await utimes(stale, 1, 1);
    await writePrivateFile(backup, "saved ledger");
    const reducer = await createWorkerFixture(run, "reducer", "dedup");
    await writePrivateFile(
      join(reducer.artifactDir, "canonical/candidate_ledger.jsonl"),
      "new ledger",
    );
    db.prepare(
      `INSERT INTO deep_scan_workers(id,scan_id,kind,status,prompt_path,artifact_dir,created_at,updated_at)
      SELECT ?,scan_id,'dedup','running',?,?,updated_at,updated_at FROM deep_scan_runs WHERE scan_id=?`,
    ).run(reducer.id, reducer.promptPath, reducer.artifactDir, scanId);
    const adopted = await store.claimCoordinator(owner);
    assert.equal(adopted.acquired, true);
    assert.equal(await readFile(ledger, "utf8"), "saved ledger");
    for (const path of [stale, backup])
      await assert.rejects(readFile(path), { code: "ENOENT" });
    // Draft preservation is tested separately from adoption.
    await rm(ledger);
    await rm(join(reducer.artifactDir, "canonical"), { recursive: true });
    assert.equal(adopted.run.coordinatorGeneration, 3);
    assert.equal(adopted.run.dispatchedCount, 0);
    function assertCanceled(
      workers: typeof adopted.run.workers,
      ...ids: string[]
    ) {
      assert.equal(workers.length, ids.length);
      for (const id of ids)
        assert.partialDeepStrictEqual(workers, [{ id, status: "canceled" }]);
    }
    assertCanceled(adopted.run.workers, worker.id, reducer.id);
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
    const failed = await native("fail-deep-scan", request);
    assert.equal(failed.deepScan.status, "interrupted");
    assert.equal(failed.deepScan.error, request.message);
    const parent = db
      .prepare("SELECT status,failure_message FROM scans")
      .get()!;
    assert.equal(parent.status, "failed");
    assert.equal(parent.failure_message, request.message);
    await rm(current.resultPath);
    const stopped = await store.fail(scanId, request.message, "interrupted");
    assert.equal(stopped.status, "interrupted");
    const repeat = await fixture.command("fail-deep-scan", request);
    assert.deepEqual(repeat, failed);
    assertCanceled(stopped.workers, worker.id, reducer.id, current.id);
    await assert.rejects(
      store.fail(scanId, "another cause", "interrupted"),
      /immutable/,
    );
    await store.recordStoppedPublicationFailure(scanId, "publishing");
    const published = await fixture.command("get-deep-scan", owner);
    assert.equal(
      published.deepScan.error,
      "publishing\nOriginal Deep Scan failure:\nfailure",
    );
  },
);

test(
  "legacy recovery refunds interrupted discoveries and keeps a worker's first failure",
  linux,
  async (t) => {
    const fixture = await createWorkbenchFixture(t);
    const store = new WorkbenchDeepScanStore(nativeCommand(fixture.state));
    const run = await store.begin(fixture.request);
    const owner = { scanId: run.scanId, threadId };
    const worker = await createWorkerFixture(run, "legacy", "discovery");
    await store.updateWorker({ ...worker, status: "running" });
    assert.equal((await store.claimCoordinator(owner)).acquired, false);
    // Generation 1 also saved cancellations without any diagnostic.
    const canceled = await createWorkerFixture(run, "stopped", "discovery");
    await store.updateWorker({ ...canceled, status: "running" });
    const db = fixture.openDatabase();
    db.prepare("UPDATE deep_scan_workers SET status='canceled' WHERE id=?").run(
      canceled.id,
    );
    db.exec("UPDATE deep_scan_runs SET updated_at='2000-01-01T00:00:00Z'");
    const claim = await store.claimCoordinator(owner);
    assert.equal(claim.run.dispatchedCount, 0);
    for (const interrupted of claim.run.workers)
      assert.match(interrupted.error, /replacement attempt/);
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
    const parent = db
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

for (const [stop, error, expectedDispatches, priorError] of [
  ["shutdown", "host disconnected", 0],
  [
    "shutdown",
    "coordinator_shutdown: cli_interrupted",
    0,
    "retryable worker failure",
  ],
  ["ordinary", "coordinator_shutdown: user cancellation", 1],
  ["legacy", "coordinator_shutdown: cli_interrupted", 0],
  ["legacy", "coordinator shutdown: cli_interrupted", 1],
  ["legacy", null, 1],
  ["legacy", "coordinator_shutdown_recovered: replacement attempt required", 1],
] as const) {
  test(
    `repeated adoption preserves ${stop} cancellation: ${error}`,
    linux,
    async (t) => {
      const fixture = await createWorkbenchFixture(t);
      const native = nativeCommand(fixture.state);
      const store = new WorkbenchDeepScanStore(native);
      const { run } = await fixture.beginAndClaim(store, { threadId });
      const worker = await createWorkerFixture(run, "discovery", "discovery");
      await store.updateWorker({
        ...worker,
        status: "running",
        error: priorError,
      });
      await store.updateWorker({
        ...worker,
        status: "canceled",
        error: error ?? undefined,
        coordinatorShutdown: stop === "shutdown" ? true : undefined,
      });
      const db = fixture.openDatabase();
      if (stop === "legacy")
        db.exec("UPDATE deep_scan_workers SET stop_reason=NULL");
      for (let i = 0; i < 2; i++) {
        db.exec("UPDATE deep_scan_runs SET updated_at='2000-01-01T00:00:00Z'");
        const { coordinatorDisposition, deepScan } = await native(
          "claim-deep-scan-coordinator",
          { scanId: run.scanId, threadId },
        );
        assert.equal(coordinatorDisposition, "adopted");
        assert.equal(deepScan.dispatchedCount, expectedDispatches);
        assert.equal(deepScan.workers[0].error, priorError ?? error);
      }
    },
  );
}

test(
  "adoption re-buffers inputs of a dedup worker stopped by its coordinator",
  linux,
  async (t) => {
    const fixture = await createWorkbenchFixture(t);
    const native = nativeCommand(fixture.state);
    const store = new WorkbenchDeepScanStore(native);
    const { run } = await fixture.beginAndClaim(store, { threadId });
    const input = await createWorkerFixture(run, "input", "discovery");
    await store.updateWorker({ ...input, status: "running" });
    await writePrivateFile(input.resultPath, "{}");
    await store.updateWorker({
      ...input,
      status: "succeeded",
      resultManifestPath: input.resultPath,
    });
    // Current checkpoints commit atomically. Recreate a saved in-flight merge.
    const db = fixture.openDatabase();
    const reducer = await createWorkerFixture(run, "reducer", "dedup");
    db.exec("UPDATE deep_scan_workers SET merge_state='merging'");
    db.prepare(
      `INSERT INTO deep_scan_workers(id,scan_id,kind,status,prompt_path,artifact_dir,created_at,updated_at)
      SELECT ?,scan_id,'dedup','running',?,?,updated_at,updated_at FROM deep_scan_runs`,
    ).run(reducer.id, reducer.promptPath, reducer.artifactDir);
    db.prepare("INSERT INTO deep_scan_dedup_inputs VALUES (?,?,?,0)").run(
      run.scanId,
      reducer.id,
      input.id,
    );
    const error = "host disconnected";
    await store.updateWorker({
      ...reducer,
      status: "canceled",
      coordinatorShutdown: true,
      error,
    });
    db.exec("UPDATE deep_scan_runs SET updated_at='2000-01-01T00:00:00Z'");
    const { deepScan } = await native("claim-deep-scan-coordinator", {
      scanId: run.scanId,
      threadId,
    });
    assert.equal(deepScan.dispatchedCount, 1);
    assert.partialDeepStrictEqual(deepScan.workers, [
      { id: input.id, mergeState: "buffered" },
    ]);
    assert.partialDeepStrictEqual(deepScan.workers, [
      { id: reducer.id, status: "canceled", error },
    ]);
  },
);

for (const reason of ["saturated", "capped"]) {
  test(
    `canonical ${reason} completion preserves the worker guards and immutable replay`,
    linux,
    async (t) => {
      const fixture = await createWorkbenchFixture(t);
      const native = nativeCommand(fixture.state);
      const store = new WorkbenchDeepScanStore(native);
      const { run } = await fixture.beginAndClaim(store, { threadId });
      const { scanId, scanDir } = run;
      const db = fixture.openDatabase();
      const manifestPath = join(scanDir, "scan-manifest.json");
      await writePrivateFile(manifestPath, "{}");
      await writePrivateFile(join(scanDir, "findings.json"), "[]");
      const args = {
        scanId,
        manifestPath,
        terminalReason: reason,
        coordinatorGeneration: store.coordinatorGeneration(scanId),
        omittedWorkerId: [] as string[],
      };
      const attempt = () => native("finish-deep-scan", args);
      const finish = () =>
        store.finish({
          scanId,
          manifestPath,
          reason,
          omittedWorkerIds: args.omittedWorkerId,
        });
      const discovery = async (label: string) => {
        const worker = await createWorkerFixture(run, label, "discovery");
        await store.updateWorker({ ...worker, status: "running" });
        await writePrivateFile(worker.resultPath, "{}");
        await store.updateWorker({
          ...worker,
          status: "succeeded",
          resultManifestPath: worker.resultPath,
        });
        return worker;
      };
      const first = await discovery("first");
      await store.recordIteration({
        scanId,
        id: randomUUID(),
        workerIds: [first.id],
        resultPath: first.resultPath,
        noNewStreak: run.config.stopAfterNoNew,
        consecutiveErrors: 0,
      });
      if (reason === "saturated") {
        const extra = await discovery("extra");
        const active = await createWorkerFixture(run, "active", "discovery");
        await store.updateWorker({ ...active, status: "running" });
        await assert.rejects(attempt(), /exactly identify/);
        assert.equal(
          db
            .prepare("SELECT status FROM deep_scan_workers WHERE id=?")
            .get(active.id)!.status,
          "running",
        );
        args.omittedWorkerId.push(extra.id);
      } else {
        await assert.rejects(attempt(), /configured maximum/);
        db.exec(
          "UPDATE deep_scan_runs SET completion_sequence=0,created_at='2000-01-01T00:00:00Z'",
        );
        await assert.rejects(attempt(), /saved Deep Scan state/);
        assert.equal(
          db.prepare("SELECT status FROM deep_scan_runs").get()!.status,
          "running",
        );
        db.exec("UPDATE deep_scan_runs SET completion_sequence=1");
      }
      const completed = await finish();
      assert.equal(completed.status, "succeeded");
      const { deepScan } = await fixture.command("finish-deep-scan", args);
      assert.equal(deepScan.terminalReason, reason);
      assert.equal(deepScan.manifestPath, manifestPath);
      assert.equal(deepScan.updatedAt, completed.updatedAt);
      args.omittedWorkerId.push(randomUUID());
      await assert.rejects(attempt(), /immutable/);
    },
  );
}

test(
  "fresh Git launch rejoins pending snapshots only with matching context and project",
  linux,
  async (t) => {
    const fixture = await createRepositoryHistory(t);
    const projectConfigPath = join(fixture.state, "selected.yaml");
    await writePrivateFile(
      projectConfigPath,
      "scan:\n  deep:\n    workers: 2\n",
    );
    const userContext = " A résumé 😀 ";
    const native = nativeCommand(fixture.state);
    const store = new WorkbenchDeepScanStore(native);
    const args = {
      ...fixture.request,
      projectConfigPath,
      userContext,
      workflowVersion: "deep-scan-mcp/v1",
    };
    const run = await store.begin(args);
    const { scanId } = run;
    assert.equal(run.config.workers, 2);
    assert.equal(run.userContext, userContext.trim());
    const request = { ...args, userContext: undefined, userContextStdin: true };
    const rejoin = (
      overrides: Record<string, string | boolean>,
      context = userContext,
    ) =>
      fixture.command("begin-deep-scan", { ...request, ...overrides }, context);
    await rm(projectConfigPath);
    assert.equal((await rejoin({ joinOnly: true })).deepScan.scanId, scanId);
    assert.equal(
      (await rejoin({ threadId: "observer" })).confirmationRequired,
      true,
    );
    const db = fixture.openDatabase();
    db.prepare(
      "UPDATE deep_scan_runs SET status='succeeded',phase='terminal',terminal_reason='capped',completed_at=updated_at,manifest_path=?",
    ).run(join(run.scanDir, "scan-manifest.json"));
    db.exec("UPDATE scans SET status='complete',completed_at=updated_at");
    const resume = { threadId: "observer", joinOnly: true };
    assert.equal((await rejoin(resume)).deepScan.scanId, scanId);
    assert.equal(
      (await rejoin(resume, "other context")).newScanTarget,
      fixture.targetPath,
    );
    assert.equal(
      (await rejoin({ ...resume, projectConfigPath: "other.yaml" }))
        .newScanTarget,
      fixture.targetPath,
    );
    await writePrivateFile(join(fixture.targetPath, "fixture.py"), "changed");
    assert.equal((await rejoin(resume)).newScanTarget, fixture.targetPath);
    fixture.git("restore", "fixture.py");
    await native("acknowledge-deep-scan-result", { scanId });
    assert.equal((await rejoin(resume)).newScanTarget, fixture.targetPath);
  },
);

for (const pending of [false, true]) {
  test(
    "Deep Scan rechecks HEAD after a writer wait before " +
      (pending ? "joining a pending result" : "creating a scan"),
    linux,
    async (t) => {
      const fixture = await createRepositoryHistory(t);
      await fixture.command("database-info", {});
      const db = fixture.openDatabase();
      const input = { ...fixture.request, workflowVersion: "deep-scan-mcp/v1" };
      const launch = () =>
        deepScanCommand("begin-deep-scan", fixture.state, input);
      if (pending) {
        const { deepScan } = await launch();
        db.prepare(
          "UPDATE deep_scan_runs SET status='succeeded',phase='terminal',terminal_reason='capped',completed_at=updated_at,manifest_path=?",
        ).run(join(deepScan.scanDir, "scan-manifest.json"));
        db.exec("UPDATE scans SET status='complete',completed_at=updated_at");
        assert.equal((await launch()).startDisposition, "joined");
      }

      // Exercise the launch itself, after database migration has released its writer lock.
      const { launchDeepScan } = await importSource(
        "src/workbench/deep-launch.ts",
      );
      const reader = new DatabaseSync(join(fixture.state, "workbench.sqlite3"));
      t.after(() => reader.close());
      db.exec("BEGIN IMMEDIATE");
      let locked = true;
      const { exec } = DatabaseSync.prototype;
      t.mock.method(
        DatabaseSync.prototype,
        "exec",
        function (this: DatabaseSync, sql: string) {
          if (sql === "BEGIN IMMEDIATE" && locked) {
            fixture.git(
              "-c",
              "user.name=Fixture",
              "-c",
              "user.email=fixture@example.invalid",
              "commit",
              "--no-gpg-sign",
              "--allow-empty",
              "-qm",
              "new revision",
            );
            exec.call(db, "COMMIT");
            locked = false;
          }
          return exec.call(this, sql);
        },
      );
      await assert.rejects(
        launchDeepScan(reader, new TextDecoder(), input, () => {}),
        /changed while the scan was starting/,
      );
      assert.equal(
        db.prepare("SELECT count(*) AS n FROM scans").get()!.n,
        Number(pending),
      );
    },
  );
}
