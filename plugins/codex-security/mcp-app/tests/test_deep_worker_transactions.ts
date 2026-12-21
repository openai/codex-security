import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { symlink } from "node:fs/promises";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { bundledMcpServerUrl, importSource } from "./import-module.ts";
import {
  createWorkbenchFixture,
  createWorkerFixture,
  writePrivateFile,
} from "./workbench-command-fixture.ts";

test("bundled Deep Scan transactions replay, fence, and roll back against existing history", async (t) => {
  const fixture = await createWorkbenchFixture(t);
  const directory = dirname(fileURLToPath(bundledMcpServerUrl));
  for (const [key, value] of Object.entries({
    CODEX_SECURITY_PLUGIN_ROOT: dirname(directory),
    CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: join(fixture.state, "absent.toml"),
    CODEX_SECURITY_STATE_DIR: fixture.state,
  })) {
    const previous = process.env[key];
    process.env[key] = value;
    t.after(() => {
      if (previous === undefined) delete process.env[key];
      else process.env[key] = previous;
    });
  }
  const { savedScanCommand } = await importSource("src/workbench-client.ts", {
    define: { __dirname: JSON.stringify(directory) },
  });
  const { WorkbenchDeepScanStore } = await importSource(
    "src/deep-scan/store.ts",
  );
  const store = new WorkbenchDeepScanStore(
    fixture.runWorkbench,
    savedScanCommand,
  );
  const threadId = "owner";
  const { run } = await fixture.beginAndClaim(store, { threadId });
  const { scanId } = run;
  const db = fixture.openDatabase();
  const owner = { scanId, threadId };
  // Replaying a rejected payload through argv would silently drop false flags.
  await assert.rejects(
    savedScanCommand("get-scan", { scanId, checkTarget: false }),
    /Invalid get-scan request/,
  );
  const compare = async () => {
    const state = await savedScanCommand("get-deep-scan", owner);
    assert.deepEqual(state, await fixture.command("get-deep-scan", owner));
    return state.deepScan;
  };
  await store.startDiscovery(scanId);
  assert.equal((await compare()).discoveryStarted, true);
  await assert.rejects(store.get(scanId, "other"), /owning Codex thread/);
  if (process.platform !== "win32") {
    const worker = await createWorkerFixture(run, "first", "discovery");
    const link = join(worker.artifactDir, "link");
    await symlink(worker.promptPath, link);
    await assert.rejects(
      store.updateWorker({ ...worker, promptPath: link, status: "running" }),
      /canonical non-symlink/,
    );
    await writePrivateFile(worker.resultPath, "{}");
    const queued = {
      ...worker,
      status: "queued",
      attempt: 0,
      resultManifestPath: worker.resultPath,
    };
    const registered = await store.updateWorker(queued);
    assert.equal(registered.resultManifestPath, worker.resultPath);
    assert.deepEqual(await store.updateWorker(queued), registered);
    await store.updateWorker({
      ...worker,
      status: "running",
      threadId: "first",
    });
    const measured = db.prepare(
      "SELECT instruction_digest FROM deep_scan_workers WHERE id=?",
    );
    assert.match(
      String(measured.get(worker.id)!.instruction_digest),
      /^sha256:[a-f0-9]{64}$/,
    );
    const previous = "sha256:" + "a".repeat(64);
    db.prepare(
      "UPDATE deep_scan_workers SET instruction_digest=? WHERE id=?",
    ).run(previous, worker.id);
    const retry = await store.updateWorker({
      ...worker,
      status: "running",
      attempt: 2,
    });
    assert.equal(measured.get(worker.id)!.instruction_digest, previous);
    assert.equal(retry.threadId, undefined);
    assert.equal(retry.resultManifestPath, undefined);
    const done = {
      ...worker,
      status: "succeeded",
      resultManifestPath: worker.resultPath,
      attempt: 2,
    };
    await store.updateWorker(done);
    const before = await compare();
    await store.updateWorker(done);
    await assert.rejects(
      store.updateWorker({ ...done, attempt: 3 }),
      /terminal state is immutable/,
    );
    const iteration = {
      scanId,
      id: randomUUID(),
      workerIds: [worker.id],
      resultPath: worker.resultPath,
      noNewStreak: 2,
      consecutiveErrors: 0,
    };
    await assert.rejects(
      store.recordIteration({
        ...iteration,
        workerIds: [worker.id, randomUUID()],
      }),
      /not an unmerged completed scan/,
    );
    assert.deepEqual(await compare(), before);
    const [checkpoint, replay] = await Promise.all([
      store.recordIteration(iteration),
      fixture.command("record-deep-scan-iteration", {
        scanId,
        workerId: iteration.id,
        inputWorkerId: iteration.workerIds,
        resultManifestPath: iteration.resultPath,
        noNewStreak: iteration.noNewStreak,
        consecutiveErrors: iteration.consecutiveErrors,
        coordinatorGeneration: store.coordinatorGeneration(scanId),
      }),
    ]);
    assert.deepEqual(await compare(), replay.deepScan);
    assert.deepEqual(await store.recordIteration(iteration), checkpoint);
    assert.equal(
      db
        .prepare("SELECT deep_review_pass FROM scan_progress WHERE scan_id = ?")
        .get(scanId)?.deep_review_pass,
      1,
    );
    await assert.rejects(
      store.recordIteration({ ...iteration, workerIds: [randomUUID()] }),
      /other completed scans/,
    );
    const canceled = await createWorkerFixture(run, "canceled", "discovery");
    await store.updateWorker({ ...canceled, status: "running" });
    const refusal = {
      ...canceled,
      status: "canceled",
      replaceableFailureKind: "policy_refusal",
      error: "\u001cprovider\0error\u0085",
    };
    await store.updateWorker(refusal);
    await store.updateWorker(refusal);
    assert.equal((await compare()).consecutiveErrors, 1);
    const setup = { ...worker, kind: "setup", id: randomUUID() };
    await store.updateWorker({ ...setup, status: "running" });
    await store.updateWorker({
      ...setup,
      status: "failed",
      terminalFailure: true,
      error: "failure",
    });
    assert.equal((await compare()).error, "failure");
    db.exec(
      "UPDATE deep_scan_runs SET coordinator_generation = coordinator_generation + 1",
    );
    await assert.rejects(store.recordIteration(iteration), {
      name: "DeepScanOwnershipChangedError",
    });
  }
  db.exec(
    "UPDATE deep_scan_runs SET pending_target_project_path = 'pending', status = 'succeeded'",
  );
  const pending = () =>
    db.prepare("SELECT pending_target_project_path FROM deep_scan_runs").get()!
      .pending_target_project_path;
  await savedScanCommand("acknowledge-deep-scan-result", { scanId });
  assert.equal(pending(), "pending");
  db.exec("UPDATE scans SET status = 'complete'");
  await savedScanCommand("acknowledge-deep-scan-result", { scanId });
  assert.equal(pending(), null);
  db.exec("UPDATE scans SET scan_dir = scan_dir || '.previous-archive'");
  const archived = await savedScanCommand("get-deep-scan", owner);
  assert.deepEqual(archived, await fixture.command("get-deep-scan", owner));
});
