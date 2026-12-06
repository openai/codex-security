import type { CoordinatorOptions } from "../src/deep-scan/coordinator.js";
import { fixturePython } from "./support/python.ts";
import { readJson, writeJsonLine } from "./support/json.ts";
import {
  createWorkbenchRunner,
  publishCoverageFixture,
  readFixtureCoverage,
  writeReceipt,
  type DiscoveryAttempt,
} from "./deep_scan_coverage_fixture.ts";
import { apiSurface, finding, reviewSurface } from "./scan-draft-fixture.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { randomUUID } from "node:crypto";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { importModule } from "./import-module.ts";
import {
  DeepScanCoordinator,
  DeepScanCoordinatorRegistry,
  FakeExecutor,
} from "./deep_scan_coordinator_fixture.ts";

const mcpAppRoot = path.resolve(import.meta.dirname, "..");
const pluginRoot = path.resolve(mcpAppRoot, "..");
const {
  WorkbenchDeepScanStore,
  startDeepScanEngine,
  createScanArtifactContext,
  recordCodexSecurityScanDraftViaWorkbench,
  saveScanDraftCheckpoint,
} = await importModule({
  stdin: {
    contents: `export { WorkbenchDeepScanStore } from "./src/deep-scan/store.ts";
export { startDeepScanEngine } from "./src/deep-scan/engine.ts";
export { createScanArtifactContext } from "./src/artifact-context.ts";
export { recordCodexSecurityScanDraftViaWorkbench, saveScanDraftCheckpoint } from "./src/artifact-scan-draft.ts";`,
    resolveDir: mcpAppRoot,
  },
});

test(testCanonicalParentCheckpointsSurviveSuccessiveWrites);
for (const scenario of [
  "fresh-empty",
  "resumed-empty",
  "resumed-with-source",
] as const)
  test(`joining caller rechecks admission after the claim (${scenario})`, (t) =>
    testJoiningCallerAdmission(t, scenario));
test(testFailedRetryRetainsBothThreadsAndProviderError);
test(testReducerCommitAndFinishAgainstRealWorkbench);
for (const invalid of ["invalid paths", "case collision"] as const)
  test(`repair and retry ${invalid} receipts before a canceled parent's recovery`, (t) =>
    testReceiptRepairSurvivesStoppedRecovery(t, invalid));
test(testDeadlinePreservesValidWorkerCheckpoints);
for (const saved of [true, false])
  test(`the canceled run ${saved ? "discards" : "keeps"} a late publication failure after ${saved ? "a saved draft" : "an empty refresh"}`, (t) =>
    testLatePublicationFailure(t, saved));
test(testCancellationFreezesBothConcurrentParentDrafts);
test(testReplacementFailureDuringCancellation);
for (const exhausted of [
  undefined,
  "record-deep-scan-iteration",
  "finish-deep-scan",
] as const)
  test(`lost commit responses (${exhausted ? exhausted + " retry exhausted" : "replayed successfully"})`, (t) =>
    testCoordinatorCommitResponseRecovery(t, exhausted));

async function startCoordinator(
  run: CoordinatorOptions["run"],
  store: InstanceType<typeof WorkbenchDeepScanStore>,
  runWorkbench: ReturnType<typeof createWorkbenchRunner>,
  threadId: string,
  executor = new FakeExecutor(),
) {
  const registry = new DeepScanCoordinatorRegistry();
  const start = registry.start.bind(registry);
  registry.start = (options: CoordinatorOptions) =>
    start({ ...options, executor, heartbeatIntervalMs: 60_000 });
  const { coordinator } = await startDeepScanEngine({
    run,
    store,
    registry,
    runWorkbench,
    pluginRoot,
    pythonCommand: fixturePython,
    parentSandbox: { filesystemDenies: [] },
    threadId,
  });
  return coordinator;
}

async function testJoiningCallerAdmission(
  t: TestContext,
  scenario: "fresh-empty" | "resumed-empty" | "resumed-with-source",
) {
  const { targetPath, scanRoot, openDatabase, runWorkbench } =
    await createWorkbenchFixture(t);
  const owner = new WorkbenchDeepScanStore(runWorkbench);
  const joiner = new WorkbenchDeepScanStore(runWorkbench);
  const threadId = "admission-thread";
  const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
  const created = await owner.begin({ targetPath, threadId, scanRoot });
  const lease = { scanId: created.scanId, threadId };
  // Admission uses the later claim, even if the owner entered discovery before it expired.
  const discoveryProgress = {
    scanId: created.scanId,
    phase: "discovery",
  } as const;
  const joined = await joiner.begin({ ...lease, scanRoot });
  assert.equal(joined.discoveryStarted, false);
  if (scenario !== "fresh-empty") {
    const claimed = await owner.claimCoordinator(lease);
    assert.equal(claimed.acquired, true);
    await owner.updateProgress(discoveryProgress);
    const observer = await joiner.claimCoordinator(lease);
    assert.equal(observer.acquired, false);
    assert.equal(observer.run.discoveryStarted, true);
    assert.equal(observer.run.dispatchedCount, 0);
    expireLease(openDatabase(), created.scanId);
  }
  if (scenario !== "resumed-with-source")
    await rm(path.join(targetPath, "fixture.py"));
  const coordinator = await startCoordinator(
    joined,
    joiner,
    runWorkbench,
    threadId,
    executor,
  );
  try {
    const terminal = await Promise.race([
      executor.discoveryStarted.promise,
      coordinator.wait(undefined, 30_000),
    ]);
    const persisted = await joiner.get(created.scanId, threadId);
    if (scenario !== "fresh-empty")
      assert.equal(persisted.coordinatorGeneration, 3);
    if (scenario === "resumed-with-source") {
      assert.ok(executor.discoveryCalls > 0, terminal?.error);
      assert.ok(persisted.dispatchedCount > 0);
      await assert.rejects(
        owner.updateProgress(discoveryProgress),
        /newer generation/,
      );
    } else {
      assert.equal(terminal?.status, "failed");
      assert.match(terminal.error, /target is empty.*no security audit/iu);
      assert.equal(executor.discoveryCalls, 0);
      assert.equal(persisted.status, "failed");
      assert.deepEqual(persisted.persistedWorkers, []);
      assert.equal(persisted.dispatchedCount, 0);
    }
  } finally {
    coordinator.cancel("fixture cleanup");
    await coordinator.wait(undefined, 30_000);
  }
}

function expireLease(database: DatabaseSync, scanId: string) {
  database
    .prepare(
      "UPDATE deep_scan_runs SET updated_at = '2000-01-01T00:00:00Z' WHERE scan_id = ?",
    )
    .run(scanId);
}

async function testCoordinatorCommitResponseRecovery(
  t: TestContext,
  exhaustOperation?: "record-deep-scan-iteration" | "finish-deep-scan",
) {
  const { runWorkbench, writeConfig, targetPath, scanRoot } =
    await createWorkbenchFixture(t);
  const exhaustCommitRetries =
    exhaustOperation === "record-deep-scan-iteration";
  const attempts = new Map<string, string[][]>();
  let failureWrites = 0;
  let committedManifest: string | undefined;
  const store = new WorkbenchDeepScanStore(async (args: string[]) => {
    const result = await runWorkbench(args);
    if (args[0] === "fail-deep-scan") failureWrites += 1;
    if (args[0] === "finish-deep-scan") {
      committedManifest ??= await readFile(
        args[args.indexOf("--manifest-path") + 1],
        "utf8",
      );
    }
    if (
      args[0] !== "record-deep-scan-iteration" &&
      args[0] !== "finish-deep-scan" &&
      !(
        args[0] === "upsert-deep-scan-worker" &&
        args[args.indexOf("--kind") + 1] === "discovery" &&
        args[args.indexOf("--status") + 1] === "succeeded"
      )
    )
      return result;
    const calls = attempts.get(args[0]) ?? [];
    calls.push([...args]);
    attempts.set(args[0], calls);
    if (
      args[0] === "record-deep-scan-iteration" &&
      (calls.length === 1 || exhaustCommitRetries)
    ) {
      throw Object.assign(
        new Error("workbench response timed out after commit"),
        {
          code: "ETIMEDOUT",
        },
      );
    }
    // Reproduce truncated stdout after the actual SQLite mutation committed.
    if (calls.length === 1 || args[0] === exhaustOperation)
      return JSON.parse('{"deepScan":');
    return result;
  });

  await writeConfig(
    "[deep_scan]\nworkers = 1\nstop_after_no_new = 1\nmax_discovery_runs = 1\n",
  );
  const threadId = "commit-response-owner";
  const run = await store.begin({ targetPath, scanRoot, threadId });
  const coordinator = await startCoordinator(
    run,
    store,
    runWorkbench,
    threadId,
  );
  const terminal = await coordinator.wait(undefined, 30_000);
  assert.equal(
    terminal?.status,
    exhaustCommitRetries ? "failed" : "succeeded",
    terminal?.error,
  );
  assert.equal(failureWrites, exhaustCommitRetries ? 1 : 0);
  assert.equal(
    attempts.get("record-deep-scan-iteration")?.length,
    exhaustCommitRetries ? 3 : 2,
  );
  assert.equal(attempts.get("upsert-deep-scan-worker")?.length, 2);
  assert.equal(
    attempts.get("finish-deep-scan")?.length,
    exhaustCommitRetries
      ? undefined
      : exhaustOperation === "finish-deep-scan"
        ? 3
        : 2,
  );
  for (const calls of attempts.values()) {
    for (const call of calls) assert.deepEqual(call, calls[0]);
  }
  const persisted = await store.get(run.scanId, threadId);
  assert.equal(persisted.status, terminal.status);
  assert.equal(
    persisted.noNewStreak,
    1,
    "replayed commits must not double-count discovery",
  );
  assert.equal(
    persisted.persistedWorkers.filter(
      (worker: { status: string }) => worker.status === "succeeded",
    ).length,
    2,
  );
  if (!exhaustCommitRetries) {
    assert.equal(
      await readFile(terminal.manifestPath, "utf8"),
      committedManifest,
      "lost finish replies must not overwrite the published manifest",
    );
  }
}

async function createWorkbenchFixture(
  t: TestContext,
  interruptFinalization = false,
) {
  const fixtureRoot = await temporaryDirectory("deep-store-");
  let database: DatabaseSync | undefined;
  t.after(async () => {
    database?.close();
    await rm(fixtureRoot, { recursive: true, force: true, maxRetries: 10 });
  });
  const targetPath = path.join(fixtureRoot, "target");
  await mkdir(targetPath, { recursive: true });
  await writeFile(path.join(targetPath, "fixture.py"), "print('fixture')\n");
  const scanRoot = path.join(fixtureRoot, "scans");
  return {
    targetPath,
    scanRoot,
    openDatabase() {
      return (database ??= new DatabaseSync(
        path.join(fixtureRoot, "state", "workbench.sqlite3"),
      ));
    },
    runWorkbench: createWorkbenchRunner(fixtureRoot, interruptFinalization),
    async writeConfig(text: string) {
      const directory = path.join(fixtureRoot, "codex-home", "codex-security");
      await mkdir(directory, { recursive: true });
      await writeFile(path.join(directory, "config.toml"), text);
    },
    async beginAndClaim(
      store: InstanceType<typeof WorkbenchDeepScanStore>,
      options: { threadId: string; scope?: string },
    ) {
      const run = await store.begin({ targetPath, ...options, scanRoot });
      const claim = await store.claimCoordinator({
        scanId: run.scanId,
        threadId: options.threadId,
      });
      return { run, claim };
    },
  };
}

async function testFailedRetryRetainsBothThreadsAndProviderError(
  t: TestContext,
) {
  const { runWorkbench, beginAndClaim } = await createWorkbenchFixture(t);
  const registrations: string[][] = [];
  const store = new WorkbenchDeepScanStore(async (args: string[]) => {
    if (args[args.indexOf("--sdk-thread-id") + 1] === "first-attempt") {
      registrations.push([...args]);
      if (registrations.length === 1)
        throw Object.assign(new Error("database is locked"), {
          code: "SQLITE_BUSY",
        });
    }
    return runWorkbench(args);
  });

  const threadId = "retry-owner";
  const { run } = await beginAndClaim(store, { threadId });
  const worker = await createWorkerFixture(run, "retry", "discovery");
  await store.updateWorker({ ...worker, status: "queued" });
  await store.updateWorker({
    ...worker,
    status: "running",
    threadId: "first-attempt",
  });
  assert.equal(registrations.length, 2);
  assert.deepEqual(registrations[1], registrations[0]);
  const retried = {
    ...worker,
    attempt: 2,
    status: "running" as const,
    threadId: "retry-attempt",
  };
  await store.updateWorker(retried);
  await store.updateWorker(retried);

  const message = "--provider-error=café\nretry the request";
  const failed = await store.updateWorker({
    ...retried,
    status: "canceled",
    replaceableFailureKind: "policy_refusal",
    error: message,
  });
  assert.equal(failed.status, "canceled");
  assert.equal(failed.consecutiveErrors, 1);
  const manifest = path.join(
    run.scanDir,
    "artifacts",
    "deep_discovery",
    "failure.json",
  );
  await writePrivateFile(manifest, JSON.stringify({ message }));
  assert.equal(
    (await store.fail(run.scanId, message, "failed", manifest)).manifestPath,
    manifest,
  );
  const resumed = await new WorkbenchDeepScanStore(runWorkbench).get(
    run.scanId,
    threadId,
  );
  assert.equal(resumed.persistedWorkers.length, 1);
  assert.equal(resumed.persistedWorkers[0].threadId, "retry-attempt");
  assert.equal(resumed.persistedWorkers[0].attempt, 2);
  const { scan } = await runWorkbench(["get-scan", "--scan-id", run.scanId]);
  assert.deepEqual(scan.executionThreadIds, ["first-attempt", "retry-attempt"]);
  assert.deepEqual(scan.threadIds, [
    threadId,
    "first-attempt",
    "retry-attempt",
  ]);
  assert.equal(resumed.error, message);
  assert.equal(resumed.persistedWorkers[0].error, message);
}

async function testLatePublicationFailure(t: TestContext, savedDraft: boolean) {
  const { runWorkbench, beginAndClaim } = await createWorkbenchFixture(t);
  let attempted = 0;
  const store = new WorkbenchDeepScanStore(async (args: string[]) => {
    const result = await runWorkbench(args);
    if (args[0] === "record-deep-scan-publication-failure" && ++attempted === 1)
      throw new SyntaxError("reply lost after commit");
    return result;
  });
  const threadId = "owner";
  const { run, claim } = await beginAndClaim(store, { threadId });
  const { scanId } = run;
  const generation = claim.run.coordinatorGeneration;
  if (savedDraft) {
    const context = await createScanArtifactContext(scanId, runWorkbench, {
      requireRunning: true,
    });
    await recordCodexSecurityScanDraftViaWorkbench(
      context,
      checkpoint(scanId, "candidate", "Review pending"),
      runWorkbench,
      undefined,
      { coordinatorGeneration: generation, resultPath: null },
    );
  }
  await runWorkbench([
    "cancel-scan",
    "--scan-id",
    scanId,
    "--thread-id",
    threadId,
  ]);
  const message = "--publication-error=café\nSaved result publication failed.";
  await store.recordStoppedPublicationFailure(scanId, message, generation);
  assert.equal(attempted, 2);
  await runWorkbench(["get-scan", "--scan-id", scanId]);
  const reloaded = await new WorkbenchDeepScanStore(runWorkbench).get(
    scanId,
    threadId,
  );
  assert.equal(reloaded.status, "canceled");
  assert.equal(reloaded.error, savedDraft ? undefined : message);
}

function checkpoint(scanId: string, candidateId: string, reason: string) {
  return {
    scanId,
    complete: false,
    findings: [],
    reviewState: {
      surfaces: [],
      explicitExclusions: [],
      deferred: [{ candidateId, reason, paths: ["fixture.py"] }],
    },
  };
}

async function testCanonicalParentCheckpointsSurviveSuccessiveWrites(
  t: TestContext,
) {
  const { targetPath, scanRoot, runWorkbench } =
    await createWorkbenchFixture(t);

  const run = await new WorkbenchDeepScanStore(runWorkbench).begin({
    targetPath,
    scope: ".",
    threadId: "canonical-checkpoint-owner",
    scanRoot,
  });
  const context = await createScanArtifactContext(run.scanId, runWorkbench, {
    requireRunning: true,
  });
  await recordCodexSecurityScanDraftViaWorkbench(
    context,
    {
      ...checkpoint(run.scanId, "initial-review", "Review remains pending."),
      findings: [finding("canonical-checkpoint", "fixture.py")],
    },
    runWorkbench,
  );
  const manifest = await readJson(run.scanDir, "scan-manifest.json");
  const reviewState = manifest.scan.reviewState;
  reviewState.surfaces = [
    { id: "http-api", label: "HTTP API", disposition: "reported" },
  ];
  const findings = await readJson(run.scanDir, "findings.json");
  findings.findings[0].locations[0].path = "./fixture.py";
  await writeJsonLine(path.join(run.scanDir, "scan-manifest.json"), manifest);
  await writeJsonLine(path.join(run.scanDir, "findings.json"), findings);

  for (const update of ["first-update", "reloaded-update"]) {
    const reloaded = await createScanArtifactContext(run.scanId, runWorkbench, {
      requireRunning: true,
    });
    await recordCodexSecurityScanDraftViaWorkbench(
      reloaded,
      checkpoint(run.scanId, update, "Additional review remains pending."),
      runWorkbench,
    );
    assert.equal(
      (await readJson(run.scanDir, "scan-manifest.json")).scan.reviewState
        .surfaces[0].id,
      "http-api",
    );
    const head = await readJson(run.scanDir, "checkpoint-head.json");
    const saved = await readJson(run.scanDir, "checkpoints", head.checkpoint);
    assert.equal(saved.reviewState.surfaces[0].id, "http-api");
    assert.equal(saved.findings[0].locations[0].path, "./fixture.py");
  }

  const head = await readJson(run.scanDir, "checkpoint-head.json");
  const saved = await readJson(run.scanDir, "checkpoints", head.checkpoint);
  saved.findings[0].locations[0].path = "../outside.py";
  await writeJsonLine(
    path.join(run.scanDir, "checkpoints", head.checkpoint),
    saved,
  );
  const names = ["scan-manifest.json", "findings.json"];
  const before = await Promise.all(
    names.map((name) => readFile(path.join(run.scanDir, name))),
  );
  await assert.rejects(
    recordCodexSecurityScanDraftViaWorkbench(
      context,
      checkpoint(run.scanId, "unsafe-checkpoint", "Review remains pending."),
      runWorkbench,
    ),
    /Invalid string.*pattern|expected a safe scan-relative POSIX path/,
  );
  assert.deepEqual(
    await Promise.all(
      names.map((name) => readFile(path.join(run.scanDir, name))),
    ),
    before,
  );
}

async function testCancellationFreezesBothConcurrentParentDrafts(
  t: TestContext,
) {
  const {
    targetPath,
    scanRoot,
    runWorkbench: rawRunWorkbench,
  } = await createWorkbenchFixture(t);
  let stagedWrites = 0;
  const initialWritesReady = Promise.withResolvers<void>();
  const runWorkbench = async (args: string[]) => {
    if (args[0] === "write-scan-draft" && ++stagedWrites <= 2) {
      if (stagedWrites === 2) initialWritesReady.resolve();
      await initialWritesReady.promise;
    }
    return rawRunWorkbench(args);
  };

  const run = await new WorkbenchDeepScanStore(rawRunWorkbench).begin({
    targetPath,
    scope: ".",
    threadId: "concurrent-draft-owner",
    scanRoot,
  });
  const context = await createScanArtifactContext(run.scanId, runWorkbench, {
    requireRunning: true,
  });

  const write = (candidateId: string) =>
    recordCodexSecurityScanDraftViaWorkbench(
      context,
      checkpoint(
        run.scanId,
        candidateId,
        "Independent review remains pending.",
      ),
      runWorkbench,
    );
  await Promise.all([write("concurrent-a"), write("concurrent-b")]);
  assert.equal(
    stagedWrites,
    3,
    "the stale writer retries after the host rejects its digest",
  );

  const manifest = await readJson(run.scanDir, "scan-manifest.json");
  const reviewState = manifest.scan.reviewState;
  assert.deepEqual(
    new Set(
      reviewState.deferred.map(
        (item: { candidateId: string }) => item.candidateId,
      ),
    ),
    new Set(["concurrent-a", "concurrent-b"]),
    "overlapping canonical writes must merge every immutable checkpoint",
  );

  await runWorkbench([
    "cancel-scan",
    "--scan-id",
    run.scanId,
    "--thread-id",
    "concurrent-draft-owner",
  ]);
  const manifestPath = path.join(run.scanDir, "scan-manifest.json");
  const sealed = await readFile(manifestPath, "utf8");
  assert.equal(JSON.parse(sealed).scan.status, "canceled");

  await assert.rejects(write("late-result"), /not running|stopped|terminal/i);
  assert.equal(
    await readFile(manifestPath, "utf8"),
    sealed,
    "a stale writer cannot overwrite a terminal seal",
  );
  const stopped = await runWorkbench(["get-scan", "--scan-id", run.scanId]);
  assert.equal(stopped.scan.progress.status, "canceled");
  const frozen = Object.keys(JSON.parse(sealed).scan.preservedSources).filter(
    (name) => name.startsWith("checkpoints/"),
  );
  const retained = await Promise.all(
    frozen.map((name) => readJson(run.scanDir, name)),
  );
  const pending = retained.flatMap((checkpoint) =>
    checkpoint.reviewState.deferred.map(
      (item: { candidateId: string }) => item.candidateId,
    ),
  );
  assert.deepEqual(new Set(pending), new Set(["concurrent-a", "concurrent-b"]));
}

async function testReducerCommitAndFinishAgainstRealWorkbench(t: TestContext) {
  const { openDatabase, targetPath, scanRoot, writeConfig, runWorkbench } =
    await createWorkbenchFixture(t);
  const threadId = "deep-scan-store-integration-thread";
  const store = new WorkbenchDeepScanStore(runWorkbench);

  await writeConfig(`[deep_scan]
workers = 2
subagents = 0
stop_after_no_new = 2
max_discovery_runs = 4
max_time_hours = 2.5
`);

  const userContext = "Review cache\nsettings.";
  const run = await store.begin({
    userContext,
    model: "gpt-5.6-sol",
    reasoningEffort: "high",
    serviceTier: "default",
    targetPath,
    scope: ".",
    threadId,
    scanRoot,
  });
  const { scan } = await runWorkbench(["get-scan", "--scan-id", run.scanId]);
  assert.equal(scan.model, "gpt-5.6-sol");
  assert.equal(scan.reasoningEffort, "high");
  assert.equal(run.serviceTier, "default");
  assert.equal(run.userContext, userContext);
  const protocol = await runWorkbench([
    "get-deep-scan",
    "--scan-id",
    run.scanId,
    "--thread-id",
    threadId,
  ]);
  assert.equal(protocol.deepScan.workflowVersion, "deep-scan-mcp/v1");
  assert.equal(run.config.maxTimeHours, 2.5);
  const owned = await store.claimCoordinator({
    scanId: run.scanId,
    threadId,
  });
  assert.equal(owned.run.coordinatorGeneration, 2);
  const observer = new WorkbenchDeepScanStore(runWorkbench);
  const joined = await observer.begin({
    scanId: run.scanId,
    threadId,
    scanRoot,
  });
  const observed = await observer.claimCoordinator({
    scanId: joined.scanId,
    threadId,
  });
  assert.equal(observed.acquired, false);
  assert.equal(
    observed.run.coordinatorGeneration,
    owned.run.coordinatorGeneration,
  );
  assert.equal(observed.run.config.maxTimeHours, 2.5);
  await assert.rejects(
    observer.fail(run.scanId, "observer cannot fail its owner"),
    /current coordinator lease/,
  );
  const writer = openDatabase();
  expireLease(writer, run.scanId);
  writer.exec("BEGIN IMMEDIATE");
  const heartbeat = store.heartbeatCoordinator({
    scanId: run.scanId,
    threadId,
  });
  let timeout;
  try {
    const renewed = await Promise.race([
      heartbeat,
      new Promise((_, reject) => {
        timeout = setTimeout(
          () => reject(new Error("heartbeat blocked by SQLite writer lock")),
          1_000,
        );
      }),
    ]);
    assert.equal(
      renewed.coordinatorGeneration,
      owned.run.coordinatorGeneration,
    );
    const lease = await readJson(
      run.scanDir,
      "artifacts",
      "deep_discovery",
      `coordinator-heartbeat-${owned.run.coordinatorGeneration}.json`,
    );
    assert.deepEqual(lease, {
      coordinatorGeneration: owned.run.coordinatorGeneration,
      updatedAt: renewed.updatedAt,
    });
  } finally {
    clearTimeout(timeout);
    writer.exec("ROLLBACK");
    await Promise.allSettled([heartbeat]);
  }
  const observedAfterLockedHeartbeat = await observer.claimCoordinator({
    scanId: run.scanId,
    threadId,
  });
  assert.equal(observedAfterLockedHeartbeat.acquired, false);
  assert.equal(
    observedAfterLockedHeartbeat.run.coordinatorGeneration,
    owned.run.coordinatorGeneration,
  );

  const first = await createDiscovery(store, run, "first", "succeeded");
  const second = await createDiscovery(store, run, "second", "succeeded");
  const late = await createDiscovery(store, run, "late", "running");
  const reducer = await createWorkerFixture(run, "dedup-0001", "dedup");
  await writeJsonLine(reducer.resultPath, {
    scanId: run.scanId,
    findings: [],
  });
  const discovery = path.join(run.scanDir, "artifacts", "02_discovery");
  await writePrivateFile(
    path.join(discovery, "in_scope_files.txt"),
    "fixture.py\n",
  );
  await writePrivateFile(path.join(discovery, "candidate_ledger.jsonl"), "");
  const afterCommit = await store.recordIteration({
    id: reducer.id,
    scanId: run.scanId,
    workerIds: [first.id, second.id],
    resultPath: reducer.resultPath,
    noNewStreak: 2,
    consecutiveErrors: 0,
  });
  assert.equal(afterCommit.status, "running");
  assert.equal(afterCommit.terminalReason, undefined);
  assert.equal(afterCommit.manifestPath, undefined);
  assert.equal(afterCommit.noNewStreak, 2);
  const acceptedLate = await store.updateWorker({
    ...late,
    status: "succeeded",
    resultManifestPath: late.resultPath,
  });
  assert.equal(acceptedLate.status, "succeeded");
  assert.equal(acceptedLate.mergeState, "buffered");
  assert.equal(acceptedLate.completionSequence, 3);
  const other = await createDiscovery(store, run, "other", "succeeded");

  const manifestPath = path.join(
    run.scanDir,
    "artifacts",
    "deep_discovery",
    "coordinator-manifest.json",
  );
  const stagedManifestPath = path.join(
    run.scanDir,
    "artifacts",
    "deep_discovery",
    "coordinator-manifest.generation-2.staged.json",
  );
  await writePrivateFile(
    stagedManifestPath,
    `${JSON.stringify({ status: "succeeded" })}\n`,
  );
  const finish = {
    scanId: run.scanId,
    reason: "saturated",
    manifestPath,
    stagedManifestPath,
    omittedWorkerIds: [late.id, other.id],
  };
  const finished = await store.finish(finish);
  assert.equal(finished.status, "succeeded");
  assert.equal(finished.terminalReason, "saturated");
  assert.equal(finished.manifestPath, manifestPath);

  const continued = await store.begin({
    userContext,
    targetPath,
    scope: ".",
    threadId: "deep-scan-store-continuation-thread",
    scanRoot,
  });
  assert.equal(continued.scanId, run.scanId);
  assert.equal(continued.status, "succeeded");
  assert.equal(continued.manifestPath, manifestPath);
  assert.equal(continued.config.maxTimeHours, 2.5);

  const replay = await store.finish(finish);
  assert.equal(replay.status, "succeeded");

  const differentManifestPath = path.join(
    run.scanDir,
    "artifacts",
    "deep_discovery",
    "different-manifest.json",
  );
  await writePrivateFile(differentManifestPath, "{}\n");
  await assert.rejects(
    store.finish({
      scanId: run.scanId,
      reason: "saturated",
      manifestPath: differentManifestPath,
      omittedWorkerIds: [late.id, other.id],
    }),
    /terminal state is immutable/,
  );
}

async function testDeadlinePreservesValidWorkerCheckpoints(t: TestContext) {
  const { targetPath, runWorkbench, writeConfig, beginAndClaim } =
    await createWorkbenchFixture(t);
  const store = new WorkbenchDeepScanStore(runWorkbench);
  const threadId = "deadline-checkpoint-owner";
  await writeConfig("[deep_scan]\nmax_time_hours = 1e-12\n");
  const { run } = await beginAndClaim(store, { threadId });
  const labels = ["authentication", "authorization"];
  const workerIds: string[] = [];
  for (const label of labels) {
    const worker = await createWorkerFixture(run, label, "discovery");
    workerIds.push(worker.id);
    await store.updateWorker({ ...worker, status: "running" });
    const context = {
      root: worker.artifactDir,
      layout: "worker",
      repoRoot: targetPath,
    };
    const receipt = "artifacts/review.md";
    await writePrivateFile(path.join(worker.artifactDir, receipt), label);
    await saveScanDraftCheckpoint(context, {
      scanId: run.scanId,
      complete: false,
      threatModel: {},
      findings: [
        finding(label, "fixture.py"),
        finding("outside", "../outside.py"),
      ],
      reviewState: {
        surfaces: [reviewSurface("api", label, "no_issue_found", [receipt])],
        explicitExclusions: [],
        deferred: [
          { id: "review", reason: "Check the API.", surfaceIds: ["api"] },
          { reason: "Check session expiry." },
        ],
      },
    });
    await saveScanDraftCheckpoint(context, {
      scanId: run.scanId,
      complete: false,
      findings: [],
      reviewState: {
        surfaces: [],
        explicitExclusions: [],
        deferred: [{ reason: "Check session renewal." }],
      },
    });
    await store.updateWorker({ ...worker, status: "canceled" });
  }
  const coordinator = await startCoordinator(
    run,
    store,
    runWorkbench,
    threadId,
  );
  const terminal = await coordinator.wait(undefined, 30_000);
  assert.equal(terminal?.status, "succeeded", terminal?.error);
  assert.equal(terminal.terminalReason, "capped");
  const { scan } = await readJson(run.scanDir, "scan-manifest.json");
  assert.equal(scan.artifacts, undefined);
  assert.equal(scan.threatModel, undefined);
  const result = await runWorkbench(["get-scan", "--scan-id", run.scanId]);
  assert.match(
    JSON.stringify(result),
    /Skipped malformed saved threat model.*missing required schema property/,
  );
  await runWorkbench(["complete-scan", "--scan-id", run.scanId]);
  const sealed = await readJson(run.scanDir, "scan-manifest.json");
  assert.ok(sealed.scan.artifacts.length);
  const { findings } = await readJson(run.scanDir, "findings.json");
  const coverage = scan.reviewState;
  const published = await readFixtureCoverage(run.scanDir);
  assert.deepEqual(published.surfaces, coverage.surfaces);
  assert.deepEqual(published.deferred, coverage.deferred);
  assert.equal(findings.length, labels.length);
  assert.equal(coverage.surfaces.length, labels.length);
  assert.match(JSON.stringify(coverage.deferred), /time limit elapsed/);
  for (const [index, label] of labels.entries()) {
    const workerId = workerIds[index];
    const finding = findings.find(
      (row: { title: string }) =>
        row.title === "Unsafe request output " + label,
    );
    assert.equal(finding.provenance.workerId, workerId);
    const surface = coverage.surfaces.find(
      (row: { id: string }) => row.id === workerId + "/api",
    );
    assert.equal(surface.disposition, "no_issue_found");
    assert.equal(
      await readFile(path.join(run.scanDir, surface.receiptRefs[0]), "utf8"),
      label,
    );
    const tasks = coverage.deferred.filter(
      (row: { workerId?: string }) => row.workerId === workerId,
    );
    assert.deepEqual(
      tasks.find((row: { id: string }) => row.id === workerId + "/review")
        .surfaceIds,
      [surface.id],
    );
    assert.deepEqual(
      tasks.map((row: { reason: string }) => row.reason).sort(),
      ["Check session expiry.", "Check session renewal.", "Check the API."],
    );
  }
}

async function createDiscovery(
  store: import("../src/deep-scan/types.js").DeepScanStore,
  run: import("../src/deep-scan/types.js").DeepScanRunState,
  label: string,
  finalState: "running" | "succeeded",
) {
  const fixture = await createWorkerFixture(
    run,
    `discovery-${label}`,
    "discovery",
  );
  await writeFile(fixture.resultPath, "{}\n");
  if (finalState === "succeeded") {
    await store.updateWorker({ ...fixture, status: "queued" });
  }
  const started = { ...fixture, threadId: `fixture-${label}-thread` };
  await store.updateWorker({ ...started, status: "running" });
  if (finalState === "succeeded") {
    await store.updateWorker({
      ...started,
      status: "succeeded",
      resultManifestPath: fixture.resultPath,
    });
  }
  return started;
}

async function createWorkerFixture(
  run: import("../src/deep-scan/types.js").DeepScanRunState,
  label: string,
  kind: "discovery" | "dedup",
) {
  const root = path.join(run.scanDir, "artifacts", "deep_discovery", label);
  const artifactDir = path.join(root, "output");
  const promptPath = path.join(root, "prompt.md");
  await mkdir(artifactDir, { recursive: true });
  await writeFile(promptPath, "fixture prompt\n");
  return {
    id: randomUUID(),
    scanId: run.scanId,
    kind,
    artifactDir,
    promptPath,
    resultPath: path.join(artifactDir, "result.json"),
    attempt: 1,
  };
}

async function writePrivateFile(filePath: string, content: string) {
  await mkdir(path.dirname(filePath), { recursive: true });
  await writeFile(filePath, content, { mode: 0o600 });
}

async function testReceiptRepairSurvivesStoppedRecovery(
  t: TestContext,
  invalid: "invalid paths" | "case collision",
) {
  const lower = "artifacts/review.md";
  const upper = "artifacts/Review.md";
  const invalidNames = [
    "artifacts/missing.md",
    "artifacts/review?.md",
    "artifacts/rev\tiew.md",
  ];
  const original = "artifacts/original.md";
  const primary = "artifacts/replacement.md";
  const secondary = "artifacts/second.md";
  const collision = invalid === "case collision";
  const archived = new Map<string, string>();
  const empty = {
    completeness: "complete",
    explicitExclusions: [],
    deferred: [],
    surfaces: [],
  };
  const seed: DiscoveryAttempt = async ({ record, output }) => {
    const files = collision
      ? [lower, upper]
      : process.platform === "win32"
        ? []
        : invalidNames.slice(1);
    for (const file of files) await writeReceipt(output, file, file);
    // Read both names after writing so a case-insensitive filesystem has one value.
    for (const file of files)
      archived.set(file, await readFile(path.join(output, file), "utf8"));
    await writeReceipt(output, original, original);
    await record({
      complete: true,
      reviewState: {
        ...empty,
        completeness: collision ? "partial" : "complete",
        surfaces: [
          apiSurface(collision ? "needs_follow_up" : "no_issue_found", [
            original,
            ...(collision ? [lower] : invalidNames),
          ]),
          reviewSurface(
            "other",
            "Other API",
            collision ? "needs_follow_up" : "no_issue_found",
            collision ? [upper] : [],
          ),
        ],
        deferred: collision
          ? [
              {
                id: "review",
                reason: "Review remains.",
                surfaceIds: ["api", "other"],
              },
            ]
          : [],
      },
    });
  };
  const repair: DiscoveryAttempt = async ({ record, output, resumed }) => {
    assert.equal(resumed, false);
    for (const file of [primary, secondary])
      await writeReceipt(output, file, file);
    await record({
      findings: [finding("repaired", "source.py")],
      complete: true,
      reviewState: {
        ...empty,
        surfaces: [
          apiSurface("no_issue_found", [primary]),
          reviewSurface("other", "Other API", "no_issue_found", [secondary]),
        ],
        resolvedDeferred: collision
          ? [{ id: "review", reason: "Review completed." }]
          : [],
      },
    });
    for (const complete of [false, true])
      await record({ complete, reviewState: empty });
    throw Object.assign(new Error("Worker timed out after checkpoint"), {
      code: "ETIMEDOUT",
    });
  };
  const retry: DiscoveryAttempt = async ({ record, resumed }) => {
    assert.equal(resumed, true);
    await record({ complete: true, reviewState: empty });
  };
  const { scanDir, workers, beforeCancellation, coverage } =
    await publishCoverageFixture(t, [[seed, repair, retry]], {
      outcome: "cancellation",
    });
  const archive = path.join(workers[0].artifactDir, "../attempts/attempt-01");
  for (const [file, bytes] of archived)
    assert.equal(await readFile(path.join(archive, file), "utf8"), bytes);
  const { scan } = await readJson(scanDir, "scan-manifest.json");
  assert.equal(scan.status, "canceled");
  assert.ok(scan.artifacts.length);
  const { findings } = await readJson(scanDir, "findings.json");
  assert.deepEqual(
    findings.map((row: { title: string }) => row.title),
    ["Unsafe request output repaired"],
  );
  const surfaces = coverage.surfaces;
  assert.equal(surfaces.length, 2);
  assert.deepEqual(
    surfaces.map((s) => s.id).sort(),
    beforeCancellation!.surfaces.map((s) => s.id).sort(),
  );
  assert.ok(surfaces.every((s) => s.disposition === "no_issue_found"));
  assert.ok(coverage.deferred.every((row) => row.id === "scan-stopped"));
  const evidence = new Set(
    await Promise.all(
      surfaces
        .flatMap((row) => row.receiptRefs)
        .map((ref) => readFile(path.join(scanDir, ref), "utf8")),
    ),
  );
  const retained = [...evidence].filter((file) =>
    [lower, upper].includes(file),
  );
  assert.equal(retained.length, collision ? 1 : 0);
  assert.deepEqual(
    evidence,
    new Set([original, primary, secondary, ...retained]),
  );
}

async function testReplacementFailureDuringCancellation(t: TestContext) {
  const { openDatabase, runWorkbench, beginAndClaim } =
    await createWorkbenchFixture(t);
  const cancellationEntered = Promise.withResolvers<void>();
  const releaseCancellation = Promise.withResolvers<void>();
  let coordinator: InstanceType<typeof DeepScanCoordinator> | undefined;
  let cancellation: Promise<void> | undefined;
  try {
    const threadId = "cancel-replacement-owner";
    const store = new WorkbenchDeepScanStore(runWorkbench);
    const { run, claim } = await beginAndClaim(store, { scope: ".", threadId });
    assert.equal(claim.acquired, true);
    const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
    let publications = 0;
    coordinator = new DeepScanCoordinator({
      run: claim.run,
      store,
      executor,
      pluginRoot,
      threadId,
      heartbeatIntervalMs: 60_000,
      onStopped: async () => {
        publications += 1;
      },
    });
    coordinator.start();
    const settled = coordinator.settled();
    await Promise.race([
      executor.discoveryStarted.promise,
      settled.then(() => assert.fail("coordinator stopped before discovery")),
    ]);
    cancellation = assert.rejects(
      coordinator.cancelAfterPersistence(
        "user_cancel",
        async () => {
          cancellationEntered.resolve();
          await releaseCancellation.promise;
          await runWorkbench(["cancel-scan", "--scan-id", run.scanId]);
        },
        async () => {
          const parent = (
            await runWorkbench(["get-scan", "--scan-id", run.scanId])
          ).workspace.results;
          return {
            status: parent.progress.status,
            failureMessage: parent.failureMessage,
          };
        },
      ),
      /Only a running scan can be canceled/,
    );
    await cancellationEntered.promise;
    assert.equal(executor.runningDiscovery, 0);
    assert.equal((await store.get(run.scanId, threadId)).status, "running");

    // Expire only the lease clock; claim and failure use the real workbench.
    expireLease(openDatabase(), run.scanId);
    await rm(
      path.join(
        run.scanDir,
        "artifacts",
        "deep_discovery",
        `coordinator-heartbeat-${claim.run.coordinatorGeneration}.json`,
      ),
      { force: true },
    );
    const replacement = new WorkbenchDeepScanStore(runWorkbench);
    const adopted = await replacement.claimCoordinator({
      scanId: run.scanId,
      threadId,
    });
    assert.equal(adopted.acquired, true);
    assert.equal(
      adopted.run.coordinatorGeneration,
      claim.run.coordinatorGeneration + 1,
    );
    const failure = await replacement.fail(run.scanId, "replacement failure");
    assert.equal(failure.status, "failed");
    releaseCancellation.resolve();
    await cancellation;
    const terminal = await settled;
    assert.equal(terminal.status, "failed");
    assert.equal(terminal.error, "replacement failure");
    assert.equal(
      terminal.coordinatorGeneration,
      adopted.run.coordinatorGeneration,
    );
    assert.equal(publications, 0, "the old generation must not publish");
  } finally {
    releaseCancellation.resolve();
    coordinator?.cancel("fixture_cleanup");
    await Promise.allSettled([cancellation, coordinator?.settled()]);
  }
}

for (const retry of [false, true]) {
  for (const workers of [1, 2]) {
    test(`ownerless canonical replay: retry=${retry}, workers=${workers}`, (t) =>
      testOwnerlessCanonicalCandidateReplay(t, retry, workers));
  }
  for (const replayLine of [1, 2]) {
    test(`exact parent replay: retry=${retry}, line=${replayLine}`, (t) =>
      testExactParentMatchBeforeWorkerAlias(t, retry, replayLine));
  }
}

async function testExactParentMatchBeforeWorkerAlias(
  t: TestContext,
  retry: boolean,
  replayLine: number,
) {
  const { targetPath, scanRoot, runWorkbench } = await createWorkbenchFixture(
    t,
    retry,
  );
  const store = new WorkbenchDeepScanStore(runWorkbench);
  const run = await store.begin({
    targetPath,
    scope: ".",
    threadId: "exact-parent-replay-owner",
    scanRoot,
  });
  const worker = await createWorkerFixture(
    run,
    "workers/exact-replay",
    "discovery",
  );
  const original = {
    ruleId: "synthetic.missing-validation",
    title: "Synthetic finding",
    summary: "Original first-location observation.",
    identity: { anchor: "shared-observation" },
    severity: { level: "high", score: 8.1, scoringSystem: "CVSS:3.1" },
    confidence: { level: "high", rationale: "Synthetic source evidence." },
    taxonomy: { category: "input-validation", cwe: ["CWE-20"] },
    locations: [{ path: "fixture.py", startLine: 1, endLine: 1 }],
    remediation: "Validate the input.",
    provenance: {
      source: "local_plugin",
      workerId: worker.id,
      candidateId: "shared-candidate",
    },
  };
  const legacy = {
    ...structuredClone(original),
    summary: "Accepted second-location observation.",
    locations: [{ path: "fixture.py", startLine: 2, endLine: 2 }],
  };
  const reviewState = {
    completeness: "complete",
    surfaces: [],
    explicitExclusions: [],
    deferred: [],
  };
  await store.updateWorker({ ...worker, status: "queued" });
  await store.updateWorker({ ...worker, status: "running" });
  await writeJsonLine(worker.resultPath, {
    scanId: run.scanId,
    complete: true,
    findings: [original],
    reviewState,
  });
  await store.updateWorker({
    ...worker,
    status: "succeeded",
    resultManifestPath: worker.resultPath,
  });
  // Saved reductions from the earlier workflow retain both the accepted
  // finding and its source observation. Replay consumes that persisted shape.
  const workerSourceId = `${worker.id}:0`;
  const reduced = {
    ...original,
    summary: "Accepted reduced first-location finding.",
    severity: { level: "low", score: 2.1, scoringSystem: "CVSS:3.1" },
    provenance: {
      ...original.provenance,
      sourceFindingIds: [workerSourceId],
      sourceFindings: [{ id: workerSourceId, finding: original }],
    },
  };
  const reduction = {
    scanId: run.scanId,
    complete: true,
    findings: [
      {
        ...legacy,
        provenance: {
          ...legacy.provenance,
          sourceFindingIds: ["previous:0"],
          sourceFindings: [{ id: "previous:0", finding: legacy }],
        },
      },
      reduced,
    ],
  };
  const context = await createScanArtifactContext(run.scanId, runWorkbench, {
    requireRunning: true,
  });
  await recordCodexSecurityScanDraftViaWorkbench(
    context,
    { ...reduction, reviewState },
    runWorkbench,
  );
  const accepted = (await readJson(run.scanDir, "findings.json")).findings;
  assert.equal(accepted.length, 2);
  assert.deepEqual(
    accepted.map(
      (finding: { locations: { startLine: number }[] }) =>
        finding.locations[0].startLine,
    ),
    [2, 1],
  );
  const replay =
    replayLine === 1
      ? original
      : {
          ...structuredClone(legacy),
          summary: "Stronger replay at the second location.",
          severity: {
            level: "critical",
            score: 9.8,
            scoringSystem: "CVSS:3.1",
          },
        };
  await writeJsonLine(worker.resultPath, {
    scanId: run.scanId,
    complete: true,
    findings: [replay],
    reviewState,
  });
  const scan = await stopWithPublicationRetry(runWorkbench, run.scanId, retry);
  assert.equal(scan.resultsRecoveryNeeded, false);
  assert.equal(
    scan.findingCount,
    2,
    "an exact second-location match must not replace the independent reduced finding",
  );
  const published = (await readJson(run.scanDir, "findings.json")).findings;
  const first = published.find(
    (finding: { locations: { startLine: number }[] }) =>
      finding.locations[0].startLine === 1,
  );
  assert.equal(first.summary, reduced.summary);
  const second = published.find(
    (finding: { locations: { startLine: number }[] }) =>
      finding.locations[0].startLine === 2,
  );
  assert.equal(
    second.summary,
    replayLine === 2 ? replay.summary : legacy.summary,
  );
  assert.equal(
    second.provenance.previousFindings?.some(
      (finding: { summary: string }) => finding.summary === reduced.summary,
    ) ?? false,
    false,
  );
  await assertIdentitiesSurviveReplay(
    runWorkbench,
    scan,
    run.scanId,
    "exact-parent-replay-owner",
  );
}

async function testOwnerlessCanonicalCandidateReplay(
  t: TestContext,
  retry: boolean,
  workers: number,
) {
  const { targetPath, scanRoot, runWorkbench } = await createWorkbenchFixture(
    t,
    retry,
  );
  const store = new WorkbenchDeepScanStore(runWorkbench);
  const run = await store.begin({
    targetPath,
    scope: ".",
    threadId: "ownerless-replay-owner",
    scanRoot,
  });
  const originals = ["candidate-a", "candidate-b"].map((candidateId) => ({
    ruleId: "synthetic.missing-validation",
    title: "Synthetic finding",
    summary: `Independent ${candidateId} evidence.`,
    identity: { anchor: "shared-observation" },
    severity: { level: "high", score: 8.1, scoringSystem: "CVSS:3.1" },
    confidence: { level: "high", rationale: "Synthetic source evidence." },
    taxonomy: { category: "input-validation", cwe: ["CWE-20"] },
    locations: [{ path: "fixture.py", startLine: 1, endLine: 1 }],
    remediation: "Validate the input.",
    provenance: { source: "local_plugin", candidateId },
  }));
  const context = await createScanArtifactContext(run.scanId, runWorkbench, {
    requireRunning: true,
  });
  await recordCodexSecurityScanDraftViaWorkbench(
    context,
    {
      scanId: run.scanId,
      complete: true,
      findings: originals,
      reviewState: {
        completeness: "complete",
        surfaces: [],
        explicitExclusions: [],
        deferred: [],
      },
    },
    runWorkbench,
  );
  for (let index = 0; index < workers; index++) {
    const worker = await createWorkerFixture(
      run,
      `replay-${index}`,
      "discovery",
    );
    await store.updateWorker({ ...worker, status: "queued" });
    await store.updateWorker({ ...worker, status: "running" });
    await writeJsonLine(worker.resultPath, {
      scanId: run.scanId,
      findings: [originals[1]],
      reviewState: {
        completeness: "complete",
        surfaces: [],
        explicitExclusions: [],
        deferred: [],
      },
    });
    await store.updateWorker({
      ...worker,
      status: "succeeded",
      resultManifestPath: worker.resultPath,
    });
  }
  const accepted = (await readJson(run.scanDir, "findings.json")).findings;
  assert.deepEqual(
    accepted.map((finding: { identity: unknown }) => finding.identity),
    [
      { anchor: "shared-observation" },
      { anchor: "shared-observation", instance: "saved-2" },
    ],
  );
  assert.deepEqual(
    accepted[1].provenance.preservedIdentity,
    originals[1].identity,
  );
  assert.equal(accepted[1].provenance.workerId, undefined);
  assert.equal(accepted[1].provenance.sourceFindings, undefined);

  const scan = await stopWithPublicationRetry(runWorkbench, run.scanId, retry);
  assert.equal(scan.resultsRecoveryNeeded, false);
  assert.equal(
    scan.findingCount,
    workers === 1 ? 2 : 4,
    "only unique compatible ownership can reuse the canonical candidate position",
  );
  const published = (await readJson(run.scanDir, "findings.json")).findings;
  for (const original of accepted) {
    const retained = published.find(
      (finding: { identity: unknown }) =>
        JSON.stringify(finding.identity) === JSON.stringify(original.identity),
    );
    assert.equal(retained.summary, original.summary);
    assert.equal(
      retained.provenance.candidateId,
      original.provenance.candidateId,
    );
  }
  await assertIdentitiesSurviveReplay(
    runWorkbench,
    scan,
    run.scanId,
    "ownerless-replay-owner",
  );
}

async function stopWithPublicationRetry(
  runWorkbench: ReturnType<typeof createWorkbenchRunner>,
  scanId: string,
  retry: boolean,
) {
  const stopArgs = [
    "fail-deep-scan",
    "--scan-id",
    scanId,
    "--message",
    "Stopped for test",
  ];
  await runWorkbench(stopArgs);
  if (retry) {
    assert.equal(
      (await runWorkbench(["get-scan", "--scan-id", scanId])).scan
        .resultsRecoveryNeeded,
      true,
    );
    await runWorkbench(["recover-scan-results", "--scan-id", scanId]);
  }
  return (await runWorkbench(["get-scan", "--scan-id", scanId])).scan;
}

async function assertIdentitiesSurviveReplay(
  runWorkbench: ReturnType<typeof createWorkbenchRunner>,
  scan: { findings: { findingId: string; identity: unknown }[] },
  scanId: string,
  threadId: string,
) {
  const identities = (value: typeof scan) =>
    value.findings.map(({ findingId, identity }) => [findingId, identity]);
  await runWorkbench([
    "preserve-scan-results",
    "--scan-id",
    scanId,
    "--thread-id",
    threadId,
  ]);
  assert.deepEqual(
    identities((await runWorkbench(["get-scan", "--scan-id", scanId])).scan),
    identities(scan),
  );
}
