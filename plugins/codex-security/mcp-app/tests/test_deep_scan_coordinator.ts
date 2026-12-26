import type { CoordinatorOptions } from "../src/deep-scan/coordinator.js";
import { testSharedReceiptSurvivesWorkerRetry } from "./deep_scan_receipt_cases.ts";
import { readJson, writeJson } from "./support/json.ts";
import {
  assertNoArtifactUsage,
  assertWorkerRetryReceipts,
  assertCanceledWorkerReceipts,
  testWorkerUsageWithoutHostDirectory,
  withCumulativeUsage,
  workerUsage,
} from "./deep_scan_worker_usage_assertions.ts";
import type {
  CodexWorkerExecutor,
  DeepScanConfig,
  DeepScanRunState,
  DeepScanLogEvent,
} from "../src/deep-scan/types.js";
import { after, mock, test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { hash, randomUUID } from "node:crypto";
import {
  mkdir,
  readFile,
  readdir,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import { testDeepScanLifecycle } from "./deep_scan_lifecycle_cases.ts";
import {
  DeepScanCoordinatorRegistry,
  WorkbenchDeepScanStore,
  DeepScanRemoteCoordinator,
  captureDrafts,
  startCoordinator,
  codexWorkerTurnError,
  ConfirmedWriterUnavailableError,
  startOrJoinDeepScanCoordinator,
  iterationInputs,
  temporaryDirectories,
  fixtureRun,
  coordinatorFixture,
  FakeStore,
  pausePoint,
  FakeExecutor,
  workerIdFromPrompt,
  promptContext,
  standardScanDraft,
  eventually,
  immediateClock,
  createCoordinator,
  runCoordinator,
  recordingClock,
  type TestWorker,
} from "./deep_scan_coordinator_fixture.ts";

function twoRunConfig(config: Partial<DeepScanConfig> = {}) {
  return { ...config, stopAfterNoNew: 2, maxDiscoveryRuns: 2 };
}

function deepRoot(fixture: Awaited<ReturnType<typeof fixtureRun>>) {
  return path.join(fixture.run.scanDir, "artifacts", "deep_discovery");
}
function discoveries(store: FakeStore) {
  return [...store.workers.values()]
    .filter((w) => w.kind === "discovery")
    .sort((a, b) => a.promptPath.localeCompare(b.promptPath));
}
function rejectedWorker(directory: string): TestWorker {
  return {
    id: randomUUID(),
    kind: "discovery",
    status: "canceled",
    attempt: 1,
    mergeState: "none",
    artifactDir: path.join(directory, "output"),
    promptPath: path.join(directory, "prompt.md"),
  };
}

test("a transient execution failure resumes the same logical worker with its context and partial work", async () => {
  const { fixture, store } = await coordinatorFixture(
    twoRunConfig({ workers: 2 }),
  );
  const feedback = ["artifacts", "01_context", "false_positive_feedback.json"];
  const feedbackPath = path.join(fixture.run.scanDir, ...feedback);
  await mkdir(path.dirname(feedbackPath), { recursive: true });
  await writeJson(feedbackPath, [{ reason: "existing control still applies" }]);
  const rubric = {
    markdown: "Fixture grading criteria",
    sha256: "a".repeat(64),
    revision: 1,
  };
  fixture.run.severityRubric = rubric;
  const executor = new FakeExecutor({ failFirstDiscoveryAttempt: true });
  const sleeps: number[] = [];
  const terminal = await runCoordinator(fixture, store, executor, {
    clock: recordingClock(sleeps),
    random: () => 0.5,
  });
  assert.equal(terminal.terminalReason, "saturated", terminal.error);
  assert.deepEqual(sleeps, [69_000]);
  assert.equal(store.run.dispatchedCount, 2);
  assert.deepEqual(
    discoveries(store)
      .map((w) => w.attempt)
      .sort(),
    [1, 2],
  );
  const [first] = executor.attempts;
  const retries = executor.attempts.filter((a) => a.resumeThreadId);
  assert.equal(retries.length, 1);
  const [retry] = retries;
  assert.equal(retry.threadId, first.threadId);
  assert.equal(retry.promptPath, first.promptPath);
  assert.equal(
    await readFile(
      path.join(retry.workingDirectory, "partial-progress.txt"),
      "utf8",
    ),
    "preserve me\n",
  );
  const prompt = await readFile(first.promptPath, "utf8");
  const continuation = retry.continuationPrompt!;
  assert.match(continuation, /execution failure/);
  assert.match(continuation, /Standard security scan/);
  assert.match(continuation, /record_codex_security_scan_draft/);
  assert.match(continuation, /complete:false/);
  assert.doesNotMatch(continuation, /Deterministic validation retry/);
  for (const turn of [prompt, continuation]) {
    assert.match(turn, /top-level scanId, findings and reviewState/);
    assert.match(turn, /Reuse saved surface and deferred task IDs/);
    assert.ok(turn.includes(JSON.stringify(feedbackPath)));
    assert.ok(turn.includes(rubric.markdown));
    assert.ok(turn.includes("severityRubric.markdown"));
    assert.doesNotMatch(turn, /default-severity-rubric\.md/);
  }
  assert.equal(
    Object.hasOwn(
      await promptContext(first.promptPath),
      "falsePositiveFeedbackPath",
    ),
    false,
  );
  await assert.rejects(
    readFile(path.join(first.workingDirectory, ...feedback)),
    { code: "ENOENT" },
  );
});

async function testDiscoveryAllocatesUniqueLabelsAfterRecovery() {
  const { fixture, store } = await coordinatorFixture({
    maxDiscoveryRuns: 12,
    stopAfterNoNew: 1,
  });
  const root = path.join(deepRoot(fixture), "workers");
  store.run.dispatchedCount = 2;
  store.run.workers = [
    { ...rejectedWorker(path.join(root, "discovery-0009")), status: "failed" },
    rejectedWorker(path.join(root, "discovery-0010")),
  ];
  // A stale coordinator writes its final prompt after the new coordinator's listing.
  const occupied = path.join(root, "discovery-0011", "prompt.md");
  const startDiscovery = store.startDiscovery.bind(store);
  store.startDiscovery = async (...args) => {
    await mkdir(path.dirname(occupied), { recursive: true });
    await writeFile(occupied, "old coordinator");
    await startDiscovery(...args);
  };
  const executor = new FakeExecutor();
  const terminal = await runCoordinator(fixture, store, executor, {
    run: store.run,
  });
  assert.equal(terminal?.status, "succeeded", terminal?.error);
  assert.deepEqual(
    executor.attempts.map((a) => a.label),
    ["discovery-0012"],
  );
  assert.equal(await readFile(occupied, "utf8"), "old coordinator");
}

async function testConcurrentCheckpointKeepsExistingIteration() {
  const { fixture, store } = await coordinatorFixture({
    workers: 4,
    stopAfterNoNew: 6,
    maxDiscoveryRuns: 1,
  });
  const gate = Promise.withResolvers<void>();
  const executor = new FakeExecutor({
    discoveryGates: { "discovery-0001": gate.promise },
  });
  const coordinator = createCoordinator(fixture, store, executor);
  coordinator.start();
  await executor.discoveryStarted.promise;
  const root = path.join(deepRoot(fixture), "dedup");
  const existing = path.join(root, "dedup-0001", "output", "result.json");
  try {
    // Another coordinator commits its checkpoint while this one is scanning.
    await mkdir(path.dirname(existing), { recursive: true });
    await writeFile(existing, "checkpoint owned by another coordinator");
  } finally {
    gate.resolve();
  }
  const terminal = await coordinator.wait(undefined, 5_000);
  assert.equal(terminal?.status, "succeeded", terminal?.error);
  assert.equal(terminal.terminalReason, "capped");
  assert.equal(executor.discoveryCalls, 1);
  assert.deepEqual(
    store.iterations.map((c) => c.workerIds.length),
    [1],
  );
  assert.equal(
    await readFile(existing, "utf8"),
    "checkpoint owned by another coordinator",
  );
  assert.equal(
    store.iterations[0].resultPath,
    path.join(root, "dedup-0002", "output", "result.json"),
  );
}

async function testDiscoveryWorkersKeepOneContextAfterPersistedUpdate() {
  const fixture = await fixtureRun({
    stopAfterNoNew: 10,
    maxDiscoveryRuns: 2,
  });
  fixture.run.userContext = "Initial context.";
  const firstWorkerGate = Promise.withResolvers<void>();
  const store = new FakeStore(fixture.run);
  const executor = new FakeExecutor({
    discoveryCandidateId: "candidate-1",
    discoveryGates: { "discovery-0001": firstWorkerGate.promise },
  });
  const coordinator = createCoordinator(fixture, store, executor);
  coordinator.start();
  await executor.discoveryStarted.promise;
  store.run.userContext = "Updated context.";
  firstWorkerGate.resolve();
  const terminal = await coordinator.settled();
  assert.equal(terminal.status, "succeeded", terminal.error);

  const contexts = await Promise.all(
    discoveries(store).map(
      async (w) => (await promptContext(w.promptPath)).userContext,
    ),
  );
  assert.deepEqual(contexts, ["Initial context.", "Initial context."]);
  assert.equal((await store.get()).userContext, "Updated context.");
}

async function testWorkerScopedCandidateSourceAggregation() {
  const { fixture, store } = await coordinatorFixture({
    workers: 2,
    stopAfterNoNew: 10,
    maxDiscoveryRuns: 2,
  });
  const executor = new FakeExecutor({
    discoveryCandidateId: "candidate-1",
  });
  const { drafts, onComplete } = captureDrafts();
  const terminal = await runCoordinator(fixture, store, executor, {
    onComplete,
  });
  assert.equal(terminal.terminalReason, "capped", terminal.error);
  assert.equal(drafts.length, 1);
  const reports = drafts[0].findings;
  assert.equal(reports.length, 1);
  assert.equal(reports[0].provenance.candidateId, "candidate-1");
  const workers = discoveries(store);
  assert.equal(workers.length, 2);
  assert.deepEqual(
    store.iterations[0].workerIds,
    workers.map((w) => w.id),
  );
  assert.equal(executor.discoveryCalls, 2);
  const reducer = await readJson(store.iterations[0].resultPath);
  assert.equal(reducer.scanId, fixture.run.scanId);
  assert.equal(reducer.findings.length, 1);
  const { deepScanPublicationIdentity, ...provenance } =
    reducer.findings[0].provenance;
  assert.deepEqual(provenance, reports[0].provenance);
  assert.deepEqual(deepScanPublicationIdentity, reports[0].identity);
}

test("namespace exhaustion takes priority over a tool failure and requires fresh threads", async () => {
  const { fixture, store } = await coordinatorFixture({
    stopAfterConsecutiveErrors: 2,
  });
  const executor = new FakeExecutor({
    missingResults: Infinity,
    discoveryDiagnostics: [
      { code: "artifact_tool_failed", message: "Could not submit" },
      {
        code: "sandbox_namespace_exhausted",
        message: "Sandbox namespace unavailable",
      },
    ],
  });
  const sleeps: number[] = [];
  const terminal = await runCoordinator(fixture, store, executor, {
    random: () => 0,
    retryDelaysMs: [1, 3, 9],
    clock: recordingClock(sleeps),
  });
  assert.equal(terminal.status, "failed");
  assert.deepEqual(sleeps, [1, 3, 9]);
  assert.equal(executor.discoveryCalls, 4);
  assert.ok(executor.attempts.every((a) => !a.resumeThreadId));
  assert.match(terminal.error, /discovery limit without accepting/);
  assert.match(terminal.error, /Sandbox namespace unavailable/);
  assert.match(terminal.error, /result\.json/);
  assert.equal(
    discoveries(store)[0].replaceableFailureKind,
    "invalid_discovery_artifacts",
  );
});

test("consecutive exhausted workers stop dispatch at the configured limit with the complete original diagnostic", async () => {
  const { fixture, store } = await coordinatorFixture({
    stopAfterNoNew: 6,
    stopAfterConsecutiveErrors: 2,
    maxDiscoveryRuns: 10,
  });
  const message = "worker I/O error: " + "x".repeat(5000);
  const executor = new FakeExecutor({
    discoveryFailureMessages: {
      "discovery-0001": "Request blocked by cyberPolicy.",
      "discovery-0002": message,
    },
  });
  const terminal = await runCoordinator(fixture, store, executor, {
    retryDelaysMs: [0, 0, 0],
  });
  assert.equal(terminal.status, "failed");
  assert.match(terminal.error, /2 consecutive unsuccessful discovery workers/);
  assert.ok(terminal.error.includes(message));
  assert.deepEqual(store.failureMessages, [terminal.error]);
  const workers = discoveries(store);
  assert.equal(workers[1].error, "transient_error: " + message);
  assert.deepEqual(
    workers.map((w) => [w.replaceableFailureKind, w.attempt]),
    [
      ["transient_error", 4],
      ["transient_error", 4],
    ],
  );
  assert.equal(store.run.consecutiveErrors, 2);
  assert.equal(store.finishCalls.length, 0);
});

test("successful siblings reset the failure streak between exhausted execution and validation retries", async () => {
  const { fixture, store } = await coordinatorFixture({
    workers: 2,
    maxDiscoveryRuns: 4,
    stopAfterConsecutiveErrors: 2,
    stopAfterNoNew: 4,
  });
  const executor = new FakeExecutor({
    discoveryFailureMessages: {
      "discovery-0001": "Request blocked by cyberPolicy.",
    },
  });
  const events: DeepScanLogEvent[] = [];
  const terminal = await runCoordinator(
    fixture,
    store,
    {
      async run(request) {
        const outcome = await executor.run(request);
        if ((await workerIdFromPrompt(request.promptPath)) === "discovery-0003")
          await writeFile(
            path.join(request.workingDirectory, "result.json"),
            "{malformed",
          );
        return outcome;
      },
    },
    { retryDelaysMs: [0], log: (event) => events.push(event) },
  );
  assert.equal(terminal.status, "succeeded", terminal.error);
  const workers = discoveries(store);
  assert.deepEqual(
    workers.map((w) => [w.status, w.attempt, w.replaceableFailureKind]),
    [
      ["canceled", 2, "transient_error"],
      ["succeeded", 1, undefined],
      ["canceled", 2, "invalid_discovery_artifacts"],
      ["succeeded", 1, undefined],
    ],
  );
  assert.equal(store.run.consecutiveErrors, 0);
  assert.equal(
    events.filter((e) => e.event === "discovery_worker_replaced").length,
    2,
  );
  await assert.rejects(
    readFile(path.join(workers[2].artifactDir, "result.json")),
    { code: "ENOENT" },
  );
});

test("a classified terminal failure stops after the first attempt", async () => {
  const { fixture, store } = await coordinatorFixture();
  const message = "Request blocked by cyberPolicy.";
  const executor = new FakeExecutor({ nonRetryableDiscoveryMessage: message });
  const terminal = await runCoordinator(fixture, store, executor);
  assert.equal(terminal.status, "failed");
  assert.equal(terminal.error, message);
  assert.equal(executor.discoveryCalls, 1);
  assert.equal(discoveries(store)[0].status, "failed");
});

test("a thrown worker denial survives adoption if the coordinator cannot mark the run failed", async () => {
  const { fixture, store } = await coordinatorFixture(twoRunConfig());
  const message =
    "cs_artifacts.record_codex_security_scan_draft is unavailable";
  store.rejectFailurePersistence = true;
  await runCoordinator(
    fixture,
    store,
    new FakeExecutor({ nonRetryableDiscoveryMessage: message }),
  );
  store.rejectFailurePersistence = false;
  const run = await store.get();
  assert.equal(run.status, "running");
  assert.equal(run.error, message);
  assert.equal(discoveries(store)[0].error, message);
  const replacement = new FakeExecutor();
  const adopted = await runCoordinator(fixture, store, replacement, { run });
  assert.equal(replacement.discoveryCalls, 0);
  assert.equal(adopted.status, "failed");
  assert.equal(adopted.error, message);
  assert.equal(store.finishCalls.length, 0);
});

async function testDiscoveryPhasePersistenceFailureStopsDispatch() {
  const { fixture, store } = await coordinatorFixture(
    twoRunConfig({ workers: 2, subagents: 1 }),
  );
  store.failNextProgress = true;
  const executor = new FakeExecutor();
  const terminal = await runCoordinator(fixture, store, executor);
  assert.equal(terminal?.status, "failed");
  assert.match(terminal?.error ?? "", /fixture progress persistence failure/);
  assert.equal(executor.discoveryCalls, 0);
  assert.equal(terminal.manifestPath, undefined);
}

async function testCancellationClearsRetryWait() {
  const { fixture, store } = await coordinatorFixture({
    subagents: 1,
    stopAfterNoNew: 2,
  });
  const executor = new FakeExecutor({
    failFirstDiscoveryAttempt: true,
    blockDiscoveryAfterCalls: 1,
  });
  const sleepStarted = Promise.withResolvers<DeepScanLogEvent>();
  const outcomes: DeepScanLogEvent["outcome"][] = [];
  const coordinator = createCoordinator(fixture, store, executor, {
    clock: undefined,
    log: (event) => {
      if (event.event === "worker_finished") outcomes.push(event.outcome);
      if (event.event === "worker_retry_scheduled") sleepStarted.resolve(event);
    },
  });
  coordinator.start();
  assert.equal((await sleepStarted.promise).reason, "transient worker failure");
  const callsAtCancellation = executor.discoveryCalls;
  coordinator.cancel("cancel retry wait");
  const terminal = await coordinator.wait(undefined, 5_000);
  assert.equal(terminal?.status, "canceled");
  assert.equal(executor.runningDiscovery, 0);
  assert.deepEqual(outcomes, ["failed"]);
  assert.equal(
    executor.discoveryCalls,
    callsAtCancellation,
    "canceling a retry delay must not launch another attempt",
  );
}

test("missing worker results report draft activity and still resume the original thread", async () => {
  for (const [draftCall, expected] of [
    ["unobserved", /No cs_artifacts draft call was observed/],
    ["in_progress", /started without a recorded outcome/],
    ["failed", /draft call failed\. EACCES/],
    ["completed", /draft call completed but result\.json is missing/],
  ] as const) {
    const { fixture, store } = await coordinatorFixture();
    const executor = new FakeExecutor({
      missingResults: 1,
      discoveryDiagnostics:
        draftCall === "failed"
          ? [{ code: "artifact_tool_failed", message: "EACCES" }]
          : [],
    });
    const terminal = await runCoordinator(
      fixture,
      store,
      {
        async run(request) {
          return { ...(await executor.run(request)), draftCall };
        },
      },
      { retryDelaysMs: [0] },
    );
    assert.equal(terminal.status, "succeeded", terminal.error);
    const [first, retry] = executor.attempts;
    assert.equal(retry.resumeThreadId, first.threadId);
    assert.ok(
      store.workerUpdates.some(
        ({ error }) =>
          error && expected.test(error) && error.includes("ENOENT"),
      ),
    );
  }
});

test("after a missing result, a file change diagnostic overrides a reconnect notice", async () => {
  const { fixture, store } = await coordinatorFixture();
  const executor = new FakeExecutor({
    missingResults: 1,
    discoveryDiagnostics: [
      { code: "worker_error", message: "Reconnecting" },
      { code: "file_change_failed", message: "Could not save patch" },
    ],
  });
  const terminal = await runCoordinator(fixture, store, executor, {
    retryDelaysMs: [0],
  });
  assert.equal(terminal.status, "succeeded", terminal.error);
  assert.deepEqual(
    executor.attempts.map((a) => a.resumeThreadId),
    [undefined, undefined],
  );
  assert.ok(
    store.workerUpdates.some((u) =>
      u.error?.includes("Reconnecting Could not save patch"),
    ),
  );
});

for (const diagnostic of [
  { code: "worker_error", message: "Reconnecting" },
  {
    code: "artifact_tool_failed",
    message:
      "--provider-error EACCES: permission denied, open /synthetic/result.json\nArtifact transport closed.",
  },
] as const) {
  test(`missing result after ${diagnostic.code} resumes the thread with its cumulative usage`, async () => {
    const { fixture, store } = await coordinatorFixture();
    const executor = new FakeExecutor({
      missingResults: 1,
      discoveryDiagnostics: [diagnostic],
    });
    withCumulativeUsage(executor, fixture.run.workerUsageDirectory);
    const events: DeepScanLogEvent[] = [];
    const terminal = await runCoordinator(fixture, store, executor, {
      retryDelaysMs: [0],
      log: (event) => {
        events.push(event);
        throw new Error("log sink failed");
      },
    });
    assert.equal(terminal.status, "succeeded", terminal.error);
    assert.ok(
      store.workerUpdates.some((u) => u.error?.includes(diagnostic.message)),
    );
    const [first, retry] = executor.attempts;
    assert.equal(retry.resumeThreadId, first.threadId);
    assert.equal(retry.promptPath, first.promptPath);
    assert.match(
      retry.continuationPrompt!,
      /Preserve completed source analysis and finish any remaining review/,
    );
    assert.match(retry.continuationPrompt!, /record_codex_security_scan_draft/);
    assert.doesNotMatch(
      retry.continuationPrompt!,
      /\b(?:Deep|artifacts?|rebuild)\b/i,
    );
    await assertWorkerRetryReceipts(fixture.run.workerUsageDirectory!, events);
    await assertNoArtifactUsage(fixture.run.scanDir);
    await assert.rejects(
      realpath(path.resolve(retry.workingDirectory, "../attempts/attempt-01")),
      { code: "ENOENT" },
    );
  });
}

test("malformed worker output is archived before a fresh validation retry", async () => {
  const { fixture, store } = await coordinatorFixture();
  const executor = new FakeExecutor();
  const terminal = await runCoordinator(
    fixture,
    store,
    {
      async run(request) {
        const result = await executor.run(request);
        if (executor.discoveryCalls === 1)
          await writeFile(
            path.join(request.workingDirectory, "result.json"),
            "{malformed",
          );
        return result;
      },
    },
    { retryDelaysMs: [0] },
  );
  assert.equal(terminal.status, "succeeded", terminal.error);
  const [first, retry] = executor.attempts;
  assert.equal(retry.resumeThreadId, undefined);
  assert.notEqual(first.promptPath, retry.promptPath);
  assert.equal(
    await readFile(
      path.resolve(
        first.workingDirectory,
        "../attempts/attempt-01/result.json",
      ),
      "utf8",
    ),
    "{malformed",
  );
  assert.equal(discoveries(store)[0].promptPath, first.promptPath);
  const prompt = await readFile(retry.promptPath, "utf8");
  const feedback = prompt.split(
    "## Deterministic validation retry after attempt 1",
  )[1];
  const instructions = feedback.split('{"validation_error":')[0];
  assert.match(instructions, /ended without a valid completed result/);
  assert.match(instructions, /record_codex_security_scan_draft/);
  assert.doesNotMatch(instructions, /\b(?:Deep|artifacts?|rebuild)\b/i);
  assert.match(feedback, /result\.json/);
});

async function testCancellationAfterCommittedAggregateRemainsCanceled() {
  const { fixture, store } = await coordinatorFixture({
    workers: 2,
    stopAfterNoNew: 99,
    maxDiscoveryRuns: 3,
  });
  const nextDiscovery = Promise.withResolvers<void>();
  const { drafts: completedDrafts, onComplete } = captureDrafts();
  const coordinator = createCoordinator(
    fixture,
    store,
    new FakeExecutor({
      discoveryCandidateId: "candidate-1",
      discoveryGates: { "discovery-0003": nextDiscovery.promise },
    }),
    {
      threadId: "fixture-owning-thread",
      onComplete,
    },
  );
  coordinator.start();

  await store.iterationCommitted.promise;
  coordinator.cancel("user canceled after a valid committed aggregate");
  nextDiscovery.resolve();

  const terminal = await coordinator.wait(undefined, 5_000);
  assert.equal(terminal?.status, "canceled");
  assert.equal(store.finishCalls.length, 0);
  assert.equal(completedDrafts.length, 0);
  assert.equal(store.iterations.length, 1);
}

async function testRejectedFinishDoesNotOverwriteReplacementManifest() {
  const { fixture, store } = await coordinatorFixture();
  const replacement = '{"owner":"replacement"}\n';
  store.rejectFailurePersistence = true;
  store.finish = async ({ manifestPath }) => {
    await writeFile(manifestPath, replacement);
    throw new Error("finish rejected");
  };
  const terminal = await runCoordinator(fixture, store, new FakeExecutor());
  assert.equal(terminal?.status, "failed");
  assert.equal(
    await readFile(
      path.join(fixture.run.scanDir, "scan-manifest.json"),
      "utf8",
    ),
    replacement,
    "a stale coordinator failure path must not overwrite the replacement manifest",
  );
}

async function testWaiterDetachAndCancellation() {
  const { fixture, store } = await coordinatorFixture({
    workers: 2,
    subagents: 1,
    stopAfterNoNew: 2,
    maxDiscoveryRuns: 4,
  });
  const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
  const coordinator = createCoordinator(fixture, store, executor);
  coordinator.start();
  await executor.discoveryStarted.promise;
  await eventually(() => executor.runningDiscovery === 2);
  assert.equal(store.run.dispatchedCount, 2);

  const waiterAbort = new AbortController();
  const detached = coordinator.wait(waiterAbort.signal);
  waiterAbort.abort("chat turn stopped");
  await assert.rejects(detached, { name: "AbortError" });
  assert.equal(
    executor.runningDiscovery > 0,
    true,
    "detaching a waiter must not stop workers",
  );

  const timedOut = await coordinator.wait(undefined, 1);
  assert.equal(timedOut, undefined);
  assert.equal(executor.runningDiscovery > 0, true);

  coordinator.cancel("user canceled in UI");
  const canceled = await coordinator.wait(undefined, 5_000);
  assert.equal(canceled?.status, "canceled");
  assert.deepEqual(await coordinator.wait(waiterAbort.signal), canceled);
  assert.equal(executor.runningDiscovery, 0);
  assert.ok(
    [...store.workers.values()].every((worker) => worker.status === "canceled"),
  );
}

async function testCancellationDropsUnvalidatedDiscoveryResult() {
  const { fixture, store } = await coordinatorFixture();
  const executor = new FakeExecutor();
  const saved = standardScanDraft(
    fixture.run.scanId,
    "checkpoint-candidate",
    "saved",
  );
  let checkpoint = "";
  const originalRun = executor.run.bind(executor);
  executor.run = async (request) => {
    const result = await originalRun(request);
    await request.onUsage!(workerUsage(1), "synthetic-turn");
    const checkpointDir = path.join(request.workingDirectory, "checkpoints");
    await mkdir(checkpointDir, { recursive: true });
    const draft = await readJson(request.workingDirectory, "result.json");
    checkpoint = hash("sha256", JSON.stringify(draft)) + ".json";
    await writeJson(path.join(checkpointDir, checkpoint), saved);
    coordinator.cancel("fixture canceled before host validation");
    return result;
  };
  const events: DeepScanLogEvent[] = [];
  const coordinator = createCoordinator(fixture, store, executor, {
    threadId: "checkpoint-owner",
    log: (event) => events.push(event),
  });
  coordinator.start();
  const terminal = await coordinator.wait(undefined, 5_000);
  const worker = [...store.workers.values()].find(
    (candidate) => candidate.kind === "discovery",
  );
  const checkpointDir = path.join(worker!.artifactDir, "checkpoints");
  assert.equal(terminal?.status, "canceled");
  await assertCanceledWorkerReceipts(
    fixture.run.workerUsageDirectory!,
    events,
    true,
  );
  await assert.rejects(
    readFile(path.join(worker!.artifactDir, "result.json")),
    {
      code: "ENOENT",
    },
  );
  assert.deepEqual(await readJson(checkpointDir, checkpoint), saved);
}

async function testDiscoveryAcceptanceFailureFinishesWorkerAsFailed() {
  const { fixture, store } = await coordinatorFixture();
  const updateWorker = store.updateWorker.bind(store);
  store.updateWorker = async (update) => {
    if (update.kind === "discovery" && update.status === "succeeded") {
      throw new Error("Synthetic acceptance write failed");
    }
    return updateWorker(update);
  };
  const events: DeepScanLogEvent[] = [];
  const terminal = await runCoordinator(fixture, store, new FakeExecutor(), {
    log: (event) => events.push(event),
  });
  assert.equal(terminal?.status, "failed");
  const finished = events.filter((event) => event.event === "worker_finished");
  assert.equal(finished.length, 1);
  assert.equal(finished[0].outcome, "failed");
  const directory = fixture.run.workerUsageDirectory!;
  const names = await readdir(directory);
  assert.equal(names.length, 1);
  assert.equal((await readJson(directory, names[0])).outcome, "failed");
}

async function testCancellationDuringDiscoveryAcceptanceRejectsLateSuccess() {
  const { fixture, store } = await coordinatorFixture();
  store.discoverySuccess = pausePoint();
  const executor = new FakeExecutor();
  const events: DeepScanLogEvent[] = [];
  const preserved = Promise.withResolvers<DeepScanRunState>();
  const releasePreservation = Promise.withResolvers<void>();
  const coordinator = createCoordinator(fixture, store, executor, {
    log: (event) => events.push(event),
    threadId: "checkpoint-owner",
    onStopped: async () => {
      const worker = [...store.workers.values()].find(
        (worker) => worker.kind === "discovery",
      );
      const result = await readJson(worker!.artifactDir, "result.json");
      assert.equal(worker!.status, "canceled");
      preserved.resolve(result);
      await releasePreservation.promise;
    },
  });
  coordinator.start();
  await store.discoverySuccess.entered;

  // The real cancel command persists this state before signaling the coordinator.
  store.run.status = "canceled";
  for (const worker of store.workers.values()) worker.status = "canceled";
  coordinator.cancel("fixture persisted cancellation");
  store.discoverySuccess.release();

  let terminalSettled = false;
  const terminalPromise = coordinator
    .wait(undefined, 5_000)
    .then((state: DeepScanRunState) => {
      terminalSettled = true;
      return state;
    });
  assert.equal((await preserved.promise).scanId, fixture.run.scanId);
  await Promise.resolve();
  assert.equal(
    terminalSettled,
    false,
    "terminal waiters must not outrun stopped-result preservation",
  );
  releasePreservation.resolve();
  const terminal = await terminalPromise;
  assert.equal(terminal?.status, "canceled");
  assert.ok(
    events.some((event) => event.event === "coordinator_cleanup_settled"),
  );
  assert.equal(
    events.some(
      (event) =>
        event.event === "discovery_accepted" ||
        event.event === "worker_succeeded",
    ),
    false,
  );
  await assertCanceledWorkerReceipts(
    fixture.run.workerUsageDirectory!,
    events,
    false,
  );
  const worker = [...store.workers.values()].find(
    (worker) => worker.kind === "discovery",
  );
  const result = await readJson(worker!.artifactDir, "result.json");
  assert.equal(
    result.scanId,
    fixture.run.scanId,
    "cancellation must retain saved worker output",
  );
  await assert.rejects(
    readFile(
      path.join(
        fixture.run.scanDir,
        "artifacts",
        "deep_discovery",
        "coordinator-manifest.json",
      ),
    ),
    { code: "ENOENT" },
  );
}

test("shutdown reaches both generations when a replacement starts before cleanup", async () => {
  const { fixture, store } = await coordinatorFixture();
  const registry = new DeepScanCoordinatorRegistry();
  const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
  const start = (coordinatorGeneration: number) =>
    registry.start({
      ...fixture,
      run: { ...fixture.run, coordinatorGeneration },
      store,
      executor,
    });
  const first = start(2);
  await executor.discoveryStarted.promise;
  const replacement = start(3);
  assert.equal(start(2), replacement);
  registry.shutdown("mcp_transport_closed");
  try {
    assert.equal((await first.wait(undefined, 5000))?.status, "canceled");
    assert.equal((await replacement.settled()).status, "canceled");
  } finally {
    first.cancel("test cleanup");
    await first.settled();
  }
});

test("external failure stops the worker and evicts its coordinator without repeating the write", async () => {
  const { fixture, store } = await coordinatorFixture();
  const registry = new DeepScanCoordinatorRegistry();
  const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
  const options = { ...fixture, store, executor, clock: immediateClock };
  const live = registry.start(options);
  await executor.discoveryStarted.promise;
  assert.equal(registry.start(options), live);
  const message = "already persisted by fail-scan";
  const { scanId } = fixture.run;
  store.run.status = "failed";
  store.run.error = message;
  registry.get(scanId)!.failExternallyPersisted(message);
  const terminal = await live.wait(undefined, 5000);
  assert.equal(terminal.status, "failed");
  assert.equal(terminal.error, message);
  assert.equal(executor.runningDiscovery, 0);
  assert.equal(registry.get(scanId), undefined);
  assert.deepEqual(store.failureMessages, []);
});

for (const status of ["failed", "canceled"] as const) {
  test(`a failed preservation persists the full diagnostic for a ${status} parent`, async () => {
    const { fixture, store } = await coordinatorFixture();
    const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
    const original = "worker failure " + "x".repeat(2350);
    const failure = "publication failure " + "y".repeat(2400);
    const events: DeepScanLogEvent[] = [];
    const coordinator = startCoordinator(fixture, store, executor, {
      threadId: "owner",
      log: (event) => events.push(event),
      onStopped: async () => {
        throw new Error(failure);
      },
    });
    await executor.discoveryStarted.promise;
    store.run.status = status;
    if (status === "failed") {
      store.run.error = original;
      coordinator.failExternallyPersisted("stale local error");
    } else coordinator.cancel("saved cancellation");
    const terminal = await coordinator.wait(undefined, 5000);
    assert.equal(terminal.status, status);
    const message = "Saved result publication failed: " + failure;
    assert.deepEqual(store.publicationFailureMessages, [message]);
    assert.equal(
      terminal.error,
      status === "failed"
        ? message + "\nOriginal Deep Scan failure:\n" + original
        : message,
    );
    assert.ok(
      events.some((e) => e.event === "coordinator_result_preservation_failed"),
    );
  });
}

async function testTerminalReadFailureIsNotRecordedAsPublicationFailure() {
  const { fixture, store } = await coordinatorFixture();
  const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
  const publicationAttempts = mock.fn(async () => {});
  const coordinator = createCoordinator(fixture, store, executor, {
    threadId: "checkpoint-owner",
    onStopped: publicationAttempts,
  });
  coordinator.start();
  await executor.discoveryStarted.promise;
  store.run.status = "failed";
  store.run.error = "original worker failure diagnostic";
  store.failNextTerminalGet = true;
  coordinator.failExternallyPersisted(store.run.error);

  const terminal = await coordinator.wait(undefined, 5_000);

  assert.equal(terminal?.error, "original worker failure diagnostic");
  assert.equal(publicationAttempts.mock.callCount(), 0);
  assert.deepEqual(store.publicationFailureMessages, []);
}

const busy = "database is locked";

async function testCoordinatorHeartbeatsStopAfterOwnershipChanges() {
  const fixture = await fixtureRun(twoRunConfig());
  const run = {
    ...fixture.run,
    coordinatorGeneration: 2,
    updatedAt: new Date().toISOString(),
  };
  const store = new FakeStore(run);
  const heartbeatCoordinator = mock.fn(async () => {});
  store.heartbeatCoordinator = heartbeatCoordinator;
  const reported: DeepScanLogEvent["reason"][] = [];
  let reads = 0;
  store.get = async () => {
    reads += 1;
    if (reads === 1) throw new Error(busy);
    if (reads === 3) store.run = { ...store.run, coordinatorGeneration: 3 };
    if (reads >= 4)
      store.run = {
        ...store.run,
        status: "succeeded",
        terminalReason: "capped",
      };
    return structuredClone(store.run);
  };
  const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
  const registry = new DeepScanCoordinatorRegistry();
  const coordinator = registry.start({
    run,
    store,
    executor,
    pluginRoot: fixture.pluginRoot,
    clock: immediateClock,
    threadId: "thread-fixture",
    heartbeatIntervalMs: 5,
    log: ({ event, reason }: DeepScanLogEvent) => {
      if (event === "coordinator_terminal") reported.push(reason);
    },
  });
  coordinator.start();
  const current = await coordinator.wait(undefined, 2_000);
  assert.deepEqual(reported, ["capped"]);
  await eventually(() => executor.runningDiscovery === 0);
  await new Promise((resolve) => setTimeout(resolve, 25));

  assert.equal(
    heartbeatCoordinator.mock.callCount(),
    3,
    "heartbeat writes continue until a newer generation is confirmed",
  );
  assert.equal(
    reads,
    4,
    "a failed ownership read must not be treated as lease loss",
  );
  assert.equal(current?.status, "succeeded");
  assert.equal(current?.coordinatorGeneration, 3);
  assert.equal(
    store.failureMessages.length,
    0,
    "a stale coordinator must never fail the new owner",
  );
}

async function testCoordinatorHeartbeatsContinueDuringBlockedOwnershipRead() {
  const fixture = await fixtureRun(twoRunConfig());
  const run = { ...fixture.run, coordinatorGeneration: 2 };
  const store = new FakeStore(run);
  const ownershipRead = Promise.withResolvers<void>();
  let heartbeats = 0;
  let reads = 0;
  store.heartbeatCoordinator = async () => {
    heartbeats += 1;
  };
  store.get = async () => {
    reads += 1;
    await ownershipRead.promise;
    return structuredClone(store.run);
  };
  const coordinator = new DeepScanCoordinatorRegistry().start({
    run,
    store,
    executor: new FakeExecutor({ blockDiscoveryAfterCalls: 0 }),
    pluginRoot: fixture.pluginRoot,
    clock: immediateClock,
    threadId: "thread-fixture",
    heartbeatIntervalMs: 5,
  });

  try {
    await eventually(() => heartbeats >= 3);
    assert.equal(reads, 1, "only one ownership read may remain blocked");
  } finally {
    ownershipRead.resolve();
    coordinator.cancel("blocked ownership test completed");
    await coordinator.settled();
  }
}

async function expiredObserver(
  t: TestContext,
  checkFreshTarget?: CoordinatorOptions["checkFreshTarget"],
) {
  const { fixture, store } = await coordinatorFixture();
  store.run.updatedAt = "2000-01-01T00:00:00Z";
  const observer = new DeepScanRemoteCoordinator({
    run: store.run,
    registry: new DeepScanCoordinatorRegistry(),
    options: {
      store,
      executor: new FakeExecutor(),
      checkFreshTarget,
      pluginRoot: fixture.pluginRoot,
      threadId: "owner",
    },
  });
  const expired = Date.now() + 60_000;
  t.mock.method(Date, "now", () => expired);
  return { store, observer };
}

test("a remote takeover checks the selected target against the claimed workbench", async (t) => {
  let database: string | undefined;
  const { store, observer } = await expiredObserver(
    t,
    async (_run, _signal, file) => {
      database = file;
    },
  );
  const workbenchDatabasePath = path.join(
    store.run.scanDir,
    "workbench.sqlite3",
  );
  store.claimCoordinator = async () => ({
    acquired: true,
    run: { ...store.run, quotaResumed: true },
    workbenchDatabasePath,
  });
  const result = await observer.wait(AbortSignal.timeout(10_000));
  assert.equal(result.status, "succeeded", result.error);
  assert.equal(database, workbenchDatabasePath);
});

test("a remote waiter survives a locked poll, a locked claim, and a lost race with cancellation", async (t) => {
  const { store, observer } = await expiredObserver(t);
  let reads = 0,
    claims = 0;
  store.get = async () => {
    if (++reads === 1 || reads === 4) throw new Error(busy);
    return structuredClone(store.run);
  };
  store.claimCoordinator = async () => {
    if (++claims === 1) throw new Error(busy);
    store.run.status = "canceled";
    throw new Error("Only a running Deep Scan can update orchestration state.");
  };
  assert.equal(
    (await observer.wait(AbortSignal.timeout(10_000))).status,
    "canceled",
  );
  assert.equal(claims, 2);
});

test("a denied claim returns a newly terminal run but rejects a running scan", async (t) => {
  const { store, observer } = await expiredObserver(t);
  const denial = new Error(
    "Deep Scan orchestration is owned by another continuation.",
  );
  store.claimCoordinator = async () => {
    throw denial;
  };
  await assert.rejects(observer.wait(AbortSignal.timeout(0)), denial);
  store.claimCoordinator = async () => {
    store.run.status = "succeeded";
    throw denial;
  };
  assert.equal(
    (await observer.wait(AbortSignal.timeout(0))).status,
    "succeeded",
  );
  store.get = async () => {
    throw denial;
  };
  await assert.rejects(observer.wait(AbortSignal.timeout(0)), denial);
});

test("a live claim suppresses further claims while its SQLite heartbeat is stale", async (t) => {
  const { store, observer } = await expiredObserver(t);
  const claim = t.mock.method(store, "claimCoordinator", async () => ({
    acquired: false,
    run: store.run,
  }));
  for (let i = 0; i < 2; i++) {
    const signal = AbortSignal.timeout(0);
    await assert.rejects(observer.wait(signal), { name: "AbortError" });
    assert.ok(signal.aborted);
    assert.equal(claim.mock.callCount(), 1);
  }
});

async function testStaleMutationObservesReplacement() {
  const fixture = await fixtureRun(twoRunConfig());
  const run = { ...fixture.run, coordinatorGeneration: 2 };
  const store = new FakeStore(run);
  store.startDiscovery = async () => {
    throw new Error(
      "Deep Scan coordinator lease belongs to a newer generation.",
    );
  };
  let reads = 0;
  store.get = async () => {
    reads += 1;
    store.run =
      reads === 1
        ? { ...store.run, coordinatorGeneration: 3 }
        : {
            ...store.run,
            coordinatorGeneration: 3,
            status: "succeeded",
            terminalReason: "capped",
          };
    return structuredClone(store.run);
  };
  const coordinator = new DeepScanCoordinatorRegistry().start({
    run,
    store,
    executor: new FakeExecutor(),
    pluginRoot: fixture.pluginRoot,
    clock: immediateClock,
    threadId: "thread-fixture",
    heartbeatIntervalMs: 60_000,
  });

  const terminal = await coordinator.wait(undefined, 2_000);

  assert.equal(terminal?.status, "succeeded", terminal?.error);
  assert.equal(terminal?.coordinatorGeneration, 3);
  assert.equal(
    store.failureMessages.length,
    0,
    "a fenced mutation must observe rather than fail the replacement",
  );
}

for (const point of ["progress", "failure write", "retried finish"]) {
  test(`after ownership changes during ${point}, a locked read cannot authorize a stale failure`, async () => {
    const { fixture, store } = await coordinatorFixture();
    const run = { ...fixture.run, coordinatorGeneration: 2 };
    store.run.coordinatorGeneration = 2;
    const replacement = { ...run, coordinatorGeneration: 3 };
    const stale = new Error(
      "Deep Scan coordinator lease belongs to a newer generation.",
    );
    let failures = 0,
      finishes = 0,
      reads = 0;
    const progressAcks: unknown[] = [];
    const persisted = new WorkbenchDeepScanStore(
      async (command: string, fields: Record<string, unknown>) => {
        switch (command) {
          case "claim-deep-scan-coordinator":
            return { deepScan: run, coordinatorDisposition: "claimed" };
          case "update-progress":
            progressAcks.push(fields.ackOnly);
            if (point === "failure write") throw new Error("original failure");
            throw stale;
          case "finish-deep-scan":
            if (++finishes === 1) throw new Error(busy);
            throw stale;
          case "fail-deep-scan":
            failures++;
            throw stale;
          case "get-deep-scan":
            if (point === "failure write" && failures === 0)
              throw new Error(busy);
            if (++reads === 1) return { deepScan: replacement };
            if (reads === 2) throw new Error(busy);
            return {
              deepScan: {
                ...replacement,
                status: "succeeded",
                terminalReason: "capped",
              },
            };
          default:
            throw new Error(command);
        }
      },
    );
    const threadId = "owner";
    await persisted.claimCoordinator({ scanId: run.scanId, threadId });
    store.fail = persisted.fail.bind(persisted);
    store.get = persisted.get.bind(persisted);
    if (point === "retried finish")
      store.finish = persisted.finish.bind(persisted);
    else store.startDiscovery = persisted.startDiscovery.bind(persisted);
    const registry = new DeepScanCoordinatorRegistry();
    const coordinator = registry.start({
      run,
      store,
      executor: new FakeExecutor(),
      pluginRoot: fixture.pluginRoot,
      threadId,
      heartbeatIntervalMs: 60_000,
    });
    const terminal = await coordinator.wait(undefined, 5_000);
    assert.equal(terminal.status, "succeeded", terminal.error);
    assert.equal(terminal.coordinatorGeneration, 3);
    assert.equal(registry.get(run.scanId), undefined);
    assert.equal(persisted.coordinatorGeneration(run.scanId), undefined);
    assert.deepEqual(progressAcks, point === "retried finish" ? [] : [true]);
    assert.equal(failures, point === "failure write" ? 1 : 0);
    assert.equal(finishes, point === "retried finish" ? 2 : 0);
  });
}

async function snapshotForRestart(store: FakeStore) {
  store.run = {
    ...(await store.get()),
    dedupInputs: store.iterations.flatMap(iterationInputs),
  };
  for (const worker of discoveries(store))
    await rm(worker.promptPath, { force: true });
}

async function interruptSecondWorker(config: Partial<DeepScanConfig> = {}) {
  const fixture = await fixtureRun({
    stopAfterNoNew: 2,
    maxDiscoveryRuns: 3,
    ...config,
  });
  const store = new FakeStore({
    ...fixture.run,
    createdAt: new Date(immediateClock.now()).toISOString(),
    coordinatorGeneration: 2,
  });
  const executor = new FakeExecutor({
    blockDiscoveryAfterCalls: 1,
    discoveryCandidateId: "retained",
  });
  const original = startCoordinator(fixture, store, executor, {
    run: store.run,
  });
  await eventually(
    () => executor.discoveryCalls === 2 && executor.runningDiscovery === 1,
  );
  original.cancel("mcp server process restarted");
  await original.settled();
  assert.equal(store.run.status, "running");
  assert.deepEqual(
    discoveries(store).map((w) => w.status),
    ["succeeded", "canceled"],
  );
  await snapshotForRestart(store);
  return { fixture, store };
}

test("a restarted coordinator claims its handoff token and publishes accepted work after the worker prompts were removed", async () => {
  const { fixture, store } = await interruptSecondWorker();
  const [accepted] = discoveries(store);
  const result = accepted.resultManifestPath!;
  const bytes = await readFile(result);
  const handoffClaimToken = randomUUID();
  const claims: (string | undefined)[] = [];
  store.claimCoordinator = async (input) => {
    claims.push(input?.handoffClaimToken);
    store.run.coordinatorGeneration = 3;
    return { acquired: true, run: structuredClone(store.run) };
  };
  const executor = new FakeExecutor();
  const { drafts, onComplete } = captureDrafts();
  const registry = new DeepScanCoordinatorRegistry();
  const { coordinator, joined } = await startOrJoinDeepScanCoordinator({
    run: store.run,
    registry,
    options: {
      store,
      executor,
      onComplete,
      pluginRoot: fixture.pluginRoot,
      clock: immediateClock,
      threadId: "owner",
      handoffClaimToken,
    },
  });
  assert.equal(joined, false);
  const terminal = await coordinator.wait(undefined, 5_000);
  assert.equal(terminal?.status, "succeeded", terminal?.error);
  assert.deepEqual(claims, [handoffClaimToken]);
  assert.deepEqual(
    executor.attempts.map((a) => a.label),
    ["discovery-0003"],
  );
  assert.deepEqual(
    store.iterations.map((i) => i.workerIds.length),
    [1, 1],
  );
  assert.deepEqual(
    drafts[0].findings.map((f) => f.provenance.candidateId),
    ["retained"],
  );
  assert.deepEqual(await readFile(result), bytes);
  assert.equal(registry.get(store.run.scanId), undefined);
});

for (const { budget, config, age, remaining } of [
  { budget: "default", config: {}, age: 96 * 3600_000 - 50, remaining: 50 },
  {
    budget: "explicit",
    config: { maxTimeHours: 2.5 },
    age: 2.5 * 3600_000,
    remaining: 0,
  },
]) {
  test(`the resumed ${budget} deadline charges elapsed time and retains the earlier result`, async (t) => {
    const { fixture, store } = await interruptSecondWorker(config);
    const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
    const { drafts, onComplete } = captureDrafts();
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const coordinator = startCoordinator(fixture, store, executor, {
      run: store.run,
      onComplete,
      clock: { ...immediateClock, now: () => immediateClock.now() + age },
    });
    if (remaining) {
      await executor.discoveryStarted.promise;
      const { signal } = executor.attempts[0];
      t.mock.timers.tick(remaining - 1);
      assert.equal(signal.aborted, false);
      t.mock.timers.tick(1);
      assert.equal(signal.aborted, true);
    }
    const terminal = await coordinator.wait();
    assert.equal(terminal.terminalReason, "capped", terminal.error);
    assert.equal(executor.discoveryCalls, remaining ? 1 : 0);
    assert.deepEqual(
      drafts[0].findings.map((f) => f.provenance.candidateId),
      ["retained"],
    );
  });
}

test("recovery skips an unfinished reducer and scopes publication without rewriting committed reports", async () => {
  const fixture = await fixtureRun(twoRunConfig({ workers: 2 }));
  fixture.run.includePaths = ["api", "background jobs"];
  const store = new FakeStore(fixture.run);
  store.iterationResponseGate = Promise.withResolvers<void>();
  const original = startCoordinator(fixture, store, {
    async run(request) {
      const { workerLabel } = await promptContext(request.promptPath);
      const file =
        workerLabel === "discovery-0001"
          ? "background jobs/job.py"
          : "private/secret.py";
      const draft = standardScanDraft(store.run.scanId, file, workerLabel);
      draft.findings[0].locations[0].path = file;
      await writeJson(
        path.join(request.workingDirectory, "result.json"),
        draft,
      );
      return { threadId: randomUUID() };
    },
  });
  await store.iterationCommitted.promise;
  original.cancel("mcp server process restarted");
  store.iterationResponseGate.resolve();
  await original.settled();
  const committed = store.iterations[0].resultPath;
  assert.equal((await readJson(committed)).findings.length, 2);
  const files = [
    committed,
    ...discoveries(store).map((w) => w.resultManifestPath!),
  ];
  const bytes = () => Promise.all(files.map((f) => readFile(f)));
  const before = await bytes();
  const unstarted: TestWorker = {
    ...rejectedWorker(path.join(deepRoot(fixture), "dedup", "dedup-9999")),
    attempt: 0,
    kind: "dedup",
  };
  store.workers.set(unstarted.id, unstarted);
  await snapshotForRestart(store);
  const executor = new FakeExecutor();
  const { drafts, onComplete } = captureDrafts();
  const terminal = await runCoordinator(fixture, store, executor, {
    run: store.run,
    onComplete,
  });
  assert.equal(terminal?.status, "succeeded", terminal?.error);
  assert.equal(store.iterations.length, 1);
  assert.equal(executor.discoveryCalls, 0);
  assert.deepEqual(
    drafts[0].findings.map((f) => f.locations[0].path),
    ["background jobs/job.py"],
  );
  assert.deepEqual(await bytes(), before);
});

test("the persisted error limit stops dispatch even after prompts were deleted", async () => {
  const { store, fixture } = await coordinatorFixture({
    stopAfterConsecutiveErrors: 2,
    maxDiscoveryRuns: 2,
  });
  Object.assign(store.run, {
    consecutiveErrors: 2,
    dispatchedCount: 1,
    workers: [
      {
        ...rejectedWorker(path.join(fixture.run.scanDir, "failed")),
        error: "transient_error: persisted worker failure",
      },
    ],
  });
  const executor = new FakeExecutor();
  const terminal = await runCoordinator(fixture, store, executor, {
    run: store.run,
  });
  assert.equal(terminal?.status, "failed");
  assert.match(
    terminal.error!,
    /2 consecutive unsuccessful discovery workers.*persisted worker failure/s,
  );
  assert.equal(executor.discoveryCalls, 0);
});

async function testRestartRestoresDispatchOrderAfterMixedResults(
  limit: number,
) {
  const { fixture, store } = await coordinatorFixture({
    workers: 2,
    maxDiscoveryRuns: 2,
    stopAfterConsecutiveErrors: limit,
  });
  const [first, second] = ["discovery-0001", "discovery-0002"].map((label) =>
    rejectedWorker(path.join(deepRoot(fixture), "workers", label)),
  );
  const persisted = [second, first];
  first.error = "transient_error: first scan finished last";
  second.status = "succeeded";
  second.mergeState = "buffered";
  second.completionSequence = 1;
  second.resultManifestPath = path.join(second.artifactDir, "result.json");
  await mkdir(second.artifactDir, { recursive: true });
  await writeJson(
    second.resultManifestPath,
    standardScanDraft(fixture.run.scanId, "issue", "discovery-0002"),
  );
  for (const worker of persisted) store.workers.set(worker.id, worker);
  Object.assign(store.run, {
    workers: persisted,
    consecutiveErrors: 1,
    dispatchedCount: 2,
  });
  const executor = new FakeExecutor();
  const terminal = await runCoordinator(fixture, store, executor, {
    run: store.run,
  });
  assert.equal(
    terminal?.status,
    limit === 1 ? "failed" : "succeeded",
    terminal?.error,
  );
  assert.equal(store.iterations[0].consecutiveErrors, limit === 1 ? 1 : 0);
  assert.deepEqual(store.iterations[0].workerIds, [second.id]);
  assert.equal(executor.discoveryCalls, 0);
}

const usageLimit = "You’ve hit your usage limit. Try again later.";
const policy = "The input was rejected by the content policy.";
const billing = "Quota exceeded. Check your plan and billing details.";

for (const status of ["canceled", "failed", "replaced"] as const)
  test(`a ${status} coordinator stops pending refusal checks after quota`, async () => {
    const { fixture, store } = await coordinatorFixture({ workers: 1 });
    store.run.coordinatorGeneration = 2;
    const lookup = Promise.withResolvers<AbortSignal>();
    const coordinator = startCoordinator(
      fixture,
      store,
      {
        async run(request) {
          const quota = codexWorkerTurnError(usageLimit);
          request.onNonRetryableError?.(quota);
          lookup.resolve(request.refusalSignal!);
          await once(request.refusalSignal!, "abort");
          throw quota;
        },
      },
      {
        run: store.run,
        threadId: "owner",
        observeReplacement: async (next, signal) => {
          signal.throwIfAborted();
          return { ...next, status: "succeeded" };
        },
      },
    );
    const signal = await lookup.promise;
    assert.equal(signal.aborted, false);
    if (status === "canceled") coordinator.cancel("stop");
    if (status === "failed") {
      store.run.status = status;
      store.run.error = "stop";
      coordinator.failExternallyPersisted("stop");
    }
    if (status === "replaced") {
      store.run.coordinatorGeneration++;
      await coordinator.renewHeartbeat();
    }
    assert.equal(signal.aborted, true);
    const terminal = await coordinator.settled();
    assert.equal(terminal.status, status === "replaced" ? "succeeded" : status);
    if (status === "failed") assert.equal(terminal.error, "stop");
    assert.deepEqual(store.failureMessages, []);
  });

for (const source of [
  "callback",
  "exception",
  "parent",
  "writer",
  "failed write",
]) {
  test(`a permanent denial beats a usage-limit stop (${source})`, async () => {
    const { fixture, store } = await coordinatorFixture({
      workers: 2,
      maxDiscoveryRuns: 2,
    });
    const siblingReady = Promise.withResolvers<void>();
    const permanent =
      source === "writer"
        ? new ConfirmedWriterUnavailableError("Draft writer denied.")
        : codexWorkerTurnError(policy);
    if (source === "failed write") {
      const update = store.updateWorker.bind(store);
      store.updateWorker = async (worker) => {
        if (worker.terminalFailure && worker.error === permanent.message)
          throw new Error("worker state unavailable");
        return update(worker);
      };
    }
    const terminal = await runCoordinator(fixture, store, {
      async readParentRefusal() {
        return source === "parent" ? permanent.message : undefined;
      },
      async run(request) {
        const { workerLabel } = await promptContext(request.promptPath);
        if (workerLabel === "discovery-0001") {
          await siblingReady.promise;
          const quota = codexWorkerTurnError(usageLimit);
          request.onNonRetryableError?.(quota);
          throw quota;
        }
        siblingReady.resolve();
        await once(request.signal, "abort");
        if (source === "parent") request.signal.throwIfAborted();
        if (source === "callback" || source === "failed write")
          request.onNonRetryableError?.(permanent);
        throw permanent;
      },
    });
    assert.equal(terminal?.status, "failed", terminal?.error);
    if (source === "failed write")
      assert.match(
        terminal.error ?? "",
        /content policy.*worker state unavailable/s,
      );
    else assert.equal(terminal.error, permanent.message);
  });
}

const submitReview: CodexWorkerExecutor["run"] = async ({
  promptPath,
  workingDirectory,
}) => {
  const { scanId, workerLabel } = await promptContext(promptPath);
  const draft = standardScanDraft(scanId, "candidate-1", workerLabel);
  draft.findings[0].title = workerLabel;
  draft.findings[0].codeEvidence = [
    {
      id: "lookup",
      label: "Lookup",
      explanation: "Lookup site",
      path: "fixture.py",
      startLine: 1,
      code: "lookup(id)",
    },
  ];
  await writeJson(path.join(workingDirectory, "result.json"), draft);
  return { threadId: randomUUID() };
};

for (const [first, second, expected] of [
  [usageLimit, policy, policy],
  [policy, usageLimit, policy],
  [usageLimit, billing, billing],
  [policy, billing, policy],
  [usageLimit, "You’ve hit your usage limit for this model.", usageLimit],
]) {
  test(`concurrent comparison failures preserve the first terminal cause: ${first} / ${second}`, async () => {
    const { fixture, store } = await coordinatorFixture({
      workers: 3,
      maxDiscoveryRuns: 3,
    });
    const failures = [first, second];
    const ready = Promise.withResolvers<void>();
    // Keep receipt I/O from reordering the two concurrent responses.
    store.run.workerUsageDirectory = undefined;
    const terminal = await runCoordinator(
      fixture,
      store,
      {
        run: submitReview,
        async compareFindings(_prompt, _cwd, _signal, schema) {
          if (!("reviews" in (schema.properties as object)))
            return JSON.stringify({ uncertain: [0, 1, 2], defects: [] });
          const reason = failures.shift()!;
          if (!failures.length) ready.resolve();
          await ready.promise;
          throw codexWorkerTurnError(reason);
        },
      },
      { run: store.run },
    );
    const pause = expected === usageLimit;
    assert.equal(terminal?.status, pause ? "interrupted" : "failed");
    assert.equal(terminal.error, expected);
    assert.deepEqual(
      store.iterations.map((row) => row.workerIds.length),
      pause ? [] : [3],
    );
  });
}

for (const mode of [
  "quota",
  "deadline",
  "expired-quota",
  "sdk-quota",
  "billing",
] as const)
  test(`${mode} during comparison preserves accepted reviews`, async (t) => {
    const { fixture, store } = await coordinatorFixture(
      twoRunConfig({ workers: 2 }),
    );
    const { drafts, onComplete } = captureDrafts();
    const expired = mode === "expired-quota";
    const fatal = mode === "sdk-quota" || mode === "billing";
    const message = mode === "billing" ? billing : usageLimit;
    if (mode === "deadline") t.mock.timers.enable({ apis: ["setTimeout"] });
    let comparisons = 0;
    store.run.sdkOwnsCompletion = mode === "sdk-quota";
    store.run.createdAt = new Date(immediateClock.now()).toISOString();
    const executor: CodexWorkerExecutor = {
      run: submitReview,
      async compareFindings(_prompt, _cwd, signal) {
        comparisons++;
        if (expired || (mode !== "deadline" && comparisons === 1))
          throw codexWorkerTurnError(message);
        if (mode === "deadline") t.mock.timers.tick(500);
        signal.throwIfAborted();
        return JSON.stringify({
          uncertain: [],
          defects: [
            {
              path: "fixture.py",
              operation: "query",
              failure: "check",
              reports: [0, 1].map((id) => ({ id, evidence: 0 })),
            },
          ],
        });
      },
    };
    let terminal = await runCoordinator(fixture, store, executor, {
      run: store.run,
      onComplete,
      ...(mode === "deadline" && { discoveryTimeoutMs: 500 }),
    });
    const resume = mode === "quota" || expired;
    if (resume) {
      assert.equal(terminal?.status, "interrupted");
      assert.equal(store.iterations.length, 0);
      assert.equal(drafts.length, 0);
      await store.reopen();
      store.run.error = undefined;
      terminal = await runCoordinator(fixture, store, executor, {
        run: store.run,
        onComplete,
        ...(expired && { discoveryTimeoutMs: 0 }),
      });
    }
    assert.equal(comparisons, resume ? 2 : 1);
    assert.equal(discoveries(store).length, 2);
    assert.equal(store.iterations.length, 1);
    assert.equal(store.iterations[0].workerIds.length, 2);
    assert.equal(
      terminal?.status,
      fatal ? "failed" : "succeeded",
      terminal?.error,
    );
    const checkpoint = await readJson(store.iterations[0].resultPath);
    assert.equal(checkpoint.findings.length, fatal || expired ? 2 : 1);
    if (fatal) assert.equal(terminal.error, message);
    if (expired) {
      assert.equal(terminal.terminalReason, "capped");
      assert.equal(drafts[0].findings.length, 2);
      assert.match(
        drafts[0].scope?.limitations?.join(" ") ?? "",
        /usage limit/,
      );
    }
  });

async function pendingPause() {
  const { fixture, store } = await coordinatorFixture();
  const run = { ...store.run, error: usageLimit, coordinatorGeneration: 2 };
  const start = (options: Partial<CoordinatorOptions> = {}) =>
    startCoordinator(fixture, store, new FakeExecutor(), {
      run,
      threadId: "owner",
      onStopped: async () => assert.fail("A pause cannot seal results"),
      ...options,
    });
  const paused: DeepScanRunState = {
    ...run,
    status: "interrupted",
    usagePause: {
      resumeAvailable: true,
      resumeGeneration: 2,
      discoveryDeadlineAt: "2000-01-01T00:00:00Z",
    },
  };
  return { store, run, start, paused };
}

for (const reader of ["cleanup", "heartbeat"])
  test(`a delayed quota reply follows the resumed owner (${reader})`, async () => {
    const observed = Promise.withResolvers<void>();
    const { store, start, paused } = await pendingPause();
    store.fail = async () => {
      store.run.coordinatorGeneration = 3;
      if (reader === "heartbeat") {
        const get = store.get.bind(store);
        store.get = async (...args) => {
          store.get = get;
          await observed.promise;
          return get(...args);
        };
      }
      return paused;
    };
    const coordinator = start({
      heartbeatIntervalMs: reader === "heartbeat" ? 10 : 60000,
      observeReplacement: async (next) => {
        observed.resolve();
        await new Promise((resolve) => setImmediate(resolve));
        return { ...next, status: "succeeded" };
      },
    });
    const terminal = await coordinator.wait(undefined, 5_000);
    assert.equal(terminal?.status, "succeeded");
    assert.equal(terminal.coordinatorGeneration, 3);
    assert.equal(terminal.usagePause, undefined);
  });

for (const outcome of ["takeover", "unavailable", "failed"])
  test(`a quota pause admits parent cancellation during cleanup (${outcome})`, async (t) => {
    const { store, run, start, paused } = await pendingPause();
    const reading = pausePoint();
    const takeover = outcome === "takeover";
    store.fail = async () => {
      store.run.coordinatorGeneration = 3;
      const get = store.get.bind(store);
      store.get = async (...args) => {
        await reading.pause();
        if (!takeover) throw new Error("cleanup unavailable");
        return get(...args);
      };
      if (takeover) {
        void coordinator.renewHeartbeat();
        await reading.entered;
      }
      return paused;
    };
    const observeReplacement = t.mock.fn(async () => run);
    const coordinator = start({ observeReplacement });
    await reading.entered;
    await new Promise((resolve) => setImmediate(resolve));
    const failed = outcome === "failed";
    const cancel = coordinator.cancelAfterPersistence(
      "stop",
      async () => {
        store.run.status = "canceled";
      },
      async () => ({
        status: failed ? "failed" : "running",
        failureMessage: "parent failed",
      }),
    );
    reading.release();
    const terminal = await cancel;
    assert.equal(observeReplacement.mock.callCount(), 0);
    assert.equal(store.run.status, failed ? "running" : "canceled");
    assert.equal(terminal.status, failed ? "failed" : "canceled");
    if (takeover) assert.equal(terminal.coordinatorGeneration, 3);
    assert.equal(
      terminal.error ?? undefined,
      failed ? "parent failed" : undefined,
    );
    assert.equal(terminal.usagePause, undefined);
  });

for (const confirmation of ["none", "retry", "cleanup"]) {
  test(`a pause retry must confirm the durable state (${confirmation})`, async () => {
    const { store, start } = await pendingPause();
    const persist = store.fail.bind(store);
    let attempts = 0;
    store.fail = async (...args) => {
      attempts++;
      if (
        confirmation === "cleanup" ||
        (confirmation === "retry" && attempts === 2)
      ) {
        await persist(...args);
        store.failNextTerminalGet = confirmation === "cleanup";
      }
      throw new Error("workbench unavailable");
    };
    const result = start().wait(undefined, 5_000);
    if (confirmation !== "none")
      assert.equal((await result)?.status, "interrupted");
    else
      await assert.rejects(
        result,
        new RegExp(`${store.run.scanId}.*workbench unavailable`),
      );
    assert.equal(attempts, 2);
  });
}

test("a result committed just before the deadline is included even when acceptance returns after it", async (t) => {
  const { fixture, store } = await coordinatorFixture({ maxDiscoveryRuns: 8 });
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const update = store.updateWorker.bind(store);
  store.updateWorker = async (input) => {
    const persisted = await update(input);
    if (input.status === "succeeded") t.mock.timers.tick(500);
    return persisted;
  };
  const { drafts, onComplete } = captureDrafts();
  const executor = new FakeExecutor({ discoveryCandidateId: "accepted" });
  const terminal = await runCoordinator(fixture, store, executor, {
    discoveryTimeoutMs: 500,
    onComplete,
  });
  assert.equal(terminal?.terminalReason, "capped", terminal?.error);
  assert.equal(executor.discoveryCalls, 1);
  assert.deepEqual(store.finishCalls[0].omittedWorkerIds, []);
  assert.deepEqual(
    drafts[0].findings.map((f) => f.provenance.candidateId),
    ["accepted"],
  );
});

async function testDiscoveryDeadlineWithoutAcceptedWorkersReturnsPartialEvidence(
  t: TestContext,
) {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { fixture, store } = await coordinatorFixture({
    stopAfterNoNew: 99,
    maxDiscoveryRuns: 8,
  });
  const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
  const { drafts: completedDrafts, onComplete } = captureDrafts();
  let lateRefusal = false;
  const coordinator = createCoordinator(
    fixture,
    store,
    {
      run(request) {
        request.signal.addEventListener(
          "abort",
          () => {
            lateRefusal = true;
            request.onNonRetryableError?.(
              codexWorkerTurnError("Request blocked by cyberPolicy."),
            );
          },
          { once: true },
        );
        return executor.run(request);
      },
    },
    {
      discoveryTimeoutMs: 500,
      onComplete,
    },
  );
  coordinator.start();
  await executor.discoveryStarted.promise;
  t.mock.timers.tick(500);

  const terminal = await coordinator.wait(undefined, 5_000);
  assert.equal(terminal?.status, "succeeded", terminal?.error);
  assert.equal(terminal?.terminalReason, "capped");
  assert.equal(lateRefusal, true);
  assert.equal(
    store.workerUpdates.some((update) => update.terminalFailure),
    false,
  );
  assert.equal(store.failureMessages.length, 0);
  assert.equal(store.finishCalls.length, 1);
  assert.equal(executor.runningDiscovery, 0);

  assert.deepEqual(completedDrafts[0].findings, []);

  assert.deepEqual(completedDrafts[0].reviewState.deferred, [
    {
      reason:
        "The configured discovery time limit elapsed before any source review completed.",
    },
  ]);
  assert.deepEqual(store.finishCalls[0].omittedWorkerIds, []);
  assert.equal(
    [...store.workers.values()].filter((worker) => worker.status === "canceled")
      .length,
    1,
  );
  assert.equal(store.iterations.length, 0);
}

test("a sub-millisecond limit can expire before the first dispatch", async () => {
  const { fixture, store } = await coordinatorFixture({ maxTimeHours: 1e-12 });
  fixture.run.createdAt = new Date(immediateClock.now() - 1).toISOString();
  const { drafts, onComplete } = captureDrafts();
  const terminal = await runCoordinator(fixture, store, new FakeExecutor(), {
    onComplete,
  });
  assert.equal(terminal?.terminalReason, "capped", terminal?.error);
  assert.deepEqual(drafts[0].findings, []);
  assert.equal(store.workers.size, 0);
});

async function testTerminalFailureStopsDispatchBeforeWorkerShutdown() {
  const { fixture, store } = await coordinatorFixture({
    workers: 2,
    stopAfterNoNew: 10,
    stopAfterConsecutiveErrors: 4,
    maxDiscoveryRuns: 10,
  });
  const normal = new FakeExecutor({
    blockDiscoveryAfterCalls: 2,
    discoveryCandidateId: "accepted-before-refusal",
  });
  const notified = Promise.withResolvers<void>();
  const shutdown = Promise.withResolvers<void>();
  const signals: AbortSignal[] = [];
  const sleeps: number[] = [];
  const message = "Request blocked by cyberPolicy.";
  const attempts: (string | undefined)[] = [];
  const terminal = runCoordinator(
    fixture,
    store,
    {
      async run(request) {
        signals.push(request.signal);
        // The first batch commits results. In the second batch the sibling waits for abort.
        if (signals.length >= 4) {
          attempts.push(request.resumeThreadId);
          await request.onThreadStarted?.("fixture-terminal-thread");
          if (attempts.length === 1)
            throw new Error("transient worker failure");
          const error = codexWorkerTurnError(message);
          request.onNonRetryableError?.(error);
          notified.resolve();
          await shutdown.promise;
          throw new Error("later cleanup failure");
        }
        return normal.run(request);
      },
    },
    { clock: recordingClock(sleeps), retryDelaysMs: [1], random: () => 0 },
  );
  try {
    await Promise.race([
      notified.promise,
      terminal.then(() => assert.fail("terminal failure was not reported")),
    ]);
    assert.ok(signals.slice(2).every((signal) => signal.aborted));
    const callsAtFailure = signals.length;
    assert.equal(store.iterations.length, 1);
    const checkpoint = store.iterations[0].resultPath;
    const committed = await readFile(checkpoint, "utf8");
    assert.match(committed, /accepted-before-refusal/);
    const [source] = store.workerUpdates.filter(
      (update) => update.terminalFailure,
    );
    assert.equal(source?.error, message);
    assert.equal(source.threadId, "fixture-terminal-thread");
    assert.equal(source.attempt, 2);
    assert.deepEqual(attempts, [undefined, "fixture-terminal-thread"]);

    const snapshot = await store.get();
    assert.equal(snapshot.error, message);
    const replacement = new FakeExecutor();
    const adopted = await runCoordinator(fixture, store, replacement, {
      run: snapshot,
    });
    assert.equal(adopted?.status, "failed");
    assert.equal(adopted.error, message);
    assert.equal(replacement.discoveryCalls, 0);
    shutdown.resolve();
    const result = await terminal;
    assert.equal(result?.status, "failed");
    assert.equal(result?.error, message);
    assert.equal(signals.length, callsAtFailure);
    assert.equal(store.workers.get(source.id)?.status, "failed");
    assert.deepEqual(
      store.workerUpdates.filter((update) => update.terminalFailure),
      [source],
    );
    assert.ok(
      [...store.workers.values()].some(
        (worker) => worker.status === "canceled",
      ),
    );
    assert.equal(store.finishCalls.length, 0);
    assert.equal(await readFile(checkpoint, "utf8"), committed);
    assert.deepEqual(sleeps, [1]);
  } finally {
    shutdown.resolve();
    await terminal;
  }
}

after(() => temporaryDirectories.cleanup());
test("Deep Scan lifecycle", testDeepScanLifecycle);
test(testWorkerUsageWithoutHostDirectory);
test(testSharedReceiptSurvivesWorkerRetry);
for (const limit of [1, 2])
  test(`restart replays mixed outcomes in dispatch order with error limit ${limit}`, () =>
    testRestartRestoresDispatchOrderAfterMixedResults(limit));
test(testDiscoveryAllocatesUniqueLabelsAfterRecovery);
test(testConcurrentCheckpointKeepsExistingIteration);
test(testDiscoveryWorkersKeepOneContextAfterPersistedUpdate);
test(testWorkerScopedCandidateSourceAggregation);
test(testDiscoveryPhasePersistenceFailureStopsDispatch);
test(testCancellationClearsRetryWait);
test(testCancellationAfterCommittedAggregateRemainsCanceled);
test(testRejectedFinishDoesNotOverwriteReplacementManifest);
test(testWaiterDetachAndCancellation);
test(testCancellationDropsUnvalidatedDiscoveryResult);
test(testDiscoveryAcceptanceFailureFinishesWorkerAsFailed);
test(testCancellationDuringDiscoveryAcceptanceRejectsLateSuccess);
test(testTerminalReadFailureIsNotRecordedAsPublicationFailure);
test(testCoordinatorHeartbeatsStopAfterOwnershipChanges);
test(testCoordinatorHeartbeatsContinueDuringBlockedOwnershipRead);
test(testStaleMutationObservesReplacement);
test(testDiscoveryDeadlineWithoutAcceptedWorkersReturnsPartialEvidence);
test(testTerminalFailureStopsDispatchBeforeWorkerShutdown);
