import assert from "node:assert/strict";
import { rm } from "node:fs/promises";
import test from "node:test";
import { setImmediate } from "node:timers/promises";
import { importSource } from "./import-module.ts";
import { readJson } from "./support/json.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const { WorkbenchDeepScanStore, parseDeepScan, isTransientPersistenceError } =
  await importSource("src/deep-scan/store.ts");
const scanId = "scan";
const workerId = "discovery";
const lease = { scanId, threadId: "owner", handoffClaimToken: "claim" };
const begin = { ...lease, scanRoot: "scans" };
const iteration = {
  scanId,
  id: "reducer",
  workerIds: [workerId],
  resultPath: "merged.json",
  noNewStreak: 2,
  consecutiveErrors: 0,
};
const config = {
  workers: 2,
  subagents: 0,
  stopAfterNoNew: 3,
  maxDiscoveryRuns: 20,
};
const state = (fields: Record<string, unknown> = {}) => ({
  deepScan: {
    scanId,
    status: "running",
    targetPath: "target",
    scope: ".",
    scanDir: "scans",
    config,
    dispatchedCount: 0,
    noNewStreak: 0,
    ...fields,
  },
});

test("reading an old run supplies the missing counters and keeps the original scope", () => {
  const paths = [" api ", "background jobs/café", "./literal/../path"];
  const run = parseDeepScan(
    state({
      includePaths: paths,
      filePaths: [],
      coordinatorGeneration: null,
      workers: null,
      dedupInputs: null,
    }),
  );
  assert.equal(run.config.stopAfterConsecutiveErrors, 3);
  assert.equal(run.config.maxTimeHours, undefined);
  assert.equal(run.consecutiveErrors, 0);
  assert.deepEqual(run.persistedWorkers, []);
  assert.deepEqual(run.persistedDedupInputs, []);
  assert.equal(run.coordinatorGeneration, undefined);
  assert.deepEqual(run.includePaths, paths);
  assert.deepEqual(run.filePaths, []);
  assert.equal(run.excludePaths, undefined);
});

test("rejects malformed state instead of resuming with unsafe limits or an expanded scope", () => {
  const parse = (fields: Record<string, unknown>) =>
    parseDeepScan(state(fields));
  assert.throws(
    () => parse({ config: null }),
    /did not return deepScan\.config/,
  );
  for (const field of ["includePaths", "filePaths", "excludePaths"])
    for (const value of [null, ["api", 1]])
      assert.throws(() => parse({ [field]: value }), new RegExp(field));
  assert.throws(
    () => parse({ status: "retired" }),
    /Unsupported Deep Scan status: retired/,
  );
  assert.throws(() => parse({ consecutiveErrors: -1 }), /consecutiveErrors/);
  for (const [name, value] of [
    ["stopAfterConsecutiveErrors", 0],
    ["maxDiscoveryRuns", 0],
    ["maxTimeHours", 0],
    ["maxTimeHours", 96.01],
    ["maxTimeHours", "2.5"],
  ] as const)
    assert.throws(
      () => parse({ config: { ...config, [name]: value } }),
      new RegExp(name),
    );
  assert.equal(
    parse({ config: { ...config, maxTimeHours: 96 } }).config.maxTimeHours,
    96,
  );
});

test("worker updates select the requested ID and distinguish a missing legacy counter from an invalid one", async () => {
  const update = {
    scanId,
    id: workerId,
    kind: "discovery",
    status: "succeeded",
    promptPath: "prompt",
    artifactDir: "output",
    attempt: 1,
  };
  const workers = [
    null,
    { id: "unrelated" },
    {
      ...update,
      mergeState: "buffered",
      sdkThreadId: "resumed",
      completionSequence: 3,
    },
  ];
  let response = state({ workers });
  const store = new WorkbenchDeepScanStore(async () => response);
  const worker = await store.updateWorker(update);
  assert.equal(worker.id, workerId);
  assert.equal(worker.threadId, "resumed");
  assert.equal(worker.completionSequence, 3);
  assert.equal(worker.consecutiveErrors, undefined);
  response = state({ workers, consecutiveErrors: null });
  await assert.rejects(
    store.updateWorker(update),
    /invalid deepScan.consecutiveErrors/,
  );
});

test("a failed write releases queued progress and begin calls with the original claim", async () => {
  const gate = Promise.withResolvers<void>();
  const calls: string[][] = [];
  const store = new WorkbenchDeepScanStore(async (args: string[]) => {
    calls.push(args);
    if (calls.length === 1) {
      await gate.promise;
      throw new Error("write failed");
    }
    return { ...state(), startDisposition: "joined" };
  });
  const first = assert.rejects(
    store.updateProgress({ scanId, phase: "discovery" }),
    /write failed/,
  );
  const second = store.updateProgress({ ...lease, reviewItemsCompleted: 0 });
  const last = store.begin(begin);
  await setImmediate();
  assert.equal(calls.length, 1);
  gate.resolve();
  await Promise.all([first, second, last]);
  assert.deepEqual(
    calls.map((args) => args[0]),
    ["update-progress", "update-progress", "begin-deep-scan"],
  );
  for (const args of calls.slice(1))
    assert.equal(args[args.indexOf("--claim-token") + 1], "claim");
  assert.equal(
    calls[1]![calls[1]!.indexOf("--review-items-completed") + 1],
    "0",
  );
});

test(
  "an owner can renew its file lease while a store mutation is blocked",
  { timeout: 5_000 },
  async (t) => {
    const dir = await temporaryDirectory("deep-lease-");
    const gate = Promise.withResolvers<void>();
    t.after(async () => {
      gate.resolve();
      await rm(dir, { recursive: true, force: true });
    });
    const store = new WorkbenchDeepScanStore(async (args: string[]) => {
      if (args[0] === "update-progress") await gate.promise;
      else assert.equal(args[0], "claim-deep-scan-coordinator");
      return {
        ...state({ scanDir: dir, coordinatorGeneration: 2 }),
        coordinatorDisposition: "claimed",
      };
    });
    await store.claimCoordinator(lease);
    const write = store.updateProgress({ scanId, phase: "discovery" });
    const heartbeat = await store.heartbeatCoordinator(lease);
    assert.deepEqual(
      await readJson(
        dir,
        "artifacts",
        "deep_discovery",
        "coordinator-heartbeat-2.json",
      ),
      {
        coordinatorGeneration: 2,
        updatedAt: heartbeat.updatedAt,
      },
    );
    await assert.rejects(
      store.heartbeatCoordinator({ ...lease, handoffClaimToken: "other" }),
      /another continuation/,
    );
    gate.resolve();
    await write;
  },
);

const stale = "Deep Scan coordinator lease belongs to a newer generation.";
test("confirmed replacement through a read or a fenced write clears the generation sent on the next claim", async () => {
  let generation = 2;
  const store = new WorkbenchDeepScanStore(async (args: string[]) => {
    if (args[0] === "claim-deep-scan-coordinator")
      assert.ok(!args.includes("--coordinator-generation"));
    if (args[0] === "update-progress") throw new Error(stale);
    return {
      ...state({ coordinatorGeneration: generation }),
      coordinatorDisposition: "claimed",
    };
  });
  await store.claimCoordinator(lease);
  generation = 3;
  await store.get(scanId, lease.threadId);
  await store.claimCoordinator(lease);
  generation = 4;
  await assert.rejects(store.updateProgress({ scanId }), {
    name: "DeepScanOwnershipChangedError",
  });
  await store.claimCoordinator(lease);
});

test("a path resembling a stale-lease diagnostic cannot evict the current lease without confirmation", async () => {
  const denied = new Error("Permission denied: /fixture/" + stale + "/lock");
  let offline = false;
  const store = new WorkbenchDeepScanStore(async (args: string[]) => {
    if (args[0] === "update-progress") throw denied;
    if (args[0] === "get-deep-scan" && offline) throw new Error("read failed");
    return {
      ...state({ coordinatorGeneration: 2 }),
      coordinatorDisposition: "claimed",
    };
  });
  await store.claimCoordinator(lease);
  for (offline of [false, true]) {
    await assert.rejects(
      store.updateProgress({ scanId }),
      (error) => error === denied,
    );
    assert.equal(store.coordinatorGeneration(scanId), 2);
  }
});

test("the retry classifier recognizes nested contention and killed children but gives permanent errors precedence", () => {
  const timeout = { message: "workbench command timed out" };
  assert.equal(
    isTransientPersistenceError({ cause: { code: "SQLITE_LOCKED" } }),
    true,
  );
  assert.equal(
    isTransientPersistenceError({ killed: true, signal: "SIGTERM" }),
    true,
  );
  assert.equal(
    isTransientPersistenceError({
      stderr: "sqlite3.OperationalError: database is locked",
    }),
    true,
  );
  for (const cause of [
    { code: "ABORT_ERR" },
    { name: "AbortError" },
    { code: "SQLITE_CORRUPT" },
    { stderr: "database disk image is malformed" },
    { message: "attempt to write a readonly database" },
    { message: "no such table: deep_scan_workers" },
  ])
    assert.equal(
      isTransientPersistenceError({ ...timeout, cause }),
      false,
      JSON.stringify(cause),
    );
});

test("even a retryable command returns its original deterministic rejection after one attempt", async (t) => {
  const invalid = new Error(
    "Reducer must claim an ordered prefix of buffered discovery results.",
  );
  const command = t.mock.fn(async () => {
    throw invalid;
  });
  await assert.rejects(
    new WorkbenchDeepScanStore(command).recordIteration(iteration),
    (err) => err === invalid,
  );
  assert.equal(command.mock.callCount(), 1);
});

test("an exhausted retry reports the affected scan and reducer before accepting the queued progress", async (t) => {
  const message = "sqlite3.OperationalError: database is locked";
  const cause = Object.assign(new Error(message), {
    code: "SQLITE_BUSY",
    exitCode: 1,
    signal: "SIGTERM",
    killed: true,
    timeout: 30_000,
  });
  const calls: string[] = [];
  const operation = "record-deep-scan-iteration";
  const store = new WorkbenchDeepScanStore(async (args: string[]) => {
    calls.push(args[0]!);
    if (args[0] === operation) throw cause;
    return {};
  });
  const error = t.mock.method(console, "error", () => {});
  const details = {
    operation,
    scanId,
    workerId: iteration.id,
    attempts: 3,
    code: "SQLITE_BUSY",
    exitCode: 1,
    signal: "SIGTERM",
    killed: true,
    timeoutMs: 30_000,
  };
  await Promise.all([
    assert.rejects(store.recordIteration(iteration), {
      ...details,
      name: "DeepScanPersistenceError",
      message: /failed after 3 attempts.*database is locked/,
      cause,
    }),
    store.updateProgress({ scanId }),
  ]);
  assert.deepEqual(calls, [operation, operation, operation, "update-progress"]);
  assert.equal(error.mock.callCount(), 1);
  const event = JSON.parse(error.mock.calls[0]!.arguments[0]);
  assert.equal(event.event, "persistence_retry_exhausted");
  assert.ok(Number.isInteger(event.elapsedMs) && event.elapsedMs >= 0);
  for (const [field, value] of Object.entries(details))
    assert.equal(event[field], value, field);
  assert.match(event.error, /database is locked/);
});

test("begin, progress and failure transitions report contention without repeating their writes", async (t) => {
  const busy = new Error("database is locked");
  const command = t.mock.fn(async () => {
    throw busy;
  });
  const store = new WorkbenchDeepScanStore(command);
  for (const request of [
    store.begin(begin),
    store.updateProgress({ scanId }),
    store.fail(scanId, "failed"),
  ])
    await assert.rejects(request, (error) => error === busy);
  assert.equal(command.mock.callCount(), 3);
});

test("owner samples instructions once without blocking worker startup", async () => {
  const request = {
    pluginRoot: "plugin",
    roleDigests: { discovery: "a".repeat(64) },
  };
  const measurement = Promise.withResolvers<{ instructionDigest: string }>();
  const worker = {
    id: workerId,
    scanId,
    kind: "discovery",
    status: "running",
    mergeState: "none",
    promptPath: "prompt",
    artifactDir: "output",
    attempt: 1,
  };
  const responses = state({ workers: [worker], coordinatorGeneration: 2 });
  const digests: (string | undefined)[] = [];
  let measured = 0;
  const store = new WorkbenchDeepScanStore(
    async (
      args: string[],
      input?: string,
      options?: { workerInstructionDigest?: string },
    ) => {
      if (args[0] === "measure-deep-scan-instructions") {
        assert.deepEqual(JSON.parse(input!), request);
        measured++;
        return measurement.promise;
      }
      if (args[0] === "claim-deep-scan-coordinator")
        return { ...responses, coordinatorDisposition: "claimed" };
      digests.push(options?.workerInstructionDigest);
      return responses;
    },
    { ...request, signal: new AbortController().signal },
  );
  await store.claimCoordinator(lease);
  await store.updateWorker(worker);
  const digest = "sha256:" + "b".repeat(64);
  measurement.resolve({ instructionDigest: digest });
  await store.claimCoordinator(lease);
  await store.updateWorker(worker);
  await store.updateWorker({ ...worker, status: "failed" });
  assert.equal(measured, 1);
  assert.deepEqual(digests, [undefined, digest, undefined]);
});

for (const disposition of ["observing", "failed", "claimed"])
  test(
    "aborts a pending instruction measurement when its claim ends (" +
      disposition +
      ")",
    async () => {
      const shutdown = new AbortController();
      let signal: AbortSignal | undefined;
      const store = new WorkbenchDeepScanStore(
        async (
          args: string[],
          _input?: string,
          options?: { signal?: AbortSignal },
        ) => {
          if (args[0] === "measure-deep-scan-instructions") {
            signal = options?.signal;
            return {};
          }
          if (disposition === "failed") throw new Error("failed claim");
          return {
            ...state({ coordinatorGeneration: 2 }),
            coordinatorDisposition: disposition,
          };
        },
        {
          pluginRoot: "plugin",
          roleDigests: { discovery: "a".repeat(64) },
          signal: shutdown.signal,
        },
      );
      const claim = store.claimCoordinator(lease);
      if (disposition === "failed") await assert.rejects(claim, /failed claim/);
      else await claim;
      assert.equal(signal?.aborted, disposition !== "claimed");
      shutdown.abort();
      assert.equal(signal?.aborted, true);
    },
  );
