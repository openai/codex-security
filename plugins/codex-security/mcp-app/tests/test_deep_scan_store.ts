import assert from "node:assert/strict";
import { rm } from "node:fs/promises";
import test from "node:test";
import { setImmediate } from "node:timers/promises";
import { viaCli } from "./support/commands.ts";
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
  assert.deepEqual(run.workers, []);
  assert.deepEqual(run.dedupInputs, []);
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

test("worker updates read only the requested worker", async () => {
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
  for (const consecutiveErrors of [null, 2]) {
    response = state({ workers, consecutiveErrors });
    assert.deepEqual(await store.updateWorker(update), worker);
  }
});

test("manifest writes use the selected workbench", async (t) => {
  const manifestPath = "manifest.json";
  const saved = t.mock.fn(async () => state());
  const store = new WorkbenchDeepScanStore(saved);
  await store.finish({
    scanId,
    manifestPath,
    stagedManifestPath: "staged.json",
    reason: "capped",
    omittedWorkerIds: [],
  });
  await store.fail(scanId, "failure", "failed", manifestPath);
  assert.equal(saved.mock.callCount(), 2);
  assert.partialDeepStrictEqual(saved.mock.calls[0].arguments, [
    "finish-deep-scan",
    { scanId, manifestPath, stagedManifestPath: "staged.json" },
  ]);
  assert.partialDeepStrictEqual(saved.mock.calls[1].arguments, [
    "fail-deep-scan",
    { scanId, manifestPath },
  ]);
});

test("a failed write releases queued progress and begin calls with the original claim", async () => {
  const gate = Promise.withResolvers<void>();
  const calls: string[][] = [];
  const record = async (args: string[]) => {
    calls.push(args);
    if (calls.length === 1) {
      await gate.promise;
      throw new Error("write failed");
    }
    return { ...state(), startDisposition: "joined" };
  };
  const store = new WorkbenchDeepScanStore(viaCli(record));
  const first = assert.rejects(store.startDiscovery(scanId), /write failed/);
  const second = store.startDiscovery(scanId, lease.handoffClaimToken);
  const confirmedConcurrentScanIds = ["original"];
  const last = store.begin({ ...begin, confirmedConcurrentScanIds });
  confirmedConcurrentScanIds[0] = "changed";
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
  assert.ok(!calls[1]!.includes("--ack-only"));
  assert.ok(calls[2]!.includes("original"));
  assert.equal(calls[1]![calls[1]!.indexOf("--phase") + 1], "discovery");
});

test("an adopting continuation must reconfirm its generation before starting", async () => {
  const store = new WorkbenchDeepScanStore(
    async (command: string, fields: Record<string, unknown>) => {
      if (command === "claim-deep-scan-coordinator") {
        assert.equal(fields.coordinatorGeneration, 3);
        throw new Error("lease belongs to a newer generation");
      }
      return {
        ...state({ coordinatorGeneration: 3 }),
        startDisposition: "joined",
        coordinatorDisposition: "adopted",
      };
    },
  );
  await store.begin(begin);
  for (const other of [{ threadId: "other" }, { handoffClaimToken: "other" }])
    await assert.rejects(
      store.claimCoordinator({ ...lease, ...other }),
      /another continuation/,
    );
  await assert.rejects(store.claimCoordinator(lease), /newer generation/);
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
    const store = new WorkbenchDeepScanStore(async (command: string) => {
      if (command === "update-progress") await gate.promise;
      else assert.equal(command, "claim-deep-scan-coordinator");
      return {
        ...state({ scanDir: dir, coordinatorGeneration: 2 }),
        coordinatorDisposition: "claimed",
      };
    });
    await store.claimCoordinator(lease);
    const write = store.startDiscovery(scanId);
    const now = new Date("2026-08-19T10:11:12.345Z");
    t.mock.timers.enable({ apis: ["Date"], now });
    await store.heartbeatCoordinator(lease);
    assert.deepEqual(
      await readJson(
        dir,
        "artifacts",
        "deep_discovery",
        "coordinator-heartbeat-2.json",
      ),
      {
        coordinatorGeneration: 2,
        updatedAt: now.toISOString(),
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
  const checkGeneration = async (args: string[]) => {
    if (args[0] === "claim-deep-scan-coordinator")
      assert.ok(!args.includes("--coordinator-generation"));
    if (args[0] === "update-progress") throw new Error(stale);
    return {
      ...state({ coordinatorGeneration: generation }),
      coordinatorDisposition: "claimed",
    };
  };
  const store = new WorkbenchDeepScanStore(viaCli(checkGeneration));
  await store.claimCoordinator(lease);
  generation = 3;
  await store.get(scanId, lease.threadId);
  await store.claimCoordinator(lease);
  generation = 4;
  await assert.rejects(store.startDiscovery(scanId), {
    name: "DeepScanOwnershipChangedError",
  });
  await store.claimCoordinator(lease);
});

test("a path resembling a stale-lease diagnostic cannot evict the current lease without confirmation", async () => {
  const denied = new Error("Permission denied: /fixture/" + stale + "/lock");
  let offline = false;
  const store = new WorkbenchDeepScanStore(async (command: string) => {
    if (command === "update-progress") throw denied;
    if (command === "get-deep-scan" && offline) throw new Error("read failed");
    return {
      ...state({ coordinatorGeneration: 2 }),
      coordinatorDisposition: "claimed",
    };
  });
  await store.claimCoordinator(lease);
  for (offline of [false, true]) {
    await assert.rejects(
      store.startDiscovery(scanId),
      (error) => error === denied,
    );
    assert.equal(store.coordinatorGeneration(scanId), 2);
  }
});

test("the retry classifier recognizes nested contention and killed children but gives permanent errors precedence", () => {
  const timeout = { message: "workbench command timed out" };
  for (const errcode of [5, 6, 10, 517]) {
    assert.equal(
      isTransientPersistenceError({ code: "ERR_SQLITE_ERROR", errcode }),
      true,
    );
  }
  assert.equal(
    isTransientPersistenceError({
      cause: { code: "ERR_SQLITE_ERROR", errcode: 262 },
    }),
    true,
  );
  assert.equal(
    isTransientPersistenceError({ killed: true, signal: "SIGTERM" }),
    true,
  );
  assert.equal(
    isTransientPersistenceError({
      stderr: "database is locked",
    }),
    true,
  );
  assert.equal(isTransientPersistenceError(new Error("disk I/O error")), true);
  assert.equal(
    isTransientPersistenceError(new Error("worker reported disk I/O error")),
    false,
  );
  for (const cause of [
    { code: "ABORT_ERR" },
    { name: "AbortError" },
    { code: "SQLITE_CORRUPT" },
    { code: "ERR_SQLITE_ERROR", errcode: 11 },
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
  const message = "database is locked";
  const cause = Object.assign(new Error(message), {
    code: "ERR_SQLITE_ERROR",
    errcode: 5,
    exitCode: 1,
    signal: "SIGTERM",
    killed: true,
    timeout: 30_000,
  });
  const calls: string[] = [];
  const operation = "record-deep-scan-iteration";
  const store = new WorkbenchDeepScanStore(async (command: string) => {
    calls.push(command);
    if (command === operation) throw cause;
    return {};
  });
  const error = t.mock.method(console, "error", () => {});
  const reducer = { ...iteration, id: "-worker-2" };
  const details = {
    operation,
    scanId,
    workerId: reducer.id,
    attempts: 3,
    code: "ERR_SQLITE_ERROR",
    exitCode: 1,
    signal: "SIGTERM",
    killed: true,
    timeoutMs: 30_000,
  };
  await Promise.all([
    assert.rejects(store.recordIteration(reducer), {
      ...details,
      name: "DeepScanPersistenceError",
      message: /failed after 3 attempts.*database is locked/,
      cause,
    }),
    store.startDiscovery(scanId),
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
    store.startDiscovery(scanId),
    store.fail(scanId, "failed"),
  ])
    await assert.rejects(request, (error) => error === busy);
  assert.equal(command.mock.callCount(), 3);
});
