import * as filesystem from "node:fs/promises";
import { afterEach, expect, jest, mock, spyOn, test } from "bun:test";
import { join } from "node:path";
import { setImmediate, setTimeout as delay } from "node:timers/promises";
import type { ThreadEvent } from "@openai/codex-sdk";
import { readScanBudgetUsage, type ScanUsageMeasurement } from "../src/cost.js";
import {
  ScanCostLimitExceededError,
  ScanInterruptedError,
} from "../src/errors.js";
import { copyCompletedScan } from "./plugin-root.js";
import {
  codexFactory,
  completedCodex,
  completedTurn,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import {
  measuredScanUsage,
  mockWorkbench,
  TestClient,
} from "./support/api-client.js";
import { captureCodexTurn } from "./support/codex.js";
import { completedUsageFixture } from "./support/completed-usage.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import {
  basicUsage,
  ownedPluginUsage,
  ownedSdkUsage,
  writeSession,
} from "./support/usage-rollout.js";

const { temporaryDirectory, cleanup, scanDirectories } =
  createApiTestFixtures();
afterEach(cleanup);

test("Deep preflight checks the discovery model against the scan budget", async () => {
  const { repository, codexHome, scanDir } = await scanDirectories();
  await using client = new TestClient(
    { codexOverrides: { model: "gpt-5.6-sol" } },
    scanRuntimeDependencies(codexHome, scanDir),
  );
  const options = { mode: "deep", discoveryModel: "unpriced" } as const;
  await expect(client.preflight(repository, options)).resolves.toMatchObject(
    options,
  );
  await expect(
    client.preflight(repository, { ...options, maxCostUsd: 1 }),
  ).rejects.toThrow("configured model: unpriced");
});

test.each([undefined, 20000, 20001] as const)(
  "discovery pricing respects the exact mixed model budget (parent=%p)",
  async (parent) => {
    const { root, repository, codexHome, scanDir } = await scanDirectories();
    await copyCompletedScan(root, "deep");
    const sol = parent ?? 20000;
    let saved;
    await using client = new TestClient(
      { codexOverrides: { model: "gpt-5.6-sol" } },
      {
        ...scanRuntimeDependencies(codexHome, scanDir),
        environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
        createCodex: captureCodexTurn(async function* () {
          yield { type: "thread.started", thread_id: "scan-thread" };
          yield completedTurn(basicUsage(sol, 0));
        }).createCodex,
        runWorkbench: async (_options, args, input) => {
          if (args[0] === "read-scan-usage")
            return {
              ...measuredScanUsage(sol + 1_000_000, 0, 0),
              byModel: {
                "gpt-5.6-sol": measuredScanUsage(sol, 0, 0),
                "gpt-5.6-luna": measuredScanUsage(1_000_000, 0, 0),
              },
            };
          if (args[0] === "complete-scan")
            saved = JSON.parse(args[args.indexOf("--cost-json") + 1]!);
          return mockWorkbench(args, input);
        },
      },
    );
    const run = client.run(repository, {
      mode: "deep",
      discoveryModel: "gpt-5.6-luna",
      maxCostUsd: parent === undefined ? undefined : 0.3,
    });
    if (sol === 20001) {
      await expect(run).rejects.toMatchObject({
        name: ScanCostLimitExceededError.name,
        cost: { estimatedUsd: 0.300005 },
      });
    } else {
      const result = await run;
      expect(result.cost?.estimatedUsd).toBe(0.3);
      expect(saved).toMatchObject({ cost: result.cost });
    }
  },
);

test("a completed scan receipt enforces the cap when the index lags", async () => {
  const { root, repository, codexHome, scanDir } = await scanDirectories();
  await copyCompletedScan(root);
  await using client = TestClient.withDependencies({
    ...scanRuntimeDependencies(codexHome, scanDir),
    environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
    createCodex: captureCodexTurn(async function* () {
      yield { type: "thread.started", thread_id: "scan-thread" };
      yield completedTurn(basicUsage(50_380, 0));
    }).createCodex,
    runWorkbench: async (_options, args, input) =>
      args[0] === "read-scan-usage"
        ? measuredScanUsage(320, 0, 0)
        : mockWorkbench(args, input),
  });
  await expect(
    client.run(repository, { maxCostUsd: 0.05 }),
  ).rejects.toMatchObject({
    name: ScanCostLimitExceededError.name,
    cost: { estimatedUsd: 0.2519 },
  });
});

test("an indexed budget poll stops the scan while progress is reading the archive", async () => {
  const { repository, codexHome, scanDir } = await scanDirectories();
  const reading = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const readdir = filesystem.readdir;
  using _archive = spyOn(filesystem, "readdir").mockImplementation(
    async (...args) => {
      if (args[0] === join(codexHome, "archived_sessions")) {
        reading.resolve();
        await release.promise;
      }
      return Reflect.apply(readdir, filesystem, args);
    },
  );
  let measured = 100;
  let stoppedDuringRead = false;
  const costs: number[] = [];
  await using client = TestClient.withDependencies({
    ...scanRuntimeDependencies(codexHome, scanDir),
    runWorkbench: async (_options, args, input) =>
      args[0] === "read-scan-usage"
        ? measuredScanUsage(measured, 0, 0)
        : mockWorkbench(args, input),
    createCodex: captureCodexTurn(async function* (signal) {
      jest.useFakeTimers();
      try {
        yield { type: "thread.started", thread_id: "scan-thread" };
        await reading.promise;
        await setImmediate();
        measured = 3_000;
        jest.advanceTimersByTime(1_000);
        await setImmediate();
        stoppedDuringRead = signal.reason instanceof ScanCostLimitExceededError;
      } finally {
        release.resolve();
        jest.useRealTimers();
      }
    }).createCodex,
  });
  await expect(
    client.run(repository, {
      maxCostUsd: 0.005,
      onProgress() {},
      onCost: (cost) => costs.push(cost.inputTokens),
    }),
  ).rejects.toBeInstanceOf(ScanCostLimitExceededError);
  expect(stoppedDuringRead).toBe(true);
  expect(costs.slice(0, 2)).toEqual([100, 3_000]);
});

test.each([
  { saved: false, preassigned: false },
  { saved: true, preassigned: false },
  { saved: false, preassigned: true },
  { saved: true, preassigned: true },
  { saved: true, preassigned: false, nullUsage: true },
  { saved: true, preassigned: true, nullUsage: true },
])(
  "keeps scan usage when the stream fails after completion %p",
  async ({ saved, preassigned, nullUsage }) => {
    const { repository, codexHome, scanDir } = await scanDirectories();
    const usage = basicUsage(100, 5);
    if (saved) await writeSession(codexHome, "scan-thread", usage);
    const observed: Readonly<ScanUsageMeasurement>[] = [];
    await using client = TestClient.withDependencies({
      ...scanRuntimeDependencies(codexHome, scanDir),
      createCodex: codexFactory(
        async () => ({
          events: (async function* (): AsyncGenerator<ThreadEvent> {
            if (!preassigned)
              yield { type: "thread.started", thread_id: "scan-thread" };
            const completed = completedTurn(usage);
            if (nullUsage) Reflect.set(completed, "usage", null);
            yield completed;
            throw new Error("Synthetic late stream failure");
          })(),
        }),
        preassigned ? "scan-thread" : null,
      ),
    });
    await expect(
      client.run(repository, {
        onMeasurement: (value) => observed.push(value),
      }),
    ).rejects.toThrow("Synthetic late stream failure");
    expect(observed.at(-1)).toMatchObject({
      coverage: "complete",
      usage: { input_tokens: 100, output_tokens: 5 },
    });
  },
);

test.each([false, true])(
  "enforces measured spending with a missing worker after raising the limit: %p",
  async (raiseLimit) => {
    const { repository, codexHome, scanDir } = await scanDirectories();
    let measured = raiseLimit ? 900 : 3_000;
    const limitSaved = Promise.withResolvers<void>();
    const costs = mock();
    const usages = mock();
    const approaching = mock(() => 0.01);
    await using client = TestClient.withDependencies({
      ...scanRuntimeDependencies(codexHome, scanDir),
      runWorkbench: async (_options, args, input) => {
        if (args[0] === "read-scan-usage") {
          return {
            ...measuredScanUsage(measured, 0, 0),
            coverage: "partial",
            missingThreadCount: 1,
          };
        }
        if (args[0] === "set-scan-cost-limit") limitSaved.resolve();
        return mockWorkbench(args, input);
      },
      createCodex: captureCodexTurn(async function* (signal) {
        yield { type: "thread.started", thread_id: "scan-thread" };
        // The tracker starts on thread.started. Bound only the live stream wait.
        const budgetAbort = delay(15_000, undefined, { signal }).then(() => {
          throw new Error("The scan did not stop at its spending limit.");
        });
        if (raiseLimit) {
          await Promise.race([limitSaved.promise, budgetAbort]);
          // Resume after the caller adopts the saved limit.
          await setImmediate();
          measured = 3_000;
        }
        await budgetAbort;
      }).createCodex,
    });
    await expect(
      client.run(repository, {
        maxCostUsd: 0.005,
        onCost: costs,
        onUsage: usages,
        ...(raiseLimit ? { onBudgetApproaching: approaching } : {}),
      }),
    ).rejects.toMatchObject({
      name: ScanCostLimitExceededError.name,
      message: expect.stringContaining("partial, total unknown"),
      maxCostUsd: raiseLimit ? 0.01 : 0.005,
      cost: { inputTokens: 3_000, estimatedUsd: 0.015 },
    });
    expect(costs).not.toHaveBeenCalled();
    expect(usages).not.toHaveBeenCalled();
    expect(approaching).toHaveBeenCalledTimes(raiseLimit ? 1 : 0);
  },
);

test.each([false, true])(
  "persists unpriced usage and reports complete-to-partial coverage on terminal cancellation=%p",
  async (cancel) => {
    const { repository, codexHome, scanDir } = await scanDirectories();
    await writeSession(codexHome, "scan-thread", basicUsage(100, 5));
    const observed: Readonly<ScanUsageMeasurement>[] = [];
    const observerErrors = mock();
    const observerFailure = new Error("Synthetic measurement observer failure");
    const saved: string[][] = [];
    const controller = new AbortController();
    const complete = Promise.withResolvers<void>();
    await using client = new TestClient(
      { codexOverrides: { model: "synthetic-unpriced-model" } },
      {
        ...scanRuntimeDependencies(codexHome, scanDir),
        runWorkbench: async (_options, args, input) => {
          if (args[0] === "fail-scan" || args[0] === "cancel-scan") {
            saved.push([...args]);
          }
          return mockWorkbench(args, input);
        },
        createCodex: captureCodexTurn(async function* () {
          yield { type: "thread.started", thread_id: "scan-thread" };
          await complete.promise;
          await writeSession(
            codexHome,
            "missing-worker",
            {},
            { parent: "scan-thread" },
          );
          if (cancel) controller.abort(new Error("Synthetic cancellation"));
          throw new Error("Synthetic execution failure");
        }).createCodex,
      },
    );
    await expect(
      client.run(repository, {
        signal: controller.signal,
        onMeasurement: (measurement) => {
          observed.push(measurement);
          if (measurement.coverage === "complete") complete.resolve();
          throw observerFailure;
        },
        onObserverError: observerErrors,
      }),
    ).rejects.toThrow(
      cancel ? ScanInterruptedError : "Synthetic execution failure",
    );
    expect(observed.map((value) => value.coverage)).toEqual([
      "complete",
      "partial",
    ]);
    expect(observerErrors.mock.calls).toEqual([
      ["onMeasurement", observerFailure],
      ["onMeasurement", observerFailure],
    ]);
    expect(observed.at(-1)).toMatchObject({
      cost: null,
      usage: { input_tokens: 100, output_tokens: 5 },
      missingThreadCount: 1,
    });
    expect(saved).toHaveLength(1);
    expect(saved[0]![0]).toBe(cancel ? "cancel-scan" : "fail-scan");
    const args = saved[0]!;
    const receipt = JSON.parse(args[args.indexOf("--cost-json") + 1]!);
    expect(receipt).toMatchObject({
      usage: {
        source: "codex_runtime",
        coverage: "partial",
        inputTokens: 100,
        outputTokens: 5,
      },
    });
    expect(receipt.cost).toBeUndefined();
  },
);

test.each([false, true])(
  "completes with an unmeasured worker only when no budget was requested (budgeted=%p)",
  async (budgeted) => {
    const { root, repository, codexHome, scanDir } = await scanDirectories();
    await writeSession(codexHome, "worker", {}, { parent: "thread-1" });
    const commands: string[] = [];
    await using client = TestClient.withDependencies({
      ...scanRuntimeDependencies(codexHome, scanDir),
      createCodex: completedCodex(root),
      runWorkbench: async (_options, args, input) => {
        commands.push(args[0]!);
        if (args[0] === "read-scan-usage") {
          expect(args).toEqual([
            "read-scan-usage",
            "--scan-id",
            "scan_example_001",
            "--thread-id",
            "thread-1",
          ]);
          return {
            ...measuredScanUsage(10, 2, 3),
            coverage: "partial",
            missingThreadCount: 1,
          };
        }
        return mockWorkbench(args, input);
      },
    });
    // The completed parent supplies a receipt; its worker supplies none.
    const run = client.run(repository, budgeted ? { maxCostUsd: 1 } : {});
    if (budgeted) {
      await expect(run).rejects.toThrow(/could not verify.*cost limit/i);
      expect(commands).not.toContain("prepare-scan-completion");
      expect(commands).toContain("fail-scan");
    } else {
      expect((await run).toJSON()).toMatchObject({
        cost: null,
        turn: { status: "completed", usage: null },
      });
    }
    expect(commands.includes("read-scan-usage")).toBe(budgeted);
    expect(commands.includes("complete-scan")).toBe(!budgeted);
  },
);

test("a direct scan needs measured workers in addition to its control thread", async () => {
  let workerCount = 0;
  const workbench = async () => ({
    ...ownedPluginUsage,
    coverage: "complete",
    byRole: { workers: { threadCount: workerCount } },
  });
  const read = () =>
    readScanBudgetUsage(workbench, "scan", "controller", undefined, true);
  expect((await read()).complete).toBe(false);
  workerCount = 0.5;
  expect((await read()).complete).toBe(false);
  workerCount = 1;
  expect(await read()).toEqual({
    complete: true,
    usage: { ...ownedSdkUsage, cache_write_input_tokens_reported: false },
  });
});

test("a worker-shaped directory alone cannot exhaust a scan budget", async () => {
  const { root, repository, codexHome, scanDir } = await scanDirectories();
  await writeSession(codexHome, "thread-1", basicUsage(10, 3), {
    cwd: scanDir,
    timestamp: "2026-07-26T10:00:00Z",
  });
  await writeSession(codexHome, "unrelated", basicUsage(1_000_000, 0), {
    cwd: join(
      scanDir,
      "artifacts",
      "deep_discovery",
      "workers",
      "other",
      "output",
    ),
    timestamp: "2026-07-26T10:00:01Z",
  });
  await using client = TestClient.withDependencies({
    ...scanRuntimeDependencies(codexHome, scanDir),
    createCodex: completedCodex(root),
  });
  // Observe the worker inferred from its directory without charging it to the scan.
  const observed = new Set<string>();
  const result = await client.run(repository, {
    maxCostUsd: 1,
    onSessionEvent: ({ threadId }) => observed.add(threadId),
  });
  expect(observed.has("unrelated")).toBe(true);
  expect(result.cost).toMatchObject({ inputTokens: 10, outputTokens: 3 });
});

const completionUsage = {
  input_tokens: 100,
  cached_input_tokens: 20,
  cache_write_input_tokens: 7,
  output_tokens: 10,
  reasoning_output_tokens: 3,
};
const validationResult = {
  disposition: "reportable",
  report: "Synthetic assessment.",
};
const patchResult = {
  status: "no_change",
  changedFiles: [],
  verificationReport: "Already safe.",
  reason: null,
};

test.each([100, 0])(
  "patch observers cannot change cache-write estimates with %i input tokens",
  async (input) => {
    const fixture = await completedUsageFixture(
      await temporaryDirectory(),
      "patch",
      "valid result",
      JSON.stringify(patchResult),
      basicUsage(input, 0),
    );
    await using client = fixture.client;
    let minimum: number | undefined;
    const { cost } = await client.patch({
      ...fixture.request,
      onMeasurement({ cost }) {
        if (cost?.estimatedUsdRange) cost.estimatedUsdRange.min = -1;
      },
      onCost({ estimatedUsdRange }) {
        minimum = estimatedUsdRange?.min;
        if (estimatedUsdRange) estimatedUsdRange.min = -2;
      },
    });
    const { measurement } = await fixture.readTerminalEvent();
    expect(minimum).toBe(cost?.estimatedUsd);
    expect(cost?.estimatedUsdRange?.min).toBe(minimum);
    expect(measurement?.cost).toEqual(cost);
    expect(measurement?.usage?.total_tokens).toBe(input);
    expect(
      measurement?.usage?.cache_write_input_tokens_reported === false,
    ).toBe(input > 0);
    expect(cost?.estimatedUsdRange?.max).toBe(input ? 0.0005 : 0);
  },
);

for (const operation of ["patch", "validation"] as const) {
  test.each([
    ["valid result", "completed", true],
    ["invalid JSON", "failed", true],
    ["invalid schema", "failed", true],
    ["canceled on completion", "canceled", true],
    ["canceled after completion", "canceled", true],
    ["nonzero exit before completion", "failed", false],
    ["nonzero exit after completion", "failed", true],
    ["absent usage", "completed", false],
    ["null usage", "completed", false],
  ] as const)(
    `preserves SDK ${operation} usage with %s`,
    async (ending, outcome, measured) => {
      const result = operation === "patch" ? patchResult : validationResult;
      let response = JSON.stringify(result);
      if (ending === "invalid JSON") response = "not JSON";
      if (ending === "invalid schema")
        response = JSON.stringify(
          operation === "patch"
            ? { ...patchResult, verificationReport: " " }
            : { ...validationResult, disposition: "valid" },
        );
      const fixture = await completedUsageFixture(
        await temporaryDirectory(),
        operation,
        ending,
        response,
        ending === "null usage" ? null : completionUsage,
      );
      await using client = fixture.client;
      const onMeasurement = mock();
      const request = { ...fixture.request, onMeasurement };
      const pending =
        operation === "patch"
          ? client.patch(request)
          : client.validate(request);
      // Terra charges $2 / $0.20 / $2.50 / $12 per million for fresh / read / write / output tokens.
      const cost = measured
        ? {
            model: "gpt-5.6-terra",
            estimatedUsd: 0.0002875,
            // Long context bills 73 fresh, 20 reads, 7 writes and 10 output tokens.
            estimatedUsdRange: { max: 0.000515 },
          }
        : null;
      if (outcome === "completed") {
        expect(await pending).toMatchObject({
          threadId: `${operation}-usage-thread`,
          ...(operation === "patch"
            ? { status: "no_change", cost }
            : validationResult),
        });
      } else if (outcome === "canceled") {
        await expect(pending).rejects.toBeInstanceOf(ScanInterruptedError);
      } else {
        const error =
          ending === "invalid JSON" || ending === "invalid schema"
            ? `Finding ${operation} returned an invalid result.`
            : `Codex Exec exited with code 17: Synthetic ${operation} child exit diagnostic.`;
        await expect(pending).rejects.toThrow(error);
      }
      const terminal = await fixture.readTerminalEvent();
      expect(terminal).toMatchObject({
        outcome,
        measurement: {
          usage: measured ? { ...completionUsage, total_tokens: 110 } : null,
          coverage: measured ? "complete" : "unavailable",
          cost,
        },
      });
      expect(onMeasurement).toHaveBeenLastCalledWith(terminal.measurement);
    },
  );
}
