import { afterEach, expect, mock, test } from "bun:test";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { setImmediate, setTimeout as delay } from "node:timers/promises";
import type { ThreadEvent, TurnOptions } from "@openai/codex-sdk";
import { readScanBudgetUsage, type ScanUsageMeasurement } from "../src/cost.js";
import {
  ScanCostLimitExceededError,
  ScanInterruptedError,
} from "../src/errors.js";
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
import { completedUsageFixture } from "./support/completed-usage.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import {
  basicUsage,
  legacyUsageRecord,
  appendRecord,
  ownedPythonUsage,
  ownedSdkUsage,
  writeSession,
} from "./support/usage-rollout.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures();
afterEach(cleanup);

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
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const codexHome = join(root, "home");
    const scanDir = join(root, "scan");
    await mkdir(codexHome);
    await mkdir(repository);
    await mkdir(scanDir, { mode: 0o700 });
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
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const codexHome = join(root, "codex-home");
    const scanDir = join(root, "scan");
    await mkdir(repository);
    await mkdir(scanDir, { mode: 0o700 });
    await writeSession(
      codexHome,
      "pending-worker",
      {},
      {
        parent: "scan-thread",
      },
    );
    let measured = raiseLimit ? 900 : 3_000;
    const parent = await writeSession(
      codexHome,
      "scan-thread",
      basicUsage(measured, 0),
    );
    const limitSaved = Promise.withResolvers<void>();
    const costs = mock();
    const usages = mock();
    const approaching = mock(() => 0.01);
    const client = TestClient.withDependencies({
      ...scanRuntimeDependencies(codexHome, scanDir),
      runWorkbench: async (_options, args, input) => {
        if (args[0] === "read-scan-usage") {
          return { ...measuredScanUsage(measured, 0, 0), coverage: "partial" };
        }
        if (args[0] === "set-scan-cost-limit") limitSaved.resolve();
        return mockWorkbench(args, input);
      },
      createCodex: codexFactory(
        async (_input: string, { signal }: TurnOptions) => ({
          events: (async function* (): AsyncGenerator<ThreadEvent> {
            yield { type: "thread.started", thread_id: "scan-thread" };
            // The tracker starts on thread.started. Bound only the live stream wait.
            const budgetAbort = delay(15_000, undefined, { signal }).then(
              () => {
                throw new Error("The scan did not stop at its spending limit.");
              },
            );
            if (raiseLimit) {
              await Promise.race([limitSaved.promise, budgetAbort]);
              // Resume after the caller adopts the saved limit.
              await setImmediate();
              measured = 3_000;
              await appendRecord(
                parent,
                legacyUsageRecord(basicUsage(3_000, 0)),
              );
            }
            await budgetAbort;
          })(),
        }),
      ),
    });
    try {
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
    } finally {
      await client.close();
    }
  },
);

test.each([false, true])(
  "persists unpriced usage and reports complete-to-partial coverage on terminal cancellation=%p",
  async (cancel) => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const codexHome = join(root, "home");
    const scanDir = join(root, "scan");
    await mkdir(repository);
    await mkdir(scanDir, { mode: 0o700 });
    await writeSession(codexHome, "scan-thread", basicUsage(100, 5));
    const observed: Readonly<ScanUsageMeasurement>[] = [];
    const observerErrors = mock();
    const observerFailure = new Error("Synthetic measurement observer failure");
    const saved: string[][] = [];
    const controller = new AbortController();
    const complete = Promise.withResolvers<void>();
    const client = new TestClient(
      { codexOverrides: { model: "synthetic-unpriced-model" } },
      {
        ...scanRuntimeDependencies(codexHome, scanDir),
        runWorkbench: async (_options, args, input) => {
          if (args[0] === "fail-scan" || args[0] === "cancel-scan") {
            saved.push([...args]);
          }
          return mockWorkbench(args, input);
        },
        createCodex: codexFactory(async () => ({
          events: (async function* (): AsyncGenerator<ThreadEvent> {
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
          })(),
        })),
      },
    );
    try {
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
    } finally {
      await client.close();
    }
  },
);

test.each([false, true, "tokens"] as const)(
  "completes with an unmeasured worker only when no budget was requested (budgeted=%p)",
  async (budgeted) => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const codexHome = join(root, "codex-home");
    const scanDir = join(root, "scan");
    await mkdir(repository);
    await writeSession(codexHome, "worker", {}, { parent: "thread-1" });
    const commands: string[] = [];
    const client = TestClient.withDependencies({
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
          return { coverage: "partial", missingThreadCount: 1 };
        }
        return mockWorkbench(args, input);
      },
    });
    try {
      // The completed parent supplies a receipt; its worker supplies none.
      const run = client.run(
        repository,
        budgeted === "tokens"
          ? { maxTokens: 100 }
          : budgeted
            ? { maxCostUsd: 1 }
            : {},
      );
      if (budgeted) {
        await expect(run).rejects.toThrow(/cost limit|usage/i);
        expect(commands).not.toContain("prepare-scan-completion");
        expect(commands).toContain("fail-scan");
      } else {
        expect((await run).toJSON()).toMatchObject({
          cost: null,
          turn: { status: "completed", usage: null },
        });
      }
      expect(commands.includes("complete-scan")).toBe(!budgeted);
    } finally {
      await client.close();
    }
  },
);

test("token-only budgets can complete exactly at the limit without prices", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  await mkdir(repository);
  await mkdir(join(root, "home"));
  await using client = new TestClient(
    { codexOverrides: { model: "synthetic-unpriced" } },
    {
      ...scanRuntimeDependencies(join(root, "home"), join(root, "scan")),
      createCodex: completedCodex(root),
    },
  );
  const result = await client.run(repository, { maxTokens: 13 });
  expect(result.toJSON()).toMatchObject({
    cost: null,
    turn: { usage: { input_tokens: 10, output_tokens: 3 } },
  });
});

test("upper budgets reject unavailable upper rates in preflight", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  await mkdir(repository);
  await using client = new TestClient(
    { codexOverrides: { model: "gpt-5.6-cyber" } },
    scanRuntimeDependencies(join(root, "home"), join(root, "scan")),
  );
  await expect(
    client.preflight(repository, { maxCostUsd: 1, costLimitBasis: "upper" }),
  ).rejects.toThrow("verified upper estimate");
  for (const maxTokens of [0, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    await expect(client.preflight(repository, { maxTokens })).rejects.toThrow(
      "positive safe integer",
    );
  }
});

test("a direct scan needs measured workers in addition to its control thread", async () => {
  let workerCount = 0;
  const workbench = async () => ({
    ...ownedPythonUsage,
    coverage: "complete",
    byRole: { workers: { threadCount: workerCount } },
  });
  const read = () =>
    readScanBudgetUsage(workbench, "scan", "controller", undefined, true);
  expect((await read()).complete).toBe(false);
  workerCount = 1;
  expect(await read()).toEqual({
    complete: true,
    usage: { ...ownedSdkUsage, cache_write_input_tokens_reported: false },
  });
});

test("a worker-shaped directory alone cannot exhaust a scan budget", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const scanDir = join(root, "scan");
  const codexHome = join(root, "codex-home");
  await mkdir(repository);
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
  const client = TestClient.withDependencies({
    ...scanRuntimeDependencies(codexHome, scanDir),
    createCodex: completedCodex(root),
  });
  try {
    const result = await client.run(repository, { maxCostUsd: 1 });
    expect(result.cost).toMatchObject({ inputTokens: 10, outputTokens: 3 });
  } finally {
    await client.close();
  }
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
  "SDK cache-write uncertainty with %i input tokens",
  async (input) => {
    const fixture = await completedUsageFixture(
      await temporaryDirectory(),
      "patch",
      "valid result",
      JSON.stringify(patchResult),
      basicUsage(input, 0),
    );
    await using client = fixture.client;
    const { cost } = await client.patch(fixture.request);
    const { measurement } = await fixture.readTerminalEvent();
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
            : { ...validationResult, disposition: "invalid" },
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
      const pending =
        operation === "patch"
          ? client.patch({ ...fixture.request, onMeasurement })
          : client.validate(fixture.request);
      // Terra charges $2 / $0.20 / $2.50 / $12 per million for fresh / read / write / output tokens.
      const cost = measured
        ? { model: "gpt-5.6-terra", estimatedUsd: 0.0002875 }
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
      if (operation === "patch")
        expect(onMeasurement).toHaveBeenLastCalledWith(terminal.measurement);
    },
  );
}
