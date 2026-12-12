import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { ThreadEvent } from "@openai/codex-sdk";
import { afterEach, expect, test } from "bun:test";
import type { JsonObject } from "../src/config.js";
import { copyCompletedScan } from "./plugin-root.js";
import {
  measuredScanUsage,
  mockWorkbench,
  TestClient,
} from "./support/api-client.js";
import {
  codexFactory,
  completedEvents,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { writeSession } from "./support/usage-rollout.js";

const { cleanup, temporaryDirectory } = createApiTestFixtures();
afterEach(cleanup);

const completion = {
  threadId: "completion-thread",
  turnId: "completion-turn",
  finalized: false,
};

function finalizationCommand(status: string) {
  return [
    "finalize-scan-usage",
    "--scan-id",
    "scan_example_001",
    "--thread-id",
    completion.threadId,
    "--turn-id",
    completion.turnId,
    "--turn-status",
    status,
  ];
}

test.each([
  "pending",
  "finalized",
  "unavailable",
  "standard",
  "late tokens",
  "late USD",
  "late worker",
  "missing receipt",
  "earlier price",
  "legacy usage",
] as const)(
  "finalizes saved completion-turn usage when accounting is %s",
  async (scenario) => {
    const mode = scenario === "standard" ? "standard" : "deep";
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const codexHome = join(root, "codex-home");
    const scanDir = join(root, "scan");
    await Promise.all(
      [repository, codexHome, scanDir].map((path) => mkdir(path)),
    );
    const commands: Array<readonly string[]> = [];
    const warnings: string[] = [];
    const observerErrors: string[] = [];
    const accountingFailure = "Synthetic usage storage failure: token=fixture";
    const completionWarning = "Synthetic saved scan warning";
    let turnFinished = false;
    await using client = TestClient.withDependencies({
      ...scanRuntimeDependencies(codexHome, scanDir),
      canRunDirectDeepScan: () => false,
      runWorkbench: async (_options, args, input) => {
        commands.push(args);
        if (args[0] === "complete-scan") {
          return {
            scan: {
              warnings: [completionWarning],
              ...(scenario === "standard"
                ? {}
                : {
                    usage: {
                      completion: {
                        ...completion,
                        finalized: scenario === "finalized",
                      },
                    },
                  }),
            },
          };
        }
        if (args[0] === "finalize-scan-usage") {
          expect(turnFinished).toBe(true);
          if (scenario === "unavailable") throw new Error(accountingFailure);
          if (scenario === "late worker")
            return {
              scan: {
                usage: {
                  ...measuredScanUsage(10, 2, 3),
                  coverage: "partial",
                  missingThreadCount: 1,
                  coverageScope: ["thread:thread-1", "worker-attempt:late"],
                },
              },
            };
          if (scenario === "missing receipt" || scenario === "earlier price")
            return {
              scan: {
                usage: {
                  ...measuredScanUsage(10, 2, 3),
                  coverage: "partial",
                  missingThreadCount: 0,
                  warnings: [
                    scenario === "missing receipt"
                      ? "token_record_incomplete"
                      : "cost_estimate_covers_earlier_usage",
                  ],
                },
              },
            };
          if (scenario === "legacy usage")
            return {
              scan: {
                usage: { coverage: "unavailable", missingThreadCount: 1 },
              },
            };
          if (scenario.startsWith("late"))
            return { scan: { usage: measuredScanUsage(1000, 0, 3) } };
          return {};
        }
        return mockWorkbench(args, input);
      },
      createCodex: codexFactory(async () => {
        await copyCompletedScan(root, mode);
        async function* events() {
          yield* completedEvents();
          turnFinished = true;
        }
        return { events: events() };
      }),
    });
    if (
      scenario === "late tokens" ||
      scenario === "late USD" ||
      scenario === "late worker" ||
      scenario === "missing receipt"
    ) {
      const errors = {
        "late tokens": "ScanTokenLimitExceededError",
        "late USD": "ScanCostLimitExceededError",
        "late worker": "IncompleteScanError",
        "missing receipt": "IncompleteScanError",
      };
      const limits =
        scenario === "late USD"
          ? { costLimitBasis: "upper" as const, maxCostUsd: 0.001 }
          : { maxTokens: 100 };
      await expect(
        client.run(repository, { mode, ...limits }),
      ).rejects.toMatchObject({ name: errors[scenario] });
      expect(commands.map((args) => args[0])).not.toContain("fail-scan");
      return;
    }
    const result = await client.run(repository, {
      mode,
      maxTokens:
        scenario === "legacy usage" || scenario === "earlier price"
          ? 100
          : undefined,
      onWarning: (warning) => {
        warnings.push(warning);
        if (warning.includes(accountingFailure))
          throw new Error("Synthetic warning observer failure");
      },
      onObserverError: (observer) => observerErrors.push(observer),
    });
    expect(result).toMatchObject({ scanDir, threadId: "thread-1" });
    const finalization = commands.filter(
      (args) => args[0] === "finalize-scan-usage",
    );
    if (scenario !== "standard" && scenario !== "finalized") {
      expect(finalization).toEqual([finalizationCommand("completed")]);
    } else {
      expect(finalization).toEqual([]);
    }
    expect(warnings).toEqual([
      ...(scenario === "unavailable"
        ? [`Could not finalize scan token usage: ${accountingFailure}`]
        : []),
      completionWarning,
    ]);
    expect(observerErrors).toEqual(
      scenario === "unavailable" ? ["onWarning"] : [],
    );
    expect(commands.some((args) => args[0] === "fail-scan")).toBe(false);
  },
);

test.each([
  ["failed", "failed"],
  ["interrupted", "interrupted"],
  ["post-turn-error", "completed"],
  ["post-turn-cancel", "completed"],
  ["transport-error", null],
  ["resumed", "failed"],
  ["accounting-error", "failed"],
] as const)(
  "preserves a sealed scan and its %s outcome while finalizing usage",
  async (scenario, status) => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const codexHome = join(root, "codex-home");
    const scanDir = join(root, "scan");
    await Promise.all(
      [repository, codexHome, scanDir].map((path) =>
        mkdir(path, { mode: 0o700 }),
      ),
    );
    const report = "# Sealed scan report\n";
    await writeFile(join(scanDir, "report.md"), report);
    if (scenario === "resumed")
      await writeSession(codexHome, "thread-1", {}, { cwd: scanDir });
    const controller = new AbortController();
    const commands: Array<readonly string[]> = [];
    const warnings: string[] = [];
    const originalFailure = new Error("Synthetic scan turn failure");
    const accountingFailure = "Synthetic accounting failure: token=fixture";
    let turnExited = false;
    async function* events(): AsyncGenerator<ThreadEvent> {
      try {
        if (scenario === "post-turn-error" || scenario === "post-turn-cancel") {
          yield* completedEvents();
          if (scenario === "post-turn-cancel")
            controller.abort(originalFailure);
          return;
        }
        yield { type: "thread.started", thread_id: "thread-1" };
        yield { type: "turn.started" };
        if (scenario === "interrupted") {
          controller.abort(originalFailure);
          throw originalFailure;
        }
        if (scenario === "transport-error") throw originalFailure;
        yield {
          type: "turn.failed",
          error: { message: originalFailure.message },
        };
      } finally {
        turnExited = true;
      }
    }
    await using client = TestClient.withDependencies({
      ...scanRuntimeDependencies(codexHome, scanDir),
      canRunDirectDeepScan: () => false,
      createCodex: () => ({
        startThread: () => ({
          id: null,
          runStreamed: async () => ({ events: events() }),
        }),
        resumeThread: (threadId) => ({
          id: threadId,
          runStreamed: async () => ({ events: events() }),
        }),
      }),
      runWorkbench: async (options, args, input): Promise<JsonObject> => {
        commands.push(args);
        if (args[0] === "get-cli-scan-resume") {
          return {
            scanId: "scan_example_001",
            scanDir,
            targetId: "target_sha256_example",
            targetRevision: "deadbeef",
            threadId: "thread-1",
            recipe: { repository, target: { kind: "repository", paths: [] } },
            contract: { target: { allowedKinds: ["git_revision"] } },
          };
        }
        if (args[0] === "prepare-scan-completion") throw originalFailure;
        if (args[0] === "get-scan") {
          expect(turnExited).toBe(true);
          if (scenario !== "post-turn-error")
            expect(options.signal).toBeUndefined();
          return {
            scan: {
              progress: { status: "complete" },
              usage: { completion },
            },
          };
        }
        if (args[0] === "finalize-scan-usage") {
          expect(turnExited).toBe(true);
          expect(options.signal).toBeUndefined();
          if (scenario === "accounting-error")
            throw new Error(accountingFailure);
        }
        return mockWorkbench(args, input);
      },
    });
    let totalTokens: number | undefined;
    const pending = client.run(repository, {
      mode: "deep",
      onMeasurement: ({ usage }) => (totalTokens = usage?.total_tokens),
      ...(scenario === "resumed"
        ? { resumeScanId: "scan_example_001", outputDir: scanDir }
        : {}),
      signal: controller.signal,
      onWarning: (warning) => {
        warnings.push(warning);
        throw new Error("Synthetic warning observer failure");
      },
    });
    if (scenario === "interrupted" || scenario === "post-turn-cancel") {
      await expect(pending).rejects.toMatchObject({
        name: "ScanInterruptedError",
      });
    } else if (
      scenario === "post-turn-error" ||
      scenario === "transport-error"
    ) {
      await expect(pending).rejects.toBe(originalFailure);
    } else {
      await expect(pending).rejects.toMatchObject({
        message: originalFailure.message,
      });
    }
    if (status === "completed") expect(totalTokens).toBe(13);
    const finalization = commands.filter(
      (args) => args[0] === "finalize-scan-usage",
    );
    expect(finalization).toEqual(
      status === null ? [] : [finalizationCommand(status)],
    );
    expect(commands.some((args) => args[0] === "fail-scan")).toBe(false);
    expect(warnings).toEqual(
      scenario === "accounting-error"
        ? [`Could not finalize scan token usage: ${accountingFailure}`]
        : [],
    );
    expect(await readFile(join(scanDir, "report.md"), "utf8")).toBe(report);
  },
);
