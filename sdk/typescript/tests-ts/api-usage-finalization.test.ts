import { appendFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { ThreadEvent } from "@openai/codex-sdk";
import { afterEach, expect, setSystemTime, test } from "bun:test";
import type { JsonObject } from "../src/config.js";
import { readRolloutSessionIndex } from "../src/rollout-session-index.js";
import { copyCompletedScan } from "./plugin-root.js";
import { mockWorkbench, TestClient } from "./support/api-client.js";
import {
  codexFactory,
  completedEvents,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { jsonLines } from "./support/json.js";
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

test.each(["pending", "finalized", "unavailable", "standard"] as const)(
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
      environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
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
    const result = await client.run(repository, {
      mode,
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
    if (scenario === "pending" || scenario === "unavailable") {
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
      environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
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
              scanId: "scan_example_001",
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
    const pending = client.run(repository, {
      mode: "deep",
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

test.each([
  ["standard", "turn.failed"],
  ["standard", "transport error"],
  ["deep", "turn.failed"],
  ["deep", "transport error"],
  ["deep", "incomplete EOF"],
  ["deep", "cleanup failure"],
] as const)(
  "retains a running %s scan's diagnostics after %s",
  async (mode, interruption) => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const codexHome = join(root, "codex-home");
    const scanDir = join(root, "scan");
    await Promise.all(
      [repository, codexHome, scanDir].map((path) =>
        mkdir(path, { mode: 0o700 }),
      ),
    );
    const scanId = "scan_example_001";
    const threadId = "thread-1";
    const rollout = await writeSession(
      codexHome,
      threadId,
      {},
      { cwd: scanDir },
    );
    const startedAt = new Date().toISOString();
    const diagnostic = "diagnostic from this attempt";
    const laterTurn = "private later turn";
    const afterCutoff =
      "private activity from the original turn after the cutoff";
    const networkFailure = "Connection failed: error sending request";
    const commands: string[] = [];
    async function* events(): AsyncGenerator<ThreadEvent> {
      yield { type: "thread.started", thread_id: threadId };
      yield { type: "turn.started" };
      if (interruption === "transport error") throw new Error(networkFailure);
      if (interruption === "turn.failed" || interruption === "cleanup failure")
        yield { type: "turn.failed", error: { message: networkFailure } };
    }
    async function runStreamed(prompt: string) {
      const now = new Date().toISOString();
      const later = new Date(Date.now() + 60_000).toISOString();
      const rows = [
        [now, "task_started"],
        [now, "user_message", prompt],
        [now, "agent_message", diagnostic],
        [later, "agent_message", afterCutoff],
        [later, "task_started"],
        [later, "user_message", prompt],
        [later, "agent_message", laterTurn],
      ].map(([timestamp, type, message]) => ({
        timestamp,
        type: "event_msg",
        payload: { type, message },
      }));
      await appendFile(rollout, jsonLines(rows) + "\n");
      setSystemTime(Date.parse(now) + 1000);
      return { events: events() };
    }
    await using client = TestClient.withDependencies({
      ...scanRuntimeDependencies(codexHome, scanDir),
      environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
      canRunDirectDeepScan: () => false,
      createCodex: () => ({
        startThread: () => ({ id: null, runStreamed }),
        resumeThread: (id) => ({ id, runStreamed }),
      }),
      runWorkbench: async (_options, args, input): Promise<JsonObject> => {
        commands.push(args[0]!);
        if (args[0] === "register-cli-scan")
          return { ...mockWorkbench(args, input), lifecycle: { startedAt } };
        if (args[0] === "get-cli-scan-resume")
          return {
            scanId,
            scanDir,
            threadId,
            targetId: "target_sha256_example",
            targetRevision: "deadbeef",
            recipe: { repository, target: { kind: "repository", paths: [] } },
            contract: { target: { allowedKinds: ["git_revision"] } },
          };
        if (args[0] === "fail-scan" && interruption === "cleanup failure")
          throw new Error("database is locked");
        if (args[0] === "get-scan")
          return {
            scan: {
              scanId,
              progress: { status: "running" },
              ...(mode === "deep" && { lifecycle: { finishedAt: "" } }),
            },
          };
        return mockWorkbench(args, input);
      },
    });
    try {
      const result = client.run(repository, {
        mode,
        outputDir: scanDir,
        ...(mode === "deep" &&
          interruption !== "cleanup failure" && { resumeScanId: scanId }),
        retainRolloutSessions: true,
      });
      await expect(result).rejects.toThrow(
        mode === "standard"
          ? `codex-security scans resume ${scanId}`
          : interruption === "incomplete EOF"
            ? "event stream ended"
            : networkFailure,
      );
      for (const command of [
        "complete-scan",
        "cancel-scan",
        "finalize-scan-usage",
      ])
        expect(commands).not.toContain(command);
      expect(commands.includes("fail-scan")).toBe(
        interruption === "cleanup failure",
      );
      const index = await readRolloutSessionIndex(scanDir, scanId);
      const segments = index?.sessions.find(
        (entry) => entry.threadId === threadId,
      )?.eventSegments;
      expect(segments).toHaveLength(1);
      const retained = await readFile(
        join(scanDir, "artifacts/rollout-sessions", segments![0]!.path),
        "utf8",
      );
      expect(retained).toContain(diagnostic);
      expect(retained).not.toContain(laterTurn);
      expect(retained).not.toContain(afterCutoff);
    } finally {
      setSystemTime();
    }
  },
);
