import { mkdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import type { ThreadEvent, TurnOptions } from "@openai/codex-sdk";
import { afterEach, expect, mock, test } from "bun:test";
import { ScanInterruptedError } from "../src/errors.js";
import { copyCompletedScan } from "./plugin-root.js";
import { mockWorkbench, TestClient } from "./support/api-client.js";
import {
  codexWithStream,
  completedEvents,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { cleanup, temporaryDirectory } = createApiTestFixtures();
afterEach(cleanup);

test("rejects an unrepresentable deadline before scan setup", async () => {
  const maxTimeMinutes = 1e12;
  const repository = await temporaryDirectory();
  const prepareRuntime = mock(async () => {
    throw new Error("Unexpected runtime preparation");
  });
  const runWorkbench = mock(async () => ({}));
  const onLifecycle = mock();
  await using client = TestClient.withDependencies({
    prepareRuntime,
    runWorkbench,
  });
  await expect(
    client.preflight(repository, { maxTimeMinutes }),
  ).rejects.toThrow("deadline within the supported date range");
  await expect(
    client.run(repository, { maxTimeMinutes, onLifecycle }),
  ).rejects.toThrow("deadline within the supported date range");
  expect(prepareRuntime).not.toHaveBeenCalled();
  expect(runWorkbench).not.toHaveBeenCalled();
  expect(onLifecycle).not.toHaveBeenCalled();
});

async function fixture(onTurn?: (options: TurnOptions) => void) {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const codexHome = join(root, "home");
  const scanDir = join(root, "scan");
  await Promise.all([mkdir(repository), mkdir(codexHome), mkdir(scanDir)]);
  const clock = { time: Date.UTC(2026, 0, 1) };
  const prompts: string[] = [];
  const commands: string[] = [];
  const recipes: Record<string, unknown>[] = [];
  const client = TestClient.withDependencies({
    ...scanRuntimeDependencies(codexHome, scanDir),
    now: () => clock.time,
    runWorkbench: async (_options, args, input) => {
      commands.push(args[0]!);
      if (args[0] === "register-cli-scan") {
        recipes.push(JSON.parse(input!).recipe);
      }
      return mockWorkbench(args, input);
    },
    createCodex: () => {
      clock.time += 60_000;
      return codexWithStream(async (prompt: string, options: TurnOptions) => {
        prompts.push(prompt);
        onTurn?.(options);
        await copyCompletedScan(root);
        async function* events(): AsyncGenerator<ThreadEvent> {
          yield { type: "error", message: "Reconnecting... 1/5" };
          yield* completedEvents();
        }
        return { events: events() };
      });
    },
  });
  return { client, repository, clock, prompts, commands, recipes };
}

test("Standard starts its advisory clock after setup and completes despite overrunning the allowance", async () => {
  const state = await fixture(() => {
    state.clock.time += 400_000;
  });
  await using client = state.client;
  const reconnects: number[] = [];
  const result = await client.run(state.repository, {
    maxTimeMinutes: 5,
    onReconnect: (attempt) => reconnects.push(attempt),
  });
  expect(state.prompts).toHaveLength(1);
  expect(state.prompts[0]).toContain("2026-01-01T00:01:00.000Z");
  expect(state.prompts[0]).toContain("2026-01-01T00:06:00.000Z");
  expect(reconnects).toEqual([1]);
  expect(state.commands).toContain("complete-scan");
  expect(state.commands).not.toContain("fail-scan");
  expect(await readFile(result.reportPath, "utf8")).toContain("Scan report");
  expect(result.turnResult.usage).toMatchObject({ input_tokens: 10 });
  expect(state.recipes[0]).toHaveProperty("maxTimeMinutes", 5);
  expect(JSON.stringify(state.recipes[0])).not.toContain("deadlineAt");
});

test("omitted budget preserves the base prompt and post-scan instructions", async () => {
  const state = await fixture();
  await using client = state.client;
  await client.run(state.repository);
  const baseline = state.prompts[0];
  expect(baseline).not.toContain("2026-01-01T00:01:00.000Z");
  expect(state.recipes[0]).not.toHaveProperty("maxTimeMinutes");
  await client.run(state.repository, {
    maxTimeMinutes: 5,
    postScanPrompt: "Summarize the completed scan.",
  });
  expect(state.prompts[1]).toStartWith(`${baseline}\n\n`);
  expect(state.prompts[1]).toContain("2026-01-01T00:07:00.000Z");
  expect(state.prompts[2]).toBe("Summarize the completed scan.");
});

test("concurrent clients keep independent deadlines and reruns get a fresh deadline", async () => {
  const first = await fixture();
  const second = await fixture();
  second.clock.time = Date.UTC(2026, 0, 2);
  await using firstClient = first.client;
  await using secondClient = second.client;
  await Promise.all([
    firstClient.run(first.repository, { maxTimeMinutes: 5 }),
    secondClient.run(second.repository, { maxTimeMinutes: 10 }),
  ]);
  expect(first.prompts[0]).toContain("2026-01-01T00:06:00.000Z");
  expect(second.prompts[0]).toContain("2026-01-02T00:11:00.000Z");
  first.clock.time += 3_600_000;
  await firstClient.run(first.repository, {
    maxTimeMinutes: first.recipes[0]!["maxTimeMinutes"] as number,
  });
  expect(first.prompts[1]).toContain("2026-01-01T01:07:00.000Z");
  expect(first.prompts[1]).not.toContain("2026-01-01T00:06:00.000Z");
});

test("explicit cancellation remains authoritative with an advisory allowance", async () => {
  const controller = new AbortController();
  const state = await fixture((options) => {
    controller.abort();
    options.signal!.throwIfAborted();
  });
  await using client = state.client;
  await expect(
    client.run(state.repository, {
      maxTimeMinutes: 5,
      signal: controller.signal,
    }),
  ).rejects.toBeInstanceOf(ScanInterruptedError);
  expect(
    state.commands.filter((command) =>
      ["cancel-scan", "fail-scan", "complete-scan"].includes(command),
    ),
  ).toEqual(["cancel-scan"]);
});

test("preflight exposes the effective Deep limit in minutes and leaves Standard unset", async () => {
  const repository = await temporaryDirectory();
  await using client = TestClient.withDependencies({
    environment: { CODEX_SECURITY_STATE_DIR: await temporaryDirectory() },
  });
  expect(await client.preflight(repository)).not.toHaveProperty(
    "maxTimeMinutes",
  );
  expect(
    await client.preflight(repository, {
      mode: "deep",
      maxTimeHours: 1.5,
    }),
  ).toMatchObject({
    maxTimeMinutes: 90,
    maxTimeHours: 1.5,
  });
});

test("Deep stores its converted hard limit without adding the Standard advisory policy", async () => {
  const state = await fixture(() => {
    throw new Error("Captured Deep launch");
  });
  await using client = state.client;
  await expect(
    client.run(state.repository, {
      mode: "deep",
      maxTimeMinutes: 90,
    }),
  ).rejects.toThrow("Captured Deep launch");
  expect(state.prompts[0]).not.toContain("2026-01-01T00:01:00.000Z");
  expect(state.recipes[0]).toMatchObject({
    maxTimeMinutes: 90,
    deepScan: { maxTimeHours: 1.5 },
  });
});
