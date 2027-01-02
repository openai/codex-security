import { ActivityObservations } from "../src/observed-activities.js";
import { appendFileSync, writeFileSync } from "node:fs";
import { setImmediate } from "node:timers/promises";
import { jsonLines, readJsonLines } from "./support/json.js";
import * as filesystem from "node:fs/promises";
import { appendFile, writeFile } from "node:fs/promises";
import { dirname, join, parse, sep } from "node:path";
import zlib from "node:zlib";
import { afterEach, describe, expect, jest, spyOn, test } from "bun:test";
import {
  readScanBudgetUsage,
  sessionFiles,
  ScanCostTracker,
  type ScanSessionEvent,
  type ScanUsageObservation,
  type ScanWorkerEvent,
  type ScanUsageMeasurement,
} from "../src/cost.js";
import type { ScanActivity } from "../src/scan-activity.js";
import {
  formatScanCost,
  formatTokenUsage,
  tokenUsage,
} from "../src/cost-model.js";
import { measuredScanCost } from "../src/scan-measurement.js";
import { readScanLogs } from "../src/scan-logs.js";
import { sessionParentThreadId } from "../src/scan-sessions.js";
import type { ScanProgress } from "../src/worker-progress.js";
import { PLUGIN_ROOT as BUNDLED_PLUGIN_ROOT } from "./plugin-root.js";
import {
  basicUsage,
  appendRecord,
  appendRecords,
  customToolOutput,
  nativeMessage,
  responseMessage,
  legacyMessage,
  completedMessage,
  scanProgress,
  legacyUsageRecord,
  progressMarker,
  commandHead,
  commandTail,
  persistedCommandOutput,
  commandOutput,
  nativeCommand,
  completedCommand,
  childUuid7Thread,
  higherUuid7Turn,
  lowerUuid7Turn,
  ownedPluginUsage,
  ownedSdkUsage,
  parentMetadata,
  writeRollout,
  writeSession,
  writeSessionEvents,
  ownershipRollout,
  readPluginRolloutUsage,
  scanThreadId,
} from "./support/usage-rollout.js";

import { useTestDirectory } from "./support/temporary-directories.js";

const codexHome = useTestDirectory(afterEach, "codex-security-cost-");

test("session discovery includes nested compressed logs and skips partial writes", async () => {
  const home = await codexHome();
  const dated = join(home, "2026", "01", "02");
  await filesystem.mkdir(dated, { recursive: true });
  const plain = join(home, "rollout.jsonl");
  const compressed = join(dated, "rollout.jsonl.zst");
  for (const file of [plain, compressed, plain + ".tmp", compressed + ".tmp"])
    await writeFile(file, "");
  const found = [];
  for await (const file of sessionFiles(home)) found.push(file);
  expect(found.sort()).toEqual([plain, compressed].sort());
});

test("warning-only budget measurements keep the reason for partial coverage in terminal receipts", async () => {
  const tracker = new ScanCostTracker({
    model: "synthetic-unpriced-model",
    codexHome: await codexHome(),
    readBudgetUsage: (threadId) =>
      readScanBudgetUsage(
        async () => ({
          ...ownedPluginUsage,
          threadCount: 1,
          coverage: "partial",
          coverageScope: ["thread:primary"],
          warnings: ["turn_interrupted"],
        }),
        "scan",
        threadId,
      ),
  });
  tracker.start("primary");
  const { measurement } = await tracker.stop();
  expect(measuredScanCost(measurement)?.usage).toMatchObject({
    coverage: "partial",
    threadCount: 1,
    missingThreadCount: 0,
    warnings: ["turn_interrupted"],
    totalTokens: ownedPluginUsage.totalTokens,
  });
});

test.each([true, false])(
  "a cheaper turn is covered only by its own session receipts (parent=%p)",
  async (parent) => {
    const observed: Array<[number, boolean]> = [];
    const tracker = costTracker(await codexHome(), {
      model: "gpt-6-astra",
      maxCostUsd: 5,
      readBudgetUsage: async () => ({
        usage: tokenUsage(basicUsage(1_100_000, 0)),
        parentUsage: tokenUsage(basicUsage(parent ? 1_100_000 : 100_000, 0)),
        models: new Map([["gpt-6-luna", tokenUsage(basicUsage(1_000_000, 0))]]),
        complete: true,
        coverageScope: ["thread:standard", "thread:worker"],
      }),
      onCost: (cost, complete) => observed.push([cost.estimatedUsd, complete]),
    });
    tracker.start("standard");
    await tracker.stop(basicUsage(1_000_000, 0));
    // A stale parent counter cannot be covered by unrelated worker tokens.
    expect(observed.at(-1)).toEqual(parent ? [1.1, true] : [10, false]);
  },
);

test("compares the indexed worker at its own price against a larger SDK receipt", async () => {
  const observed: Array<[number, boolean]> = [];
  const tracker = costTracker(await codexHome(), {
    model: "gpt-6.1-sol",
    maxCostUsd: 5,
    readBudgetUsage: async () => ({
      usage: tokenUsage(basicUsage(1_100_000, 0)),
      models: new Map([
        ["gpt-6.1-sol", tokenUsage(basicUsage(100_000, 0))],
        ["gpt-6-astra", tokenUsage(basicUsage(1_000_000, 0))],
      ]),
      complete: true,
      coverageScope: ["thread:standard", "thread:worker"],
    }),
    onCost: (cost, complete) => observed.push([cost.estimatedUsd, complete]),
  });
  tracker.start("standard");
  tracker.recordUsage(basicUsage(2_000_000, 0), "leads");
  await tracker.stop();
  // The index costs $10.20. The larger receipt costs only $4.
  expect(observed.at(-1)).toEqual([10.2, false]);
});

test.each(["index", "receipt"])(
  "uses the higher priced %s subtotal for the cap even with fewer tokens",
  async (higher) => {
    const inputOnly = basicUsage(8_000, 0);
    const mixed = basicUsage(1_000, 2_000);
    const observed: Array<[number, boolean]> = [];
    const tracker = costTracker(await codexHome(), {
      maxCostUsd: 0.05,
      readBudgetUsage: async () => ({
        usage: tokenUsage(higher === "index" ? mixed : inputOnly),
        complete: true,
        coverageScope: ["thread:standard"],
      }),
      onCost: (cost, complete) => observed.push([cost.estimatedUsd, complete]),
    });
    tracker.start("standard");
    tracker.recordUsage(higher === "receipt" ? mixed : inputOnly, "leads");
    const { measurement } = await tracker.stop();
    expect(observed.at(-1)).toEqual([0.065, false]);
    expect(measurement).toMatchObject({
      usage: mixed,
      cost: { estimatedUsd: 0.065 },
      coverage: "partial",
      coverageScope: ["thread:leads", "thread:standard"],
      warnings: ["usage_scope_incomplete"],
    });
  },
);

test.each([false, true])(
  "receipts past the safe integer range leave the total unmeasured (index=%p)",
  async (indexed) => {
    const usage = basicUsage(100, 10);
    const tracker = costTracker(await codexHome(), {
      model: "synthetic-unpriced-model",
      readBudgetUsage: indexed
        ? async () => ({ usage: tokenUsage(usage), complete: true })
        : undefined,
    });
    tracker.start("standard");
    tracker.recordUsage(basicUsage(Number.MAX_SAFE_INTEGER, 0), "standard");
    tracker.recordUsage(basicUsage(2, 0), "leads");
    tracker.recordUsage(basicUsage(3, 0), "validation");
    const { measurement } = await tracker.stop();
    expect(measurement).toMatchObject(
      indexed
        ? { usage, coverage: "partial", warnings: ["usage_scope_incomplete"] }
        : { usage: null, coverage: "unavailable", threadCount: 3 },
    );
  },
);

test("a partial owned subtotal includes spending absent from local session logs", async () => {
  const home = await codexHome();
  const observed: Array<[number, boolean]> = [];
  let complete = false;
  const tracker = new ScanCostTracker({
    codexHome: home,
    model: "gpt-5.6-sol",
    maxCostUsd: 1,
    readBudgetUsage: (threadId) =>
      readScanBudgetUsage(
        async () => ({
          ...ownedPluginUsage,
          cachedInputTokens: complete ? 17 : 0,
          cacheWriteInputTokens: complete ? 9 : 0,
          reasoningOutputTokens: complete ? 3 : 0,
          coverage: complete ? "complete" : "partial",
          threadCount: complete ? 2 : 1,
          missingThreadCount: complete ? 0 : 1,
          coverageScope: ["thread:primary", "thread:worker"],
          cacheWriteInputTokensReported: complete,
        }),
        "scan",
        threadId,
      ),
    onCost: (cost, coverage) => observed.push([cost.inputTokens, coverage]),
  });
  tracker.start("primary");
  try {
    const partial = await tracker.refresh();
    expect(partial.measurement).toMatchObject({
      coverage: "partial",
      threadCount: 1,
      missingThreadCount: 1,
      coverageScope: ["thread:primary", "thread:worker"],
      usage: { ...ownedSdkUsage, cache_write_input_tokens_reported: false },
    });
    expect(observed).toEqual([[ownedSdkUsage.input_tokens, false]]);
    complete = true;
    // The SDK's parent receipt omits the detached worker's usage.
    const final = await tracker.stop(basicUsage(1, 1));
    expect(final.measurement).toMatchObject({
      coverage: "complete",
      threadCount: 2,
      missingThreadCount: 0,
      coverageScope: ["thread:primary", "thread:worker"],
    });
    expect(final.measurement.usage).toEqual({
      ...ownedSdkUsage,
      cached_input_tokens: 17,
      cache_write_input_tokens: 9,
      reasoning_output_tokens: 3,
    });
    expect(final.cost?.inputTokens).toBe(ownedSdkUsage.input_tokens);
    expect(observed.at(-1)).toEqual([ownedSdkUsage.input_tokens, true]);
  } finally {
    await tracker.stop();
  }
});

function writeScanWorker(
  home: string,
  id: string,
  usage: Record<string, number>,
) {
  return writeSession(home, id, usage, { parent: "scan-thread" });
}

function deepWorkerSession(scanDirectory: string) {
  return {
    cwd: join(
      scanDirectory,
      "artifacts",
      "deep_discovery",
      "workers",
      "one",
      "output",
    ),
    timestamp: "2026-07-26T12:01:00Z",
  };
}

async function workerSessionFixture() {
  const home = await codexHome();
  const usage = basicUsage(100, 10);
  const parent = await writeSession(home, "scan-thread", usage);
  const worker = await writeScanWorker(home, "worker-thread", usage);
  return { home, usage, parent, worker };
}

function driveObservations(
  home: string,
  verify?: ActivityObservations["verifyDirectory"],
) {
  const repository = "C:/Work/Repo";
  return {
    repository,
    activityObservations: new ActivityObservations(
      home,
      "scan-example",
      repository,
      verify,
    ),
  };
}

function onFirstSessionClose(
  paths: string[],
  afterClose: (path: string) => Promise<void>,
) {
  const pending = new Set(paths);
  const open = filesystem.open;
  return spyOn(filesystem, "open").mockImplementation(
    async (...args: Parameters<typeof open>) => {
      const handle = await open(...args);
      const path = String(args[0]);
      if (pending.delete(path)) {
        const close = handle.close.bind(handle);
        handle.close = async () => {
          await close();
          await afterClose(path);
        };
      }
      return handle;
    },
  );
}

function costTracker(
  home: string,
  options: Partial<
    Omit<ConstructorParameters<typeof ScanCostTracker>[0], "codexHome">
  > = {},
) {
  return new ScanCostTracker({
    codexHome: home,
    model: "gpt-5.6-sol",
    ...options,
  });
}

function startCostTracker(...args: Parameters<typeof costTracker>) {
  const tracker = costTracker(...args);
  tracker.start(scanThreadId);
  return tracker;
}

function startProgressTracker(home: string) {
  const updates: ScanProgress[] = [];
  const tracker = costTracker(home, {
    onProgress: (update) => updates.push(update),
  });
  tracker.setExpectedFilesTotal(8);
  tracker.start(scanThreadId);
  return { tracker, updates };
}

function activityTracker(home: string) {
  const activities: ScanActivity[] = [];
  const tracker = costTracker(home, {
    repository: "/code/juice-shop",
    onActivity: (activity) => activities.push(activity),
  });
  return { activities, tracker };
}

function shellCall(call_id: string, cmd: string) {
  return {
    type: "response_item",
    payload: {
      type: "function_call",
      name: "exec_command",
      call_id,
      arguments: JSON.stringify({ cmd }),
    },
  };
}

function shellOutput(call_id: string, output: string) {
  return {
    type: "response_item",
    payload: { type: "function_call_output", call_id, output },
  };
}

function structuredOutput(...parts: string[]) {
  return {
    type: "response_item",
    payload: {
      type: "custom_tool_call_output",
      call_id: "batch",
      output: parts.map((text) => ({ type: "input_text", text })),
    },
  };
}

function progressMessage(
  filesCompleted: number,
  filesTotal = 8,
  phase: ScanProgress["phase"] = "discovery",
) {
  return responseMessage(progressMarker(phase, filesCompleted, filesTotal));
}

function progressText({ phase, filesCompleted, filesTotal }: ScanProgress) {
  return progressMarker(phase, filesCompleted, filesTotal);
}

// Only session-file callbacks go into updates. Live receipts are supplied by
// the API, which tells the tracker which markers it accepted.
async function parentReplay(total = 8) {
  const files = await workerSessionFixture();
  const updates: ScanProgress[] = [];
  const tracker = costTracker(files.home, {
    onProgress(update, source) {
      if (
        source?.inventory ||
        (update.phase === "discovery" && update.filesCompleted === 0)
      )
        tracker.setExpectedFilesTotal(update.filesTotal);
      updates.push(update);
    },
  });
  tracker.setExpectedFilesTotal(total);
  tracker.start(scanThreadId);
  await tracker.stop(); // Drain the initial poll, then stage each read explicitly.
  tracker.beginParentTurn();
  return {
    ...files,
    updates,
    tracker,
    async poll(path: string, ...records: unknown[]) {
      await appendRecords(path, records);
      await tracker.refresh();
    },
    accept(
      command: string,
      progress: ScanProgress,
      output = progressText(progress),
    ) {
      const event = completedCommand(command, output);
      expect(tracker.recordParentProgress(progress, event)).toBe(true);
      tracker.acceptParentProgress(progress, event);
      if (progress.phase === "discovery" && progress.filesCompleted === 0)
        tracker.setExpectedFilesTotal(progress.filesTotal);
    },
  };
}

test("waits for an exact anchor when a redacted command repeats an older output", async () => {
  const { parent, tracker, accept, updates, poll } = await parentReplay();
  const current = scanProgress("validation", 1, 8);
  const text = progressText(current);
  const later = scanProgress("reporting", 1, 8);
  await appendRecords(parent, [
    customToolOutput(text, "earlier"),
    nativeCommand("different-command", text, "earlier"),
    nativeCommand("inspect", progressMarker("attack_path", 1, 8)),
  ]);
  accept("printf [REDACTED_SECRET]", current);
  await tracker.refresh();
  expect(updates).toEqual([]);
  await poll(
    parent,
    nativeCommand(["printf", "sk-" + "a".repeat(32)], text, "current"),
    customToolOutput(text, "current"),
    nativeCommand("report", progressText(later)),
  );
  expect(updates).toEqual([]);
  await appendRecord(parent, nativeMessage("Finished the batch."));
  tracker.recordParentItem(completedMessage("anchor", "Finished the batch."));
  await tracker.refresh();
  expect(updates).toEqual([later]);
});

test.each([
  ["inspect \\\n files", true],
  ["redacted", false],
] as const)(
  "matches colliding truncated outputs by command identity (%s)",
  async (command, matched) => {
    const { parent, tracker, updates, accept } = await parentReplay();
    const current = scanProgress("validation", 1, 8);
    const later = scanProgress("reporting", 1, 8);
    await appendRecords(parent, [
      nativeCommand(["inspect", "files"], persistedCommandOutput),
      nativeCommand("report", progressText(later)),
      nativeCommand("other", persistedCommandOutput),
      nativeMessage("Finished the batch."),
    ]);
    accept(command, current, commandOutput(progressText(current)));
    tracker.recordParentItem(completedMessage("anchor", "Finished the batch."));
    await tracker.refresh();
    expect(updates).toEqual(matched ? [later] : []);
  },
);

test.each([true, false])(
  "keeps a later command match after skipping its other signature (full first=%s)",
  async (fullFirst) => {
    const { parent, tracker, updates, accept, poll } = await parentReplay();
    const current = scanProgress("validation", 1, 8);
    const later = scanProgress("reporting", 1, 8);
    const full = commandOutput(progressText(current));
    tracker.recordParentItem(completedMessage("anchor", "Ready"));
    accept("inspect", current, full);
    await poll(
      parent,
      nativeCommand("inspect", fullFirst ? full : persistedCommandOutput),
      nativeMessage("Ready"),
      nativeCommand("inspect", fullFirst ? persistedCommandOutput : full),
      nativeCommand("report", progressText(later)),
    );
    expect(updates).toEqual([later]);
  },
);

test("does not multiply pending inventory work across idle refreshes", async () => {
  const { home, parent, worker } = await workerSessionFixture();
  await appendRecord(worker, progressMessage(3));
  const { tracker, updates } = startProgressTracker(home);
  // Drain the initial worker receipt and use explicit refreshes without a timer.
  await tracker.stop();
  expect(updates.at(-1)?.filesCompleted).toBe(3);
  tracker.beginParentTurn();
  let inventoryReads = 0;
  const inventory: ScanProgress = {
    phase: "discovery",
    filesCompleted: 0,
    get filesTotal() {
      inventoryReads++;
      return 8;
    },
  };
  const reviewed = scanProgress("validation", 3, 8);
  const inventoryText = progressMarker("discovery", 0, 8);
  const reviewText = progressMarker("validation", 3, 8);
  await appendRecords(parent, [
    nativeCommand("inventory", inventoryText),
    nativeCommand(["review", "sk-" + "a".repeat(32)], persistedCommandOutput),
  ]);
  tracker.recordParentProgress(
    inventory,
    completedCommand("inventory", inventoryText),
  );
  const event = completedCommand(
    "review [REDACTED_SECRET]",
    commandOutput(reviewText),
  );
  expect(tracker.recordParentProgress(reviewed, event)).toBe(true);
  tracker.acceptParentProgress(reviewed, event);
  await tracker.refresh();
  const work: number[] = [];
  for (let poll = 0; poll < 6; poll++) {
    inventoryReads = 0;
    await tracker.refresh();
    work.push(inventoryReads);
  }
  // Count actual accesses to the supplied marker, not a private queue shape or
  // wall-clock duration. Rechecking one unchanged receipt must stay constant.
  expect(work.every((reads) => reads <= work[0]!)).toBe(true);
  await tracker.stop();
});

function rateLimitOnly(
  timestamp: string,
  rate_limits: Record<string, unknown>,
) {
  return {
    type: "event_msg",
    timestamp,
    payload: { type: "token_count", info: null, rate_limits },
  };
}

function observedUsage(input: number, percent: number | null, at: string) {
  const receipt = legacyUsageRecord(basicUsage(input, 0));
  const primary = percent === null ? null : { used_percent: percent };
  return {
    ...receipt,
    timestamp: at,
    payload: { ...receipt.payload, rate_limits: { primary } },
  };
}

const firstUsage = observedUsage(42, 5, "2026-07-26T12:00:00.000Z");
const finalUsage = observedUsage(5000, 50, "2026-07-26T12:01:00.000Z");

test.each(["missing", "short"])(
  "keeps the measured cost when an identified validation log is %s, then recovers its history",
  async (scenario) => {
    const home = await codexHome();
    const meta = { type: "session_meta", payload: { id: "validation" } };
    const rows = [meta, firstUsage, responseMessage("Reviewing login.")];
    const file = await writeRollout(home, "validation", rows);
    const events: unknown[] = [];
    const observations: ScanUsageObservation[] = [];
    const tracker = startCostTracker(home, {
      onSessionEvent: ({ event }) => events.push(event),
      onUsageObservation: (value) => observations.push(value),
    });
    await tracker.stop(basicUsage(0, 0));
    if (scenario === "missing") await filesystem.rm(file);
    else await writeRollout(home, "validation", [meta]);
    tracker.recordUsage(null, "validation");
    expect((await tracker.refresh()).cost?.inputTokens).toBe(42);
    expect(observations.at(-1)).toMatchObject({
      accountRateLimits: [
        { observedAt: firstUsage.timestamp, primary: { usedPercent: 5 } },
      ],
    });
    expect(events).toEqual([]);
    await writeRollout(home, "validation", rows);
    expect((await tracker.refresh()).cost?.inputTokens).toBe(42);
    expect(events).toEqual(rows);
  },
);

test.each(["refresh", "stop"] as const)(
  "bills worker usage written during event replay on %s",
  async (operation) => {
    const home = await codexHome();
    const parent = await writeRollout(home, scanThreadId, [
      { type: "session_meta", payload: { id: scanThreadId } },
      observedUsage(10, 0, "2026-07-26T11:59:00.000Z"),
    ]);
    const worker = join(dirname(parent), "rollout-worker.jsonl");
    const meta = {
      type: "session_meta",
      payload: { id: "worker", parent_thread_id: scanThreadId },
    };
    const message = responseMessage("Reviewing Ω😀.");
    const rows = [meta, firstUsage, message, finalUsage];
    const all = Buffer.from(jsonLines(rows) + "\n");
    const split = all.indexOf("😀") + 2;
    const events: unknown[] = [];
    const observations: ScanUsageObservation[] = [];
    const tracker = costTracker(home, {
      onUsageObservation: (value) => observations.push(value),
      onSessionEvent({ threadId, event }) {
        if (threadId === "worker") events.push(event);
        // Parent delivery occurs between worker discovery and raw event replay.
        if (threadId === scanThreadId && event["type"] === "response_item")
          appendFileSync(worker, all.subarray(split));
      },
    });
    jest.useFakeTimers();
    try {
      tracker.start(scanThreadId);
      await tracker.refresh();
      writeFileSync(worker, all.subarray(0, split));
      appendFileSync(parent, jsonLines([progressMessage(2)]) + "\n");
      if (operation === "refresh") {
        expect((await tracker.refresh()).cost?.inputTokens).toBe(52);
        expect(events).toEqual([meta, firstUsage]);
        expect(observations.at(-1)?.tokensUpdatedAt).toBe(firstUsage.timestamp);
      }
      expect((await tracker.stop()).cost?.inputTokens).toBe(5010);
      expect(observations.at(-1)).toMatchObject({
        tokensUpdatedAt: finalUsage.timestamp,
        accountRateLimits: [
          { observedAt: finalUsage.timestamp, primary: { usedPercent: 50 } },
        ],
      });
      expect(events).toEqual(rows);
    } finally {
      jest.useRealTimers();
      await tracker.stop();
    }
  },
);

test.each([true, false])(
  "reserves truncated copies per full output (identical=%p)",
  async (identical) => {
    const { parent, tracker, updates, accept, poll } = await parentReplay();
    const scope = scanProgress("discovery", 0, 9);
    const small = scanProgress("discovery", 0, 8);
    const head = (progressText(scope) + "\n").padEnd(commandHead.length, "h");
    const first = head + commandHead + commandTail;
    const second = identical ? first : head + commandTail + commandTail;
    const truncated = head + persistedCommandOutput.slice(commandHead.length);
    accept("live", scope, first);
    accept("live", scope, second);
    tracker.recordParentItem(completedCommand("saved", "done"));
    await poll(
      parent,
      nativeCommand("saved", first),
      nativeCommand("saved", truncated),
      nativeCommand("saved", progressText(small)),
      nativeCommand("saved", "done"),
    );
    // Only identical full outputs can use both copies to locate the second
    // live inventory before the smaller saved one.
    expect(updates).toEqual(identical ? [small] : []);
  },
);

test.each(["first", "latest"])(
  "holds the latest repeated scope until its occurrence is located (command=%s)",
  async (command) => {
    const { parent, worker, updates, accept, poll } = await parentReplay();
    const small = scanProgress("discovery", 0, 5);
    const large = scanProgress("discovery", 0, 10);
    accept("first", small);
    accept("middle displayed", large);
    accept(command, small);
    await poll(parent, nativeCommand("first", progressText(small)));
    await appendRecord(parent, nativeCommand("middle", progressText(large)));
    // The worker outruns the visible scope. A replayed lower count cannot
    // displace its highest pending coverage when the larger inventory returns.
    for (const completed of [3, 6, 4])
      await poll(worker, progressMessage(completed, 10, "attack_path"));
    expect(updates.at(-1)).toEqual(small);
    await poll(
      parent,
      nativeCommand(command, progressText(small)),
      nativeCommand("newer", progressText(large)),
    );
    expect(updates.at(-1)).toEqual(scanProgress("attack_path", 6, 10));
  },
);

test("recovers a worker when a single saved completion shrinks and restores its scope", async () => {
  const { parent, worker, accept, updates, poll } = await parentReplay();
  const initial = scanProgress("discovery", 0, 9);
  await appendRecord(parent, nativeCommand("inventory", progressText(initial)));
  accept("displayed", initial);
  await poll(worker, progressMessage(5, 9, "attack_path"));
  await poll(
    parent,
    nativeCommand(
      "rescope",
      progressMarker("discovery", 0, 8) + "\n" + progressText(initial),
    ),
  );
  await poll(worker, progressMessage(6, 9, "attack_path"));
  expect(updates.at(-1)).toEqual(scanProgress("attack_path", 6, 9));
});

test("rejects an older live review after a newer replay advances past duplicate inventory", async () => {
  const { parent, tracker, updates, accept, poll } = await parentReplay();
  const older = scanProgress("attack_path", 3, 8);
  const newer = scanProgress("validation", 3, 8);
  accept("unpersisted-review", scanProgress("discovery", 3, 8));
  await poll(
    parent,
    responseMessage(progressMarker("discovery", 0, 8)),
    nativeMessage(progressMarker("discovery", 0, 8)),
    nativeCommand("older-review", progressText(older)),
    nativeCommand("newer-review", progressText(newer)),
  );
  expect(updates.at(-1)).toEqual(newer);
  expect(
    tracker.recordParentProgress(
      older,
      completedCommand("older-review", progressText(older)),
    ),
  ).toBe(false);
});

test("keeps the discovered scope if a later zero-count threat-model marker declares a larger total", async () => {
  const { parent, worker, tracker, updates, accept } = await parentReplay();
  const discovered = scanProgress("discovery", 0, 5);
  const threat = scanProgress("threat_model", 0, 8);
  await appendRecord(
    parent,
    nativeCommand("inventory", progressText(discovered)),
  );
  await appendRecord(worker, progressMessage(3, 8, "attack_path"));
  await appendRecord(parent, nativeCommand("threat", progressText(threat)));
  accept("threat", threat);
  await tracker.refresh();
  expect(updates.at(-1)).toEqual(discovered);
});

describe("command output in a persisted rollout", () => {
  const gap = "\n... command output truncated for persistence ...\n";
  const marker = (count: number) => progressMarker("discovery", count, 8);
  const fence = "```";
  const middle = "\n" + "m".repeat(20_000) + "\n" + fence + "text\n";
  const end = "\n" + marker(4) + "\n" + fence + "\n";
  const head =
    gap +
    [
      fence + "text",
      marker(1),
      fence,
      marker(2),
      "a".repeat(32_426),
      marker(3),
    ].join("\n");
  const emojiHead = marker(2) + "\n...";
  const emojiEnd = ".." + end;

  // Outputs from Codex 0.172.0 running cat via exec_command. Only 2 is
  // complete and outside a fence. The saved ASCII prefix cuts off " continued"
  // after 3. Both saved suffixes lose the opening fence before 4.
  test.each([
    [
      "ASCII",
      head + " continued" + middle + "b".repeat(40_000) + end,
      head + gap + "b".repeat(32_653) + end,
    ],
    [
      "UTF-8",
      emojiHead + "😀".repeat(12_000) + middle + "😀".repeat(12_000) + emojiEnd,
      emojiHead + "😀".repeat(8_163) + gap + "😀".repeat(8_162) + emojiEnd,
    ],
  ] as const)(
    "reports complete prefix markers and recognizes the delayed live command (%s)",
    async (_kind, full, saved) => {
      const { home, parent } = await workerSessionFixture();
      const updates: ScanProgress[] = [];
      const tracker = costTracker(home, { onProgress: (p) => updates.push(p) });
      const progress = scanProgress("discovery", 2, 8);
      const latest = scanProgress("validation", 2, 9);
      await appendRecords(parent, [
        nativeCommand(["/bin/bash", "-lc", "cat sample"], saved),
        nativeMessage(progressText(latest)),
      ]);
      tracker.start(scanThreadId);
      await tracker.stop();
      expect(updates).toEqual([progress, latest]);
      const live = completedCommand("/bin/bash -lc 'cat sample'", full);
      tracker.recordParentItem(live);
      expect(tracker.recordParentProgress(progress, live)).toBe(false);
    },
  );

  test.each([
    [32_739, 32_740],
    [32_740, 32_739],
  ])(
    "reads after a literal gap with %p prefix and %p suffix bytes",
    async (before, after) => {
      const { parent, updates, poll } = await parentReplay();
      const literal =
        "h".repeat(before) + gap + (marker(2) + "\n").padEnd(after, "t");
      await poll(parent, nativeCommand("review", literal));
      expect(updates).toEqual([scanProgress("discovery", 2, 8)]);
    },
  );
});

function nativeUsageRecord(
  threadId: string,
  responseId: string,
  usage: Record<string, number>,
  total: Record<string, number> = usage,
  model?: string,
): Record<string, unknown> {
  return {
    type: "token_usage_record",
    payload: {
      ...(model === undefined ? {} : { model }),
      thread_id: threadId,
      response_id: responseId,
      usage,
      thread_token_usage: total,
    },
  };
}

test.each([
  ["spawn", "direct", "fork", "spawn"],
  ["", "direct", "fork", "direct"],
  [undefined, "", "fork", "fork"],
  [undefined, 7, "fork", "fork"],
  [undefined, undefined, "", null],
] as const)(
  "resolves parent metadata from spawn %p, direct %p and fork %p",
  (spawn, parent_thread_id, forked_from_id, expected) => {
    const metadata = {
      ...(spawn === undefined
        ? { source: "cli" }
        : parentMetadata(spawn, "source")),
      parent_thread_id,
      forked_from_id,
    };
    expect(sessionParentThreadId(metadata)).toBe(expected);
  },
);

describe("scan cost", () => {
  test("ignores token-count events without a usage snapshot in both readers", async () => {
    const home = await codexHome();
    const rollout = ownershipRollout([], {
      replay: [rateLimitOnly("2026-07-26T12:04:00Z", { limit_id: "replayed" })],
    });
    rollout.push(
      rateLimitOnly("2026-07-26T12:03:00Z", { primary: { used_percent: 5 } }),
    );
    const path = await writeRollout(home, childUuid7Thread, rollout);
    const observations: ScanUsageObservation[] = [];
    const tracker = startCostTracker(home, {
      model: "gpt-6-astra",
      onUsageObservation: (observation) => observations.push(observation),
    });
    expect((await tracker.stop()).measurement).toMatchObject({
      coverage: "partial",
      usage: ownedSdkUsage,
      missingThreadCount: 1,
    });
    expect(observations).toEqual([
      {
        tokensUpdatedAt: "2026-07-26T12:02:00.250Z",
        accountRateLimits: [
          {
            limitId: "codex",
            observedAt: "2026-07-26T12:03:00.000Z",
            primary: { usedPercent: 5, windowMinutes: null, resetsAt: null },
            secondary: null,
          },
        ],
      },
    ]);
    expect(readPluginRolloutUsage(BUNDLED_PLUGIN_ROOT, path)).toEqual({
      usage: ownedPluginUsage,
      warnings: [],
    });
  });

  test("does not reopen unchanged rollouts and reads appended worker usage", async () => {
    const { home, worker } = await workerSessionFixture();
    await writeSession(home, "unrelated-thread", basicUsage(900, 90));
    const tracker = startCostTracker(home, { model: "gpt-6-astra" });
    await tracker.refresh();
    const opened = spyOn(filesystem, "open");
    try {
      await tracker.refresh();
      expect(opened).not.toHaveBeenCalled();
      await appendRecords(worker, [legacyUsageRecord(basicUsage(200, 20))]);
      const snapshot = await tracker.refresh();
      expect(opened.mock.calls.map(([path]) => path)).toEqual([worker]);
      expect(snapshot.usage).toMatchObject({
        input_tokens: 300,
        output_tokens: 30,
      });
    } finally {
      opened.mockRestore();
      await tracker.stop();
    }
  });
});

describe("live scan cost tracking", () => {
  test("keeps parent and worker usage at their first read boundary when capturing drive aliases", async () => {
    const { home, parent, worker } = await workerSessionFixture();
    const totals: number[] = [];
    const tracker = costTracker(home, {
      ...driveObservations(home, () => false),
      onUsage: (usage) => totals.push(usage.input_tokens),
    });
    using _opening = onFirstSessionClose([parent, worker], (path) =>
      appendRecord(
        path,
        legacyUsageRecord({ input_tokens: 300, output_tokens: 10 }),
      ),
    );
    tracker.beginParentTurn();
    tracker.start("scan-thread");
    await tracker.stop();
    expect(totals).toEqual([200, 600]);
  });

  test("saving drive aliases alone stops at the first unreadable log", async () => {
    const { home } = await workerSessionFixture();
    const tracker = costTracker(
      home,
      driveObservations(home, () => true),
    );
    try {
      using opening = spyOn(filesystem, "open").mockRejectedValue(
        Object.assign(new Error("Synthetic session read failure"), {
          code: "EACCES",
          syscall: "open",
        }),
      );
      tracker.start(scanThreadId);
      await expect(tracker.refresh()).rejects.toMatchObject({ code: "EACCES" });
      expect(new Set(opening.mock.calls.map(([path]) => path)).size).toBe(1);
    } finally {
      await tracker.stop();
    }
  });

  test("keeps a worker alias through archive handoff and late shell completion", async () => {
    const { home, worker } = await workerSessionFixture();
    const archive = await archivePath(home);
    const activities: ScanActivity[] = [];
    const tracker = costTracker(home, {
      ...driveObservations(home, () => true),
      onActivity: (activity) => activities.push(activity),
    });
    tracker.beginParentTurn();
    await appendRecord(worker, {
      timestamp: new Date().toISOString(),
      type: "response_item",
      payload: {
        type: "local_shell_call",
        call_id: "owned",
        action: { command: ["type", "c:/WORK/Repo/Src/owned.ts"] },
      },
    });
    using _opening = onFirstSessionClose([worker], (path) =>
      filesystem.rename(path, archive),
    );
    tracker.start(scanThreadId);
    await tracker.stop();
    await appendRecord(archive, {
      type: "response_item",
      payload: { type: "local_shell_call_output", call_id: "owned" },
    });
    await tracker.refresh();
    expect(activities.map(({ status, paths }) => [status, paths])).toEqual([
      ["running", ["Src/owned.ts"]],
      ["completed", ["Src/owned.ts"]],
    ]);
    const logs = await readScanLogs({
      codexHome: home,
      scanId: "scan-example",
      threadId: scanThreadId,
    });
    expect(logs.events.flatMap((row) => row["paths"] ?? [])).toEqual([
      "Src/owned.ts",
    ]);
  });

  test("saves only current owned drive aliases and replays the originating call", async () => {
    const { home, parent, worker, usage } = await workerSessionFixture();
    const unrelated = await writeSession(home, "other-thread", usage);
    const archived = await archivePath(home);
    await filesystem.rename(
      await writeScanWorker(home, "archived-worker", usage),
      archived,
    );
    const checked: string[] = [];
    const tracker = costTracker(
      home,
      driveObservations(home, (_repository, candidate) => {
        checked.push(candidate);
        return candidate === "c:/WORK/Repo";
      }),
    );
    // Resume replays existing rows before the new local turn is launched.
    await appendRecord(worker, {
      ...shellCall("previous-turn", "type c:/WORK/Repo/Src/previous.ts"),
      timestamp: new Date().toISOString(),
    });
    tracker.start("scan-thread");
    await tracker.refresh();
    expect(checked).toBeEmpty();
    tracker.beginParentTurn();
    const timestamp = new Date().toISOString();
    for (const [file, id, prefix, time] of [
      [parent, "parent", "c:/WORK/Repo", timestamp],
      [worker, "owned", "c:/WORK/Repo", timestamp],
      [worker, "sibling", "c:/Work/repo", timestamp],
      [worker, "stale", "c:/WORK/Repo", "2020-01-01T00:00:00Z"],
      [worker, "undated", "c:/WORK/Repo", undefined],
      [archived, "archived", "c:/WORK/Repo", timestamp],
      [unrelated, "unrelated", "c:/WORK/Repo", timestamp],
    ] as const) {
      await appendRecords(file, [
        { ...shellCall(id, `type ${prefix}/Src/${id}.ts`), timestamp: time },
        shellOutput(id, ""),
      ]);
    }
    await tracker.stop();
    expect(checked.sort()).toEqual(["c:/WORK/Repo", "c:/Work/repo"]);

    const logs = await readScanLogs({
      codexHome: home,
      scanId: "scan-example",
      threadId: "scan-thread",
    });
    expect(logs.events.flatMap((row) => row["paths"] ?? [])).toEqual([
      "Src/owned.ts",
    ]);
    // Same call ID, different native row. A receipt must not bleed into it.
    await appendRecord(
      worker,
      shellCall("owned", "type c:/WORK/Repo/unobserved.ts"),
    );
    const replayed: ScanActivity[] = [];
    const replay = costTracker(home, {
      ...driveObservations(home),
      onActivity: (activity) => replayed.push(activity),
    });
    replay.start("scan-thread");
    await replay.stop();
    expect(
      replayed
        .filter((activity) => activity.id === "worker-thread:owned")
        .map((activity) => [activity.status, activity.paths]),
    ).toEqual([
      ["running", ["Src/owned.ts"]],
      ["completed", ["Src/owned.ts"]],
      ["running", []],
    ]);
    expect(
      replayed
        .filter((activity) => activity.id !== "worker-thread:owned")
        .flatMap((activity) => activity.paths),
    ).toEqual([]);
  });

  test("observes account limits, usage and measurement times for an unpriced scan", async () => {
    const home = await codexHome();
    const path = await writeSession(home, scanThreadId, {});
    const unrelated = await writeSession(home, "unrelated", {});
    const older = "2026-07-26T12:00:00.000Z";
    const limitAt = "2026-07-26T12:01:00.000Z";
    const tokensAt = "2026-07-26T12:02:00.000Z";
    const later = "2026-07-26T12:03:00.000Z";
    const limit = (timestamp: string, usedPercent: number) =>
      rateLimitOnly(timestamp, {
        limit_id: "codex",
        secondary: { used_percent: usedPercent, window_minutes: 10_080 },
      });
    await appendRecords(path, [limit(limitAt, 12)]);
    await appendRecords(unrelated, [limit(later, 99)]);
    const observations: ScanUsageObservation[] = [];
    const usages: unknown[] = [];
    const tracker = startCostTracker(home, {
      model: "synthetic-unpriced-model",
      onUsage: (usage) => usages.push(usage),
      onUsageObservation: (observation) => observations.push(observation),
    });
    const accountRateLimits = [
      {
        limitId: "codex",
        observedAt: limitAt,
        primary: null,
        secondary: { usedPercent: 12, windowMinutes: 10_080, resetsAt: null },
      },
    ];
    try {
      expect((await tracker.refresh()).usage).toBeNull();
      expect(observations).toEqual([
        { tokensUpdatedAt: null, accountRateLimits },
      ]);
      const receipt = nativeUsageRecord(
        scanThreadId,
        "response",
        ownedSdkUsage,
      );
      await appendRecords(path, [
        { ...receipt, timestamp: tokensAt },
        { ...receipt, timestamp: later },
        limit(older, 3),
        observedUsage(ownedSdkUsage.input_tokens, null, later),
      ]);
      const snapshot = await tracker.refresh();
      expect(snapshot.usage).toEqual(ownedSdkUsage);
      expect(snapshot.cost).toBeNull();
      await tracker.refresh();
      expect(usages).toEqual([ownedSdkUsage]);
      expect(observations.slice(1)).toEqual([
        { tokensUpdatedAt: tokensAt, accountRateLimits },
      ]);
    } finally {
      await tracker.stop();
    }
  });

  test.each([
    [basicUsage(100, 10), 12, true],
    [basicUsage(101, 10), 0, false],
    [basicUsage(99, 11), 0, false],
    [{ ...basicUsage(100, 10), cached_input_tokens: 5 }, 0, false],
    [{ ...basicUsage(100, 10), reasoning_output_tokens: 5 }, 0, false],
    [{ ...basicUsage(100, 10), cache_write_input_tokens: 0 }, 0, true],
  ] as const)(
    "keeps earlier cache writes only for a matching legacy replay (%p)",
    async (next, writes, reported) => {
      const home = await codexHome();
      const path = await writeSession(home, scanThreadId, {
        ...basicUsage(100, 10),
        cache_write_input_tokens: 12,
      });
      await appendRecords(path, [legacyUsageRecord(next)]);
      const tracker = startCostTracker(home);
      const snapshot = await tracker.stop();
      expect(snapshot.usage).toMatchObject({
        input_tokens: next.input_tokens,
        output_tokens: next.output_tokens,
        cache_write_input_tokens: writes,
      });
      expect(
        snapshot.measurement.usage?.cache_write_input_tokens_reported !== false,
      ).toBe(reported);
    },
  );

  test.each([
    [basicUsage(100, 10), [12], 12],
    [basicUsage(100, 10), [12, 0], 0],
    [basicUsage(100, 10), [0, 12], 12],
    [{ ...basicUsage(100, 10), cache_write_input_tokens: 0 }, [12], 0],
    [basicUsage(99, 11), [12], undefined],
  ] as const)(
    "reconciles native usage %p with legacy cache writes %p in either order",
    async (usage, snapshots, writes) => {
      const native = nativeUsageRecord(scanThreadId, "response", usage);
      const legacy = snapshots.map((cache_write_input_tokens) =>
        legacyUsageRecord({ ...basicUsage(100, 10), cache_write_input_tokens }),
      );
      for (const records of [
        [native, ...legacy],
        [...legacy, native],
      ]) {
        const home = await codexHome();
        await writeSessionEvents(home, scanThreadId, records);
        const tracker = startCostTracker(home);
        const { cost } = await tracker.stop();
        expect(cost).toMatchObject({
          inputTokens: usage.input_tokens,
          outputTokens: usage.output_tokens,
          cacheWriteInputTokens: writes ?? 0,
        });
        expect(cost?.cacheWriteInputTokensReported === false).toBe(
          writes === undefined,
        );
      }
    },
  );

  test("keeps native cache counts across conflicting replays and an incomplete SDK receipt", async () => {
    const home = await codexHome();
    const partial = { ...basicUsage(100, 10), cached_input_tokens: 20 };
    const usage = { ...partial, cache_write_input_tokens: 12 };
    const conflict = legacyUsageRecord(ownedSdkUsage);
    await writeSessionEvents(home, scanThreadId, [
      conflict,
      nativeUsageRecord(scanThreadId, "response-1", usage),
      conflict,
      legacyUsageRecord(partial),
    ]);
    const tracker = startCostTracker(home);
    const snapshot = await tracker.stop({
      ...ownedSdkUsage,
      cache_write_input_tokens_reported: false,
    });
    expect(snapshot.cost).toMatchObject({
      inputTokens: 100,
      cachedInputTokens: 20,
      cacheWriteInputTokens: 12,
      outputTokens: 10,
    });
  });

  test("keeps freshness with the last reportable token total", async () => {
    const home = await codexHome();
    const parent = await writeSession(home, scanThreadId, {});
    const first = "2026-07-26T10:01:00.000Z";
    const second = "2026-07-26T10:02:00.000Z";
    const third = "2026-07-26T10:03:00.000Z";
    const measure = (
      path: string,
      timestamp: string | undefined,
      input: number,
    ) =>
      appendRecords(path, [
        {
          ...legacyUsageRecord(basicUsage(input, 0)),
          timestamp,
        },
      ]);
    await measure(parent, first, 10);
    const times: Array<string | null> = [];
    const tracker = startCostTracker(home, {
      onUsageObservation: ({ tokensUpdatedAt }) => times.push(tokensUpdatedAt),
    });
    try {
      expect((await tracker.refresh()).usage).toMatchObject({
        total_tokens: 10,
      });
      const worker = await writeSession(
        home,
        "worker",
        {},
        { parent: scanThreadId },
      );
      await measure(parent, second, 20);
      expect((await tracker.refresh()).usage).toBeNull();
      expect(times).toEqual([first]);
      await measure(worker, third, 7);
      expect((await tracker.refresh()).usage).toMatchObject({
        total_tokens: 27,
      });
      expect(times).toEqual([first, third]);
      tracker.recordUsage(basicUsage(30, 0));
      expect((await tracker.refresh()).usage).toMatchObject({
        total_tokens: 37,
      });
      expect(times).toEqual([first, third, null]);
      await measure(parent, third, 30);
      await tracker.refresh();
      expect(times.at(-1)).toBe(third);
      await measure(parent, undefined, 30);
      await tracker.refresh();
      expect(times.at(-1)).toBe(third);
      await measure(parent, undefined, 31);
      expect((await tracker.refresh()).usage).toMatchObject({
        total_tokens: 38,
      });
      expect(times.at(-1)).toBeNull();
    } finally {
      await tracker.stop();
    }
  });

  test.each([
    ["matching totals", basicUsage(200, 20), 24, false],
    ["missing writes on the second response", basicUsage(200, 20), 12, true],
    [
      "different reasoning counts",
      { ...basicUsage(200, 20), reasoning_output_tokens: 5 },
      undefined,
      false,
    ],
    [
      "explicit zero",
      { ...basicUsage(200, 20), cache_write_input_tokens: 0 },
      0,
      false,
    ],
    ["earlier turns", basicUsage(300, 30), undefined, false],
    ["different inputs", basicUsage(210, 10), undefined, false],
    [
      "different cache reads",
      { ...basicUsage(200, 20), cached_input_tokens: 10 },
      undefined,
      false,
    ],
  ] as const)(
    "reconciles cache writes from native responses with %s",
    async (_name, total, writes, partial) => {
      const home = await codexHome();
      const usage = { ...basicUsage(100, 10), cache_write_input_tokens: 12 };
      const first = nativeUsageRecord(scanThreadId, "first", usage);
      await writeRollout(home, scanThreadId, [
        { type: "session_meta", payload: { id: scanThreadId } },
        first,
        first,
        nativeUsageRecord(
          scanThreadId,
          "second",
          partial ? basicUsage(100, 10) : usage,
          total,
        ),
      ]);
      const model = "gpt-6-astra";
      const tracker = startCostTracker(home, { model });
      const snapshot = await tracker.stop();
      expect(snapshot.usage).toMatchObject({
        ...total,
        cache_write_input_tokens: writes ?? 0,
      });
      expect(snapshot.cost?.cacheWriteInputTokens).toBe(writes ?? 0);
      expect(snapshot.cost?.cacheWriteInputTokensReported === false).toBe(
        writes === undefined || partial,
      );
    },
  );

  test("reports a resumed compaction before the next token count and bills its replay once", async () => {
    // Codex 0.172.0, exec then resume with auto-compaction at 100 tokens.
    // Rows 16, 22 and 34 capture the previous turn, compaction and final response.
    const [previous, compacted, final] = await readJsonLines(
      join(import.meta.dirname, "fixtures/resumed-usage.jsonl"),
    );
    const threadId = compacted.payload.thread_id;
    const home = await codexHome();
    const path = await writeRollout(home, threadId, [
      { type: "session_meta", payload: { id: threadId } },
      previous,
    ]);
    const charges: number[] = [];
    const tracker = new ScanCostTracker({
      codexHome: home,
      model: "gpt-6.1-sol",
      onCost: (cost) => charges.push(cost.estimatedUsd),
    });
    tracker.start(threadId);
    await tracker.refresh();
    await appendRecords(path, [compacted, previous]);
    await tracker.refresh();
    expect(charges).toEqual([0.0002934, 0.0008868]);
    await appendRecords(path, [compacted, final]);
    expect((await tracker.stop(basicUsage(130, 12))).usage).toEqual({
      input_tokens: 330,
      cached_input_tokens: 12,
      cache_write_input_tokens: 6,
      output_tokens: 32,
      reasoning_output_tokens: 3,
      total_tokens: 362,
    });
    const resumed = costTracker(home);
    resumed.start(threadId);
    expect((await resumed.stop(basicUsage(400, 40))).cost?.inputTokens).toBe(
      400,
    );
  });

  test.each([false, true])(
    "subtracts the largest inherited counter within one replay (new replay: %p)",
    async (newReplay) => {
      const home = await codexHome();
      const parent = { ...basicUsage(1000, 100), cache_write_input_tokens: 12 };
      await writeSession(home, scanThreadId, parent);
      const rollout = ownershipRollout([lowerUuid7Turn], {
        replay: [
          legacyUsageRecord(parent),
          ...(newReplay
            ? [{ type: "session_meta", payload: { id: "other" } }]
            : []),
        ],
        inherited: basicUsage(500, 50),
        // The worker omits writes from its cumulative snapshot.
        owned: basicUsage(1100, 110),
      });
      await writeRollout(home, childUuid7Thread, rollout);
      const tracker = startCostTracker(home);
      expect((await tracker.stop()).usage).toMatchObject({
        ...(newReplay ? basicUsage(1600, 160) : basicUsage(1100, 110)),
        cache_write_input_tokens: 12,
        cache_write_input_tokens_reported: false,
      });
    },
  );

  test.each([0, 12])(
    "keeps %p parent cache writes when a fork replays the same counter without them",
    async (writes) => {
      const home = await codexHome();
      const parent = {
        ...basicUsage(1000, 100),
        cache_write_input_tokens: writes,
      };
      await writeSession(home, scanThreadId, parent);
      const rollout = ownershipRollout([lowerUuid7Turn], {
        replay: [legacyUsageRecord(parent)],
        inherited: basicUsage(1000, 100),
        owned: { ...basicUsage(1100, 110), cache_write_input_tokens: 20 },
      });
      await writeRollout(home, childUuid7Thread, rollout);
      const tracker = startCostTracker(home);
      const snapshot = await tracker.stop();
      expect(snapshot.usage).toMatchObject({
        total_tokens: 1210,
        cache_write_input_tokens: 20,
      });
      expect(snapshot.cost).not.toHaveProperty("cacheWriteInputTokensReported");
    },
  );

  test("an overflowed rollout total retains the measured thread scope on stop", async () => {
    const home = await codexHome();
    const maximum = basicUsage(Number.MAX_SAFE_INTEGER, 0);
    await writeSession(home, scanThreadId, maximum);
    await writeScanWorker(home, "worker", basicUsage(1, 0));
    const { measurement } = await startCostTracker(home).stop();
    expect(measurement).toMatchObject({
      usage: null,
      threadCount: 2,
      coverageScope: ["thread:scan-thread", "thread:worker"],
    });
  });

  test("leaves a thread unmeasured when its responses pass the safe integer range", async () => {
    const home = await codexHome();
    const rollout = await writeSession(home, scanThreadId, basicUsage(100, 10));
    const responses = [Number.MAX_SAFE_INTEGER, 2, 3].map((input, index) =>
      nativeUsageRecord(
        scanThreadId,
        `response-${index}`,
        basicUsage(input, 0),
      ),
    );
    const stale = basicUsage(101, 20);
    await appendRecords(rollout, [...responses, legacyUsageRecord(stale)]);
    const { measurement } = await startCostTracker(home).stop();
    expect(measurement).toMatchObject({
      usage: null,
      coverage: "unavailable",
      missingThreadCount: 1,
    });
    const fallback = await startCostTracker(home).stop(stale);
    expect(fallback.measurement).toMatchObject({
      usage: stale,
      coverage: "partial",
      missingThreadCount: 1,
    });
  });

  test.each([
    ["gpt-6-astra", 15],
    ["gpt-6-luna", 0.15],
    ["unpriced", null],
  ] as const)(
    "prices worker model %s at its own rate",
    async (model, workerUsd) => {
      const home = await codexHome();
      const usage = basicUsage(1_000_000, 100_000);
      await writeSession(home, scanThreadId, basicUsage(100_000, 10_000));
      const worker = await writeScanWorker(home, "worker", usage);
      await appendRecord(
        worker,
        nativeUsageRecord("worker", "response", usage, usage, model),
      );
      const tracker = startCostTracker(home, { model: "gpt-6.1-sol" });
      const { cost } = await tracker.stop();
      expect(cost).toMatchObject({
        model: "gpt-6.1-sol",
        inputTokens: 1_100_000,
        outputTokens: 110_000,
        byModel: [
          { model: "gpt-6.1-sol", estimatedUsd: 0.3 },
          { model, estimatedUsd: workerUsd },
        ],
      });
      expect(cost?.estimatedUsd).toBeCloseTo(0.3 + (workerUsd ?? 0), 12);
      expect(cost?.pricing).toBeUndefined();
      if (workerUsd === null) {
        expect(cost?.estimatedUsdRange).toEqual({
          min: 0.3,
          max: null,
          context: "unknown",
        });
        expect(formatScanCost(cost!)).toStartWith("at least $0.30");
      }
    },
  );

  test("keeps priced work even when the scan model has no price or no tokens", async () => {
    const home = await codexHome();
    const usage = basicUsage(1_000_000, 0);
    const model = "gpt-6-astra";
    const log = await writeSessionEvents(home, scanThreadId, [
      nativeUsageRecord(scanThreadId, "a", usage, usage, model),
    ]);
    const read = async () =>
      (await startCostTracker(home, { model: "unpriced" }).stop()).cost;
    expect(await read()).toMatchObject({ model, estimatedUsd: 10 });
    const corrected = await startCostTracker(home, {
      model: "gpt-6.1-sol",
    }).stop({
      ...usage,
      cache_write_input_tokens: 1_000_000,
    });
    expect(corrected.cost?.estimatedUsd).toBe(12.5);
    await appendRecord(
      log,
      nativeUsageRecord(scanThreadId, "b", usage, basicUsage(2_000_000, 0)),
    );
    expect(await read()).toMatchObject({
      inputTokens: 2_000_000,
      estimatedUsdRange: { min: 10, max: null },
      byModel: [
        { model: "unpriced", estimatedUsd: null },
        { model, estimatedUsd: 10 },
      ],
    });
  });

  test("splits one thread that changes models and counts an archived copy once", async () => {
    const home = await codexHome();
    const each = basicUsage(100_000, 0);
    const rows = [
      nativeUsageRecord(scanThreadId, "a", each, each, "gpt-6.1-sol"),
      nativeUsageRecord(
        scanThreadId,
        "b",
        each,
        basicUsage(200_000, 0),
        "gpt-6-astra",
      ),
    ];
    await writeSessionEvents(home, scanThreadId, rows);
    await writeSessionEvents(home, scanThreadId, rows, { archived: true });
    const tracker = startCostTracker(home, { model: "gpt-6.1-sol" });
    // 0.1M at $2 and 0.1M at $10 per million.
    expect((await tracker.stop()).cost).toMatchObject({
      inputTokens: 200_000,
      estimatedUsd: 1.2,
    });
  });

  test("keeps known parent cache writes when a different worker model omits them", async () => {
    const home = await codexHome();
    const usage = {
      ...basicUsage(1_000_000, 0),
      cache_write_input_tokens: 1_000_000,
    };
    await writeSessionEvents(home, scanThreadId, [
      nativeUsageRecord(scanThreadId, "parent", usage, usage, "gpt-6-astra"),
    ]);
    const worker = basicUsage(1_000_000, 0);
    await writeSessionEvents(
      home,
      "worker",
      [nativeUsageRecord("worker", "child", worker, worker, "gpt-6-luna")],
      { parent: scanThreadId },
    );
    const tracker = startCostTracker(home, { model: "gpt-6-astra" });
    const { cost } = await tracker.stop();
    // The worker omits its write count. The parent's $12.50 is still known.
    expect(cost?.estimatedUsd).toBe(12.6);
    expect(cost?.cacheWriteInputTokensReported).toBe(false);
  });

  test("a spending limit sees the worker model reported by the workbench", async () => {
    const observed: number[] = [];
    const counts = (inputTokens: number, outputTokens: number) => ({
      ...ownedPluginUsage,
      cacheWriteInputTokensReported: true,
      inputTokens,
      outputTokens,
      totalTokens: inputTokens + outputTokens,
    });
    const tracker = startCostTracker(await codexHome(), {
      model: "gpt-6.1-sol",
      maxCostUsd: 5,
      readBudgetUsage: (threadId) =>
        readScanBudgetUsage(
          async () => ({
            ...counts(1_100_000, 110_000),
            threadCount: 2,
            coverage: "complete",
            byModel: [
              { model: "gpt-6.1-sol", ...counts(100_000, 10_000) },
              { model: "gpt-6-astra", ...counts(1_000_000, 100_000) },
            ],
          }),
          "scan",
          threadId,
        ),
      onCost: (cost) => observed.push(cost.estimatedUsd),
    });
    await tracker.stop();
    expect(observed.at(-1)).toBe(15.3);
  });

  test("bills a fork's receipts across compaction and resume, excluding parent receipts", async () => {
    const home = await codexHome();
    const inherited = basicUsage(1000, 100);
    const receipt = nativeUsageRecord(scanThreadId, "parent", inherited);
    const parent = await writeSession(home, scanThreadId, inherited);
    await appendRecord(parent, receipt);
    const rollout = ownershipRollout([lowerUuid7Turn], {
      replay: [
        receipt,
        {
          type: "event_msg",
          payload: { type: "turn_aborted", turn_id: lowerUuid7Turn },
        },
      ],
    });
    rollout.push(
      nativeUsageRecord(childUuid7Thread, "first", ownedSdkUsage),
      nativeUsageRecord(scanThreadId, "foreign", inherited),
    );
    const child = await writeRollout(home, childUuid7Thread, rollout);
    const tracker = startCostTracker(home);
    expect((await tracker.refresh()).usage).toMatchObject(
      basicUsage(1100, 110),
    );
    const compacted = nativeUsageRecord(
      childUuid7Thread,
      "compact",
      basicUsage(40, 3),
      basicUsage(140, 13),
    );
    await appendRecords(child, [compacted, compacted]);
    expect((await tracker.stop(inherited)).usage).toMatchObject(
      basicUsage(1140, 113),
    );
    await appendRecords(child, [
      {
        type: "event_msg",
        payload: {
          type: "task_started",
          turn_id: "019f9e4d-b3bb-7000-8000-000000000004",
        },
      },
      nativeUsageRecord(
        childUuid7Thread,
        "resume",
        basicUsage(60, 6),
        basicUsage(200, 19),
      ),
    ]);
    const resumed = startCostTracker(home);
    expect((await resumed.stop(inherited)).usage).toMatchObject(
      basicUsage(1200, 119),
    );
  });

  test.each([childUuid7Thread, "legacy-worker"])(
    "only an owned worker interruption persists after a successful turn (%s)",
    async (workerId) => {
      const home = await codexHome();
      const usage = basicUsage(100, 10);
      await writeSession(home, scanThreadId, usage);
      const worker = await writeSessionEvents(
        home,
        workerId,
        [
          {
            type: "event_msg",
            timestamp: "2026-07-26T12:02:00.100Z",
            payload: {
              type: "task_started",
              turn_id: lowerUuid7Turn,
              started_at: 1_785_067_320,
            },
          },
          {
            type: "event_msg",
            payload: { type: "turn_aborted", turn_id: lowerUuid7Turn },
          },
          {
            type: "event_msg",
            timestamp: "2026-07-26T12:02:00.250Z",
            payload: { type: "task_started", turn_id: lowerUuid7Turn },
          },
          {
            type: "event_msg",
            payload: { type: "turn_aborted", turn_id: lowerUuid7Turn },
          },
          {
            type: "event_msg",
            timestamp: "2026-07-26T12:02:00.300Z",
            payload: {
              type: "task_started",
              turn_id: higherUuid7Turn,
              started_at: 1_785_067_320,
            },
          },
          legacyUsageRecord(usage),
        ],
        { parent: scanThreadId, timestamp: "2026-07-26T12:02:00.200Z" },
      );
      const tracker = startCostTracker(home);
      expect((await tracker.refresh()).usage).toMatchObject({
        total_tokens: 220,
      });
      await appendRecord(worker, {
        type: "event_msg",
        payload: { type: "turn_aborted" },
      });
      expect((await tracker.refresh()).measurement).toMatchObject({
        coverage: "partial",
        usage: { total_tokens: 220 },
      });
      await appendRecords(worker, [
        { type: "event_msg", payload: { type: "task_started" } },
        legacyUsageRecord(basicUsage(200, 20)),
        { type: "event_msg", payload: { type: "task_complete" } },
      ]);
      expect((await tracker.stop()).measurement).toMatchObject({
        coverage: "partial",
        warnings: ["turn_interrupted"],
        usage: { total_tokens: 330 },
      });
    },
  );

  test.each([
    [undefined, 0, false, 0],
    [0, 0, false, 0],
    [12, 0, false, 12],
    [12, 0, true, 0],
    [undefined, 12, true, 12],
    [undefined, 20, false, 20],
  ] as const)(
    "merges cache writes from a session log (%p) and SDK receipt (%p, reported %p)",
    async (logged, received, reported, expected) => {
      const home = await codexHome();
      const usage = { ...basicUsage(120, 15), cached_input_tokens: 30 };
      await writeSession(
        home,
        "scan-thread",
        logged === undefined
          ? usage
          : { ...usage, cache_write_input_tokens: logged },
      );
      const tracker = startCostTracker(home);
      const { usage: tokens, cost } = await tracker.stop({
        ...usage,
        cache_write_input_tokens: received,
        cache_write_input_tokens_reported: reported,
      });
      expect(tokens?.cache_write_input_tokens).toBe(expected);
      expect(cost?.cacheWriteInputTokens).toBe(expected);
      const incomplete = !reported && logged === undefined;
      expect(tokens?.cache_write_input_tokens_reported === false).toBe(
        incomplete,
      );
      expect(cost?.cacheWriteInputTokensReported === false).toBe(incomplete);
    },
  );

  test("retains reported write charges when another worker omits cache writes", async () => {
    const home = await codexHome();
    await writeSession(home, "scan-thread", {
      input_tokens: 100,
      cached_input_tokens: 20,
      output_tokens: 10,
    });
    await writeScanWorker(home, "worker-thread", {
      input_tokens: 200,
      cached_input_tokens: 40,
      cache_write_input_tokens: 50,
      output_tokens: 20,
    });
    const tracker = startCostTracker(home, { model: "gpt-6-astra" });
    const snapshot = await tracker.stop();
    expect(snapshot.usage).toMatchObject({
      input_tokens: 300,
      cache_write_input_tokens: 50,
      cache_write_input_tokens_reported: false,
      total_tokens: 330,
    });
    expect(snapshot.cost).toMatchObject({
      cacheWriteInputTokens: 50,
      cacheWriteInputTokensReported: false,
      estimatedUsd: 0.004085,
    });
    expect(formatTokenUsage(snapshot.usage)).toContain(
      "at least 50 cache writes",
    );
  });

  test("reports newly available cache writes even when the dollar amount is unchanged", async () => {
    const home = await codexHome();
    const updates: unknown[] = [];
    const tracker = startCostTracker(home, {
      model: "gpt-5.5",
      onCost: (cost) => updates.push(cost),
    });
    tracker.recordUsage(basicUsage(100, 10), "scan-thread");
    await tracker.refresh();
    tracker.recordUsage(
      { input_tokens: 100, cache_write_input_tokens: 0, output_tokens: 10 },
      "scan-thread",
    );
    await tracker.stop();
    expect(updates).toHaveLength(2);
    expect(updates[0]).toHaveProperty("cacheWriteInputTokensReported", false);
    expect(updates[1]).not.toHaveProperty("cacheWriteInputTokensReported");
  });
  test("checks spending during a blocked session refresh and reconciles final usage once", async () => {
    const home = await codexHome();
    const path = await writeSession(home, scanThreadId, basicUsage(1_000, 0));
    const reading = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    const open = filesystem.open;
    using blocked = spyOn(filesystem, "open").mockImplementation(
      async (...args: Parameters<typeof open>) => {
        if (args[0] === path) {
          reading.resolve();
          await release.promise;
        }
        return open(...args);
      },
    );
    let indexed = basicUsage(1_000, 0);
    const costs: number[] = [];
    async function expectCost(amount: number) {
      await setImmediate();
      expect(costs.splice(0)).toEqual([amount]);
    }
    const tracker = costTracker(home, {
      maxCostUsd: 0.01,
      onProgress: () => {},
      onCost: (cost) => costs.push(cost.estimatedUsd),
      readBudgetUsage: async () => ({
        usage: tokenUsage(indexed),
        complete: true,
        threadCount: 1,
        coverageScope: [`thread:${scanThreadId}`],
      }),
    });
    let final: ReturnType<typeof tracker.stop> | undefined;
    jest.useFakeTimers();
    try {
      tracker.start(scanThreadId);
      await reading.promise;
      await expectCost(0.005);

      // An explicit refresh must report a newer receipt immediately, even
      // though it waits for session history before the next paid turn.
      tracker.recordUsage(basicUsage(2_000, 0));
      const refresh = tracker.refresh();
      await expectCost(0.01);

      indexed = basicUsage(3_000, 0);
      jest.advanceTimersByTime(1_000);
      await expectCost(0.015);

      // Stop must bypass the throttle. The index and final receipt cover
      // the same thread, so the final cost is the cumulative total once.
      indexed = basicUsage(4_000, 0);
      final = tracker.stop(indexed);
      await expectCost(0.02);
      expect(Bun.peek.status(refresh)).toBe("pending");
      expect(Bun.peek.status(final)).toBe("pending");
      expect(blocked.mock.calls.filter(([p]) => p === path)).toHaveLength(1);
      release.resolve();
      const [snapshot] = await Promise.all([final, refresh]);
      expect(snapshot.measurement).toMatchObject({
        coverage: "complete",
        threadCount: 1,
        usage: { total_tokens: 4_000 },
        cost: { estimatedUsd: 0.02 },
      });
      expect(costs).toBeEmpty();
    } finally {
      release.resolve();
      jest.useRealTimers();
      await (final ?? tracker.stop());
    }
  });

  test("retries a blocked budget read once and stops polling after a failed final read", async () => {
    const first = Promise.withResolvers<never>();
    const retry = Promise.withResolvers<never>();
    const failure = new Error("budget unavailable");
    const errors: unknown[] = [];
    let reads = 0;
    const home = await codexHome();
    const archive = join(home, "archived_sessions");
    using directories = spyOn(filesystem, "readdir").mockResolvedValue([]);
    const walks = () =>
      directories.mock.calls.filter(([path]) => path === archive).length;
    const tracker = costTracker(home, {
      maxCostUsd: 1,
      onProgress: () => {},
      async readBudgetUsage() {
        if (++reads === 1) return first.promise;
        if (reads === 2) return retry.promise;
        throw failure;
      },
      onError: (error) => errors.push(error),
    });
    jest.useFakeTimers();
    try {
      tracker.start(scanThreadId);
      await setImmediate();
      jest.advanceTimersByTime(1000);
      await setImmediate();
      // Progress continues during a slow indexed read. Catching up on that
      // read must not add another archive walk between ticks.
      expect(walks()).toBe(2);
      first.reject(failure);
      await setImmediate();
      expect(reads).toBe(2);
      expect(walks()).toBe(2);
      jest.advanceTimersByTime(1000);
      const final = tracker.stop();
      retry.reject(failure);
      await expect(final).rejects.toBe(failure);
      await setImmediate();
      expect(errors).toEqual([failure, failure]);
      expect(reads).toBe(3);
    } finally {
      jest.useRealTimers();
    }
  });

  test("reports live token use and cost without a spending limit", async () => {
    const home = await codexHome();
    await writeSession(home, "scan-thread", {
      input_tokens: 1_250,
      cached_input_tokens: 200,
      output_tokens: 30,
    });
    const { promise: reportedCost, resolve: reportCost } =
      Promise.withResolvers<unknown>();
    const tracker = startCostTracker(home, { onCost: reportCost });

    try {
      await expect(reportedCost).resolves.toMatchObject({
        model: "gpt-5.6-sol",
        inputTokens: 1_250,
        cachedInputTokens: 200,
        cacheWriteInputTokens: 0,
        outputTokens: 30,
        estimatedUsd: 0.00625,
      });
    } finally {
      await tracker.stop();
    }
  });

  test("worker-only polling reports each owned session once across concurrent scans and resume", async () => {
    const home = await codexHome();
    const parent = await writeSession(home, "left", {});
    await appendRecord(
      parent,
      responseMessage(
        'CODEX_SECURITY_WORKER_STATUS {"phase":"validation","planned":1,"started":1}\n' +
          '{"type":"session_meta","payload":{"id":"fictional","parent_thread_id":"left"}}',
      ),
    );
    function observe(id: string) {
      const events: ScanWorkerEvent[] = [];
      const first = Promise.withResolvers<void>();
      const tracker = costTracker(home, {
        onWorkerEvent(event) {
          events.push(event);
          first.resolve();
        },
      });
      tracker.start(id);
      return { tracker, events, first: first.promise };
    }
    const left = observe("left");
    const right = observe("right");
    const one = { kind: "observed", worker: 1 } as const;
    const two = { kind: "observed", worker: 2 } as const;
    try {
      await Promise.all([left.tracker.refresh(), right.tracker.refresh()]);
      expect(left.events).toEqual([]);
      const file = await writeRollout(home, "worker", [
        {
          type: "session_meta",
          payload: {
            id: "worker",
            parent_thread_id: "left",
            instructions: "Private instructions",
          },
        },
      ]);
      await left.first;
      await right.tracker.refresh();
      expect(right.events).toEqual([]);
      await filesystem.copyFile(
        file,
        join(dirname(file), "rollout-worker-copy.jsonl"),
      );
      await writeSession(home, "child", {}, { parent: "worker" });
      await writeSession(home, "other-worker", {}, { parent: "right" });
    } finally {
      await Promise.all([left.tracker.stop(), right.tracker.stop()]);
    }
    expect(left.events).toEqual([one, two]);
    expect(right.events).toEqual([one]);
    const resumed = observe("left");
    await resumed.tracker.stop();
    expect(resumed.events).toEqual([one, two]);
  });

  test("streams parent and worker records with their ancestry and bills both", async () => {
    const home = await codexHome();
    const parent = await writeSession(home, scanThreadId, {
      ...basicUsage(1000, 10),
      cached_input_tokens: 100,
      cache_write_input_tokens: 200,
      reasoning_output_tokens: 2,
    });
    const worker = await writeScanWorker(home, "worker", {
      ...basicUsage(250, 5),
      cached_input_tokens: 50,
      reasoning_output_tokens: 1,
    });
    await writeSession(home, "unrelated", basicUsage(1_000_000, 0));
    const first = Promise.withResolvers<void>();
    const events: ScanSessionEvent[] = [];
    const tracker = costTracker(home, {
      onSessionEvent(event) {
        events.push(event);
        first.resolve();
      },
    });
    tracker.start(scanThreadId);
    await first.promise;
    await tracker.refresh();
    await appendRecord(parent, {
      type: "turn_context",
      payload: { instructions: "Check authorization" },
    });
    await appendRecord(worker, shellCall("review", "pwd"));
    const snapshot = await tracker.stop();
    expect(snapshot.cost?.estimatedUsd).toBe(0.006275);
    expect(snapshot.usage).toMatchObject({
      total_tokens: 1265,
      reasoning_output_tokens: 3,
      cache_write_input_tokens: 200,
      cache_write_input_tokens_reported: false,
    });
    expect(events).toHaveLength(6);
    function received(id: string, parentId: string | null) {
      return events
        .filter((e) => e.threadId === id && e.parentThreadId === parentId)
        .map((e) => e.event);
    }
    expect(received(scanThreadId, null)).toEqual(await readJsonLines(parent));
    expect(received("worker", scanThreadId)).toEqual(
      await readJsonLines(worker),
    );
  });

  async function archivePath(home: string) {
    const dir = join(home, "archived_sessions");
    await filesystem.mkdir(dir);
    return join(dir, "rollout-copy.jsonl");
  }

  for (const compressed of [false, true]) {
    test(`replays only the new suffix as the worker archive catches up and takes over (compressed=${compressed})`, async () => {
      const { home, worker } = await workerSessionFixture();
      const message = responseMessage("Checking the next file.");
      const first = [
        message,
        shellCall("one", "pwd"),
        message,
        progressMessage(1),
      ];
      const active = [shellOutput("one", "/repo"), progressMessage(3)];
      const continuation = [message, progressMessage(4)];
      const events: unknown[] = [];
      const statuses: string[] = [];
      const counts: number[] = [];
      const tracker = costTracker(home, {
        repository: "/repo",
        onSessionEvent: ({ threadId, event }) => {
          if (threadId === "worker-thread" && event["type"] === "response_item")
            events.push(event);
        },
        onActivity: (a) => {
          if (a.kind === "command") statuses.push(a.status);
        },
        onProgress: (p) => counts.push(p.filesCompleted),
      });
      tracker.setExpectedFilesTotal(16);
      await appendRecords(worker, first);
      const stale = await filesystem.readFile(worker);
      const copy = await archivePath(home);
      if (compressed)
        await writeFile(copy + ".zst", zlib.zstdCompressSync(stale));
      tracker.start(scanThreadId);
      await tracker.stop();
      expect(events).toEqual(first);
      await appendRecords(worker, active);
      await tracker.refresh();
      await writeFile(copy, stale);
      await tracker.refresh();
      const other = await writeScanWorker(home, "other", basicUsage(25, 2));
      await appendRecord(other, progressMessage(1));
      await tracker.refresh();
      await appendRecords(copy, [...active, ...continuation]);
      await tracker.refresh();
      expect(events).toEqual([...first, ...active, ...continuation]);
      expect(counts).toEqual([1, 3, 4, 5]);
      await appendRecords(worker, continuation);
      await tracker.refresh();
      await filesystem.rm(worker);
      await appendRecords(copy, [
        message,
        legacyUsageRecord(basicUsage(400, 40)),
      ]);
      expect((await tracker.refresh()).measurement).toMatchObject({
        coverage: "complete",
        threadCount: 3,
        usage: basicUsage(525, 52),
      });
      expect(events).toEqual([...first, ...active, ...continuation, message]);
      expect(statuses).toEqual(["running", "completed"]);
      expect(counts).toEqual([1, 3, 4, 5]);
    });
  }

  test("replays a reverted worker generation even when it repeats the same event", async () => {
    const home = await codexHome();
    const meta = (timestamp: string) => ({
      type: "session_meta",
      payload: { id: "worker", parent_thread_id: scanThreadId, timestamp },
    });
    const initial = meta("2026-07-26T12:00:00.001Z");
    const reverted = meta("2026-07-26T12:00:00.0025Z");
    const message = responseMessage("Reviewing login.");
    const events: unknown[] = [];
    const tracker = costTracker(home, {
      onSessionEvent: ({ event }) => events.push(event),
    });
    await writeRollout(home, "worker", [initial, message]);
    tracker.start(scanThreadId);
    await tracker.stop();
    await writeRollout(home, "worker-reverted", [reverted, message]);
    await tracker.refresh();
    await tracker.refresh();
    expect(events).toEqual([initial, message, reverted, message]);
  });

  test("a second parent generation contributes usage without replacing live matches", async () => {
    const { home, parent, tracker, poll, updates } = await parentReplay();
    const current = scanProgress("validation", 4, 8);
    const output = progressText(current);
    await writeSessionEvents(
      home,
      scanThreadId,
      [legacyUsageRecord(basicUsage(400, 40)), progressMessage(5)],
      { archived: true, timestamp: "2026-07-26T12:00:00.001Z" },
    );
    await poll(parent, nativeCommand("inspect", output));
    tracker.recordParentItem(completedCommand("inspect", output));
    expect(updates).toEqual([current]);
    expect((await tracker.refresh()).measurement?.usage).toMatchObject(
      basicUsage(500, 50),
    );
  });

  test("resume keeps the validated session if only an older archive is readable on first poll", async () => {
    const home = await codexHome();
    const active = await writeSession(home, scanThreadId, basicUsage(250, 25));
    await writeSessionEvents(home, scanThreadId, [progressMessage(6)], {
      archived: true,
      timestamp: "2026-07-26T12:00:00Z",
    });
    using _closing = onFirstSessionClose([active], async () => {
      throw new Error("first poll failed");
    });
    const counts: number[] = [];
    const tracker = costTracker(home, {
      parentStartedAt: null,
      onProgress: (p) => counts.push(p.filesCompleted),
    });
    tracker.setExpectedFilesTotal(8);
    tracker.start(scanThreadId);
    await tracker.stop();
    tracker.beginParentTurn(true);
    await appendRecord(active, progressMessage(4));
    await tracker.refresh();
    expect(counts).toEqual([4]);
  });

  test("a shorter archive keeps live matches indexed during a failed close", async () => {
    const { home, parent, tracker, updates } = await parentReplay();
    const current = scanProgress("validation", 4, 8);
    const output = progressText(current);
    await appendRecord(parent, nativeCommand("first", "no progress"));
    await filesystem.copyFile(parent, await archivePath(home));
    await appendRecord(parent, nativeCommand("inspect", output));
    const error = new Error("parent close failed");
    using _closing = onFirstSessionClose([parent], async () => {
      tracker.recordParentItem(completedCommand("live", "unrelated"));
      throw error;
    });
    await expect(tracker.refresh()).rejects.toBe(error);
    tracker.recordParentItem(completedCommand("inspect", output));
    await tracker.refresh();
    expect(updates).toEqual([current]);
  });

  test("keeps parent phases in order during archive handoff", async () => {
    const { home, parent, updates, tracker, poll } = await parentReplay();
    const copy = await archivePath(home);
    const inspect = scanProgress("attack_path", 2, 8);
    const validate = scanProgress("validation", 2, 8);
    const report = scanProgress("reporting", 2, 8);
    const saved = (progress: ScanProgress) =>
      nativeCommand(progress.phase, progressText(progress));
    await poll(parent, saved(inspect));
    await filesystem.copyFile(parent, copy);
    await poll(parent, saved(validate));
    await poll(copy, saved(validate), saved(report));
    expect(updates).toEqual([inspect, validate, report]);
    expect(
      tracker.recordParentProgress(
        validate,
        completedCommand("validation", progressText(validate)),
      ),
    ).toBe(false);
    await poll(parent, saved(report));
    expect(updates).toEqual([inspect, validate, report]);
  });

  test.each(["open", "read", "close"] as const)(
    "retries validation history after %s fails without repeating decoded activity",
    async (boundary) => {
      const home = await codexHome();
      const rows = [
        { type: "session_meta", payload: { id: "validation" } },
        firstUsage,
        shellCall("review", "pwd"),
        progressMessage(1),
      ];
      const file = await writeRollout(home, "validation", rows);
      const events: unknown[] = [];
      const statuses: string[] = [];
      const progress: number[] = [];
      const measurements: Readonly<ScanUsageMeasurement>[] = [];
      const tracker = costTracker(home, {
        repository: "/synthetic/repository",
        onMeasurement: (value) => measurements.push(value),
        onSessionEvent: ({ event }) => events.push(event),
        onActivity: (value) => {
          if (value.kind === "command") statuses.push(value.status);
        },
        onProgress: (value) => progress.push(value.filesCompleted),
      });
      tracker.start(scanThreadId);
      await tracker.stop(basicUsage(10, 1));
      tracker.recordUsage(null, "validation");
      const error = Object.assign(new Error("Replay failed"), {
        code: "EACCES",
        syscall: boundary,
        path: file,
      });
      const open = filesystem.open;
      {
        using _failing = spyOn(filesystem, "open").mockImplementation(
          async (...args: Parameters<typeof open>) => {
            if (args[0] !== file) return open(...args);
            if (boundary === "open") throw error;
            const handle = await open(...args);
            if (boundary === "read")
              handle.read = async () => {
                throw error;
              };
            if (boundary === "close") {
              const close = handle.close.bind(handle);
              handle.close = async () => {
                await close();
                throw error;
              };
            }
            return handle;
          },
        );
        await expect(tracker.refresh()).rejects.toBe(error);
      }
      expect(events).toEqual([]);
      expect(statuses).toEqual(["running"]);
      expect(progress).toEqual([1]);
      expect(measurements.at(-1)).toMatchObject({
        coverage: "partial",
        usage: basicUsage(52, 1),
      });
      expect((await tracker.refresh()).measurement).toMatchObject({
        coverage: "complete",
        usage: basicUsage(52, 1),
      });
      expect(events).toEqual(rows);
      const later = [
        shellOutput("review", "/synthetic/repository"),
        progressMessage(0),
        progressMessage(2),
      ];
      await appendRecords(file, later);
      await tracker.refresh();
      expect(events).toEqual([...rows, ...later]);
      expect(statuses).toEqual(["running", "completed"]);
      expect(progress).toEqual([1, 2]);
    },
  );

  test.each(["parent", "main"] as const)(
    "replays early worker events when the %s session arrives later",
    async (missing) => {
      const home = await codexHome();
      const scanDirectory = join(home, "scan");
      const usage = basicUsage(10, 1);
      const writeMain = () =>
        writeSession(home, "scan-thread", usage, {
          cwd: scanDirectory,
          timestamp: "2026-07-26T12:00:00Z",
        });
      if (missing === "parent") await writeMain();
      const worker = await writeSession(home, "worker-thread", usage, {
        parent: missing === "parent" ? "parent-worker" : undefined,
        ...deepWorkerSession(scanDirectory),
      });
      await appendRecord(worker, responseMessage("Early worker output."));
      const unrelated = await writeSession(home, "unrelated-thread", usage);
      await appendRecord(unrelated, responseMessage("Unrelated output."));
      const events: ScanSessionEvent[] = [];
      const workers: ScanWorkerEvent[] = [];
      const tracker = startCostTracker(home, {
        scanDirectory,
        onSessionEvent: (event) => events.push(event),
        onWorkerEvent: (event) => workers.push(event),
      });
      await tracker.refresh();
      expect(events.some((event) => event.threadId === "worker-thread")).toBe(
        false,
      );

      expect(workers).toEqual([]);
      if (missing === "parent") {
        await writeScanWorker(home, "parent-worker", usage);
      } else {
        await writeMain();
      }
      await appendRecord(worker, responseMessage("Late worker output."));
      await tracker.refresh();
      await tracker.stop();
      expect(workers.map((w) => w.worker)).toEqual(
        missing === "parent" ? [1, 2] : [1],
      );
      const received = events.filter((e) => e.threadId === "worker-thread");
      expect(received.map((e) => e.event)).toEqual(await readJsonLines(worker));
      expect(new Set(received.map((e) => e.worker))).toEqual(new Set([1]));
      expect(
        events.some((event) => event.threadId === "unrelated-thread"),
      ).toBe(false);
    },
  );

  test("stops at the first unidentified log when stat fails on each poll", async () => {
    const code = "EACCES";
    const home = await codexHome();
    const tracker = startCostTracker(home, { onSessionEvent() {} });
    await tracker.stop();
    await Promise.all(
      ["a", "b", "c", "d"].map((id) =>
        writeSession(home, id, { input_tokens: 10 }),
      ),
    );
    try {
      using stat = spyOn(filesystem, "stat").mockImplementation(
        async (path) => {
          throw Object.assign(new Error(`Synthetic ${code}`), {
            code,
            syscall: "stat",
            path: String(path),
          });
        },
      );
      for (const poll of [1, 2]) {
        await expect(tracker.refresh()).rejects.toMatchObject({ code });
        expect(stat).toHaveBeenCalledTimes(poll);
      }
    } finally {
      await tracker.stop();
    }
  });

  test.each([
    ["EPERM", false, "both"],
    ["EACCES", true, "budget"],
    ["EACCES", true, "observe"],
    ["EPERM", false, "observe"],
    ["EIO", false, "observe"],
  ] as const)(
    "retains and retries a %s worker when its parent appears later (identified: %j, tracking: %s)",
    async (code, identified, tracking) => {
      const capped = tracking !== "observe";
      const home = await codexHome();
      const usage = (input_tokens: number) => ({
        input_tokens,
        output_tokens: 0,
      });
      await writeSession(home, "scan-thread", usage(10));
      const worker = await writeSession(home, "worker", usage(1), {
        parent: "middle",
      });
      let denied = !identified;
      let newLog: string | undefined;
      let attempts = 0;
      const opened = filesystem.open;
      const opening = spyOn(filesystem, "open").mockImplementation(
        async (...args: Parameters<typeof filesystem.open>) => {
          const path = String(args[0]);
          if (denied && (path === worker || path === newLog)) {
            attempts += 1;
            throw Object.assign(new Error(`Synthetic ${code}`), {
              code,
              syscall: "open",
              path,
            });
          }
          return await opened(...args);
        },
      );
      const reported: number[] = [];
      const observed: string[] = [];
      const progress: number[] = [];
      const tracker = startCostTracker(home, {
        maxCostUsd: capped ? 1 : undefined,
        onCost: (cost) => reported.push(cost.inputTokens),
        ...(tracking !== "budget" && {
          onProgress: (update) => progress.push(update.filesCompleted),
          onSessionEvent: ({ threadId, event }) => {
            if (event["type"] === "session_meta") observed.push(threadId);
          },
        }),
      });
      try {
        if (identified) {
          expect((await tracker.refresh()).cost?.inputTokens).toBe(10);
          denied = true;
          expect((await tracker.refresh()).cost?.inputTokens).toBe(10);
        } else {
          await expect(tracker.refresh()).rejects.toMatchObject({ code });
        }
        const appendWorkerUsage = () =>
          appendRecord(worker, legacyUsageRecord(usage(1_000_000)));
        if (capped) await appendWorkerUsage();
        const middle = await writeScanWorker(home, "middle", usage(20));
        await expect(tracker.refresh()).rejects.toMatchObject({ code });
        expect(observed.filter((id) => id === "middle")).toHaveLength(
          capped ? 0 : 1,
        );
        await appendRecord(middle, progressMessage(1));
        if (!capped) await appendWorkerUsage();
        await expect(tracker.refresh()).rejects.toMatchObject({ code });
        expect(progress).toEqual(capped ? [] : [1]);
        expect(reported).not.toContain(30);
        if (!capped && identified) {
          const directory = parse(worker).dir;
          newLog = join(directory, "z-new-log.jsonl");
          await writeFile(newLog, "{}\n");
          const tail = join(directory, "zz-directory");
          await filesystem.mkdir(tail);
          const entries = await filesystem.readdir(directory, {
            withFileTypes: true,
          });
          entries.sort((left, right) => left.name.localeCompare(right.name));
          const readdir = filesystem.readdir;
          using _knownFirst = spyOn(filesystem, "readdir").mockImplementation(
            async (...args) => {
              if (args[0] === tail)
                throw Object.assign(new Error("Cannot list later directory"), {
                  code,
                  syscall: "scandir",
                  path: tail,
                });
              return args[0] === directory
                ? entries
                : Reflect.apply(readdir, filesystem, args);
            },
          );
          await expect(tracker.refresh()).rejects.toMatchObject({
            code,
            path: newLog,
          });
        }
        denied = false;
        const snapshot = await tracker.stop();
        if (tracking !== "budget") {
          expect(observed.toSorted()).toEqual([
            "middle",
            "scan-thread",
            "worker",
          ]);
          expect(progress).toEqual([1]);
        }
        expect(snapshot.cost?.inputTokens).toBe(1_000_030);
        expect(snapshot.cost!.estimatedUsd).toBeGreaterThan(1);
        expect(reported).toContain(1_000_030);
        expect(attempts).toBeGreaterThanOrEqual(2);
      } finally {
        denied = false;
        await tracker.stop().catch(() => {});
        opening.mockRestore();
      }
    },
  );

  test("counts a Leads receipt and prior review usage before Standard has a thread ID", async () => {
    const home = await codexHome();
    const reviewDirectory = join(home, "lead-review-current");
    await writeSession(home, "prior-review", basicUsage(50, 5), {
      cwd: reviewDirectory,
    });
    await writeSession(home, "unrelated", basicUsage(1_000, 0), {
      cwd: reviewDirectory + "-other",
    });
    const tracker = costTracker(home, {
      scanDirectory: join(home, "scans", "current"),
      reviewDirectory,
    });
    tracker.recordUsage(null, "inventory");
    tracker.start();
    tracker.recordUsage(basicUsage(100, 10), "inventory");
    expect((await tracker.refresh()).measurement).toMatchObject({
      coverage: "complete",
      coverageScope: ["thread:inventory", "thread:prior-review"],
      usage: basicUsage(150, 15),
    });

    tracker.start(scanThreadId);
    expect((await tracker.refresh()).measurement).toMatchObject({
      coverage: "partial",
      missingThreadCount: 1,
      usage: basicUsage(150, 15),
    });
    // Review resumes the inventory thread. Comparison runs in a new one.
    tracker.recordUsage(basicUsage(120, 12), "inventory");
    tracker.recordUsage(basicUsage(30, 3), "comparison");
    const final = await tracker.stop(basicUsage(200, 20));
    expect(final.measurement).toMatchObject({
      coverage: "complete",
      threadCount: 4,
      usage: basicUsage(400, 40),
    });
  });

  test("includes only current Deep artifact directories and their descendants in cost and logs", async () => {
    const home = await codexHome();
    const scanDirectory = join(home, "scans", "current");
    const artifacts = join(scanDirectory, "artifacts");
    const deep = join(artifacts, "deep_discovery");
    const output = join(deep, "workers", "one", "output");
    const alternateCase = (path: string) =>
      process.platform === "win32" ? path.toUpperCase() : path;
    const timestamp = "2026-07-26T12:00:00.900Z";
    for (const [id, cwd] of [
      ["scan-thread", scanDirectory],
      ["deep-worker", alternateCase(output)],
      ["deep-reducer", alternateCase(artifacts) + sep],
      ["comparison", deep],
    ] as const)
      await writeSession(home, id, basicUsage(100, 10), { cwd, timestamp });
    await writeSession(home, "fork", basicUsage(25, 2), {
      parent: "deep-worker",
      parentField: "forked_from_id",
    });

    for (const [id, options] of Object.entries({
      sibling: { cwd: scanDirectory + "-other" },
      nested: { cwd: join(scanDirectory, "nested", "artifacts") },
      wrongLevel: { cwd: join(deep, "output") },
      otherDrive: {
        cwd: parse(artifacts).root.toLowerCase().startsWith("c:")
          ? "D:\\output"
          : "C:\\output",
      },
      stale: { cwd: artifacts, timestamp: "2026-07-26T12:00:00.100Z" },
      unknown: { cwd: output, timestamp: undefined },
      malformed: { cwd: artifacts, timestamp: "invalid" },
      unrelated: { cwd: artifacts, parent: "foreign" },
      unrelatedChild: { parent: "unrelated" },
    }))
      await writeSession(home, id, basicUsage(1_000_000, 0), {
        timestamp,
        ...options,
      });

    const labels = new Map<string, number | undefined>();
    const workers: ScanWorkerEvent[] = [];
    const tracker = startCostTracker(home, {
      scanDirectory,
      onSessionEvent: ({ threadId, worker }) => labels.set(threadId, worker),
      onWorkerEvent: (event) => workers.push(event),
    });
    expect((await tracker.stop()).usage).toMatchObject({
      input_tokens: 425,
      output_tokens: 42,
    });
    const included = [
      "comparison",
      "deep-reducer",
      "deep-worker",
      "fork",
      "scan-thread",
    ];
    expect([...labels.keys()].sort()).toEqual(included);
    expect(labels.get("scan-thread")).toBeUndefined();
    expect([...labels.values()].sort()).toEqual([1, 2, 3, 4, undefined]);
    expect(workers).toEqual(
      [1, 2, 3, 4].map((worker) => ({ kind: "observed", worker })),
    );
    const logs = await readScanLogs({
      scanId: "scan",
      threadId: "scan-thread",
      codexHome: home,
      scanDirectory,
    });
    expect(logs.sessions.map((s) => s.threadId).sort()).toEqual(included);
  });

  test.each([undefined, "not-a-timestamp"])(
    "does not infer independent workers when the scan timestamp is %s",
    async (timestamp) => {
      const home = await codexHome();
      const scanDirectory = join(home, "scan");
      await writeSession(home, "scan-thread", basicUsage(1_000, 10), {
        cwd: scanDirectory,
        timestamp,
      });
      await writeSession(
        home,
        "independent-worker",
        basicUsage(1_000_000, 1_000_000),
        {
          cwd: join(scanDirectory, "artifacts"),
          timestamp: "2026-07-26T12:01:00Z",
        },
      );
      await writeScanWorker(home, "child-worker", basicUsage(250, 2));
      const tracker = startCostTracker(home, { scanDirectory });
      expect((await tracker.stop()).usage).toMatchObject({
        input_tokens: 1_250,
        output_tokens: 12,
      });
    },
  );

  test.each([
    [10, null, 10],
    [null, 20, 0],
    [null, 110, 10],
  ] as const)(
    "counts only attributable cache writes across a fork (%p to %p, %p known)",
    async (before, after, expected) => {
      const home = await codexHome();
      const inherited = {
        ...basicUsage(100, 10),
        ...(before !== null && { cache_write_input_tokens: before }),
      };
      await writeSession(home, scanThreadId, inherited);
      await writeRollout(home, "worker", [
        {
          type: "session_meta",
          payload: {
            id: "worker",
            timestamp: "2026-07-26T12:02:00.250Z",
            ...parentMetadata(scanThreadId, "source"),
          },
        },
        { type: "session_meta", payload: { id: scanThreadId, source: "exec" } },
        legacyUsageRecord(inherited),
        {
          type: "event_msg",
          payload: { type: "task_started", started_at: 1_785_067_320 },
        },
        legacyUsageRecord({
          ...basicUsage(140, 18),
          ...(after !== null && { cache_write_input_tokens: after }),
        }),
      ]);
      const tracker = startCostTracker(home, { model: "gpt-5.6-terra" });
      const snapshot = await tracker.stop();
      expect(snapshot.usage).toMatchObject({
        input_tokens: 140,
        output_tokens: 18,
        total_tokens: 158,
        cache_write_input_tokens: expected,
        cache_write_input_tokens_reported: false,
      });
      expect(snapshot.cost?.cacheWriteInputTokensReported).toBe(false);
    },
  );

  test("reports the worker's commands and adds only its own spend after a fork", async () => {
    const home = await codexHome();
    const command =
      'rg "password" "$CODEX_SECURITY_REPOSITORY/routes/login.ts"';
    const inherited = {
      ...basicUsage(100, 10),
      cached_input_tokens: 20,
      cache_write_input_tokens: 10,
      reasoning_output_tokens: 2,
    };
    const parent = await writeSession(home, scanThreadId, {
      ...basicUsage(120, 12),
      cached_input_tokens: 30,
      cache_write_input_tokens: 12,
      reasoning_output_tokens: 3,
    });
    const unrelated = await writeSession(
      home,
      "unrelated",
      basicUsage(1000, 10),
    );
    for (const [id, path] of [
      ["parent", parent],
      ["foreign", unrelated],
    ] as const) {
      await appendRecords(path, [
        shellCall(id, command),
        shellOutput(id, "result"),
      ]);
    }
    const worker = {
      type: "session_meta",
      payload: {
        id: "worker",
        timestamp: "2026-07-26T12:02:00.250Z",
        ...parentMetadata(scanThreadId, "source"),
      },
    };
    const start = (started_at: number) => ({
      type: "event_msg",
      payload: { type: "task_started", started_at },
    });
    const message = "Reviewing the login query.";
    const own = [
      start(1_785_067_320),
      legacyMessage(message),
      shellCall("review", command),
      shellOutput("review", progressMarker("discovery", 3, 8)),
      legacyUsageRecord({
        ...basicUsage(140, 18),
        cached_input_tokens: 40,
        cache_write_input_tokens: 20,
        reasoning_output_tokens: 5,
      }),
    ];
    await writeRollout(home, "worker", [
      worker,
      { type: "session_meta", payload: { id: scanThreadId, source: "exec" } },
      start(1_785_067_319),
      legacyMessage("Inherited commentary."),
      shellCall("inherited", command),
      progressMessage(7),
      legacyUsageRecord(inherited),
      ...own,
    ]);

    const progress: ScanProgress[] = [];
    const activities: ScanActivity[] = [];
    const events: ScanSessionEvent[] = [];
    const tracker = costTracker(home, {
      model: "gpt-5.6-terra",
      repository: "/code/juice-shop",
      onProgress: (p) => progress.push(p),
      onActivity: (a) => activities.push(a),
      onSessionEvent: (e) => events.push(e),
    });
    tracker.setExpectedFilesTotal(8);
    tracker.start(scanThreadId);
    const snapshot = await tracker.stop();
    expect(snapshot.usage).toEqual({
      input_tokens: 160,
      cached_input_tokens: 50,
      cache_write_input_tokens: 22,
      output_tokens: 20,
      reasoning_output_tokens: 6,
      total_tokens: 180,
    });
    expect(snapshot.cost?.estimatedUsd).toBe(0.000481);
    expect(progress).toEqual([scanProgress("discovery", 3, 8)]);
    const activity = {
      id: "worker:review",
      kind: "command",
      description: command,
      paths: ["routes/login.ts"],
      worker: 1,
    };
    expect(activities).toEqual([
      expect.objectContaining({
        kind: "message",
        description: message,
        worker: 1,
      }),
      { ...activity, status: "running" },
      { ...activity, status: "completed" },
    ]);
    expect(
      events.filter((e) => e.threadId === "worker").map((e) => e.event),
    ).toEqual([worker, ...own]);
  });

  test("keeps only the higher same-millisecond UUIDv7 turn in both live and saved usage", async () => {
    const replayedTurnIds = [
      "019f9e4d-b3b9-7000-8000-000000000001",
      lowerUuid7Turn,
    ];
    const home = await codexHome();
    const rollout = ownershipRollout(replayedTurnIds);
    const rolloutPath = await writeRollout(home, childUuid7Thread, rollout);

    const maxCostUsd = 0.001;
    const observedCosts: number[] = [];
    const forwardedEvents: ScanSessionEvent[] = [];
    const tracker = startCostTracker(home, {
      maxCostUsd,
      onCost: ({ estimatedUsd }) => observedCosts.push(estimatedUsd),
      onSessionEvent: (event) => forwardedEvents.push(event),
    });
    const tracked = await tracker.stop();
    const plugin = readPluginRolloutUsage(BUNDLED_PLUGIN_ROOT, rolloutPath);

    expect({
      trackedUsage: tracked.measurement.usage,
      estimatedUsd: tracked.measurement.cost?.estimatedUsd,
      plugin,
    }).toMatchObject({
      trackedUsage: ownedSdkUsage,
      estimatedUsd: 0.0008,
      plugin: {
        usage: ownedPluginUsage,
        warnings: [],
      },
    });
    expect(tracked.measurement.coverage).toBe("partial");
    expect(tracked.measurement.missingThreadCount).toBe(1);
    expect(observedCosts.length).toBeGreaterThan(0);
    expect(observedCosts.every((cost) => cost < maxCostUsd)).toBe(true);
    const saved = await readScanLogs({
      scanId: "scan-example",
      threadId: childUuid7Thread,
      codexHome: home,
    });
    const ownedEvents = [rollout[0]!, ...rollout.slice(-3)];
    expect(forwardedEvents.map(({ event }) => event)).toEqual(ownedEvents);
    expect(saved.events.map(({ event }) => event)).toEqual(ownedEvents);
  });

  function savedReasoning(...summaries: string[]) {
    return {
      type: "response_item",
      payload: {
        id: "reasoning-1",
        type: "reasoning",
        summary: summaries.map((text) => ({ type: "summary_text", text })),
        encrypted_content: "never-display-encrypted-reasoning",
      },
    };
  }

  function streamedReasoning(text: string) {
    return { type: "event_msg", payload: { type: "agent_reasoning", text } };
  }

  test("streams worker reasoning and commentary once across multiple projections", async () => {
    const { home, worker } = await workerSessionFixture();
    const reasoning = "Tracing the login query.";
    const commentary = "Reviewed the login query.";
    const responseOnly = savedReasoning("Following the binding.");
    responseOnly.payload.id = "thinking-2";
    await appendRecords(worker, [
      streamedReasoning(reasoning),
      savedReasoning(reasoning),
      legacyMessage(commentary + "\n" + progressMarker("discovery", 3, 8)),
      responseMessage(commentary, "message-1"),
      responseMessage("Response only.", "message-2"),
      responseOnly,
    ]);

    const activities: ScanActivity[] = [];
    const updates: ScanProgress[] = [];
    const tracker = costTracker(home, {
      repository: "/code/juice-shop",
      onActivity: (activity) => activities.push(activity),
      onProgress: (progress) => updates.push(progress),
    });
    tracker.setExpectedFilesTotal(8);
    tracker.start(scanThreadId);
    await tracker.stop();

    expect(activities).toEqual([
      expect.objectContaining({
        kind: "reasoning",
        description: "Tracing the login query.",
        worker: 1,
      }),
      expect.objectContaining({
        kind: "message",
        description: "Reviewed the login query.",
        worker: 1,
      }),
      expect.objectContaining({
        id: "worker-thread:message-2",
        kind: "message",
        description: "Response only.",
      }),
      expect.objectContaining({
        id: "worker-thread:thinking-2",
        kind: "reasoning",
        status: "completed",
        description: "Following the binding.",
      }),
    ]);
    expect(updates).toEqual([scanProgress("discovery", 3, 8)]);
  });

  test("expands streamed worker reasoning without duplicating summaries or exposing encrypted content", async () => {
    const { home, worker } = await workerSessionFixture();
    const details = `${"The query reaches a privileged tenant boundary. ".repeat(30)}Final authorization check.`;
    const raw = `**The route builds SQL from request parameters.** ${details}`;
    const summary = "Checking whether the login query escapes user input.";
    const delta = (type: string, delta: string) => ({
      type: "event_msg",
      payload: { type, delta },
    });
    await appendRecords(worker, [
      delta("agent_reasoning_delta", "Checking whether "),
      delta("agent_reasoning_delta", "the login query escapes user input."),
      streamedReasoning(summary),
      delta("agent_reasoning_raw_content_delta", "The route builds SQL "),
      delta("agent_reasoning_raw_content_delta", "from request parameters."),
      {
        type: "event_msg",
        payload: { type: "agent_reasoning_raw_content", text: raw },
      },
      streamedReasoning("A later summary."),
      savedReasoning(summary, "Preparing SQL validation."),
    ]);

    const { activities, tracker } = activityTracker(home);
    tracker.start("scan-thread");
    await tracker.stop();

    expect(new Set(activities.map((activity) => activity.id))).toEqual(
      new Set(["worker-thread:reasoning-1"]),
    );
    expect(activities).toContainEqual(
      expect.objectContaining({
        kind: "reasoning",
        status: "running",
        description: "Checking whether the login query escapes user input.",
        worker: 1,
      }),
    );
    expect(activities.at(-1)).toEqual({
      id: "worker-thread:reasoning-1",
      kind: "reasoning",
      status: "completed",
      description: `The route builds SQL from request parameters. ${details}`,
      paths: [],
      worker: 1,
    });
    expect(JSON.stringify(activities)).not.toContain("encrypted-reasoning");
  });

  test.each([
    [true, "worker-thread:reasoning-1", "worker-thread:reasoning-2"],
    [false, "worker-thread:reasoning-1:0", "worker-thread:reasoning-1:1"],
  ] as const)(
    "keeps distinct reasoning summaries separate (streamed: %p)",
    async (streamed, first, second) => {
      const { home, worker } = await workerSessionFixture();
      const summaries = [
        "**Planning discovery**",
        "**Checking repository access**",
      ];
      if (streamed)
        await appendRecords(worker, summaries.map(streamedReasoning));
      await appendRecord(worker, savedReasoning(...summaries));
      const { activities, tracker } = activityTracker(home);
      tracker.start("scan-thread");
      await tracker.stop();
      expect(activities).toEqual([
        expect.objectContaining({
          id: first,
          status: "completed",
          description: "Planning discovery",
        }),
        expect.objectContaining({
          id: second,
          status: "completed",
          description: "Checking repository access",
        }),
      ]);
      expect(JSON.stringify(activities)).not.toContain("encrypted-reasoning");
    },
  );

  test("aggregates descendant worker progress and ignores unrelated sessions", async () => {
    const { home, usage, worker } = await workerSessionFixture();
    const descendant = await writeSession(home, "nested-worker-thread", usage, {
      parent: "worker-thread",
    });
    const unrelated = await writeSession(home, "unrelated-thread", usage);

    await appendRecord(worker, progressMessage(3));
    await appendRecord(worker, progressMessage(4, 9));
    await appendRecord(descendant, progressMessage(5));
    await appendRecord(unrelated, progressMessage(7));

    const { tracker, updates } = startProgressTracker(home);
    await tracker.stop();

    expect(updates).toEqual([
      { phase: "discovery", filesCompleted: expect.any(Number), filesTotal: 8 },
      scanProgress("discovery", 8, 8),
    ]);
    expect([3, 5]).toContain(updates[0]!.filesCompleted);
  });

  test("keeps a live parent's phase against tied workers through delayed persistence", async () => {
    const { parent, worker, tracker, updates, poll } = await parentReplay();
    const parentProgress = scanProgress("discovery", 8, 8);
    const text = progressText(parentProgress);
    const event = completedMessage("review", text);
    expect(tracker.recordParentProgress(parentProgress, event)).toBe(true);
    tracker.acceptParentProgress(parentProgress, event);
    await poll(worker, progressMessage(8, 8, "validation"));
    await poll(parent, nativeMessage(text));
    expect(updates).toEqual([]);
  });

  test.each([false, true])(
    "orders independent tool receipts by completion, not call start (%p)",
    async (overlap) => {
      const { home, parent } = await workerSessionFixture();
      const { tracker, updates } = startProgressTracker(home);
      await tracker.refresh();
      const marker = (phase: string) => progressMarker(phase, 8, 8);
      const call = {
        type: "response_item",
        payload: {
          type: "custom_tool_call",
          call_id: "outer-call",
          name: "exec",
          input: "synthetic tool invocation",
        },
      };
      const native = nativeCommand(
        "inspect-source",
        overlap ? commandOutput(marker("discovery")) : persistedCommandOutput,
      );
      const records: unknown[] = overlap
        ? [call, native, nativeMessage(marker("validation"))]
        : [native, call];
      records.push(
        customToolOutput(
          marker(overlap ? "discovery" : "validation"),
          "outer-call",
        ),
      );
      await appendRecords(parent, records);
      await tracker.refresh();
      const event = completedCommand(
        "inspect-source",
        commandOutput(marker("discovery")),
      );
      expect(
        tracker.recordParentProgress(scanProgress("discovery", 8, 8), event),
      ).toBe(false);
      await tracker.stop();
      expect(updates.map((update) => update.phase)).toEqual(
        overlap ? ["discovery", "validation", "discovery"] : ["validation"],
      );
    },
  );

  test("rejects a late truncated command after recovering newer multipart progress", async () => {
    const { parent, tracker, updates, poll } = await parentReplay(9);
    const progress = scanProgress("attack_path", 3, 9);
    const parts = ["Report: ", progressText(progress)];
    await poll(
      parent,
      nativeCommand("older-review", persistedCommandOutput),
      nativeMessage(parts.join("")),
      responseMessage(parts),
    );
    const older = scanProgress("validation", 3, 9);
    const event = completedCommand(
      "older-review",
      commandOutput(progressText(older)),
    );
    expect(tracker.recordParentProgress(older, event)).toBe(false);
    tracker.recordParentItem(completedMessage("report", parts.join("")));
    await tracker.refresh();
    expect(updates).toEqual([progress]);
  });

  test("recovers a later multipart response repeating an earlier live phase", async () => {
    const { parent, tracker, updates, accept } = await parentReplay(9);
    const first = scanProgress("discovery", 3, 9);
    const second = scanProgress("validation", 3, 9);
    const text = progressText(first);
    await appendRecords(parent, [
      nativeCommand("one", text),
      nativeCommand("two", progressText(second)),
      nativeMessage("Report: " + text),
      responseMessage(["Report: ", text]),
    ]);
    accept("one", first);
    accept("two", second);
    await tracker.refresh();
    expect(updates).toEqual([first]);
    tracker.recordParentItem(completedMessage("report", "Report: " + text));
    await tracker.refresh();
    expect(updates).toEqual([first]);
  });

  test("preserves the earlier parent phase when repeated receipts tie newly eligible worker coverage", async () => {
    const { parent, worker, tracker, updates, poll } = await parentReplay(9);
    const parentProgress = scanProgress("discovery", 9, 9);
    await poll(
      parent,
      nativeCommand("inventory", persistedCommandOutput),
      customToolOutput(progressText(parentProgress), "first"),
    );
    await poll(worker, customToolOutput(progressMarker("validation", 9, 10)));
    await poll(
      parent,
      customToolOutput(progressText(parentProgress), "repeat"),
    );
    const inventory = scanProgress("discovery", 0, 10);
    tracker.recordParentProgress(
      inventory,
      completedCommand("inventory", commandOutput(progressText(inventory))),
    );
    await tracker.refresh();
    expect(updates).toEqual([parentProgress, scanProgress("discovery", 9, 10)]);
  });

  test.each([
    ["worker", legacyMessage],
    ["parent", nativeMessage],
  ] as const)(
    "recovers separate markers from the %s's multipart response",
    async (thread, project) => {
      const replay = await parentReplay();
      const parts = [
        progressMarker("discovery", 1, 8),
        progressMarker("validation", 2, 8),
      ];
      await replay.poll(
        replay[thread],
        project(parts.join("")),
        responseMessage(parts),
      );
      expect(replay.updates).toEqual([
        scanProgress("discovery", 1, 8),
        scanProgress("validation", 2, 8),
      ]);
    },
  );

  test("reports distinct worker and parent receipts sharing one tool call ID", async () => {
    const { parent, worker, poll, updates } = await parentReplay();
    const notify = (phase: string, count: number) =>
      customToolOutput(progressMarker(phase, count, 8), "notify-call");
    await poll(worker, notify("discovery", 1));
    await poll(worker, notify("validation", 4));
    await poll(parent, notify("validation", 8));
    await poll(parent, notify("discovery", 8));
    await poll(parent, notify("validation", 8));
    expect(updates).toEqual([
      scanProgress("discovery", 1, 8),
      scanProgress("validation", 4, 8),
      scanProgress("validation", 8, 8),
      scanProgress("discovery", 8, 8),
      scanProgress("validation", 8, 8),
    ]);
  });

  test("recovers distinct tool outputs after an equal live phase", async () => {
    const { parent, tracker, updates, accept, poll } = await parentReplay();
    tracker.beginParentTurn(true);
    const discovery = scanProgress("discovery", 8, 8);
    const text = progressText(discovery);
    const validation = scanProgress("validation", 8, 8);
    accept("inspect", discovery);
    await poll(parent, shellOutput("validation", progressText(validation)));
    const shell = (status: string) => ({
      type: "response_item",
      payload: {
        type: "local_shell_call_output",
        call_id: "shell",
        status,
        output: [{ type: "output_text", text }],
      },
    });
    await poll(parent, responseMessage(text), shell("failed"));
    expect(updates).toEqual([validation]);
    await poll(parent, shell("completed"));
    expect(updates).toEqual([validation, discovery]);
  });

  const first = progressMarker("discovery", 8, 8);
  const second = progressMarker("validation", 8, 8);
  test.each([
    ["native", nativeMessage, responseMessage],
    ["legacy", legacyMessage, responseMessage],
    ["response", responseMessage, nativeMessage],
  ] as const)(
    "preserves a repeated phase when its %s projection is missing",
    async (_name, original, repeat) => {
      const { parent, tracker, updates, poll } = await parentReplay();
      tracker.beginParentTurn(true);
      await poll(parent, original(first), repeat(second), repeat(first));
      expect(updates.map((u) => u.phase)).toEqual([
        "discovery",
        "validation",
        "discovery",
      ]);
    },
  );

  test("preserves repeated native phases but suppresses their delayed response copies", async () => {
    const { parent, tracker, updates, poll } = await parentReplay();
    tracker.beginParentTurn(true);
    const phases = [first, second, first];
    await appendRecords(
      parent,
      phases.map((text) => nativeMessage(text)),
    );
    await tracker.refresh();
    for (const text of phases) {
      await poll(parent, responseMessage(text));
    }
    expect(updates.map((u) => u.phase)).toEqual([
      "discovery",
      "validation",
      "discovery",
    ]);
  });

  test("rejects a delayed live message after its saved response and native copies", async () => {
    const { parent, tracker, poll, updates } = await parentReplay();
    const earlier = scanProgress("validation", 8, 8);
    const later = scanProgress("reporting", 8, 8);
    const text = progressText(earlier);
    await poll(
      parent,
      responseMessage(text),
      customToolOutput(progressText(later)),
      nativeMessage(text),
    );
    expect(updates).toEqual([earlier, later]);
    expect(
      tracker.recordParentProgress(earlier, completedMessage("late", text)),
    ).toBe(false);
  });

  test("a repeated multipart response advances before its matching native copy", async () => {
    const { parent, tracker, updates, poll } = await parentReplay();
    tracker.beginParentTurn(true);
    const batch = first + "\n" + second;
    await poll(
      parent,
      nativeMessage(batch),
      responseMessage(progressMarker("attack_path", 8, 8)),
    );
    const phases: ScanProgress["phase"][] = [
      "discovery",
      "validation",
      "attack_path",
      "discovery",
      "validation",
    ];
    for (const copy of [responseMessage(batch), nativeMessage(batch)]) {
      await poll(parent, copy);
      expect(updates.map((u) => u.phase)).toEqual(phases);
    }
  });

  test("rebases repeated message projections on a resumed legacy turn", async () => {
    const { parent, tracker, updates, poll } = await parentReplay();
    const projections = (text: string) => [
      nativeMessage(text),
      legacyMessage(text),
      responseMessage(text),
    ];
    await poll(parent, legacyMessage(first), responseMessage(first));
    tracker.beginParentTurn(true);
    const discovery = scanProgress("discovery", 8, 8);
    const validation = scanProgress("validation", 8, 8);
    for (const progress of [discovery, validation]) {
      const event = completedMessage(progress.phase, progressText(progress));
      expect(tracker.recordParentProgress(progress, event)).toBe(true);
      tracker.acceptParentProgress(progress, event);
    }
    await poll(parent, ...projections(first), ...projections(second));
    const saved = updates.length;
    await appendRecords(parent, projections(first));
    await tracker.refresh();
    expect(updates.slice(saved)).toEqual([discovery]);
  });

  test("deduplicates legacy parent message projections by occurrence", async () => {
    const { home, parent } = await workerSessionFixture();
    const { tracker, updates } = startProgressTracker(home);
    await tracker.refresh();
    const text = ["discovery", "validation"]
      .map((phase) => progressMarker(phase, 8, 8))
      .join("\n");
    for (let occurrence = 0; occurrence < 2; occurrence++) {
      await appendRecord(parent, legacyMessage(text));
      await tracker.refresh();
      await appendRecord(parent, responseMessage(text));
      await tracker.refresh();
    }
    await tracker.stop();
    expect(updates.map((update) => update.phase)).toEqual([
      "discovery",
      "validation",
      "discovery",
      "validation",
    ]);
  });

  test("an equal saved parent count owns the phase and preserves worker coverage for later shards", async () => {
    const { home, parent, worker, usage, updates, poll } =
      await parentReplay(9);
    await poll(worker, progressMessage(8, 8, "validation"));
    await poll(parent, progressMessage(8, 9));
    await poll(worker, progressMessage(8, 8, "attack_path"));
    expect(updates).toEqual([
      scanProgress("validation", 8, 9),
      scanProgress("discovery", 8, 9),
    ]);
    const additional = await writeScanWorker(home, "additional-worker", usage);
    await poll(additional, progressMessage(1, 1));
    expect(updates.at(-1)).toEqual(scanProgress("discovery", 9, 9));
    await poll(parent, progressMessage(9, 9, "reporting"));
    expect(updates.at(-1)).toEqual(scanProgress("reporting", 9, 9));
  });

  test("an empty worker archive cannot erase eligible coverage on inventory changes", async () => {
    const { home, worker, tracker, updates, poll } = await parentReplay();
    await poll(worker, progressMessage(3, 4));
    await writeSessionEvents(home, "worker-thread", [], {
      parent: scanThreadId,
      archived: true,
      timestamp: "2026-07-26T12:00:00Z",
    });
    await tracker.refresh();
    for (const [total, count] of [
      [9, 3],
      [2, 0],
      [8, 3],
    ] as const) {
      tracker.setExpectedFilesTotal(total);
      await tracker.refresh();
      expect(updates.at(-1)).toEqual(scanProgress("discovery", count, total));
    }
  });

  for (const archivedCount of [1, 3]) {
    test.each(["archive first", "archive last", "same poll"] as const)(
      `worker rollouts keep the winning count and phase (archive ${archivedCount}/4, %s)`,
      async (order) => {
        const { home, worker, tracker, updates, poll } = await parentReplay();
        const write = (archived: boolean) =>
          writeSessionEvents(
            home,
            "resumed-worker",
            [
              archived
                ? progressMessage(archivedCount, 4)
                : progressMessage(3, 4, "validation"),
            ],
            {
              parent: scanThreadId,
              archived,
              timestamp: archived
                ? "2026-07-26T12:00:00Z"
                : "2026-07-26T12:01:00Z",
            },
          );
        await write(order === "archive first");
        if (order !== "same poll") await tracker.refresh();
        await write(order !== "archive first");
        await tracker.refresh();
        expect(updates.at(-1)).toEqual(scanProgress("validation", 3, 8));
        // A second worker must add to the winning receipt, even before the
        // next inventory rebuild. Check the tied phase on its own first.
        if (archivedCount === 3) {
          tracker.setExpectedFilesTotal(9);
          await tracker.refresh();
          expect(updates.at(-1)).toEqual(scanProgress("validation", 3, 9));
        }
        await poll(worker, progressMessage(1, 4));
        expect(updates.at(-1)?.filesCompleted).toBe(4);
        tracker.setExpectedFilesTotal(10);
        await tracker.refresh();
        expect(updates.at(-1)).toEqual(scanProgress("discovery", 4, 10));
      },
    );
  }

  test("a scope correction restores the winning rollout's phase at equal coverage", async () => {
    const { home, tracker, updates } = await parentReplay(4);
    await writeSessionEvents(
      home,
      "resumed-worker",
      [progressMessage(3, 8, "validation")],
      {
        parent: scanThreadId,
        timestamp: "2026-07-26T12:01:00Z",
      },
    );
    await tracker.refresh();
    await writeSessionEvents(home, "resumed-worker", [progressMessage(3, 4)], {
      parent: scanThreadId,
      archived: true,
      timestamp: "2026-07-26T12:00:00Z",
    });
    await tracker.refresh();
    for (const total of [8, 4, 8]) {
      tracker.setExpectedFilesTotal(total);
      await tracker.refresh();
      expect(updates.at(-1)).toEqual(
        scanProgress(total === 8 ? "validation" : "discovery", 3, total),
      );
    }
  });

  test("inventory growth admits tied workers without replacing the parent phase", async () => {
    const { parent, worker, tracker, updates, poll } = await parentReplay(9);
    await appendRecord(parent, progressMessage(8, 9, "validation"));
    await poll(worker, progressMessage(8, 10));
    expect(updates.at(-1)).toEqual(scanProgress("validation", 8, 9));
    tracker.setExpectedFilesTotal(10);
    await tracker.refresh();
    expect(updates.at(-1)).toEqual(scanProgress("validation", 8, 10));
  });

  test.each([
    [7, "validation"],
    [8, "attack_path"],
  ] as const)(
    "uses a tied parent phase from scope %p only if the corrected inventory admits it",
    async (total, phase) => {
      const { parent, worker, tracker, updates, poll } = await parentReplay();
      await poll(
        parent,
        nativeCommand("inventory", persistedCommandOutput),
        nativeMessage(progressMarker("validation", 3, total)),
      );
      await poll(worker, progressMessage(3, 3, "threat_model"));
      const inventory = scanProgress("discovery", 0, 7);
      tracker.recordParentProgress(
        inventory,
        completedCommand("inventory", commandOutput(progressText(inventory))),
      );
      await tracker.refresh();
      await poll(worker, progressMessage(3, 3, "attack_path"));
      expect(updates.at(-1)).toEqual(scanProgress(phase, 3, 7));
    },
  );

  test("uses the newly admitted worker phase when its shard takes the sum above the parent count", async () => {
    const { parent, worker, home, usage, tracker, updates, poll } =
      await parentReplay();
    const other = await writeScanWorker(home, "other", usage);
    await poll(
      parent,
      nativeCommand("inventory", persistedCommandOutput),
      customToolOutput(progressMarker("attack_path", 4, 8)),
    );
    await poll(worker, customToolOutput(progressMarker("discovery", 3, 9)));
    await poll(other, customToolOutput(progressMarker("validation", 3, 3)));
    expect(updates).toEqual([scanProgress("attack_path", 4, 8)]);
    const inventory = scanProgress("discovery", 0, 9);
    tracker.recordParentProgress(
      inventory,
      completedCommand("inventory", commandOutput(progressText(inventory))),
    );
    await tracker.refresh();
    expect(updates.at(-1)).toEqual(scanProgress("discovery", 6, 9));
  });

  test("keeps command order when marker-free messages with several projections repeat", async () => {
    const { parent, tracker, updates, accept, poll } = await parentReplay();
    const message = "Continuing the scan.";
    await poll(
      parent,
      responseMessage(message),
      nativeMessage(message),
      legacyMessage(message),
    );
    tracker.recordParentItem(completedMessage("one", message));
    const inventory = scanProgress("discovery", 0, 9);
    accept("inventory", inventory, commandOutput(progressText(inventory)));
    tracker.recordParentItem(completedMessage("two", message));
    await poll(
      parent,
      customToolOutput(progressMarker("discovery", 0, 8)),
      nativeCommand("inventory", persistedCommandOutput),
      nativeMessage(message),
    );
    await poll(parent, progressMessage(2, 9));
    expect(updates.at(-1)).toEqual(scanProgress("discovery", 2, 9));
    expect(updates.every((u) => u.filesTotal === 9)).toBe(true);
  });

  test("suppresses delayed live messages and reports the next saved phase", async () => {
    const { parent, tracker, updates, poll } = await parentReplay();
    for (const phase of ["discovery", "validation"] as const) {
      const progress = scanProgress(phase, 8, 8);
      const event = completedMessage(phase, progressText(progress));
      expect(tracker.recordParentProgress(progress, event)).toBe(true);
      tracker.acceptParentProgress(progress, event);
    }
    await poll(parent, progressMessage(8));
    await poll(parent, progressMessage(8, 8, "attack_path"));
    expect(updates).toEqual([scanProgress("attack_path", 8, 8)]);
  });

  test("matches quoted commands by completion order, preserving later equal phases", async () => {
    const { parent, updates, accept, poll } = await parentReplay();
    const discovery = scanProgress("discovery", 8, 8);
    const validation = scanProgress("validation", 8, 8);
    const command = `'/tool with spaces' 'a b' 'it'"'"'s' 'C:\\work'`;
    const argv = ["/tool with spaces", "a b", "it's", "C:\\work"];

    const saved = (value: ScanProgress, start: number, finish: number) => {
      const row = nativeCommand(argv, progressText(value), "call-" + finish);
      return {
        ...row,
        payload: {
          ...row.payload,
          started_at_ms: start,
          completed_at_ms: finish,
        },
      };
    };
    accept(command, discovery);
    accept(command, validation);
    await poll(
      parent,
      saved(discovery, 20, 40),
      saved(validation, 10, 41),
      saved(discovery, 30, 42),
    );
    await poll(
      parent,
      customToolOutput(progressText(validation), "later-tool"),
    );
    expect(updates).toEqual([discovery, validation]);
  });

  test("does not derive ordering from a mismatched or unfamiliar command projection", async () => {
    const { home, parent } = await workerSessionFixture();
    const { tracker, updates } = startProgressTracker(home);
    await tracker.refresh();
    const progress = scanProgress("discovery", 1, 8);
    const text = "CODEX_SECURITY_SCAN_PROGRESS " + JSON.stringify(progress);
    tracker.recordParentProgress(
      progress,
      completedCommand("'unfinished", text),
    );
    await appendRecord(parent, progressMessage(2));
    await appendRecord(parent, nativeCommand("different", text));
    await tracker.stop();
    expect(updates).toEqual([{ ...progress, filesCompleted: 2 }]);
  });

  test.each([940, 944])(
    "honors a parent inventory of %p without adding overlapping worker counts",
    async (total) => {
      const { parent, worker, updates, poll } = await parentReplay(942);
      await poll(
        parent,
        structuredOutput(progressMarker("discovery", 0, total)),
      );
      await poll(
        parent,
        structuredOutput(
          "Script completed",
          progressMarker("discovery", 49, total),
        ),
      );
      await poll(
        parent,
        progressMessage(0, total + 1),
        progressMessage(50, total + 1),
      );
      await appendRecord(worker, progressMessage(49, total));
      await poll(parent, progressMessage(49, total));
      await poll(parent, progressMessage(49, total, "validation"));
      expect(updates).toEqual([
        scanProgress("discovery", 0, total),
        scanProgress("discovery", 49, total),
        scanProgress("validation", 49, total),
      ]);
    },
  );

  test("aggregates assigned shards without regressing when the parent is ahead", async () => {
    const { home, usage, parent, worker, updates, poll } =
      await parentReplay(1258);
    const small = await writeScanWorker(home, "other", usage);
    const unrelated = await writeSession(home, "unrelated", usage);
    await poll(worker, progressMessage(3, 1249));
    await poll(small, progressMessage(2, 2));
    await poll(small, progressMessage(3, 3), progressMessage(1, 1259));
    await poll(unrelated, progressMessage(1258, 1258));
    await poll(parent, progressMessage(1200, 1258));
    await poll(
      worker,
      progressMessage(1249, 1249),
      progressMessage(1249, 1249, "validation"),
    );
    expect(updates).toEqual([
      scanProgress("discovery", 3, 1258),
      scanProgress("discovery", 5, 1258),
      scanProgress("discovery", 1200, 1258),
      scanProgress("discovery", 1251, 1258),
      scanProgress("validation", 1251, 1258),
    ]);
  });

  test("reports only successful review markers outside quoted examples", async () => {
    const { worker, updates, poll } = await parentReplay();
    const marker = (count: number) => progressMarker("discovery", count, 8);
    const failed = {
      type: "function_call_output",
      status: "failed",
      output: marker(7),
    };
    await poll(
      worker,
      shellCall("search", "rg password routes/login.ts"),
      shellOutput("search", "routes/login.ts:12: request.body.password"),
      { type: "response_item", payload: failed },
      {
        type: "response_item",
        payload: { ...failed, type: "custom_tool_call_output" },
      },
      shellOutput(
        "malformed",
        'CODEX_SECURITY_SCAN_PROGRESS {"filesCompleted":}',
      ),
      structuredOutput("Example:", "```text\n" + marker(8) + "\n```"),
      shellOutput("review", "Checking files\r" + marker(3)),
      structuredOutput("Batch reviewed.", marker(4)),
      customToolOutput(marker(5)),
      progressMessage(9),
    );
    expect(updates.map((p) => p.filesCompleted)).toEqual([3, 4, 5]);
  });

  test("polls worker file progress without another observer", async () => {
    const { home, worker } = await workerSessionFixture();
    await appendRecord(worker, progressMessage(3));

    const { promise: reportedProgress, resolve: reportProgress } =
      Promise.withResolvers<ScanProgress>();
    const tracker = costTracker(home, { onProgress: reportProgress });
    tracker.setExpectedFilesTotal(8);
    tracker.start(scanThreadId);

    try {
      await expect(reportedProgress).resolves.toEqual(
        scanProgress("discovery", 3, 8),
      );
    } finally {
      await tracker.stop();
    }
  });

  test("decodes an incremental UTF-8 receipt and bills the cumulative total once", async () => {
    const home = await codexHome();
    const path = await writeSession(home, scanThreadId, basicUsage(100, 10));
    const events: unknown[] = [];
    const tracker = startCostTracker(home, {
      model: "gpt-5.6-terra",
      onSessionEvent: ({ event }) => events.push(event),
    });
    await tracker.stop();
    const event = { ...legacyUsageRecord(basicUsage(250, 20)), details: "😀" };
    const bytes = Buffer.from(
      " ".repeat(128 * 1024) + JSON.stringify(event) + "\n",
    );
    const split = bytes.indexOf("😀") + 2;
    await appendFile(path, bytes.subarray(0, split));
    expect((await tracker.refresh()).cost?.estimatedUsd).toBe(0.00032);
    expect(events).toHaveLength(2);
    await appendFile(path, bytes.subarray(split));
    await appendRecord(path, event);
    expect((await tracker.refresh()).cost?.estimatedUsd).toBe(0.00074);
    expect(events.slice(2)).toEqual([event, event]);
  });

  test("reads a session event larger than 16 MiB on the next refresh", async () => {
    const home = await codexHome();
    const path = await writeSession(home, scanThreadId, basicUsage(100, 10));
    const tracker = startCostTracker(home);
    const receipt = legacyUsageRecord(basicUsage(250, 20));
    const line = JSON.stringify({
      type: receipt.type,
      payload: {
        ...receipt.payload,
        details: "x".repeat(16 * 1024 * 1024 + 1),
      },
    });
    await appendFile(path, line.slice(0, -10));
    expect((await tracker.refresh()).cost?.inputTokens).toBe(100);
    await appendFile(path, line.slice(-10) + "\n");
    expect((await tracker.stop()).cost?.inputTokens).toBe(250);
  });

  test.each([
    [undefined, 1_100],
    [100, 1_100],
    [1_500, 1_600],
  ] as const)(
    "reconciles the parent receipt with worker usage when logged parent tokens are %p",
    async (parentTokens, expected) => {
      const home = await codexHome();
      if (parentTokens !== undefined) {
        await writeSession(home, "scan-thread", basicUsage(parentTokens, 0));
      }
      await writeScanWorker(home, "worker-thread", basicUsage(100, 0));
      const tracker = startCostTracker(home);

      const snapshot = await tracker.stop(basicUsage(1_000, 0));

      expect(snapshot.cost?.inputTokens).toBe(expected);
    },
  );

  test("reports budget subtotals until missing worker usage becomes measured", async () => {
    const home = await codexHome();
    const parentUsage = basicUsage(1_000_000, 100_000);
    await writeSession(home, "scan-thread", parentUsage);
    const costs: Array<[number, boolean]> = [];
    const usages: unknown[] = [];
    const measurements: Readonly<ScanUsageMeasurement>[] = [];
    const tracker = startCostTracker(home, {
      onCost: (cost, complete) => costs.push([cost.estimatedUsd, complete]),
      onUsage: (usage) => usages.push(usage),
      onMeasurement: (measurement) => measurements.push(measurement),
    });
    expect((await tracker.refresh()).cost?.estimatedUsd).toBe(8);

    const worker = await writeScanWorker(home, "worker-thread", {});
    expect(await tracker.refresh()).toMatchObject({ usage: null, cost: null });
    expect(costs.at(-1)).toEqual([8, false]);
    expect(usages).toHaveLength(1);
    expect(measurements.at(-1)).toMatchObject({
      coverage: "partial",
      threadCount: 1,
      missingThreadCount: 1,
      usage: { input_tokens: 1_000_000 },
      coverageScope: ["thread:scan-thread", "thread:worker-thread"],
    });

    await appendRecords(worker, [legacyUsageRecord(basicUsage(0, 0))]);
    expect((await tracker.refresh()).usage).toMatchObject({
      ...parentUsage,
      total_tokens: 1_100_000,
    });
    expect(costs.at(-1)).toEqual([8, true]);
    expect(measurements.at(-1)).toMatchObject({
      coverage: "complete",
      threadCount: 2,
      missingThreadCount: 0,
      coverageScope: ["thread:scan-thread", "thread:worker-thread"],
    });
    expect(usages).toHaveLength(1);

    await appendRecords(worker, [
      legacyUsageRecord(basicUsage(500_000, 50_000)),
    ]);
    expect((await tracker.stop(parentUsage)).usage).toMatchObject({
      input_tokens: 1_500_000,
      output_tokens: 150_000,
      total_tokens: 1_650_000,
    });
    expect(costs).toEqual([
      [8, true],
      [8, false],
      [8, true],
      [12, true],
    ]);
    expect(usages).toHaveLength(2);
  });

  test.skipIf(typeof zlib.zstdCompressSync !== "function")(
    "counts compressed independent workers in active and archived sessions once",
    async () => {
      const home = await codexHome();
      const scanDirectory = join(home, "scans", "compressed");
      const parentUsage = basicUsage(100, 10);
      await writeSession(home, "scan-thread", parentUsage, {
        timestamp: "2026-07-26T12:00:00Z",
      });
      const worker = await writeSession(
        home,
        "compressed-worker",
        basicUsage(900, 90),
        deepWorkerSession(scanDirectory),
      );
      await appendRecords(worker, [
        rateLimitOnly("2026-07-26T12:03:00Z", { primary: { used_percent: 5 } }),
      ]);
      const compressed = zlib.zstdCompressSync(
        await filesystem.readFile(worker),
      );
      await writeFile(`${worker}.zst`, compressed);
      const archive = join(home, "archived_sessions");
      await filesystem.mkdir(archive);
      await writeFile(join(archive, "rollout-copy.jsonl.zst"), compressed);
      await writeFile(
        join(archive, "rollout-damaged.jsonl.zst"),
        compressed.subarray(0, 3),
      );
      await writeFile(
        join(archive, "rollout-unrelated.jsonl.zst"),
        zlib.zstdCompressSync(
          Buffer.from(
            JSON.stringify({
              type: "session_meta",
              payload: { id: "unrelated-history" },
            }) +
              "\nnot a valid event; unrelated historical bodies must not be parsed\n",
          ),
        ),
      );
      await filesystem.unlink(worker);
      const observations: ScanUsageObservation[] = [];
      const tracker = startCostTracker(home, {
        scanDirectory,
        maxCostUsd: 10,
        onUsageObservation: (value) => observations.push(value),
      });
      const snapshot = await tracker.stop(parentUsage);
      expect(snapshot.measurement).toMatchObject({
        coverage: "complete",
        threadCount: 2,
        missingThreadCount: 0,
        usage: { input_tokens: 1_000, output_tokens: 100 },
      });
      expect(snapshot.cost?.inputTokens).toBe(1_000);
      expect(observations).toEqual([
        {
          tokensUpdatedAt: null,
          accountRateLimits: [
            {
              limitId: "codex",
              observedAt: "2026-07-26T12:03:00.000Z",
              primary: { usedPercent: 5, windowMinutes: null, resetsAt: null },
              secondary: null,
            },
          ],
        },
      ]);
    },
  );

  for (const compressed of [false, true]) {
    test
      .skipIf(compressed && typeof zlib.zstdCompressSync !== "function")
      .each([false, true])(
      `retains SDK budget receipts when a rollout changes after enumeration (compressed=${compressed}, missing=%p)`,
      async (missing) => {
        const home = await codexHome();
        const costs: number[] = [];
        const tracker = startCostTracker(home, {
          maxCostUsd: 0.003,
          onCost: (cost) => costs.push(cost.estimatedUsd),
        });
        await tracker.stop();
        const plain = await writeSession(
          home,
          "scan-thread",
          basicUsage(1_000, 0),
        );
        const contents = await filesystem.readFile(plain);
        const path = `${plain}${compressed ? ".zst" : ""}`;
        const encoded = compressed ? zlib.zstdCompressSync(contents) : contents;
        if (compressed) {
          await writeFile(path, encoded);
          await filesystem.rm(plain);
        }
        let changed = false;
        const originalRead = filesystem.readdir;
        const reading = spyOn(filesystem, "readdir").mockImplementation(
          async (...args) => {
            const entries = await Reflect.apply(originalRead, filesystem, args);
            if (!changed && args[0] === dirname(path)) {
              changed = true;
              await filesystem.rm(path);
              if (!missing) await filesystem.mkdir(path);
            }
            return entries;
          },
        );
        const originalStat = filesystem.stat;
        const stating = spyOn(filesystem, "stat").mockImplementation(
          async (...args: unknown[]) => {
            const result = await Reflect.apply(originalStat, filesystem, args);
            // Windows directories can report zero bytes, like an unread empty file.
            if (args[0] === path && result.isDirectory()) result.size = 0;
            return result;
          },
        );
        try {
          const stopped = tracker.stop(basicUsage(500, 0));
          if (missing) {
            expect(await stopped).toMatchObject({
              usage: { input_tokens: 500 },
              cost: { estimatedUsd: 0.0025 },
              measurement: { coverage: "complete" },
            });
            await writeFile(path, encoded);
            expect(await tracker.stop()).toMatchObject({
              usage: { input_tokens: 1_000 },
              cost: { estimatedUsd: 0.005 },
              measurement: { coverage: "complete" },
            });
            expect(costs).toEqual([0.0025, 0.005]);
          } else {
            await expect(stopped).rejects.toMatchObject({ code: "EISDIR" });
            expect(costs).toEqual([0.0025]);
          }
          expect(changed).toBe(true);
        } finally {
          reading.mockRestore();
          stating.mockRestore();
          await tracker.stop().catch(() => {});
        }
      },
    );
  }

  test.each([false, true])(
    "retains SDK usage after a collection error with prior native usage=%p",
    async (previouslyMeasured) => {
      const home = await codexHome();
      if (previouslyMeasured) {
        await writeSession(home, "scan-thread", basicUsage(100, 10));
        await writeScanWorker(home, "worker-thread", basicUsage(200, 20));
      }
      const measurements: Readonly<ScanUsageMeasurement>[] = [];
      const tracker = startCostTracker(home, {
        onMeasurement: (measurement) => measurements.push(measurement),
      });
      await tracker.refresh();
      const originalRead = filesystem.readdir;
      const failure = Object.assign(new Error("Session directory unreadable"), {
        code: "EACCES",
      });
      const read = spyOn(filesystem, "readdir").mockImplementation(
        async (...args) => {
          if (args[0] === join(home, "sessions")) throw failure;
          return Reflect.apply(originalRead, filesystem, args);
        },
      );
      const usage = {
        input_tokens: previouslyMeasured ? 1_200 : 1_000,
        output_tokens: previouslyMeasured ? 120 : 100,
      };
      try {
        await expect(
          tracker.stop({ input_tokens: 1_000, output_tokens: 100 }),
        ).rejects.toBe(failure);
        expect(measurements.at(-1)).toMatchObject({
          coverage: "partial",
          threadCount: previouslyMeasured ? 2 : 1,
          missingThreadCount: 1,
          usage,
          cost: {
            model: "gpt-5.6-sol",
            estimatedUsd: previouslyMeasured ? 0.0096 : 0.008,
          },
        });
      } finally {
        read.mockRestore();
        await tracker.stop().catch(() => {});
      }
    },
  );

  async function receiptStore(
    home: string,
    scanId = "receipt-scan",
    directory = join(home, "worker-usage", scanId),
  ) {
    await filesystem.mkdir(directory, { recursive: true });
    function save(attemptId: string, threadId: string | null, usage: unknown) {
      return writeFile(
        join(directory, attemptId + ".json"),
        JSON.stringify({
          schemaVersion: 1,
          source: "codex_sdk",
          usageScope: "thread_cumulative",
          scanId,
          attemptId,
          threadId,
          usage,
        }),
      );
    }
    return { workerReceipts: { directory, scanId }, save };
  }

  test.each(["EPERM", "ENOSPC"])("receipt replacement on %s", async (code) => {
    const home = await codexHome();
    const { workerReceipts } = await receiptStore(home);
    const { directory } = workerReceipts;
    const onError = jest.fn();
    const tracker = costTracker(home, { workerReceipts, onError });
    tracker.recordUsage(null, scanThreadId);
    await tracker.refresh();
    const name = (await filesystem.readdir(directory))[0]!;
    const error = Object.assign(new Error(code), { code });
    using rename = spyOn(filesystem, "rename").mockRejectedValueOnce(error);
    const usage = basicUsage(100, 10);
    tracker.recordUsage(usage, scanThreadId);
    await tracker.stop();
    const retry = process.platform === "win32" && code === "EPERM";
    expect(rename).toHaveBeenCalledTimes(retry ? 2 : 1);
    expect(onError.mock.calls).toEqual(retry ? [] : [[error]]);
    expect(await filesystem.readdir(directory)).toEqual([name]);
    const receipt = await Bun.file(join(directory, name)).json();
    expect(receipt.usage).toEqual(retry ? tokenUsage(usage) : null);
  });

  test.each([
    ["reported zero", { cache_write_input_tokens: 0 }, {}, 0],
    [
      "reported zero and conflicting rollout",
      { cache_write_input_tokens: 0 },
      { cache_write_input_tokens: 12 },
      0,
    ],
    ["missing writes", {}, { cache_write_input_tokens: 12 }, 12],
    [
      "defaulted zero",
      {
        cache_write_input_tokens: 0,
        cache_write_input_tokens_reported: false,
      },
      { cache_write_input_tokens: 12 },
      12,
    ],
  ] as const)(
    "preserves worker receipt provenance for %s during native reconciliation",
    async (_name, receiptWrites, nativeWrites, expectedWrites) => {
      const home = await codexHome();
      const { workerReceipts, save } = await receiptStore(home);
      await writeSession(home, "scan-thread", {
        input_tokens: 100,
        cache_write_input_tokens: 0,
        output_tokens: 10,
      });
      const workerUsage = basicUsage(200, 20);
      await save("worker-attempt", "worker-thread", {
        ...workerUsage,
        ...receiptWrites,
      });
      await writeScanWorker(home, "worker-thread", {
        ...workerUsage,
        ...nativeWrites,
      });
      const tracker = startCostTracker(home, { workerReceipts });
      const snapshot = await tracker.stop();
      expect(snapshot.measurement).toMatchObject({
        coverage: "complete",
        threadCount: 2,
        missingThreadCount: 0,
      });
      expect(snapshot.usage).toMatchObject({
        input_tokens: 300,
        cache_write_input_tokens: expectedWrites,
        output_tokens: 30,
      });
      expect(snapshot.usage).not.toHaveProperty(
        "cache_write_input_tokens_reported",
      );
      expect(snapshot.cost).not.toHaveProperty("cacheWriteInputTokensReported");
    },
  );

  test("retains the most detailed cumulative worker receipt without counting earlier turns twice", async () => {
    const home = await codexHome();
    const { workerReceipts, save } = await receiptStore(home);
    const parentUsage = { ...basicUsage(100, 10), cache_write_input_tokens: 0 };
    const workerUsage = basicUsage(150, 10);
    const detailed = { ...workerUsage, cache_write_input_tokens: 12 };
    await writeSession(home, "scan-thread", parentUsage);
    await save("legacy", "resumed-worker", workerUsage);
    const measurements: Readonly<ScanUsageMeasurement>[] = [];
    const tracker = startCostTracker(home, {
      workerReceipts,
      onMeasurement: (measurement) => measurements.push(measurement),
    });
    // Poll manually so the late receipt and native session arrive together.
    await tracker.stop();
    await save("current", "resumed-worker", detailed);
    const partial = await tracker.refresh();
    expect(partial).toMatchObject({
      usage: null,
      cost: null,
      measurement: {
        coverage: "partial",
        threadCount: 2,
        missingThreadCount: 1,
        usage: {
          input_tokens: 250,
          output_tokens: 20,
          cache_write_input_tokens: 12,
        },
        coverageScope: [
          "thread:resumed-worker",
          "thread:scan-thread",
          "worker-attempt:current",
          "worker-attempt:legacy",
        ],
      },
    });
    // Re-reading the same durable attempts does not increment their usage.
    expect((await tracker.refresh()).measurement.usage).toEqual(
      partial.measurement.usage,
    );
    const resumed = startCostTracker(home, { workerReceipts });
    expect((await resumed.stop(parentUsage)).measurement).toEqual(
      expect.objectContaining({
        coverage: "partial",
        usage: partial.measurement.usage,
        coverageScope: partial.measurement.coverageScope,
      }),
    );
    // An earlier turn can arrive late after a resume.
    await save("older", "resumed-worker", basicUsage(100, 10));
    await writeSession(home, "resumed-worker", workerUsage);
    expect((await tracker.stop(parentUsage)).measurement).toMatchObject({
      coverage: "complete",
      threadCount: 2,
      missingThreadCount: 0,
      usage: {
        input_tokens: 250,
        output_tokens: 20,
        cache_write_input_tokens: 12,
      },
      coverageScope: [
        ...partial.measurement.coverageScope!,
        "worker-attempt:older",
      ],
    });
    expect(
      measurements.map(({ coverage, usage }) => [
        coverage,
        usage?.cache_write_input_tokens,
      ]),
    ).toEqual([
      ["partial", 0],
      ["partial", 12],
      ["complete", 12],
    ]);
  });

  test("counts readable worker receipts and retains their subtotal through failures, deletion and recovery", async () => {
    const home = await codexHome();
    const { workerReceipts, save } = await receiptStore(home);
    const { directory } = workerReceipts;
    const latest = join(directory, "latest.json");
    const measurements: Readonly<ScanUsageMeasurement>[] = [];
    const tracker = startCostTracker(home, {
      workerReceipts,
      maxCostUsd: 1,
      onMeasurement: (measurement) => measurements.push(measurement),
    });
    const subtotal = {
      coverage: "partial",
      threadCount: 2,
      missingThreadCount: 2,
      usage: { total_tokens: 1_111 },
      cost: { estimatedUsd: 0.00583 },
    };
    const scope = [
      "thread:scan-thread",
      "thread:worker",
      "worker-attempt:earlier",
      "worker-attempt:latest",
      "worker-attempt:unknown",
    ];
    const known = { ...subtotal, coverageScope: scope };
    await tracker.stop(basicUsage(100, 1));
    await writeFile(join(directory, "earlier.json"), "{");
    await save("latest", "worker", basicUsage(1_000, 10));
    await writeFile(join(directory, "unknown.json"), "{");
    await expect(tracker.refresh()).rejects.toMatchObject({
      errors: [expect.any(SyntaxError), expect.any(SyntaxError)],
    });
    expect(measurements.at(-1)).toMatchObject({
      ...subtotal,
      missingThreadCount: 1,
    });
    await save("earlier", "worker", basicUsage(500, 5));
    await save("unknown", null, null);
    expect((await tracker.refresh()).measurement).toMatchObject(known);
    function expectUnknownScope() {
      expect(measurements.at(-1)).toMatchObject(subtotal);
      expect(measurements.at(-1)?.coverageScope).toBeUndefined();
    }
    const read = filesystem.readFile;
    for (const code of ["EIO", "ENOENT"]) {
      using _reading = spyOn(filesystem, "readFile").mockImplementation((async (
        ...args: Parameters<typeof read>
      ) => {
        if (args[0] === latest) throw Object.assign(new Error(code), { code });
        return read(...args);
      }) as typeof read);
      if (code === "EIO") {
        await expect(tracker.refresh()).rejects.toMatchObject({ code });
        expectUnknownScope();
      } else {
        expect((await tracker.refresh()).measurement).toMatchObject(known);
      }
    }
    await writeFile(latest, "{invalid");
    const denied = Object.assign(new Error("EACCES"), { code: "EACCES" });
    using _reading = spyOn(filesystem, "readdir").mockRejectedValueOnce(denied);
    await expect(tracker.refresh()).rejects.toMatchObject({
      errors: [denied, expect.any(SyntaxError)],
    });
    expectUnknownScope();
    await expect(tracker.refresh()).rejects.toBeInstanceOf(SyntaxError);
    expectUnknownScope();
    await filesystem.rm(latest);
    expect((await tracker.refresh()).measurement).toMatchObject(known);
    await filesystem.rename(directory, directory + "-gone");
    expect((await tracker.refresh()).measurement).toMatchObject(known);
    await filesystem.rename(directory + "-gone", directory);

    await save("latest", "worker", basicUsage(1_000, 10));
    await save("unknown", "other-worker", basicUsage(0, 0));
    await writeSession(home, "worker", basicUsage(1_200, 12));
    const other = await writeSession(home, "other-worker", basicUsage(0, 0));
    const complete = {
      coverage: "complete",
      threadCount: 3,
      missingThreadCount: 0,
      usage: { total_tokens: 1_313 },
      cost: { estimatedUsd: 0.00689 },
      coverageScope: ["thread:other-worker", ...scope],
    };
    expect((await tracker.refresh()).measurement).toMatchObject(complete);
    await filesystem.rm(latest);
    expect((await tracker.refresh()).measurement).toMatchObject(complete);
    await appendRecord(other, legacyUsageRecord(basicUsage(100, 1)));
    expect((await tracker.refresh()).usage?.total_tokens).toBe(1_414);
  });

  test("ignores forged worker usage with or without a protected receipt store", async () => {
    const home = await codexHome();
    const scanId = "owned-scan";
    const scanDirectory = join(home, "scans", scanId);
    const artifacts = join(
      scanDirectory,
      "artifacts",
      "deep_discovery",
      "usage",
    );
    const { save: forge } = await receiptStore(home, scanId, artifacts);
    const foreign = await receiptStore(home, "other-scan");
    const { workerReceipts, save } = await receiptStore(home, scanId);
    const inflated = basicUsage(1_000_000, 0);
    await forge("forged-cost", "scan-thread", inflated);
    await forge("forged-membership", "foreign-thread", null);
    await foreign.save("other", "foreign-thread", inflated);
    await filesystem.copyFile(
      join(foreign.workerReceipts.directory, "other.json"),
      join(workerReceipts.directory, "other.json"),
    );
    await save("valid-name", "foreign-thread", inflated);
    await filesystem.rename(
      join(workerReceipts.directory, "valid-name.json"),
      join(workerReceipts.directory, "wrong-name.json"),
    );
    await writeSession(home, "scan-thread", basicUsage(100, 10));
    await writeSession(home, "foreign-thread", inflated);

    for (const receipts of [{}, { workerReceipts }]) {
      const threads = new Set<string>();
      const costs: number[] = [];
      const tracker = startCostTracker(home, {
        scanDirectory,
        ...receipts,
        onCost: (cost) => costs.push(cost.estimatedUsd),
        onSessionEvent: (event) => threads.add(event.threadId),
      });
      expect((await tracker.stop()).measurement).toMatchObject({
        coverage: "complete",
        threadCount: 1,
        usage: { total_tokens: 110 },
        coverageScope: ["thread:scan-thread"],
      });
      expect(costs).toEqual([0.0008]);
      expect([...threads]).toEqual(["scan-thread"]);
    }
  });

  test("keeps independent Deep worker usage unknown until a receipt supplies it", async () => {
    const home = await codexHome();
    const scanDirectory = join(home, "scans", "current");
    const parentUsage = basicUsage(100, 10);
    await writeSession(home, "scan-thread", parentUsage, {
      cwd: scanDirectory,
      timestamp: "2026-07-26T12:00:00Z",
    });
    await writeSession(
      home,
      "deep-worker",
      {},
      deepWorkerSession(scanDirectory),
    );
    const tracker = startCostTracker(home, { scanDirectory });
    expect(await tracker.refresh()).toMatchObject({ usage: null, cost: null });

    tracker.recordUsage(basicUsage(50, 5), "deep-worker");
    expect((await tracker.stop(parentUsage)).usage).toMatchObject({
      input_tokens: 150,
      output_tokens: 15,
      total_tokens: 165,
    });
  });

  test("resume counts independent session receipts once and includes workers only in Deep", async () => {
    const home = await codexHome();
    const { workerReceipts: store, save } = await receiptStore(home);
    const workerReceipts = { ...store, includeWorkers: false };
    await save("deep-worker", "outside", basicUsage(500, 0));
    const first = startCostTracker(home, { workerReceipts });
    first.recordUsage(basicUsage(100, 0));
    first.recordUsage(basicUsage(50, 0), "validation", "validation");
    first.recordUsage(null, "validation", "validation");
    first.recordUsage(basicUsage(25, 0), "validation", "validation");
    expect((await first.stop()).cost?.inputTokens).toBe(150);

    const resumed = startCostTracker(home, { workerReceipts });
    expect((await resumed.refresh()).cost?.inputTokens).toBe(150);
    expect((await resumed.stop(basicUsage(130, 0))).cost?.inputTokens).toBe(
      180,
    );
    const deep = startCostTracker(home, {
      workerReceipts: { ...store, includeWorkers: true },
    });
    expect((await deep.stop()).measurement).toMatchObject({
      usage: { input_tokens: 680 },
      cost: { inputTokens: 680 },
    });
  });

  test("tracks validation usage through a receipt, matching log and unmeasured child", async () => {
    const home = await codexHome();
    const tracker = costTracker(home);
    const scope = ["thread:scan-thread", "thread:validation"];
    tracker.start(scanThreadId);
    tracker.recordUsage(basicUsage(1000, 0));
    tracker.recordUsage(null, "validation", "validation");
    expect(await tracker.refresh()).toMatchObject({
      usage: null,
      cost: null,
      measurement: {
        coverage: "partial",
        usage: basicUsage(1000, 0),
        coverageScope: scope,
      },
    });
    const usage = basicUsage(500, 0);
    tracker.recordUsage(
      { ...usage, cache_write_input_tokens: 0 },
      "validation",
      "validation",
    );
    const complete = {
      cost: { inputTokens: 1500 },
      measurement: { coverage: "complete", coverageScope: scope },
    };
    expect(await tracker.refresh()).toMatchObject(complete);
    await writeSession(home, "validation", usage);
    expect(await tracker.refresh()).toMatchObject(complete);
    await writeSession(home, "child", {}, { parent: "validation" });
    expect((await tracker.stop()).measurement).toMatchObject({
      coverage: "partial",
      missingThreadCount: 1,
      usage: basicUsage(1500, 0),
      coverageScope: ["thread:child", ...scope],
    });
  });
});
