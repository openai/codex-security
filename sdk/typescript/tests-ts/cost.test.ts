import { Database } from "bun:sqlite";
import { mkdir, readFile, unlink, rename, cp, symlink } from "node:fs/promises";
import type { ScanCost } from "../src/cost.js";
import { estimateScanCostLowerBound, tokenUsage } from "../src/cost-model.js";
import {
  cachedScanAttributionReader,
  type ScanExecutionAttribution,
} from "../src/scan-sessions.js";
import { appendFileSync, writeFileSync } from "node:fs";
import { setImmediate } from "node:timers/promises";
import { jsonLines, readJsonLines } from "./support/json.js";
import * as filesystem from "node:fs/promises";
import { appendFile, writeFile } from "node:fs/promises";
import { dirname, join, parse, sep } from "node:path";
import zlib from "node:zlib";
import { afterEach, describe, expect, jest, spyOn, test } from "bun:test";
import {
  estimateScanCost,
  readScanBudgetUsage,
  ScanCostTracker,
  type ScanSessionEvent,
  type ScanUsageObservation,
  type ScanWorkerEvent,
  type ScanUsageMeasurement,
} from "../src/cost.js";
import type { ScanActivity } from "../src/scan-activity.js";
import { formatTokenUsage } from "../src/cost-model.js";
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
  ownedPythonUsage,
  ownedSdkUsage,
  parentMetadata,
  writeRollout,
  writeSession,
  writeSessionEvents,
  ownershipRollout,
  readPythonRolloutUsage,
  scanThreadId,
} from "./support/usage-rollout.js";

import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory: codexHome, cleanup } = createApiTestFixtures(
  "codex-security-cost-",
);
afterEach(cleanup);

test("warning-only budget measurements keep the reason for partial coverage in terminal receipts", async () => {
  const tracker = new ScanCostTracker({
    model: "synthetic-unpriced-model",
    codexHome: await codexHome(),
    readBudgetUsage: (threadId) =>
      readScanBudgetUsage(
        async () => ({
          ...ownedPythonUsage,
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
    totalTokens: ownedPythonUsage.totalTokens,
  });
});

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
          ...ownedPythonUsage,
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

async function workerSessionFixture() {
  const home = await codexHome();
  const usage = basicUsage(100, 10);
  const parent = await writeSession(home, "scan-thread", usage);
  const worker = await writeScanWorker(home, "worker-thread", usage);
  return { home, usage, parent, worker };
}

function solCost(input: number, output = 0, cached = 0) {
  return estimateScanCost("gpt-5.6-sol", {
    ...basicUsage(input, output),
    cached_input_tokens: cached,
  })!.estimatedUsd;
}

function costTracker(
  home: string,
  options: Omit<
    ConstructorParameters<typeof ScanCostTracker>[0],
    "codexHome" | "model"
  > = {},
) {
  return new ScanCostTracker({
    codexHome: home,
    model: "gpt-5.6-sol",
    ...options,
  });
}

function progressTracker(home: string, expectedFilesTotal: number) {
  const updates: ScanProgress[] = [];
  const tracker = costTracker(home, {
    expectedFilesTotal,
    onProgress: (update) => updates.push(update),
  });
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
    expectedFilesTotal: total,
    onProgress(update, source) {
      if (
        source?.inventory ||
        (update.phase === "discovery" && update.filesCompleted === 0)
      )
        tracker.setExpectedFilesTotal(update.filesTotal);
      updates.push(update);
    },
  });
  tracker.start("scan-thread");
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

test("does not multiply pending inventory work across idle refreshes", async () => {
  const { home, parent, worker } = await workerSessionFixture();
  await appendRecord(worker, progressMessage(3));
  const { tracker, updates } = progressTracker(home, 8);
  tracker.start("scan-thread");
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
    const tracker = costTracker(home, {
      onSessionEvent: ({ event }) => events.push(event),
      onUsageObservation: (value) => observations.push(value),
    });
    tracker.start(scanThreadId);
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

test("holds the latest repeated scope until its occurrence is located", async () => {
  const { parent, worker, updates, accept, poll } = await parentReplay();
  const small = scanProgress("discovery", 0, 5);
  const large = scanProgress("discovery", 0, 10);
  accept("first", small);
  accept("middle displayed", large);
  accept("latest", small);
  await poll(parent, nativeCommand("first", progressText(small)));
  await appendRecord(parent, nativeCommand("middle", progressText(large)));
  // The worker outruns the visible scope. A replayed lower count cannot
  // displace its highest pending coverage when the larger inventory returns.
  for (const completed of [3, 6, 4])
    await poll(worker, progressMessage(completed, 10, "attack_path"));
  expect(updates.at(-1)).toEqual(small);
  await poll(
    parent,
    nativeCommand("latest", progressText(small)),
    nativeCommand("newer", progressText(large)),
  );
  expect(updates.at(-1)).toEqual(scanProgress("attack_path", 6, 10));
});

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
): Record<string, unknown> {
  return {
    type: "token_usage_record",
    payload: {
      thread_id: threadId,
      response_id: responseId,
      usage,
      thread_token_usage: total,
    },
  };
}

test.each([
  [
    "prefers the spawned parent over legacy parent fields",
    {
      source: {
        subagent: { thread_spawn: { parent_thread_id: "spawn-parent" } },
      },
      parent_thread_id: "direct-parent",
      forked_from_id: "fork-parent",
    },
    "spawn-parent",
  ],
  [
    "prefers the direct parent over fork ancestry",
    { parent_thread_id: "direct-parent", forked_from_id: "fork-parent" },
    "direct-parent",
  ],
  [
    "falls back from an empty spawned parent to the direct parent",
    {
      source: { subagent: { thread_spawn: { parent_thread_id: "" } } },
      parent_thread_id: "direct-parent",
    },
    "direct-parent",
  ],
  [
    "falls back from an empty direct parent to fork ancestry",
    { parent_thread_id: "", forked_from_id: "fork-parent" },
    "fork-parent",
  ],
  [
    "ignores a non-string direct parent when fork ancestry is present",
    { parent_thread_id: null, forked_from_id: "fork-parent" },
    "fork-parent",
  ],
  ["recognizes independent CLI sessions", { source: "cli" }, null],
  ["treats an empty parent as missing", { forked_from_id: "" }, null],
] as const)("session parent metadata %s", (_name, metadata, expected) => {
  expect(sessionParentThreadId(metadata)).toBe(expected);
});

describe("scan cost", () => {
  test("ignores token-count events without a usage snapshot in both readers", async () => {
    const home = await codexHome();
    const rollout = ownershipRollout([]);
    rollout.splice(2, 0, {
      type: "event_msg",
      timestamp: "2026-07-26T12:04:00Z",
      payload: {
        type: "token_count",
        info: null,
        rate_limits: { limit_id: "replayed" },
      },
    });
    rollout.push({
      type: "event_msg",
      timestamp: "2026-07-26T12:03:00Z",
      payload: {
        type: "token_count",
        info: null,
        rate_limits: { primary: { used_percent: 5 } },
      },
    });
    const path = await writeRollout(home, childUuid7Thread, rollout);
    const observations: ScanUsageObservation[] = [];
    const tracker = new ScanCostTracker({
      codexHome: home,
      model: "gpt-6-astra",
      onUsageObservation: (observation) => observations.push(observation),
    });
    tracker.start(scanThreadId);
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
    expect(readPythonRolloutUsage(BUNDLED_PLUGIN_ROOT, path)).toEqual({
      usage: ownedPythonUsage,
      warnings: [],
    });
  });

  test("does not reopen unchanged rollouts and reads appended worker usage", async () => {
    const { home, parent, worker } = await workerSessionFixture();
    await writeSession(home, "unrelated-thread", basicUsage(900, 90));
    const tracker = new ScanCostTracker({
      codexHome: home,
      model: "gpt-6-astra",
    });
    tracker.start("scan-thread");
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
      expect(opened.mock.calls.map(([path]) => path)).not.toContain(parent);
    } finally {
      opened.mockRestore();
      await tracker.stop();
    }
  });

  test("reports known usage even when model pricing is unavailable", async () => {
    const home = await codexHome();
    await writeSession(home, "scan-thread", basicUsage(100, 10));
    const usages: unknown[] = [];
    const tracker = new ScanCostTracker({
      codexHome: home,
      model: "synthetic-unpriced-model",
      onUsage: (usage) => usages.push(usage),
    });
    tracker.start("scan-thread");
    const snapshot = await tracker.stop();
    expect(snapshot.cost).toBeNull();
    expect(snapshot.usage).toMatchObject({
      input_tokens: 100,
      output_tokens: 10,
    });
    expect(usages).toHaveLength(1);
    expect(usages[0]).toEqual(snapshot.usage);
  });
});

describe("live scan cost tracking", () => {
  test.each([false, true])(
    "observes account limits and actual token measurement times from this scan (shared owner: %s)",
    async (sharedOwner) => {
      const home = await codexHome();
      const path = await writeSession(home, scanThreadId, {});
      const unrelated = await writeSession(home, "unrelated", {});
      const older = "2026-07-26T12:00:00.000Z";
      const limitAt = "2026-07-26T12:01:00.000Z";
      const tokensAt = "2026-07-26T12:02:00.000Z";
      const later = "2026-07-26T12:03:00.000Z";
      const limit = (timestamp: string, usedPercent: number) => ({
        type: "event_msg",
        timestamp,
        payload: {
          type: "token_count",
          info: null,
          rate_limits: {
            limit_id: "codex",
            secondary: { used_percent: usedPercent, window_minutes: 10_080 },
          },
        },
      });
      const turn = (turnId: string) => ({
        type: "turn_context",
        timestamp: older,
        payload: { turn_id: turnId },
      });
      await appendRecords(path, [
        ...(sharedOwner ? [turn("owned")] : []),
        limit(limitAt, 12),
        ...(sharedOwner
          ? [
              turn("other"),
              limit(later, 99),
              {
                ...nativeUsageRecord(
                  scanThreadId,
                  "other-response",
                  ownedSdkUsage,
                ),
                timestamp: later,
              },
              turn("owned"),
            ]
          : []),
      ]);
      await appendRecords(unrelated, [limit(later, 99)]);
      const observations: ScanUsageObservation[] = [];
      const tracker = costTracker(home, {
        onUsageObservation: (observation) => observations.push(observation),
      });
      if (sharedOwner)
        tracker.setAttributionReader(async () => ({
          formatVersion: 1,
          executionThreadIds: [],
          owner: { threadId: scanThreadId, turnId: "owned", startedAt: older },
          startedAt: older,
          completedAt: null,
        }));
      tracker.start(scanThreadId);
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
        expect((await tracker.refresh()).usage).toEqual(
          sharedOwner
            ? {
                ...ownedSdkUsage,
                modelUsage: [{ model: null, ...ownedSdkUsage }],
              }
            : ownedSdkUsage,
        );
        await tracker.refresh();
        expect(observations.slice(1)).toEqual([
          { tokensUpdatedAt: tokensAt, accountRateLimits },
        ]);
      } finally {
        await tracker.stop();
      }
    },
  );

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
      const tracker = costTracker(home);
      tracker.start(scanThreadId);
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
        const tracker = costTracker(home);
        tracker.start(scanThreadId);
        expect((await tracker.stop()).cost).toEqual(
          estimateScanCost("gpt-5.6-sol", {
            ...usage,
            cache_write_input_tokens: writes,
          }),
        );
      }
    },
  );

  test("keeps receipt cache-write detail when an equal legacy counter omits it", async () => {
    const home = await codexHome();
    const usage = {
      ...ownedSdkUsage,
      cached_input_tokens: 20,
      cache_write_input_tokens: 12,
    };
    const path = await writeSession(home, scanThreadId, ownedSdkUsage);
    await appendRecords(path, [
      nativeUsageRecord(scanThreadId, "response-1", usage),
      legacyUsageRecord(ownedSdkUsage),
    ]);
    const tracker = costTracker(home);
    tracker.start(scanThreadId);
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
    const tracker = costTracker(home, {
      onUsageObservation: ({ tokensUpdatedAt }) => times.push(tokensUpdatedAt),
    });
    tracker.start(scanThreadId);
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
      const tracker = new ScanCostTracker({ codexHome: home, model });
      tracker.start(scanThreadId);
      const snapshot = await tracker.stop();
      expect(snapshot.usage).toMatchObject({
        ...total,
        cache_write_input_tokens: writes ?? 0,
      });
      expect(snapshot.cost).toEqual(
        estimateScanCost(model, {
          ...total,
          cache_write_input_tokens: writes,
          ...(partial ? { cache_write_input_tokens_reported: false } : {}),
        }),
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
      const rollout = ownershipRollout([lowerUuid7Turn]);
      // After the 1,100-token parent snapshot, replay a smaller total
      // immediately before the worker's first turn.
      rollout.splice(
        -4,
        1,
        legacyUsageRecord(parent),
        ...(newReplay
          ? [{ type: "session_meta", payload: { id: "other" } }]
          : []),
        legacyUsageRecord(basicUsage(500, 50)),
      );
      // The worker omits writes from its cumulative snapshot.
      rollout.splice(-2, 1, legacyUsageRecord(basicUsage(1100, 110)));
      await writeRollout(home, childUuid7Thread, rollout);
      const tracker = costTracker(home);
      tracker.start(scanThreadId);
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
      const rollout = ownershipRollout([lowerUuid7Turn]);
      rollout.splice(
        -4,
        1,
        legacyUsageRecord(parent),
        legacyUsageRecord(basicUsage(1000, 100)),
      );
      rollout.splice(
        -2,
        1,
        legacyUsageRecord({
          ...basicUsage(1100, 110),
          cache_write_input_tokens: 20,
        }),
      );
      await writeRollout(home, childUuid7Thread, rollout);
      const tracker = costTracker(home);
      tracker.start(scanThreadId);
      const snapshot = await tracker.stop();
      expect(snapshot.usage).toMatchObject({
        total_tokens: 1210,
        cache_write_input_tokens: 20,
      });
      expect(snapshot.cost).not.toHaveProperty("cacheWriteInputTokensReported");
    },
  );

  test("bills a fork's receipts across compaction and resume, excluding parent receipts", async () => {
    const home = await codexHome();
    const inherited = basicUsage(1000, 100);
    const receipt = nativeUsageRecord(scanThreadId, "parent", inherited);
    const parent = await writeSession(home, scanThreadId, inherited);
    await appendRecord(parent, receipt);
    const rollout = ownershipRollout([lowerUuid7Turn]);
    rollout.splice(3, 0, receipt, {
      type: "event_msg",
      payload: { type: "turn_aborted", turn_id: lowerUuid7Turn },
    });
    rollout.push(
      nativeUsageRecord(childUuid7Thread, "first", ownedSdkUsage),
      nativeUsageRecord(scanThreadId, "foreign", inherited),
    );
    const child = await writeRollout(home, childUuid7Thread, rollout);
    const tracker = costTracker(home);
    tracker.start(scanThreadId);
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
    const resumed = costTracker(home);
    resumed.start(scanThreadId);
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
      const tracker = costTracker(home);
      tracker.start(scanThreadId);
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
    [undefined, undefined, "unavailable"],
    [0, undefined, "0"],
    [12, undefined, "12"],
    [12, 0, "0"],
    [undefined, 12, "12"],
  ] as const)(
    "merges cache writes from a session log (%p) and SDK receipt (%p)",
    async (logged, received, expected) => {
      const home = await codexHome();
      const usage = {
        input_tokens: 120,
        cached_input_tokens: 30,
        output_tokens: 15,
      };
      await writeSession(
        home,
        "scan-thread",
        logged === undefined
          ? usage
          : { ...usage, cache_write_input_tokens: logged },
      );
      const tracker = costTracker(home);
      tracker.start("scan-thread");
      const snapshot = await tracker.stop({
        ...usage,
        cache_write_input_tokens: received ?? 0,
        cache_write_input_tokens_reported: received !== undefined,
      });
      expect(formatTokenUsage(snapshot.usage)).toContain(
        expected + " cache writes",
      );
      expect(snapshot.cost?.cacheWriteInputTokensReported === false).toBe(
        expected === "unavailable",
      );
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
    const tracker = new ScanCostTracker({
      codexHome: home,
      model: "gpt-6-astra",
    });
    tracker.start("scan-thread");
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
    const tracker = new ScanCostTracker({
      codexHome: home,
      model: "gpt-5.5",
      onCost: (cost) => updates.push(cost),
    });
    tracker.start("scan-thread");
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
  test("retries a blocked budget read once and stops polling after a failed final read", async () => {
    const first = Promise.withResolvers<never>();
    const retry = Promise.withResolvers<never>();
    const failure = new Error("budget unavailable");
    const errors: unknown[] = [];
    let reads = 0;
    const tracker = costTracker(await codexHome(), {
      maxCostUsd: 1,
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
      jest.advanceTimersByTime(1000);
      first.reject(failure);
      await setImmediate();
      expect(reads).toBe(2);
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
    const tracker = costTracker(home, {
      onCost: reportCost,
    });
    tracker.start("scan-thread");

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
    test.skipIf(compressed && typeof zlib.zstdCompressSync !== "function")(
      `replays only the new suffix as the worker archive catches up and takes over (compressed=${compressed})`,
      async () => {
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
          expectedFilesTotal: 16,
          onSessionEvent: ({ threadId, event }) => {
            if (
              threadId === "worker-thread" &&
              event["type"] === "response_item"
            )
              events.push(event);
          },
          onActivity: (a) => {
            if (a.kind === "command") statuses.push(a.status);
          },
          onProgress: (p) => counts.push(p.filesCompleted),
        });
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
      },
    );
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
        cwd: join(
          scanDirectory,
          "artifacts",
          "deep_discovery",
          "workers",
          "one",
          "output",
        ),
        timestamp: "2026-07-26T12:01:00Z",
      });
      await appendRecord(worker, responseMessage("Early worker output."));
      const unrelated = await writeSession(home, "unrelated-thread", usage);
      await appendRecord(unrelated, responseMessage("Unrelated output."));
      const events: ScanSessionEvent[] = [];
      const workers: ScanWorkerEvent[] = [];
      const tracker = costTracker(home, {
        scanDirectory,
        onSessionEvent: (event) => events.push(event),
        onWorkerEvent: (event) => workers.push(event),
      });
      tracker.start("scan-thread");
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
    await Promise.all(
      ["a", "b", "c", "d"].map((id) =>
        writeSession(home, id, { input_tokens: 10 }),
      ),
    );
    const options: ConstructorParameters<typeof ScanCostTracker>[0] = {
      codexHome: home,
      model: "gpt-5.6-sol",
    };
    const tracker = new ScanCostTracker(options);
    tracker.start("scan-thread");
    options.onSessionEvent = () => {};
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
      const tracker = new ScanCostTracker({
        codexHome: home,
        model: "gpt-5.6-sol",
        maxCostUsd: capped ? 1 : undefined,
        onCost: (cost) => reported.push(cost.inputTokens),
        ...(tracking !== "budget" && {
          onProgress: (update) => progress.push(update.filesCompleted),
          onSessionEvent: ({ threadId, event }) => {
            if (event["type"] === "session_meta") observed.push(threadId);
          },
        }),
      });
      tracker.start("scan-thread");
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
    const tracker = costTracker(home, {
      scanDirectory,
      onSessionEvent: ({ threadId, worker }) => labels.set(threadId, worker),
      onWorkerEvent: (event) => workers.push(event),
    });
    tracker.start("scan-thread");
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
      const tracker = costTracker(home, {
        scanDirectory,
      });
      tracker.start("scan-thread");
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
      const tracker = new ScanCostTracker({
        codexHome: home,
        model: "gpt-5.6-terra",
      });
      tracker.start(scanThreadId);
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
    const tracker = new ScanCostTracker({
      codexHome: home,
      model: "gpt-5.6-terra",
      repository: "/code/juice-shop",
      expectedFilesTotal: 8,
      onProgress: (p) => progress.push(p),
      onActivity: (a) => activities.push(a),
      onSessionEvent: (e) => events.push(e),
    });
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
    const tracker = costTracker(home, {
      maxCostUsd,
      onCost: ({ estimatedUsd }) => observedCosts.push(estimatedUsd),
      onSessionEvent: (event) => forwardedEvents.push(event),
    });
    tracker.start(scanThreadId);
    const tracked = await tracker.stop();
    const python = readPythonRolloutUsage(BUNDLED_PLUGIN_ROOT, rolloutPath);

    expect({
      trackedUsage: tracked.measurement.usage,
      estimatedUsd: tracked.measurement.cost?.estimatedUsd,
      python,
    }).toMatchObject({
      trackedUsage: ownedSdkUsage,
      estimatedUsd: 0.0008,
      python: {
        usage: ownedPythonUsage,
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
      expectedFilesTotal: 8,
      onActivity: (activity) => activities.push(activity),
      onProgress: (progress) => updates.push(progress),
    });
    tracker.start("scan-thread");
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

    const { tracker, updates } = progressTracker(home, 8);
    tracker.start("scan-thread");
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
      const { tracker, updates } = progressTracker(home, 8);
      tracker.start("scan-thread");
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
    const { tracker, updates } = progressTracker(home, 8);
    tracker.start("scan-thread");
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
    const { tracker, updates } = progressTracker(home, 8);
    tracker.start("scan-thread");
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
      shellOutput("review", "Batch reviewed.\n" + marker(3)),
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
    const tracker = costTracker(home, {
      expectedFilesTotal: 8,
      onProgress: reportProgress,
    });
    tracker.start("scan-thread");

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
    const tracker = new ScanCostTracker({
      codexHome: home,
      model: "gpt-5.6-terra",
      onSessionEvent: ({ event }) => events.push(event),
    });
    tracker.start(scanThreadId);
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
    const tracker = costTracker(home);
    tracker.start(scanThreadId);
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
      const tracker = costTracker(home);
      tracker.start("scan-thread");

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
    const tracker = costTracker(home, {
      onCost: (cost, complete) => costs.push([cost.estimatedUsd, complete]),
      onUsage: (usage) => usages.push(usage),
      onMeasurement: (measurement) => measurements.push(measurement),
    });
    tracker.start("scan-thread");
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

  test.skipIf(typeof zlib.zstdCompressSync !== "function").each([true, false])(
    "counts compressed independent workers in active and archived sessions once (native=%p)",
    async (native) => {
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
        {
          cwd: join(
            scanDirectory,
            "artifacts",
            "deep_discovery",
            "workers",
            "one",
            "output",
          ),
          timestamp: "2026-07-26T12:01:00Z",
        },
      );
      await appendRecords(worker, [
        {
          type: "event_msg",
          timestamp: "2026-07-26T12:03:00Z",
          payload: {
            type: "token_count",
            info: null,
            rate_limits: { primary: { used_percent: 5 } },
          },
        },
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
      const tracker = costTracker(home, {
        scanDirectory,
        maxCostUsd: 10,
        onUsageObservation: (value) => observations.push(value),
      });
      tracker.start("scan-thread");
      const original = Object.getOwnPropertyDescriptor(
        zlib,
        "createZstdDecompress",
      );
      if (!native)
        Object.defineProperty(zlib, "createZstdDecompress", {
          value: undefined,
        });
      let snapshot;
      try {
        snapshot = await tracker.stop(parentUsage);
      } finally {
        if (original)
          Object.defineProperty(zlib, "createZstdDecompress", original);
      }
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
        const tracker = costTracker(home, {
          maxCostUsd: 0.003,
          onCost: (cost) => costs.push(cost.estimatedUsd),
        });
        tracker.start("scan-thread");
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
      const tracker = costTracker(home, {
        onMeasurement: (measurement) => measurements.push(measurement),
      });
      tracker.start("scan-thread");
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
          cost: estimateScanCost("gpt-5.6-sol", usage),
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
      const tracker = costTracker(home, { workerReceipts });
      tracker.start("scan-thread");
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
    const tracker = costTracker(home, {
      workerReceipts,
      onMeasurement: (measurement) => measurements.push(measurement),
    });
    tracker.start("scan-thread");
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
    const resumed = costTracker(home, { workerReceipts });
    resumed.start("scan-thread");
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

  test("counts readable worker receipts even when other receipts cannot be parsed", async () => {
    const home = await codexHome();
    const { workerReceipts, save } = await receiptStore(home);
    const measurements: Readonly<ScanUsageMeasurement>[] = [];
    const tracker = costTracker(home, {
      workerReceipts,
      onMeasurement: (measurement) => measurements.push(measurement),
    });
    tracker.start("scan-thread");
    await tracker.stop(basicUsage(100, 1));

    await writeFile(join(workerReceipts.directory, "a.json"), "{");
    await save("b", "worker", basicUsage(500, 5));
    await writeFile(join(workerReceipts.directory, "c.json"), "{");
    await expect(tracker.refresh()).rejects.toMatchObject({
      errors: [expect.any(SyntaxError), expect.any(SyntaxError)],
    });
    expect(measurements.at(-1)).toMatchObject({
      coverage: "partial",
      usage: { total_tokens: 606 },
    });

    await save("a", "worker", basicUsage(200, 2));
    await save("c", "other", basicUsage(100, 1));
    await writeSession(home, "worker", basicUsage(500, 5));
    await writeSession(home, "other", basicUsage(100, 1));
    expect((await tracker.refresh()).measurement).toMatchObject({
      coverage: "complete",
      usage: { total_tokens: 707 },
    });
  });

  test("retains the known worker subtotal through read failures, deleted receipts and recovery", async () => {
    const home = await codexHome();
    const { workerReceipts, save } = await receiptStore(home);
    const { directory } = workerReceipts;
    const latest = join(directory, "latest.json");
    await save("earlier", "worker", basicUsage(500, 5));
    await save("latest", "worker", basicUsage(1_000, 10));
    await save("unknown", null, null);
    const measurements: Readonly<ScanUsageMeasurement>[] = [];
    const tracker = costTracker(home, {
      workerReceipts,
      maxCostUsd: 1,
      onMeasurement: (measurement) => measurements.push(measurement),
    });
    tracker.start("scan-thread");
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
    expect((await tracker.stop(basicUsage(100, 1))).measurement).toMatchObject(
      known,
    );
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
    await writeSession(home, "other-worker", basicUsage(0, 0));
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
  });

  test.each(["standard", "deep"])(
    "%s scans require a protected receipt bound to this scan and attempt",
    async (mode) => {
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

      const threads = new Set<string>();
      const costs: number[] = [];
      const tracker = costTracker(home, {
        scanDirectory,
        ...(mode === "deep" && { workerReceipts }),
        onCost: (cost) => costs.push(cost.estimatedUsd),
        onSessionEvent: (event) => threads.add(event.threadId),
      });
      tracker.start("scan-thread");
      expect((await tracker.stop()).measurement).toMatchObject({
        coverage: "complete",
        threadCount: 1,
        usage: { total_tokens: 110 },
        coverageScope: ["thread:scan-thread"],
      });
      expect(costs).toEqual([0.0008]);
      expect([...threads]).toEqual(["scan-thread"]);
    },
  );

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
      {
        cwd: join(
          scanDirectory,
          "artifacts",
          "deep_discovery",
          "workers",
          "one",
          "output",
        ),
        timestamp: "2026-07-26T12:01:00Z",
      },
    );
    const tracker = costTracker(home, { scanDirectory });
    tracker.start("scan-thread");
    expect(await tracker.refresh()).toMatchObject({ usage: null, cost: null });

    tracker.recordUsage(basicUsage(50, 5), "deep-worker");
    expect((await tracker.stop(parentUsage)).usage).toMatchObject({
      input_tokens: 150,
      output_tokens: 15,
      total_tokens: 165,
    });
  });

  test("tracks validation usage through a receipt, matching log and unmeasured child", async () => {
    const home = await codexHome();
    const tracker = costTracker(home);
    const scope = ["thread:scan-thread", "thread:validation"];
    tracker.start(scanThreadId);
    tracker.recordUsage(basicUsage(1000, 0));
    tracker.recordUsage(null, "validation");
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
    tracker.recordUsage(usage, "validation");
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

  test.each([false, true])(
    "reconciles final cache categories for an observed model (missing child: %p)",
    async (missingChild) => {
      const home = await codexHome();
      const usage = {
        input_tokens: 1_000_000,
        cached_input_tokens: 0,
        output_tokens: 10_000,
      };
      const finalUsage = { ...usage, cache_write_input_tokens: 120_000 };
      const parent = await writeSession(home, "scan-thread", usage);
      const records = (await readFile(parent, "utf8")).trimEnd().split("\n");
      records.splice(
        1,
        0,
        JSON.stringify({
          type: "turn_context",
          payload: { model: "gpt-6-astra", turn_id: "scan-turn" },
        }),
      );
      await writeFile(parent, `${records.join("\n")}\n`);
      if (missingChild) {
        await writeFile(
          join(home, "sessions", "missing-worker.jsonl"),
          `${JSON.stringify({
            type: "session_meta",
            payload: { id: "missing-worker", parent_thread_id: "scan-thread" },
          })}\n`,
        );
      }
      const initialCost = estimateScanCost("gpt-6-astra", usage)!;
      const correctedCost = estimateScanCost("gpt-6-astra", finalUsage)!;
      const budget =
        (initialCost.estimatedUsd + correctedCost.estimatedUsd) / 2;
      expect(initialCost.estimatedUsd).toBeLessThan(budget);
      expect(correctedCost.estimatedUsd).toBeGreaterThan(budget);
      const published: Readonly<ScanCost>[] = [];
      const lowerBounds: Readonly<ScanCost>[] = [];
      const tracker = new ScanCostTracker({
        codexHome: home,
        model: "gpt-6-astra",
        maxCostUsd: budget,
        onCost: (cost, complete) => {
          if (complete) published.push(cost);
        },
        onCostLowerBound: (cost) => lowerBounds.push(cost),
      });
      try {
        tracker.start("scan-thread");
        await tracker.refresh();
        const before = missingChild ? lowerBounds : published;
        expect(before.at(-1)?.estimatedUsd).toBe(initialCost.estimatedUsd);
        const completed = await tracker.stop(finalUsage);
        const emitted = missingChild ? lowerBounds : published;
        expect(emitted.at(-1)).toMatchObject({
          inputTokens: usage.input_tokens,
          outputTokens: usage.output_tokens,
          cacheWriteInputTokens: finalUsage.cache_write_input_tokens,
          estimatedUsd: correctedCost.estimatedUsd,
        });
        expect(emitted.at(-1)?.estimatedUsd).toBeGreaterThan(budget);
        if (missingChild) {
          expect(completed.cost).toBeNull();
          expect(completed.usage).toBeNull();
          expect(published).toHaveLength(0);
        } else {
          expect(completed.cost?.modelCosts).toHaveLength(1);
          expect(completed.cost?.modelCosts?.[0]).toMatchObject({
            model: "gpt-6-astra",
            cacheWriteInputTokens: finalUsage.cache_write_input_tokens,
            estimatedUsd: correctedCost.estimatedUsd,
          });
        }
        const count = emitted.length;
        expect(await tracker.refresh()).toEqual({
          ...completed,
          measurement: {
            ...completed.measurement,
            observedAt: expect.any(String),
          },
        });
        expect(emitted).toHaveLength(count);
      } finally {
        await tracker.stop();
      }
    },
  );

  test("does not assign a final cache correction across observed models", async () => {
    const home = await codexHome();
    const parent = await writeSession(home, "scan-thread", {
      input_tokens: 100,
      output_tokens: 10,
    });
    const records = (await readFile(parent, "utf8")).trimEnd().split("\n");
    records.splice(
      1,
      0,
      JSON.stringify({
        type: "turn_context",
        payload: { model: "gpt-5.6-sol", turn_id: "first-turn" },
      }),
    );
    records.push(
      JSON.stringify({
        type: "turn_context",
        payload: { model: "gpt-6-astra", turn_id: "second-turn" },
      }),
      JSON.stringify({
        type: "event_msg",
        payload: {
          type: "token_count",
          info: { total_token_usage: { input_tokens: 200, output_tokens: 20 } },
        },
      }),
    );
    await writeFile(parent, `${records.join("\n")}\n`);
    const tracker = new ScanCostTracker({
      codexHome: home,
      model: "gpt-6-astra",
    });
    try {
      tracker.start("scan-thread");
      const running = await tracker.refresh();
      expect(running.cost?.modelCosts?.map((cost) => cost.model)).toEqual([
        "gpt-5.6-sol",
        "gpt-6-astra",
      ]);
      const completed = await tracker.stop({
        input_tokens: 200,
        output_tokens: 20,
        cache_write_input_tokens: 20,
      });
      expect(completed.cost).toBeNull();
      expect(completed.usage).toMatchObject({
        input_tokens: 200,
        cache_write_input_tokens: 20,
        modelUsage: [
          {
            model: "gpt-5.6-sol",
            input_tokens: 100,
            cache_write_input_tokens: 0,
          },
          {
            model: "gpt-6-astra",
            input_tokens: 100,
            cache_write_input_tokens: 0,
          },
        ],
      });
    } finally {
      await tracker.stop();
    }
  });

  test("retains unknown Standard usage while reporting known cost and later child usage", async () => {
    const home = await codexHome();
    await writeSession(home, "scan-thread", {
      input_tokens: 1_250,
      cached_input_tokens: 200,
      output_tokens: 30,
    });
    const worker = await writeSession(
      home,
      "worker-thread",
      {},
      {
        parent: "scan-thread",
      },
    );
    await writeFile(
      worker,
      (await readFile(worker, "utf8")).split("\n")[0]! + "\n",
    );
    const publicCosts: Readonly<ScanCost>[] = [];
    const lowerBounds: Readonly<ScanCost>[] = [];
    const tracker = costTracker(home, {
      onCost: (cost, complete) => {
        if (complete) publicCosts.push(cost);
      },
      onCostLowerBound: (cost) => lowerBounds.push(cost),
    });
    tracker.start("scan-thread");
    try {
      expect(await tracker.refresh()).toMatchObject({
        usage: null,
        cost: null,
        measurement: { coverage: "partial", missingThreadCount: 1 },
      });
      expect(publicCosts).toEqual([]);
      expect(lowerBounds.at(-1)).toMatchObject({
        inputTokens: 1_250,
        estimatedUsd: solCost(1250, 30, 200),
        coverage: "partial",
      });
      await writeSession(
        home,
        "worker-thread",
        {
          input_tokens: 100,
          output_tokens: 0,
        },
        { parent: "scan-thread" },
      );
      expect(await tracker.refresh()).toMatchObject({
        usage: { input_tokens: 1_350 },
        cost: { inputTokens: 1_350, estimatedUsd: solCost(1350, 30, 200) },
      });
      expect(publicCosts.at(-1)?.estimatedUsd).toBeCloseTo(
        solCost(1350, 30, 200),
      );
    } finally {
      await tracker.stop();
    }
  });

  test("prices known Standard receipts by their recorded model while child usage is missing", async () => {
    const home = await codexHome();
    const parent = await writeSession(home, "scan-thread", {});
    await appendRecords(parent, [
      {
        type: "token_usage_record",
        payload: {
          thread_id: "scan-thread",
          response_id: "known-response",
          model: "gpt-5.6-luna",
          usage: { input_tokens: 1_000, output_tokens: 0 },
        },
      },
    ]);
    const child = await writeSession(
      home,
      "worker-thread",
      {},
      { parent: "scan-thread" },
    );
    await writeFile(
      child,
      (await readFile(child, "utf8")).split("\n")[0]! + "\n",
    );
    const lowerBounds: Readonly<ScanCost>[] = [];
    const tracker = costTracker(home, {
      onCostLowerBound: (cost) => lowerBounds.push(cost),
    });
    tracker.start("scan-thread");
    try {
      expect(await tracker.refresh()).toMatchObject({
        usage: null,
        cost: null,
        measurement: { coverage: "partial", missingThreadCount: 1 },
      });
      expect(lowerBounds).toHaveLength(1);
      expect(lowerBounds[0]).toMatchObject({
        estimatedUsd: estimateScanCost("gpt-5.6-luna", {
          input_tokens: 1_000,
          output_tokens: 0,
        })!.estimatedUsd,
        coverage: "partial",
        modelCosts: [{ model: "gpt-5.6-luna", inputTokens: 1_000 }],
      });
      await tracker.refresh();
      expect(lowerBounds).toHaveLength(1);
    } finally {
      await tracker.stop();
    }
  });
});

test.each(["gpt-6-astra", "unpriced-worker"])(
  "prices workbench budget counters by the recorded model (%s)",
  async (workerModel) => {
    const counts = (inputTokens: number) => ({
      inputTokens,
      cachedInputTokens: 0,
      cacheWriteInputTokens: 0,
      outputTokens: 0,
      reasoningOutputTokens: 0,
      totalTokens: inputTokens,
    });
    const observed: number[] = [];
    const tracker = costTracker(await codexHome(), {
      readBudgetUsage: (threadId) =>
        readScanBudgetUsage(
          async () => ({
            ...counts(3000),
            coverage: "complete",
            threadCount: 2,
            modelUsage: [
              { model: "gpt-5.6-sol", ...counts(1000) },
              { model: workerModel, ...counts(2000) },
            ],
          }),
          "scan",
          threadId,
        ),
      onCostLowerBound: (cost) => observed.push(cost.estimatedUsd),
    });
    tracker.start("parent");
    const snapshot = await tracker.stop();
    if (workerModel === "unpriced-worker") {
      expect(snapshot.cost).toBeNull();
      expect(observed.at(-1)).toBe(solCost(1000));
    } else {
      expect(snapshot.cost?.estimatedUsd).toBeCloseTo(
        solCost(1000) +
          estimateScanCost(workerModel, basicUsage(2000, 0))!.estimatedUsd,
      );
      expect(snapshot.cost?.modelCosts).toHaveLength(2);
    }
  },
);

test("indexed budgets report only indexed usage and enforce only registered native model costs", async () => {
  const home = await codexHome();
  const scanDirectory = join(home, "scan");
  const registered = await writeSession(
    home,
    "parent",
    {},
    { timestamp: "2026-07-26T12:00:00Z" },
  );
  const sameDirectory = await writeSession(
    home,
    "unregistered",
    {},
    {
      cwd: join(scanDirectory, "artifacts"),
      timestamp: "2026-07-26T12:01:00Z",
    },
  );
  for (const [path, id, tokens] of [
    [registered, "parent", 1000],
    [sameDirectory, "unregistered", 100000],
  ] as const) {
    await appendFile(
      path,
      JSON.stringify({
        type: "token_usage_record",
        payload: {
          thread_id: id,
          model: "gpt-5.6-sol",
          response_id: "first",
          usage: { input_tokens: tokens, output_tokens: 0 },
        },
      }) + "\n",
    );
  }
  const floors: number[] = [];
  const tracker = costTracker(home, {
    scanDirectory,
    maxCostUsd: 1,
    readBudgetUsage: async () => ({ usage: ownedSdkUsage, complete: true }),
    onCostLowerBound: (cost) => floors.push(cost.estimatedUsd),
  });
  tracker.start("parent");
  const snapshot = await tracker.stop();
  expect(floors).toEqual([solCost(1000)]);
  expect(snapshot.measurement.usage).toEqual(ownedSdkUsage);
  expect(snapshot.cost?.inputTokens).toBe(ownedSdkUsage.input_tokens);
});

test.each([
  ["recorded=false archived=false", false, false, false],
  ["recorded=false archived=true", false, true, false],
  ["recorded=true archived=false", true, false, false],
  ["recorded=true archived=true", true, true, false],
  ["recorded=false compressed=true", false, true, true],
  ["recorded=true compressed=true", true, true, true],
] as const)(
  "retains archived worker usage: %s",
  async (_label, recorded, archived, compressed) => {
    const home = await codexHome();
    const workerHome = recorded ? await codexHome() : home;
    const at = "2026-09-01T00:00:02Z";
    await writeSession(home, "owner", {});
    const worker = await writeSession(workerHome, "worker", {});
    await appendRecords(worker, [
      {
        type: "turn_context",
        timestamp: at,
        payload: { turn_id: "worker-turn", model: "gpt-5.6-sol" },
      },
      {
        type: "token_usage_record",
        timestamp: at,
        payload: {
          thread_id: "worker",
          turn_id: "worker-turn",
          response_id: "worker-response",
          model: "gpt-5.6-sol",
          usage: { input_tokens: 1_000, output_tokens: 0 },
        },
      },
    ]);
    if (archived) {
      const directory = join(workerHome, "archived_sessions");
      await mkdir(directory, { recursive: true });
      if (compressed) {
        await writeFile(
          join(directory, "worker.jsonl.zst"),
          zlib.zstdCompressSync(await readFile(worker)),
        );
        await unlink(worker);
      } else {
        await rename(worker, join(directory, "worker.jsonl"));
      }
    }
    const costs: Readonly<ScanCost>[] = [];
    const tracker = new ScanCostTracker({
      codexHome: home,
      scanDirectory: join(home, "scan"),
      model: "gpt-5.6-sol",
      maxCostUsd: 0.003,
      onCost: (cost) => costs.push(cost),
      onCostLowerBound: (cost) => costs.push(cost),
    });
    tracker.setAttributionReader(async () => ({
      formatVersion: 1,
      workerCodexHome: workerHome,
      executionThreadIds: ["worker"],
      owner: { threadId: "owner", turnId: "owner-turn", startedAt: at },
      startedAt: at,
      completedAt: null,
    }));
    tracker.start("owner");
    try {
      await tracker.refresh();
      await tracker.refresh();
      expect(costs.at(-1)?.inputTokens).toBe(1_000);
      expect(costs.at(-1)?.estimatedUsd).toBeCloseTo(solCost(1000), 10);
      expect(costs.at(-1)!.estimatedUsd).toBeGreaterThan(0.003);
    } finally {
      await tracker.stop();
    }
  },
);

test("mixed-model receipts preserve an exact decimal budget boundary", () => {
  const counters = { output_tokens: 0, cache_write_input_tokens: 0 };
  const usage = {
    ...counters,
    input_tokens: 120_000,
    modelUsage: [
      { ...counters, model: "gpt-5.6-sol", input_tokens: 20_000 },
      { ...counters, model: "gpt-6-sol", input_tokens: 100_000 },
    ],
  };
  expect(estimateScanCost(undefined, usage)).toMatchObject({
    estimatedUsd: 0.3,
    estimatedUsdRange: { min: 0.3, max: 0.6 },
  });
});

test("only enforces a priced subtotal from a valid attributed usage partition", () => {
  const known = {
    model: "gpt-5.6-sol",
    input_tokens: 1_000,
    output_tokens: 0,
  };
  const unknown = { model: null, input_tokens: 100, output_tokens: 0 };
  const usage = {
    input_tokens: 1_100,
    output_tokens: 0,
    modelUsage: [known, unknown],
  };
  expect(estimateScanCostLowerBound("gpt-5.6-sol", usage)?.estimatedUsd).toBe(
    solCost(1000),
  );
  expect(estimateScanCost("gpt-5.6-sol", usage)).toBeNull();
  for (const invalid of [
    { ...usage, input_tokens: 999 },
    { ...usage, modelUsage: [known, known, unknown] },
    { ...usage, modelUsage: [known, { ...unknown, input_tokens: -1 }] },
    { ...usage, modelUsage: [{ ...known, model: null }, unknown] },
  ])
    expect(estimateScanCostLowerBound("gpt-5.6-sol", invalid)).toBeNull();
});

test.each(["gpt-5.6-sol", "synthetic-unpriced-model"])(
  "prices live worker counters after an earlier response receipt with model %s",
  async (currentModel) => {
    const home = await codexHome();
    const at = "2026-09-01T00:00:02Z";
    await writeSession(home, "owner", {});
    const worker = await writeSession(home, "worker", {});
    const receipt = (id: string, model: string, input: number) => ({
      type: "token_usage_record",
      timestamp: at,
      payload: {
        thread_id: "worker",
        turn_id: "worker-turn",
        response_id: id,
        model,
        usage: { input_tokens: input, output_tokens: 0 },
      },
    });
    await appendRecords(worker, [
      {
        type: "turn_context",
        timestamp: at,
        payload: { turn_id: "worker-turn", model: "gpt-5.6-sol" },
      },
      {
        type: "event_msg",
        timestamp: at,
        payload: {
          type: "token_count",
          info: {
            total_token_usage: {
              input_tokens: 100,
              output_tokens: 0,
            },
          },
        },
      },
      receipt("earlier", "gpt-5.6-sol", 100),
    ]);
    const costUpdates: Readonly<ScanCost>[] = [];
    const tracker = costTracker(home, {
      maxCostUsd: 0.002,
      onCost: (cost) => costUpdates.push(cost),
      onCostLowerBound: (cost) => costUpdates.push(cost),
    });
    tracker.setAttributionReader(async () => ({
      formatVersion: 1,
      executionThreadIds: ["worker"],
      owner: { threadId: "owner", turnId: "turn", startedAt: at },
      startedAt: at,
      completedAt: null,
    }));
    tracker.start("owner");
    try {
      await tracker.refresh();
      expect(costUpdates.at(-1)?.estimatedUsd).toBeCloseTo(solCost(100), 10);
      await appendRecords(worker, [
        {
          type: "turn_context",
          timestamp: at,
          payload: { turn_id: "worker-turn", model: currentModel },
        },
        {
          type: "event_msg",
          timestamp: at,
          payload: {
            type: "token_count",
            info: {
              total_token_usage: {
                input_tokens: 1_100,
                output_tokens: 0,
              },
            },
          },
        },
      ]);
      const running = await tracker.refresh();
      expect(tokenUsage(running.usage)?.input_tokens).toBe(1_100);
      expect(running.cost).toBeNull();
      expect(costUpdates.at(-1)?.estimatedUsd).toBeCloseTo(
        currentModel === "gpt-5.6-sol" ? solCost(1100) : solCost(100),
        10,
      );
      if (currentModel === "gpt-5.6-sol")
        expect(costUpdates.at(-1)!.estimatedUsd).toBeGreaterThan(0.002);
      const completedReceipt = receipt("current", currentModel, 1_000);
      await appendRecords(worker, [completedReceipt, completedReceipt]);
      const completed = await tracker.refresh();
      expect(tokenUsage(completed.usage)?.input_tokens).toBe(1_100);
      expect(costUpdates.at(-1)?.estimatedUsd).toBeCloseTo(
        currentModel === "gpt-5.6-sol" ? solCost(1100) : solCost(100),
        10,
      );
    } finally {
      await tracker.stop();
    }
  },
);

test.each([null, "synthetic-unpriced-model"])(
  "reports an internal priced lower bound with model %p without inventing a total",
  async (unknownModel) => {
    const home = await codexHome();
    const at = "2026-09-01T00:00:02Z";
    const known = await writeSession(home, "owner", {});
    await appendFile(
      known,
      JSON.stringify({
        type: "token_usage_record",
        timestamp: at,
        payload: {
          thread_id: "owner",
          turn_id: "turn",
          response_id: "known-response",
          model: "gpt-5.6-sol",
          usage: { input_tokens: 1_000, output_tokens: 0 },
        },
      }) + "\n",
    );
    const unknown = await writeSession(home, "worker", {});
    await appendFile(
      unknown,
      JSON.stringify({
        type: "turn_context",
        timestamp: at,
        payload: {
          turn_id: "worker-turn",
          ...(unknownModel === null ? {} : { model: unknownModel }),
        },
      }) +
        "\n" +
        JSON.stringify({
          type: "event_msg",
          timestamp: at,
          payload: {
            type: "token_count",
            info: {
              total_token_usage: { input_tokens: 100, output_tokens: 0 },
            },
          },
        }) +
        "\n",
    );
    const lowerBounds: Readonly<ScanCost>[] = [];
    const publicCosts: Readonly<ScanCost>[] = [];
    const options = {
      codexHome: home,
      model: "gpt-5.6-sol",
      maxCostUsd: 0.003,
      onCost: (cost: Readonly<ScanCost>, complete: boolean) => {
        if (complete) publicCosts.push(cost);
      },
      onCostLowerBound: (cost: Readonly<ScanCost>) => lowerBounds.push(cost),
    };
    const tracker = new ScanCostTracker(options);
    tracker.setAttributionReader(async () => ({
      formatVersion: 1,
      executionThreadIds: ["worker"],
      owner: { threadId: "owner", turnId: "turn", startedAt: at },
      startedAt: at,
      completedAt: null,
    }));
    tracker.start("owner");
    try {
      const snapshot = await tracker.refresh();
      expect(tokenUsage(snapshot.usage)?.input_tokens).toBe(1_100);
      expect(snapshot.cost).toBeNull();
      expect(publicCosts).toEqual([]);
      expect(lowerBounds).toHaveLength(1);
      expect(lowerBounds[0]).toMatchObject({
        inputTokens: 1_000,
        estimatedUsd: solCost(1000),
        coverage: "partial",
      });
      expect(lowerBounds[0]!.estimatedUsd).toBeGreaterThan(options.maxCostUsd);
      await tracker.refresh();
      expect(lowerBounds).toHaveLength(1);
    } finally {
      await tracker.stop();
    }
  },
);

test.each(["identical", "prefix-first", "prefix-last"] as const)(
  "forwards each event occurrence once from copied logs: %s",
  async (copy) => {
    const home = await codexHome();
    const recordedHome = await codexHome();
    const scanDirectory = join(home, "scan");
    const settings = join(scanDirectory, "artifacts", "deep_discovery");
    await mkdir(settings, { recursive: true });
    await writeFile(
      join(settings, "execution-settings.json"),
      JSON.stringify({
        version: 1,
        settings: { codexHome: recordedHome },
      }),
    );
    await mkdir(join(home, "sessions"));
    await mkdir(join(recordedHome, "sessions"));
    const first = join(home, "sessions", "worker.jsonl");
    const second = join(recordedHome, "sessions", "worker-copy.jsonl");
    const repeated = {
      timestamp: "2026-09-01T00:00:02Z",
      type: "event_msg",
      payload: { type: "agent_message", message: "Reviewing source." },
    };
    const expected = [
      {
        timestamp: "2026-09-01T00:00:00Z",
        type: "session_meta",
        payload: { id: "worker", model: "gpt-5.6-sol" },
      },
      repeated,
      repeated,
      {
        timestamp: "2026-09-01T00:00:03Z",
        type: "token_usage_record",
        payload: {
          thread_id: "worker",
          turn_id: "turn",
          response_id: "response",
          model: "gpt-5.6-sol",
          usage: { input_tokens: 100, output_tokens: 0 },
        },
      },
    ];
    const contents = expected.map((event) => JSON.stringify(event) + "\n");
    await writeFile(
      first,
      contents.slice(0, copy === "prefix-first" ? 2 : 4).join(""),
    );
    await writeFile(
      second,
      contents.slice(0, copy === "prefix-last" ? 2 : 4).join(""),
    );
    const events: ScanSessionEvent[] = [];
    const options = {
      codexHome: home,
      scanDirectory,
      model: "gpt-5.6-sol",
      onSessionEvent: (event: ScanSessionEvent) => events.push(event),
    };
    const recordedOwner = async () => ({
      formatVersion: 1 as const,
      legacy: true as const,
      workerCodexHome: recordedHome,
      executionThreadIds: [],
      owner: {
        threadId: "worker",
        turnId: null,
        startedAt: "2026-09-01T00:00:00Z",
      },
      startedAt: "2026-09-01T00:00:00Z",
      completedAt: null,
    });
    const tracker = new ScanCostTracker(options);
    tracker.setAttributionReader(recordedOwner);
    tracker.start("worker");
    try {
      expect((await tracker.refresh()).cost?.inputTokens).toBe(100);
      expect(events.map((event) => event.event)).toEqual(expected);
      await tracker.refresh();
      expect(events).toHaveLength(expected.length);
      // Both logs catch up, then a genuine repeated occurrence is copied later.
      await writeFile(first, contents.join(""));
      await writeFile(second, contents.join(""));
      await appendFile(first, JSON.stringify(repeated) + "\n");
      await tracker.refresh();
      expect(events.map((event) => event.event)).toEqual([
        ...expected,
        repeated,
      ]);
      await appendFile(second, JSON.stringify(repeated) + "\n");
      await tracker.stop();
      expect(events.map((event) => event.event)).toEqual([
        ...expected,
        repeated,
      ]);
      // Re-reading after the owner interval becomes available filters early
      // events, but must not renumber the surviving source occurrences.
      tracker.setAttributionReader(async () => ({
        formatVersion: 1,
        workerCodexHome: recordedHome,
        executionThreadIds: ["worker"],
        owner: {
          threadId: "worker",
          turnId: "turn",
          startedAt: "2026-09-01T00:00:03Z",
        },
        startedAt: "2026-09-01T00:00:03Z",
        completedAt: "2026-09-01T00:00:04Z",
      }));
      await tracker.refresh();
      expect(events.map((event) => event.event)).toEqual([
        ...expected,
        repeated,
      ]);
      events.length = 0;
      const reconstructed = new ScanCostTracker(options);
      reconstructed.setAttributionReader(recordedOwner);
      reconstructed.start("worker");
      await reconstructed.stop();
      expect(events.map((event) => event.event)).toEqual([
        ...expected,
        repeated,
      ]);
    } finally {
      await tracker.stop();
    }
  },
);

test("keeps resumed worker usage and current parent usage isolated per scan", async () => {
  const currentHome = await codexHome();
  const firstHome = await codexHome();
  const secondHome = await codexHome();
  const at = "2026-09-01T00:00:02Z";
  const trackers: ScanCostTracker[] = [];
  const fixture = async (home: string, id: string, count: number) => {
    const path = await writeSession(home, id, {});
    await appendFile(
      path,
      [
        {
          type: "turn_context",
          timestamp: at,
          payload: { turn_id: "scan-turn", model: "gpt-5.6-sol" },
        },
        {
          type: "token_usage_record",
          timestamp: at,
          payload: {
            thread_id: id,
            turn_id: "scan-turn",
            response_id: `${id}-response`,
            model: "gpt-5.6-sol",
            usage: { input_tokens: count, output_tokens: 0 },
          },
        },
      ]
        .map((event) => JSON.stringify(event))
        .join("\n") + "\n",
    );
    return path;
  };
  try {
    const cases = [
      { id: "one", home: firstHome, parent: 10, discovery: 20, reducer: 30 },
      { id: "two", home: secondHome, parent: 11, discovery: 21, reducer: 31 },
    ];
    for (const row of cases) {
      const scanDirectory = join(currentHome, "scans", row.id);
      const settingsDirectory = join(
        scanDirectory,
        "artifacts",
        "deep_discovery",
      );
      await mkdir(settingsDirectory, { recursive: true });
      await writeFile(
        join(settingsDirectory, "execution-settings.json"),
        JSON.stringify({
          version: 1,
          settings: { codexHome: row.home },
        }),
      );
      await fixture(currentHome, `${row.id}-parent`, row.parent);
      const discovery = await fixture(
        row.home,
        `${row.id}-discovery`,
        row.discovery,
      );
      await fixture(row.home, `${row.id}-reducer`, row.reducer);
      await fixture(row.home, `${row.id}-unrelated`, 10_000);
      // Repeated receipt identity after reconnect must remain one charge.
      const duplicate = (await readFile(discovery, "utf8"))
        .trim()
        .split("\n")
        .at(-1)!;
      await appendFile(discovery, duplicate + "\n");
      const attribution = {
        formatVersion: 1 as const,
        workerCodexHome: row.home,
        executionThreadIds: [`${row.id}-discovery`, `${row.id}-reducer`],
        owner: {
          threadId: `${row.id}-parent`,
          turnId: "scan-turn",
          startedAt: at,
        },
        startedAt: at,
        completedAt: null,
      };
      const tracker = new ScanCostTracker({
        codexHome: currentHome,
        scanDirectory,
        model: "gpt-5.6-sol",
        maxCostUsd: 0.0002,
      });
      tracker.setAttributionReader(async () => attribution);
      tracker.start(`${row.id}-parent`);
      trackers.push(tracker);
    }
    const initial = await Promise.all(
      trackers.map((tracker) => tracker.refresh()),
    );
    expect(
      initial.map((snapshot) => tokenUsage(snapshot.usage)?.input_tokens),
    ).toEqual([60, 63]);
    expect(initial.map((snapshot) => snapshot.cost?.inputTokens)).toEqual([
      60, 63,
    ]);
    expect(initial[0]!.cost!.estimatedUsd).toBeGreaterThan(0.0002);
    const firstDirectory = join(currentHome, "scans", "one");
    await writeFile(
      join(
        firstDirectory,
        "artifacts",
        "deep_discovery",
        "execution-settings.json",
      ),
      JSON.stringify({ version: 1, settings: { codexHome: secondHome } }),
    );
    await unlink(
      join(
        currentHome,
        "scans",
        "two",
        "artifacts",
        "deep_discovery",
        "execution-settings.json",
      ),
    );
    expect(
      (await Promise.all(trackers.map((tracker) => tracker.refresh()))).map(
        (snapshot) => snapshot.cost?.inputTokens,
      ),
    ).toEqual([60, 63]);
    const rebuilt = new ScanCostTracker({
      codexHome: currentHome,
      scanDirectory: firstDirectory,
      model: "gpt-5.6-sol",
      maxCostUsd: 0.0002,
    });
    rebuilt.setAttributionReader(async () => ({
      formatVersion: 1,
      workerCodexHome: firstHome,
      executionThreadIds: [
        "one-discovery",
        "one-reducer",
        "one-missing-attempt",
      ],
      owner: { threadId: "one-parent", turnId: "scan-turn", startedAt: at },
      startedAt: at,
      completedAt: null,
    }));
    rebuilt.start("one-parent");
    trackers.push(rebuilt);
    expect((await rebuilt.refresh()).usage).toMatchObject({
      input_tokens: 60,
      coverage: "partial",
    });
    expect((await rebuilt.refresh()).cost!.estimatedUsd).toBeGreaterThan(
      0.0002,
    );
    await fixture(firstHome, "one-missing-attempt", 7);
    expect((await rebuilt.refresh()).cost?.inputTokens).toBe(67);
    expect((await trackers[1]!.refresh()).cost?.inputTokens).toBe(63);
  } finally {
    await Promise.all(trackers.map((tracker) => tracker.stop()));
  }
});

test("reads a recorded directory alias only once", async () => {
  const home = await codexHome();
  const alias = join(await codexHome(), "recorded-home");
  await symlink(home, alias, process.platform === "win32" ? "junction" : "dir");
  const scanDirectory = join(home, "scan");
  const directory = join(scanDirectory, "artifacts", "deep_discovery");
  await mkdir(directory, { recursive: true });
  await writeFile(
    join(directory, "execution-settings.json"),
    JSON.stringify({ version: 1, settings: { codexHome: alias } }),
  );
  await writeSession(home, "worker", { input_tokens: 100, output_tokens: 0 });
  const events: ScanSessionEvent[] = [];
  const tracker = new ScanCostTracker({
    codexHome: home,
    scanDirectory,
    model: "gpt-5.6-sol",
    onSessionEvent: (event) => events.push(event),
  });
  tracker.start("worker");
  try {
    expect((await tracker.stop()).cost?.inputTokens).toBe(100);
    expect(events).toHaveLength(2);
  } finally {
    await tracker.stop();
  }
});

test.each([
  ["identical, attribution: false", "identical", false],
  ["identical, attribution: true", "identical", true],
  ["prefix-first, attribution: false", "prefix-first", false],
  ["prefix-first, attribution: true", "prefix-first", true],
  ["prefix-last, attribution: false", "prefix-last", false],
  ["prefix-last, attribution: true", "prefix-last", true],
  ["truncated-first, attribution: false", "truncated-first", false],
  ["truncated-first, attribution: true", "truncated-first", true],
  ["truncated-last, attribution: false", "truncated-last", false],
  ["truncated-last, attribution: true", "truncated-last", true],
  ["tail-first, attribution: false", "tail-first", false],
  ["tail-first, attribution: true", "tail-first", true],
  ["tail-last, attribution: false", "tail-last", false],
  ["tail-last, attribution: true", "tail-last", true],
] as const)(
  "prices copied response records (%s)",
  async (_label, copy, attributed) => {
    const home = await codexHome();
    const recordedHome = await codexHome();
    const scanDirectory = join(home, "scan");
    const directory = join(scanDirectory, "artifacts", "deep_discovery");
    await mkdir(directory, { recursive: true });
    await writeFile(
      join(directory, "execution-settings.json"),
      JSON.stringify({ version: 1, settings: { codexHome: recordedHome } }),
    );
    const path = await writeSession(home, "worker", {});
    for (const [id, model, input, output] of [
      ["response-one", "gpt-5.6-sol", 100, 10],
      ["response-two", "gpt-6-astra", 50, 5],
    ] as const) {
      await appendFile(
        path,
        JSON.stringify({
          type: "token_usage_record",
          timestamp: "2026-09-01T00:00:02Z",
          payload: {
            thread_id: "worker",
            turn_id: "turn",
            response_id: id,
            model,
            usage: { input_tokens: input, output_tokens: output },
          },
        }) + "\n",
      );
    }
    await mkdir(join(recordedHome, "sessions"));
    const copiedPath = join(recordedHome, "sessions", "copied-worker.jsonl");
    await cp(path, copiedPath);
    const prefix =
      (await readFile(path, "utf8"))
        .trimEnd()
        .split("\n")
        .slice(0, -1)
        .join("\n") + "\n";
    if (copy === "prefix-first") await writeFile(path, prefix);
    if (copy === "prefix-last") await writeFile(copiedPath, prefix);
    const truncated = prefix + '{"type":"token_usage_record"';
    if (copy === "truncated-first") await writeFile(path, truncated);
    if (copy === "truncated-last") await writeFile(copiedPath, truncated);
    if (copy === "tail-first") await appendFile(path, '{"type":"event_msg"');
    if (copy === "tail-last")
      await appendFile(copiedPath, '{"type":"event_msg"');
    const tracker = new ScanCostTracker({
      codexHome: home,
      scanDirectory,
      model: "gpt-5.6-sol",
    });
    tracker.setAttributionReader(async () => ({
      formatVersion: 1,
      ...(attributed ? {} : { legacy: true as const }),
      workerCodexHome: recordedHome,
      executionThreadIds: ["worker"],
      owner: {
        threadId: null,
        turnId: null,
        startedAt: "2026-09-01T00:00:00Z",
      },
      startedAt: "2026-09-01T00:00:00Z",
      completedAt: null,
    }));
    tracker.start("worker");
    try {
      const snapshot = await tracker.stop();
      expect(snapshot.usage).toMatchObject({
        input_tokens: 150,
        output_tokens: 15,
        total_tokens: 165,
      });
      expect(snapshot.usage).not.toMatchObject({ coverage: "partial" });
      expect(
        Object.fromEntries(
          snapshot.cost!.modelCosts!.map((part) => [
            part.model,
            [part.inputTokens, part.outputTokens],
          ]),
        ),
      ).toEqual({
        "gpt-5.6-sol": [100, 10],
        "gpt-6-astra": [50, 5],
      });
    } finally {
      await tracker.stop();
    }
  },
);

test.each(
  [false, true].flatMap((fullInArchive) =>
    [false, true].flatMap((receipt) =>
      [false, true].map((attributed) => ({
        fullInArchive,
        receipt,
        attributed,
      })),
    ),
  ),
)(
  "keeps corrected usage from the complete rollout copy: %j",
  async ({ fullInArchive, receipt, attributed }) => {
    const home = await codexHome();
    const at = "2026-09-01T00:00:02Z";
    const usage = (cached: number) => ({
      input_tokens: 1_000_000,
      cached_input_tokens: cached,
      cache_write_input_tokens: 0,
      output_tokens: 0,
    });
    const counter = (cached: number) => ({
      type: "event_msg",
      timestamp: at,
      payload: {
        type: "token_count",
        info: { total_token_usage: usage(cached) },
      },
    });
    const prefix =
      jsonLines([
        { type: "session_meta", payload: { id: "worker" } },
        {
          type: "turn_context",
          timestamp: at,
          payload: { model: "gpt-5.6-sol", turn_id: "turn" },
        },
        counter(0),
      ]) + "\n";
    const correction = receipt
      ? {
          type: "token_usage_record",
          timestamp: at,
          payload: {
            thread_id: "worker",
            turn_id: "turn",
            response_id: "corrected-receipt",
            model: "gpt-5.6-sol",
            usage: usage(900_000),
            thread_token_usage: usage(900_000),
          },
        }
      : counter(900_000);
    const active = join(home, "sessions");
    const archive = join(home, "archived_sessions");
    await mkdir(active);
    await mkdir(archive);
    const fullPath = join(fullInArchive ? archive : active, "full.jsonl");
    const prefixPath = join(fullInArchive ? active : archive, "prefix.jsonl");
    await writeFile(fullPath, prefix + JSON.stringify(correction) + "\n");
    const observed: number[] = [];
    const createTracker = () => {
      const tracker = costTracker(home, {
        maxCostUsd: 2,
        onCost: (cost) => observed.push(cost.estimatedUsd),
        onCostLowerBound: (cost) => observed.push(cost.estimatedUsd),
      });
      if (attributed)
        tracker.setAttributionReader(async () => ({
          formatVersion: 1,
          executionThreadIds: [],
          owner: { threadId: "worker", turnId: "turn", startedAt: at },
          startedAt: at,
          completedAt: null,
        }));
      tracker.start("worker");
      return tracker;
    };
    const tracker = createTracker();
    let reloaded: ScanCostTracker | undefined;
    try {
      const baseline = await tracker.refresh();
      expect(baseline.cost?.estimatedUsd).toBeCloseTo(
        solCost(1_000_000, 0, 900_000),
        10,
      );
      await writeFile(prefixPath, prefix);
      expect((await tracker.refresh()).cost).toEqual(baseline.cost);
      reloaded = createTracker();
      const cold = await reloaded.stop(usage(0));
      expect(cold.cost).toEqual(baseline.cost);
      expect(cold.usage).toMatchObject(usage(900_000));
      expect(observed.length).toBeGreaterThan(0);
      expect(observed.every((cost) => cost < 2)).toBe(true);
    } finally {
      await tracker.stop();
      await reloaded?.stop();
    }
  },
);

test.each(
  [false, true].flatMap((fullInArchive) =>
    [false, true].map((attributed) => ({ fullInArchive, attributed })),
  ),
)(
  "retains the complete copy's counter lower bound with missing receipts: %j",
  async ({ fullInArchive, attributed }) => {
    const home = await codexHome();
    const at = "2026-09-01T00:00:02Z";
    const usage = (input: number) => ({
      input_tokens: input,
      cached_input_tokens: 0,
      cache_write_input_tokens: 0,
      output_tokens: 0,
    });
    const counter = (input: number) => ({
      type: "event_msg",
      timestamp: at,
      payload: {
        type: "token_count",
        info: { total_token_usage: usage(input) },
      },
    });
    const prefix = [
      { type: "session_meta", payload: { id: "worker" } },
      {
        type: "turn_context",
        timestamp: at,
        payload: { model: "gpt-5.6-sol", turn_id: "turn" },
      },
      counter(1_000_000),
    ];
    const complete = [
      ...prefix,
      {
        type: "token_usage_record",
        timestamp: at,
        payload: {
          thread_id: "worker",
          turn_id: "turn",
          response_id: "partial-receipt",
          model: "gpt-5.6-sol",
          usage: usage(600_000),
          thread_token_usage: usage(1_000_000),
        },
      },
      counter(1_300_000),
    ];
    const active = join(home, "sessions");
    const archive = join(home, "archived_sessions");
    await mkdir(active);
    await mkdir(archive);
    const fullPath = join(fullInArchive ? archive : active, "full.jsonl");
    const prefixPath = join(fullInArchive ? active : archive, "prefix.jsonl");
    await writeFile(fullPath, jsonLines(complete) + "\n");
    const observed: number[] = [];
    const createTracker = () => {
      const tracker = costTracker(home, {
        maxCostUsd: 5,
        onCost: (cost) => observed.push(cost.estimatedUsd),
        onCostLowerBound: (cost) => observed.push(cost.estimatedUsd),
      });
      if (attributed)
        tracker.setAttributionReader(async () => ({
          formatVersion: 1,
          executionThreadIds: [],
          owner: { threadId: "worker", turnId: "turn", startedAt: at },
          startedAt: at,
          completedAt: null,
        }));
      tracker.start("worker");
      return tracker;
    };
    const tracker = createTracker();
    let reloaded: ScanCostTracker | undefined;
    try {
      const baseline = await tracker.refresh();
      expect(baseline.usage).toMatchObject({
        input_tokens: 1_300_000,
        total_tokens: 1_300_000,
        coverage: "partial",
      });
      expect(observed.at(-1)).toBeCloseTo(solCost(1_300_000), 10);
      await writeFile(prefixPath, jsonLines(prefix) + "\n");
      expect((await tracker.refresh()).usage).toEqual(baseline.usage);
      expect(observed.at(-1)).toBeCloseTo(solCost(1_300_000), 10);
      reloaded = createTracker();
      expect((await reloaded.stop()).usage).toEqual(baseline.usage);
      expect(observed.at(-1)).toBeCloseTo(solCost(1_300_000), 10);
      expect(observed.every((cost) => cost > 5)).toBe(true);
    } finally {
      await tracker.stop();
      await reloaded?.stop();
    }
  },
);

test.each([
  ["150000/15000 vs 100000/200000", 150_000, 15_000, 100_000, 200_000],
  ["150000/15000 vs 100000/20000", 150_000, 15_000, 100_000, 20_000],
  ["100000/50000 vs 110000/10000", 100_000, 50_000, 110_000, 10_000],
  ["100000/50000 vs 200000/10000", 100_000, 50_000, 200_000, 10_000],
  ["100000/10000 vs 100000/10000", 100_000, 10_000, 100_000, 10_000],
] as const)(
  "preserves receipt pricing across divergent counters %s",
  async (_label, input, output, counterInput, counterOutput) => {
    const home = await codexHome();
    const path = await writeSession(home, "worker", {});
    const counts = (input: number, output: number) => ({
      input_tokens: input,
      output_tokens: output,
      cached_input_tokens: 0,
      cache_write_input_tokens: 0,
      reasoning_output_tokens: 0,
      total_tokens: input + output,
    });
    await appendFile(
      path,
      JSON.stringify({
        type: "token_usage_record",
        timestamp: "2026-09-01T00:00:02Z",
        payload: {
          thread_id: "worker",
          turn_id: "turn",
          response_id: "receipt",
          model: "gpt-5.6-sol",
          usage: counts(input, output),
          thread_token_usage: counts(counterInput, counterOutput),
        },
      }) +
        "\n" +
        JSON.stringify({
          type: "event_msg",
          timestamp: "2026-09-01T00:00:02Z",
          payload: {
            type: "token_count",
            info: { total_token_usage: counts(counterInput, counterOutput) },
          },
        }) +
        "\n",
    );
    const lowerBounds: Readonly<ScanCost>[] = [];
    const tracker = costTracker(home, {
      maxCostUsd: 0.8,
      onCost: (cost) => lowerBounds.push(cost),
      onCostLowerBound: (cost) => lowerBounds.push(cost),
    });
    tracker.start("worker");
    try {
      const snapshot = await tracker.stop();
      expect(snapshot.usage).toMatchObject({
        input_tokens: Math.max(input, counterInput),
        output_tokens: Math.max(output, counterOutput),
      });
      if (counterInput > input || counterOutput > output)
        expect(snapshot.usage).toMatchObject({ coverage: "partial" });
      else expect(snapshot.usage).not.toMatchObject({ coverage: "partial" });
      const measured = tokenUsage(snapshot.usage);
      expect(measured).not.toBeNull();
      expect(lowerBounds.length).toBeGreaterThan(0);
      expect(lowerBounds.at(-1)!.estimatedUsd).toBeGreaterThanOrEqual(
        estimateScanCost("gpt-5.6-sol", counts(input, output))!.estimatedUsd,
      );
    } finally {
      await tracker.stop();
    }
  },
);

test.each(["standard", "pending-deep", "legacy-deep", "bound-deep"] as const)(
  "uses bound log homes rather than draft settings: %s",
  async (kind) => {
    const home = await codexHome();
    const foreign = await codexHome();
    const scanDirectory = join(home, "scan");
    const settings = join(scanDirectory, "artifacts", "deep_discovery");
    await mkdir(settings, { recursive: true });
    await writeFile(
      join(settings, "execution-settings.json"),
      JSON.stringify({ version: 1, settings: { codexHome: foreign } }),
    );
    for (const [directory, input] of [
      [home, 100],
      [foreign, 900_000],
    ] as const) {
      const path = await writeSession(
        directory,
        "scan-thread",
        {
          input_tokens: input,
          output_tokens: 0,
          cached_input_tokens: 0,
          cache_write_input_tokens: 0,
        },
        { timestamp: "2026-09-01T00:00:02Z" },
      );
      const lines = (await readFile(path, "utf8"))
        .trimEnd()
        .split("\n")
        .map((line) => ({
          ...JSON.parse(line),
          timestamp: "2026-09-01T00:00:02Z",
        }));
      await writeFile(path, jsonLines(lines) + "\n");
    }
    const tracker = new ScanCostTracker({
      codexHome: home,
      scanDirectory,
      model: "gpt-5.6-sol",
    });
    if (kind !== "standard")
      tracker.setAttributionReader(async () =>
        kind === "pending-deep"
          ? null
          : {
              formatVersion: 1,
              ...(kind === "legacy-deep"
                ? { legacy: true as const }
                : { workerCodexHome: foreign }),
              executionThreadIds: ["scan-thread"],
              owner: {
                threadId: null,
                turnId: null,
                startedAt: "2026-09-01T00:00:00Z",
              },
              startedAt: "2026-09-01T00:00:00Z",
              completedAt: null,
            },
      );
    tracker.start("scan-thread");
    try {
      expect((await tracker.stop()).usage).toMatchObject({
        input_tokens: kind === "bound-deep" ? 900_000 : 100,
      });
    } finally {
      await tracker.stop();
    }
  },
);

test.each(["no-reader", "pending-reader"] as const)(
  "enforces dedicated parent cost before orchestration: %s",
  async (kind) => {
    const home = await codexHome();
    await writeSession(home, "new-parent", {
      input_tokens: 100_000,
      output_tokens: 0,
      cached_input_tokens: 0,
      cache_write_input_tokens: 0,
    });
    const costs: Readonly<ScanCost>[] = [];
    const tracker = costTracker(home, {
      maxCostUsd: 0.003,
      onCost: (cost) => costs.push(cost),
      onCostLowerBound: (cost) => costs.push(cost),
    });
    if (kind === "pending-reader")
      tracker.setAttributionReader(async () => null);
    tracker.start("new-parent");
    try {
      const snapshot = await tracker.stop();
      expect(snapshot.cost?.estimatedUsd).toBeGreaterThan(0.003);
      expect(costs.length).toBeGreaterThan(0);
    } finally {
      await tracker.stop();
    }
  },
);

test.each(["single", "identical", "prefix-first", "prefix-last"] as const)(
  "forwards copied worker activities without replaying completed calls: %s",
  async (copy) => {
    const { home, worker } = await workerSessionFixture();
    const recordedHome = await codexHome();
    await mkdir(join(recordedHome, "sessions"));
    const second = join(recordedHome, "sessions", "worker-copy.jsonl");
    const call = (id: string) => ({
      type: "response_item",
      payload: {
        type: "function_call",
        name: "exec_command",
        call_id: id,
        arguments: JSON.stringify({ cmd: "rg -n source routes/login.ts" }),
      },
    });
    const done = (id: string) => ({
      type: "response_item",
      payload: { type: "function_call_output", call_id: id },
    });
    const prefix =
      (await readFile(worker, "utf8")) + jsonLines([call("first")]) + "\n";
    const complete = prefix + jsonLines([done("first")]) + "\n";
    await writeFile(worker, copy === "prefix-first" ? prefix : complete);
    if (copy !== "single")
      await writeFile(second, copy === "prefix-last" ? prefix : complete);
    const activities: ScanActivity[] = [];
    const tracker = new ScanCostTracker({
      codexHome: home,
      scanDirectory: join(home, "scan"),
      model: "gpt-5.6-sol",
      repository: "/code/juice-shop",
      onActivity: (activity) => activities.push(activity),
    });
    tracker.setAttributionReader(async () => ({
      formatVersion: 1,
      legacy: true,
      workerCodexHome: recordedHome,
      executionThreadIds: [],
      owner: {
        threadId: "scan-thread",
        turnId: null,
        startedAt: "2026-09-01T00:00:00Z",
      },
      startedAt: "2026-09-01T00:00:00Z",
      completedAt: null,
    }));
    tracker.start("scan-thread");
    try {
      await tracker.refresh();
      expect(activities.map(({ id, status }) => [id, status])).toEqual([
        ["worker-thread:first", "running"],
        ["worker-thread:first", "completed"],
      ]);
      await writeFile(worker, complete);
      if (copy !== "single") await writeFile(second, complete);
      await tracker.refresh();
      expect(activities).toHaveLength(2);
      const later = jsonLines([call("second"), done("second")]) + "\n";
      await appendFile(worker, later);
      await tracker.refresh();
      if (copy !== "single") await appendFile(second, later);
      await tracker.stop();
      expect(activities.map(({ id, status }) => [id, status])).toEqual([
        ["worker-thread:first", "running"],
        ["worker-thread:first", "completed"],
        ["worker-thread:second", "running"],
        ["worker-thread:second", "completed"],
      ]);
    } finally {
      await tracker.stop();
    }
  },
);

test.each([0, 100])(
  "ignores only zero unpriced counter buckets: %i",
  async (unpricedTokens) => {
    const home = await codexHome();
    const path = await writeSession(home, "owner", {
      input_tokens: unpricedTokens,
      output_tokens: 0,
    });
    await appendRecords(path, [
      {
        type: "turn_context",
        timestamp: "2026-09-01T00:00:02Z",
        payload: { turn_id: "turn", model: "gpt-5.6-sol" },
      },
      {
        type: "event_msg",
        timestamp: "2026-09-01T00:00:02Z",
        payload: {
          type: "token_count",
          info: {
            total_token_usage: {
              input_tokens: unpricedTokens + 1000,
              output_tokens: 0,
            },
          },
        },
      },
    ]);
    const tracker = costTracker(home);
    tracker.start("owner");
    try {
      const snapshot = await tracker.refresh();
      expect(tokenUsage(snapshot.usage)?.input_tokens).toBe(
        unpricedTokens + 1000,
      );
      if (unpricedTokens === 0)
        expect(snapshot.cost?.estimatedUsd).toBeCloseTo(solCost(1000), 10);
      else expect(snapshot.cost).toBeNull();
    } finally {
      await tracker.stop();
    }
  },
);

test.each([300, 1_300])(
  "preserves legacy token usage across a compaction boundary (%i)",
  async (next) => {
    const home = await codexHome();
    const counter = (input_tokens: number) =>
      legacyUsageRecord({ input_tokens, output_tokens: 0 });
    const path = await writeSession(home, "owner", {});
    await appendRecords(path, [
      counter(1_000),
      { type: "compacted", payload: {} },
      counter(next),
    ]);
    const tracker = costTracker(home);
    tracker.start("owner");
    expect((await tracker.stop()).measurement.usage?.input_tokens).toBe(1_300);
  },
);

test.each([
  "legacy",
  "resumed session",
  "new turn",
  "same turn",
  "compacted fork",
])("reconciles a lower legacy counter across %s", async (boundary) => {
  const home = await codexHome();
  const path = await writeSession(home, "owner", {});
  const turn = (turn_id: string) => ({
    type: "turn_context",
    payload: { turn_id, model: "gpt-5.6-sol" },
  });
  const counter = (input_tokens: number) =>
    legacyUsageRecord({ input_tokens, output_tokens: 0 });
  const session = (id: string) => ({ type: "session_meta", payload: { id } });
  const fork = boundary === "compacted fork";
  await appendRecords(path, [
    ...(fork ? [session("parent"), counter(1000), session("owner")] : []),
    ...(boundary === "legacy" ? [] : [turn("first")]),
    counter(fork ? 2000 : 1000),
    ...(fork ? [{ type: "compacted", payload: {} }] : []),
    ...(boundary === "resumed session" ? [session("owner")] : []),
    ...(boundary === "new turn" ? [turn("second")] : []),
    counter(100),
  ]);
  const tracker = costTracker(home);
  tracker.start("owner");
  try {
    const base = boundary === "same turn" ? 1000 : 1100;
    const afterReset = await tracker.refresh();
    expect(afterReset.measurement.usage?.input_tokens).toBe(base);
    expect(afterReset.measurement.coverage).toBe("partial");
    await appendRecords(path, [counter(200)]);
    const next = await tracker.refresh();
    expect(next.measurement.usage?.input_tokens).toBe(
      boundary === "same turn" ? 1000 : 1200,
    );
  } finally {
    await tracker.stop();
  }
});

test.each([true, false])(
  "reconciles warnings and counter epochs by the turn that supplied each receipt (attributed: %s)",
  async (attributed) => {
    const home = await codexHome();
    const path = await writeSession(home, "worker", {});
    const at = "2026-09-01T00:00:02Z";
    const append = (...events: Record<string, unknown>[]) =>
      appendRecords(
        path,
        events.map((event) => ({ ...event, timestamp: at })),
      );
    const turn = (turn_id: string) => ({
      type: "turn_context",
      payload: { turn_id, model: "gpt-5.6-sol" },
    });
    const usage = (input_tokens: number) => ({
      input_tokens,
      output_tokens: 0,
    });
    const counter = (count: number) => legacyUsageRecord(usage(count));
    await append(
      turn("initial"),
      nativeUsageRecord("worker", "initial", usage(50)),
      ...(attributed ? [counter(50)] : []),
      turn("first"),
      counter(1000),
      counter(300),
      turn("second"),
      nativeUsageRecord("worker", "second", usage(100), usage(1100)),
    );
    const tracker = costTracker(home);
    if (attributed)
      tracker.setAttributionReader(async () => ({
        formatVersion: 1,
        startedAt: at,
        completedAt: null,
        owner: { threadId: "worker", turnId: null, startedAt: at },
        executionThreadIds: ["worker"],
      }));
    tracker.start("worker");
    try {
      const beforeReset = await tracker.refresh();
      expect(beforeReset.measurement.usage?.input_tokens).toBe(1100);
      expect(beforeReset.measurement.coverage).toBe("partial");

      await append(counter(100));
      const afterReset = await tracker.refresh();
      expect(afterReset.measurement.usage?.input_tokens).toBe(1100);
      expect(afterReset.measurement.coverage).toBe("partial");

      await append({
        type: "token_usage_record",
        payload: { turn_id: "first", response_id: "first", usage: usage(950) },
      });
      const completed = await tracker.refresh();
      expect(completed.measurement.usage?.input_tokens).toBe(1100);
      expect(completed.measurement.coverage).toBe("complete");
    } finally {
      await tracker.stop();
    }
  },
);

test("retains exact usage from before a legacy counter resets", async () => {
  const home = await codexHome();
  const path = await writeSession(home, "worker", {});
  const turn = (turn_id: string) => ({
    type: "turn_context",
    payload: { turn_id },
  });
  const usage = (input_tokens: number) => ({ input_tokens, output_tokens: 0 });
  await appendRecords(path, [
    turn("first"),
    legacyUsageRecord(usage(1000)),
    nativeUsageRecord("worker", "first", usage(1100)),
    turn("second"),
    legacyUsageRecord(usage(100)),
    legacyUsageRecord(usage(200)),
  ]);
  const tracker = costTracker(home);
  tracker.start("worker");
  expect((await tracker.stop()).measurement).toMatchObject({
    usage: { input_tokens: 1300 },
    coverage: "partial",
  });
});

test.each(["gpt-6-astra", null])(
  "reconciles delayed receipts with their own turn's counters and model (%p)",
  async (firstModel) => {
    const home = await codexHome();
    const path = await writeSession(home, "worker", {});
    const at = "2026-09-01T00:00:02Z";
    const turn = (turn_id: string | undefined, model: string) => ({
      type: "turn_context",
      timestamp: at,
      payload: { turn_id, model },
    });
    const receipt = (turn_id: string, n: number, model?: string) => ({
      type: "token_usage_record",
      timestamp: at,
      payload: {
        turn_id,
        model,
        response_id: turn_id,
        usage: { input_tokens: n, output_tokens: 0 },
        thread_token_usage: { input_tokens: 1_500, output_tokens: 0 },
      },
    });
    await appendRecords(path, [
      {
        type: "event_msg",
        timestamp: at,
        payload: { type: "task_started", turn_id: "a" },
      },
      ...(firstModel === null ? [] : [turn(undefined, firstModel)]),
      {
        ...legacyUsageRecord({ input_tokens: 1000, output_tokens: 0 }),
        timestamp: at,
      },
      turn("b", "gpt-6-luna"),
      receipt("b", 500, "gpt-5.6-sol"),
    ]);
    const tracker = costTracker(home);
    tracker.setAttributionReader(async () => ({
      formatVersion: 1,
      startedAt: at,
      completedAt: null,
      owner: { threadId: "worker", turnId: null, startedAt: at },
      executionThreadIds: ["worker"],
    }));
    tracker.start("worker");
    try {
      const first = await tracker.refresh();
      expect(first.measurement.usage?.input_tokens).toBe(1_500);
      expect(first.measurement.coverage).toBe("complete");
      if (firstModel !== null)
        expect(first.cost?.estimatedUsd).toBeGreaterThan(0);
      await appendRecords(path, [receipt("a", 1000)]);
      const last = await tracker.stop();
      expect(last.measurement.usage?.input_tokens).toBe(1_500);
      expect(last.measurement.coverage).toBe("complete");
      expect(last.cost?.estimatedUsd).toBe(first.cost?.estimatedUsd);
      expect(last.usage).toMatchObject({
        modelUsage: expect.arrayContaining([
          expect.objectContaining({ model: firstModel, input_tokens: 1000 }),
          expect.objectContaining({ model: "gpt-5.6-sol", input_tokens: 500 }),
        ]),
      });
      if (firstModel === null) expect(last.cost).toBeNull();
      else
        expect(last.cost?.estimatedUsd).toBeCloseTo(
          solCost(500) +
            estimateScanCost(firstModel, basicUsage(1000, 0))!.estimatedUsd,
          10,
        );
    } finally {
      await tracker.stop();
    }
  },
);

test("includes host comparison receipts when Deep worker attribution is active", async () => {
  const home = await codexHome();
  const scanId = "scan";
  const directory = join(home, "worker-usage", scanId);
  await mkdir(directory, { recursive: true });
  const at = "2026-09-01T00:00:02Z";
  const usage = (input_tokens: number) => ({ input_tokens, output_tokens: 0 });
  for (const [thread, amount] of [
    ["owner", 100],
    ["comparison", 500],
    ["unrelated", 700],
  ] as const) {
    const path = await writeSession(home, thread, {});
    await appendRecords(path, [
      {
        type: "turn_context",
        timestamp: at,
        payload: { turn_id: "t", model: "gpt-5.6-sol" },
      },
      { ...legacyUsageRecord(usage(amount)), timestamp: at },
    ]);
  }
  await writeFile(
    join(directory, "compare.json"),
    JSON.stringify({
      schemaVersion: 1,
      source: "codex_sdk",
      usageScope: "thread_cumulative",
      kind: "compare",
      scanId,
      attemptId: "compare",
      threadId: "comparison",
      usage: usage(500),
    }),
  );
  const tracker = costTracker(home, { workerReceipts: { directory, scanId } });
  tracker.setAttributionReader(async () => ({
    formatVersion: 1,
    startedAt: at,
    completedAt: null,
    owner: { threadId: "owner", turnId: "t", startedAt: at },
    executionThreadIds: [],
  }));
  tracker.start("owner");
  expect((await tracker.stop()).measurement).toMatchObject({
    coverage: "complete",
    threadCount: 2,
    usage: { input_tokens: 600 },
  });
});

test.each(["other turn", "outside window"])(
  "keeps owned legacy model before an unrelated first receipt: %s",
  async (kind) => {
    const home = await codexHome();
    const path = await writeSession(home, "owner", {});
    const at = "2026-09-01T00:00:02Z";
    await appendRecords(path, [
      {
        type: "turn_context",
        timestamp: at,
        payload: { turn_id: "turn", model: "gpt-5.6-sol" },
      },
      {
        type: "event_msg",
        timestamp: at,
        payload: {
          type: "token_count",
          info: {
            total_token_usage: { input_tokens: 1000, output_tokens: 0 },
          },
        },
      },
      {
        type: "token_usage_record",
        timestamp: kind === "outside window" ? "2026-09-01T00:00:04Z" : at,
        payload: {
          thread_id: "owner",
          turn_id: kind === "other turn" ? "other" : "turn",
          response_id: "unrelated-response",
          model: "gpt-6-astra",
          usage: { input_tokens: 50, output_tokens: 0 },
        },
      },
    ]);
    const tracker = costTracker(home);
    tracker.setAttributionReader(async () => ({
      formatVersion: 1,
      executionThreadIds: [],
      owner: { threadId: "owner", turnId: "turn", startedAt: at },
      startedAt: at,
      completedAt: "2026-09-01T00:00:03Z",
    }));
    tracker.start("owner");
    try {
      const snapshot = await tracker.refresh();
      expect(tokenUsage(snapshot.usage)?.input_tokens).toBe(1000);
      expect(snapshot.cost?.estimatedUsd).toBeCloseTo(solCost(1000), 10);
      expect(snapshot.usage).not.toMatchObject({ coverage: "partial" });
    } finally {
      await tracker.stop();
    }
  },
);

test.each(["sdk-owner", "unbound-owner", "unknown-worker"] as const)(
  "prices known completion receipts without a rollout: %s",
  async (kind) => {
    const home = await codexHome();
    const observed: Readonly<ScanCost>[] = [];
    const tracker = costTracker(home, {
      maxCostUsd: 0.003,
      onCost: (cost) => observed.push(cost),
      onCostLowerBound: (cost) => observed.push(cost),
    });
    if (kind !== "unbound-owner")
      tracker.setAttributionReader(async () => ({
        formatVersion: 1,
        executionThreadIds: [kind === "unknown-worker" ? "worker" : "owner"],
        owner: {
          threadId: "owner",
          turnId: "turn",
          startedAt: "2026-09-01T00:00:00Z",
          dedicated: true,
        },
        startedAt: "2026-09-01T00:00:00Z",
        completedAt: null,
      }));
    tracker.start("owner");
    try {
      const receipt = { input_tokens: 1000, output_tokens: 0 };
      if (kind === "unknown-worker") tracker.recordUsage(receipt, "worker");
      const snapshot = await tracker.stop(
        kind === "unknown-worker" ? undefined : receipt,
      );
      expect(tokenUsage(snapshot.usage)?.input_tokens).toBe(1000);
      if (kind === "unknown-worker") {
        expect(snapshot.cost).toBeNull();
        expect(observed).toHaveLength(0);
      } else {
        expect(snapshot.cost?.estimatedUsd).toBeCloseTo(solCost(1000), 10);
        expect(observed.at(-1)?.estimatedUsd).toBeGreaterThan(0.003);
      }
    } finally {
      await tracker.stop();
    }
  },
);

test("cost polls reuse attribution until SQLite changes and refresh it at final accounting", async () => {
  const home = await codexHome();
  const databasePath = join(home, "workbench.sqlite3");
  const database = new Database(databasePath);
  database.run("PRAGMA journal_mode=WAL");
  database.run("CREATE TABLE attribution (value TEXT)");
  const attribution: ScanExecutionAttribution = {
    formatVersion: 1,
    executionThreadIds: [],
    owner: {
      threadId: "parent",
      turnId: "parent-turn",
      startedAt: "2026-01-01T00:00:00Z",
      dedicated: true,
    },
    startedAt: "2026-01-01T00:00:00Z",
    completedAt: null,
  };
  database
    .query("INSERT INTO attribution VALUES (?)")
    .run(JSON.stringify(attribution));
  for (const [thread, input] of [
    ["parent", 100],
    ["worker", 200],
  ] as const) {
    const path = await writeSession(home, thread, {});
    await appendRecords(path, [
      {
        type: "turn_context",
        timestamp: "2026-09-01T00:00:02Z",
        payload: { turn_id: `${thread}-turn`, model: "gpt-5.6-sol" },
      },
      {
        type: "token_usage_record",
        timestamp: "2026-09-01T00:00:02Z",
        payload: {
          thread_id: thread,
          turn_id: `${thread}-turn`,
          response_id: `${thread}-response`,
          model: "gpt-5.6-sol",
          usage: { input_tokens: input, output_tokens: 0 },
        },
      },
    ]);
  }
  let reads = 0;
  const reader = cachedScanAttributionReader(home, async () => {
    reads++;
    return JSON.parse(
      (
        database.query("SELECT value FROM attribution").get() as {
          value: string;
        }
      ).value,
    ) as ScanExecutionAttribution;
  });
  const tracker = costTracker(home);
  tracker.setAttributionReader(reader);
  tracker.start("parent");
  try {
    for (let poll = 0; poll < 8; poll++)
      expect((await tracker.refresh()).usage).toMatchObject({
        input_tokens: 100,
      });
    expect(reads).toBe(1);
    attribution.executionThreadIds.push("worker");
    database
      .query("UPDATE attribution SET value = ?")
      .run(JSON.stringify(attribution));
    expect((await tracker.refresh()).usage).toMatchObject({
      input_tokens: 300,
    });
    expect(reads).toBe(2);
    database.run("PRAGMA wal_checkpoint(TRUNCATE)");
    expect((await tracker.refresh()).usage).toMatchObject({
      input_tokens: 300,
    });
    expect(reads).toBe(3);
    for (let poll = 0; poll < 8; poll++) await tracker.refresh();
    expect(reads).toBe(3);
    expect((await tracker.stop()).usage).toMatchObject({ input_tokens: 300 });
    expect(reads).toBe(4);
  } finally {
    await tracker.stop();
    database.close();
  }
});

test("attribution caching notices database replacement and writes during a read", async () => {
  const directory = await codexHome();
  const path = join(directory, "workbench.sqlite3");
  const next = join(directory, "replacement.sqlite3");
  await writeFile(path, "first");
  let changeDuringRead = false;
  let reads = 0;
  const reader = cachedScanAttributionReader(directory, async () => {
    reads++;
    const before = await readFile(path, "utf8");
    if (changeDuringRead) {
      changeDuringRead = false;
      await appendFile(path, "-committed-during-read");
    }
    return { startedAt: before } as ScanExecutionAttribution;
  });
  expect((await reader())?.startedAt).toBe("first");
  expect((await reader())?.startedAt).toBe("first");
  expect(reads).toBe(1);
  await writeFile(next, "replacement");
  await rename(next, path);
  changeDuringRead = true;
  expect((await reader())?.startedAt).toBe("replacement");
  expect((await reader())?.startedAt).toBe("replacement-committed-during-read");
  expect(reads).toBe(3);
});

test.each([
  [0, 0],
  [40, 0],
  [0, 20],
])(
  "a late receipt replaces overlapping later counters (prior %d, restarted %d)",
  async (prior, restarted) => {
    const home = await codexHome();
    const tracker = costTracker(home);
    const context = (turn_id: string, model: string) => ({
      type: "turn_context",
      payload: { turn_id, model },
    });
    const receipt = (response_id: string, input: number) => ({
      type: "token_usage_record",
      payload: { turn_id: "a", response_id, usage: basicUsage(input, 0) },
    });
    const counter = (input: number) => legacyUsageRecord(basicUsage(input, 0));
    await writeRollout(home, "worker", [
      { type: "session_meta", payload: { id: "worker" } },
      context("a", "gpt-5.6-sol"),
      ...(prior ? [counter(prior)] : []),
      context("b", "gpt-6-astra"),
      counter(150),
      ...(restarted ? [context("c", "gpt-6-astra"), counter(restarted)] : []),
      receipt("a1", 60),
      receipt("a2", 40),
    ]);
    tracker.start("worker");
    const result = await tracker.stop();
    expect(result.usage).toMatchObject({ input_tokens: 150 + restarted });
    expect(result.cost?.modelCosts).toMatchObject([
      { model: "gpt-5.6-sol", inputTokens: 100 },
      { model: "gpt-6-astra", inputTokens: 50 + restarted },
    ]);
  },
);

for (const attributed of [false, true])
  for (const index of [1, 3, 4])
    test.each([
      [50, 0],
      [150, 0],
      [50, 40],
      [150, 40],
    ])(
      `counter %d after reconnect with prior count %d (receipt index ${index}, attributed ${attributed})`,
      async (count, prior) => {
        const home = await codexHome();
        const tracker = costTracker(home);
        const timestamp = "2026-09-01T00:00:00Z";
        if (attributed)
          tracker.setAttributionReader(async () => ({
            formatVersion: 1,
            executionThreadIds: ["worker"],
            owner: { threadId: "worker", turnId: null, startedAt: timestamp },
            startedAt: timestamp,
            completedAt: null,
          }));
        const meta = { type: "session_meta", payload: { id: "worker" } };
        const usage = basicUsage(100, 0);
        const receipt = {
          type: "token_usage_record",
          payload: {
            turn_id: "a",
            response_id: "a",
            usage,
            thread_token_usage: usage,
          },
        };
        const events: object[] = [
          {
            type: "turn_context",
            payload: { turn_id: "a", model: "gpt-5.6-sol" },
          },
          meta,
          {
            type: "turn_context",
            payload: { turn_id: "b", model: "gpt-6-astra" },
          },
          legacyUsageRecord(basicUsage(count, 0)),
        ];
        events.splice(index, 0, receipt);
        if (prior) events.splice(1, 0, legacyUsageRecord(basicUsage(prior, 0)));
        if (index === 4)
          events.push(legacyUsageRecord(basicUsage(count + 10, 0)));
        for (const event of events) Object.assign(event, { timestamp });
        await writeRollout(home, "worker", [meta, ...events]);
        tracker.start("worker");
        const result = await tracker.stop();
        const second = index === 4 ? 60 : 50;
        expect(result.cost?.coverage).toBe(
          count === 50 ? "partial" : undefined,
        );
        expect(result.usage).toMatchObject({ input_tokens: 100 + second });
        expect(result.cost?.modelCosts).toMatchObject([
          { model: "gpt-5.6-sol", inputTokens: 100 },
          { model: "gpt-6-astra", inputTokens: second },
        ]);
      },
    );
