import { afterEach, test, expect, describe } from "bun:test";
import type { ThreadEvent } from "@openai/codex-sdk";
import { appendFile } from "node:fs/promises";
import { ScanCostTracker } from "../src/cost.js";
import type {
  ScanOptions,
  ScanProgress,
  ScanSessionEvent,
} from "../src/index.js";
import { createScanProgressReporter } from "../src/scan-progress.js";
import { scanProgressUpdatesFromEvent } from "../src/worker-progress.js";
import { jsonLines } from "./support/json.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import {
  inventory,
  progressText,
  progressReceipt,
  nativeArgv,
  commandDisplay,
  writeWorkerSession,
  type ProgressOutput,
  appendRecords,
  customToolOutput,
  nativeMessage,
  responseMessage,
  legacyMessage,
  completedMessage,
  scanProgress,
  progressMarker,
  commandWithPreview,
  persistedCommandOutput,
  commandOutput,
  nativeCommand,
  completedCommand,
  writeSession as writeUsageSession,
  beforeNextClose,
  preferRollout,
  startManualTracking,
} from "./support/usage-rollout.js";
const { cleanup, temporaryDirectory } = createApiTestFixtures();
afterEach(cleanup);
const progress = scanProgress;
function progressCommand(
  id: string,
  value: ScanProgress,
  format: "full" | "truncated" = "full",
) {
  const text = progressText(value);
  const truncated = format === "truncated";
  return {
    saved: nativeCommand(id, truncated ? persistedCommandOutput : text),
    live: completedCommand(id, truncated ? commandOutput(text) : text),
  };
}

// Suspend this read after it has consumed its snapshot. The caller can
// append rows and deliver live completions before the snapshot is reported.
async function pauseRead(tracker: ScanCostTracker, path: string) {
  const entered = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  using _close = beforeNextClose(path, () => {
    entered.resolve();
    return release.promise;
  });
  const read = tracker.refresh();
  const paused = await Promise.race([
    entered.promise.then(() => true),
    read.then(() => false),
  ]);
  if (!paused) throw new Error("Expected the poll to read the staged rollout");
  return {
    async [Symbol.asyncDispose]() {
      release.resolve();
      await read;
    },
  };
}

// Drive the SDK progress reporter with real saved rollouts and decoded
// stream events. Each poll observes precisely the writes in the example.
async function progressSession({
  mode = "standard",
  initialScope = 8,
  workerFirst,
  onSessionEvent,
}: {
  mode?: "standard" | "deep";
  initialScope?: number | null;
  workerFirst?: boolean;
  onSessionEvent?: ScanOptions["onSessionEvent"];
} = {}) {
  const codexHome = await temporaryDirectory();
  const parentPath = await writeUsageSession(codexHome, "thread-1", {});
  let workerPath: Promise<string> | undefined;
  const worker = () => (workerPath ??= writeWorkerSession(codexHome));
  using cleanup = new DisposableStack();
  if (workerFirst !== undefined) {
    const path = await worker();
    cleanup.use(preferRollout(workerFirst ? path : parentPath));
  }
  const updates: ScanProgress[] = [];
  const tracker = new ScanCostTracker({
    codexHome,
    model: "gpt-5.6-sol",
    onSessionEvent,
    onProgress: (progress, source) =>
      reporter.onSessionProgress(progress, source),
  });
  const reporter = createScanProgressReporter(tracker, {
    mode,
    onProgress: (update) => updates.push(update),
  });
  reporter.register({ scopeFileCount: initialScope });
  const registered = updates.length;
  tracker.beginParentTurn();
  await startManualTracking(tracker, "thread-1");
  function rollout(file: () => string | Promise<string>) {
    const save = async (...rows: unknown[]) =>
      appendRecords(await file(), rows);
    return {
      save,
      async saveAndPoll(...rows: unknown[]) {
        await save(...rows);
        await tracker.refresh();
      },
    };
  }
  const listing = cleanup.move();
  let sequence = 0;
  const parent = rollout(() => parentPath);
  const save = (command: string, value: ProgressOutput) =>
    parent.save(
      nativeCommand(command, progressText(value), `native-${sequence++}`),
    );
  function deliver(...events: ThreadEvent[]) {
    for (const event of events) {
      tracker.recordParentItem(event);
      for (const update of scanProgressUpdatesFromEvent(event))
        reporter.reportProgress(update, { event });
    }
  }
  const stream = (command: string, value: ProgressOutput) =>
    deliver(
      completedCommand(command, progressText(value), `item-${sequence++}`),
    );
  async function saveAndStream(command: string, value: ProgressOutput) {
    await save(command, value);
    stream(command, value);
  }
  return {
    [Symbol.dispose]() {
      listing.dispose();
    },
    parentPath,
    parent,
    save,
    stream,
    saveAndStream,
    worker: rollout(worker),
    async newWorker(id: string) {
      const file = await writeWorkerSession(codexHome, id);
      return rollout(() => file);
    },
    updates,
    get latest() {
      return updates.at(-1);
    },
    beginTurn: () => tracker.beginParentTurn(true),
    async poll() {
      await tracker.refresh();
      return updates.at(-1);
    },
    pauseRead: () => pauseRead(tracker, parentPath),
    deliver,
    async reportedChanges() {
      await this.finish();
      return updates.slice(registered);
    },
    async finish() {
      await tracker.refresh();
      const settled = [...updates];
      await tracker.refresh();
      await tracker.stop();
      expect(updates).toEqual(settled);
      return updates.at(-1);
    },
  };
}

const batchPhases = ["discovery", "validation"] as const;
const withReceipt = ["discovery", "validation", "discovery"] as const;
const repeatedPhases = [
  "discovery",
  "validation",
  "discovery",
  "attack_path",
] as const;

describe("stream and rollout delivery", () => {
  const discovery = progress("discovery", 8, 8);
  const validation = progress("validation", 8, 8);
  const attack = progress("attack_path", 8, 8);
  const first = progress("discovery", 1, 8);
  const second = progress("discovery", 2, 8);
  const reviewed = progress("discovery", 1, 9);

  function native(update: ScanProgress, multipart = false) {
    const text = progressText(update);
    return nativeMessage(
      multipart ? [text.slice(0, 35), text.slice(35)] : text,
      `native-${update.phase}`,
    );
  }
  const receipt = (update: ScanProgress) => ({
    type: "response_item",
    payload: {
      type: "custom_tool_call_output",
      status: "completed",
      output: [{ type: "input_text", text: progressText(update) }],
    },
  });

  test.each([
    {
      name: "both phases streamed",
      live: [discovery, validation],
      saved: [
        native(discovery),
        receipt(discovery),
        native(validation),
        receipt(validation),
      ],
      expected: validation,
    },
    {
      name: "newer phase omitted from the preview",
      live: [discovery, validation],
      saved: [native(discovery), receipt(discovery), native(validation)],
      expected: validation,
    },
    {
      name: "multipart native marker",
      live: [validation],
      saved: [receipt(discovery), native(validation, true)],
      expected: validation,
    },
    {
      name: "later tool phase",
      live: [validation],
      saved: [
        receipt(discovery),
        native(validation),
        receipt(validation),
        receipt(attack),
      ],
      expected: attack,
    },
    {
      name: "newer count omitted from the stream",
      live: [first],
      saved: [native(first), receipt(second)],
      expected: second,
    },
    {
      name: "saved count for the corrected inventory",
      live: [inventory(9)],
      saved: [receipt(inventory(8)), native(inventory(9)), receipt(reviewed)],
      expected: reviewed,
    },
    {
      name: "worker already reported the parent count",
      worker: validation,
      live: [validation],
      saved: [receipt(discovery), native(validation), receipt(validation)],
      expected: validation,
    },
  ])(
    "retains the latest progress across stream and rollout delivery: $name",
    async ({ live, saved, expected, worker: initialWorker }) => {
      const parentEvents: ScanSessionEvent["event"][] = [];
      using session = await progressSession({
        onSessionEvent: ({ threadId, event }) => {
          if (threadId === "thread-1") parentEvents.push(event);
        },
      });

      if (initialWorker) {
        await session.worker.saveAndPoll(receipt(initialWorker));
        expect(session.latest).toEqual(progress("preflight", 8, 8));
      }
      for (const update of live)
        session.deliver(
          completedMessage(`live-${update.phase}`, progressText(update)),
        );
      await session.parent.save(...saved);

      await session.finish();
      const { updates } = session;
      expect(parentEvents.slice(-saved.length)).toEqual([...saved]);
      expect(updates[0]).toEqual(progress("preflight", 0, 8));
      expect(updates.at(-1)).toEqual(expected);
      for (let i = 1; i < updates.length; i++) {
        expect(updates[i]).not.toEqual(updates[i - 1]);
        expect(updates[i]!.filesCompleted).toBeGreaterThanOrEqual(
          updates[i - 1]!.filesCompleted,
        );
      }
    },
  );
});

test.each([
  ["legacy", false],
  ["legacy", true],
  ["paginated", false],
  ["paginated", true],
] as const)(
  "retains repeated inventory before saved review (%s, saved review first: %p)",
  async (mode, savedReviewFirst) => {
    const initial = progressMarker("discovery", 0, 8);
    const review = progressMarker("discovery", 1, 8);
    const saved = (id: string, text: string) => [
      mode === "legacy" ? legacyMessage(text) : nativeMessage(text, id),
      responseMessage(text, id),
    ];
    const workerEvents: ScanSessionEvent["event"][] = [];
    const oversized = customToolOutput(
      progressMarker("discovery", 9, 9),
      "oversized-worker",
    );
    using session = await progressSession({
      onSessionEvent: ({ threadId, event }) => {
        if (threadId === "worker-thread") workerEvents.push(event);
      },
    });

    session.deliver(completedMessage("first-inventory", initial));
    await session.parent.saveAndPoll(
      ...saved("first-inventory", initial),
      ...saved("expanded-inventory", progressMarker("discovery", 0, 9)),
    );
    // Live review can arrive before the preceding inventory is flushed.
    session.deliver(completedMessage("parent-review", review));
    await session.parent.save(...saved("final-inventory", initial));
    if (!savedReviewFirst) await session.poll();
    await session.parent.saveAndPoll(...saved("parent-review", review));
    await session.worker.save(oversized);
    await session.finish();
    const { updates } = session;
    expect(workerEvents).toContainEqual(oversized);
    expect(updates.at(-1)).toEqual(scanProgress("discovery", 1, 8));
    expect(updates.some((update) => update.filesCompleted === 9)).toBe(false);
  },
);

describe("saved and streamed inventory in old and current logs", () => {
  const complete = progress("discovery", 9, 9);
  const smaller = progress("discovery", 7, 7);
  const validated = progress("validation", 7, 7);
  const stale = progress("attack_path", 9, 9);
  const current = progress("validation", 9, 9);
  for (const mode of ["legacy", "paginated"] as const) {
    const saved = (value: ScanProgress | string) => {
      const text = progressText(value);
      return [
        mode === "legacy" ? legacyMessage(text) : nativeMessage(text),
        responseMessage(text),
      ];
    };
    const live = (label: string, value: ScanProgress | string) =>
      completedMessage(label, progressText(value));
    const old = progressText(inventory(8));
    const savedInventory = (total: number) => [
      customToolOutput(old, "inventory"),
      ...(mode === "paginated" ? [nativeCommand("inventory", old)] : []),
      ...saved(inventory(total)),
    ];

    test.each([
      "live-first",
      "saved-first",
      "poll-between",
      "omitted-inventory-saved-review",
      "omitted-inventory-live-review",
    ])(
      `preserves proven inventory across legacy delivery gaps (${mode}, %s)`,
      async (delivery) => {
        using session = await progressSession();
        const rows = savedInventory(9);
        if (delivery !== "live-first") {
          await session.parent.saveAndPoll(...rows);
          expect(session.latest).toEqual(inventory(9));
        }
        session.deliver(completedCommand("inventory", old));
        if (delivery === "poll-between")
          await session.parent.saveAndPoll(
            ...saved("Synthetic poll boundary."),
          );
        if (!delivery.startsWith("omitted"))
          session.deliver(live("current-inventory", inventory(9)));
        if (delivery === "live-first") await session.parent.save(...rows);
        const review = live("review-complete", complete);
        if (delivery === "omitted-inventory-live-review")
          session.deliver(review);
        await session.parent.save(...saved(complete));
        if (delivery === "omitted-inventory-saved-review") await session.poll();
        if (delivery !== "omitted-inventory-live-review")
          session.deliver(review);

        expect(await session.finish()).toEqual(complete);
      },
    );

    test.each(["saved-only", "saved-only-stale-live"])(
      `preserves proven inventory across legacy delivery gaps (${mode}, %s)`,
      async (delivery) => {
        const delayed = delivery === "saved-only-stale-live";
        const expected = delayed ? current : complete;
        using session = await progressSession();
        await session.parent.saveAndPoll(...savedInventory(9));
        session.deliver(completedCommand("inventory", old));
        if (delayed) await session.parent.save(...saved(stale));
        await session.parent.saveAndPoll(...saved(expected));
        if (delayed) session.deliver(live("older-review", stale));
        await session.parent.save(...saved("Scan finished."));
        session.deliver(live("final-summary", "Scan finished."));

        await session.finish();
        const { updates } = session;
        expect(updates.at(-1)).toEqual(expected);
        const recovered = updates.findIndex(
          (u) => u.phase === expected.phase && u.filesCompleted === 9,
        );
        expect(updates.slice(recovered)).toEqual([expected]);
      },
    );

    test(`preserves proven inventory across legacy delivery gaps (${mode}, inventory after a phase)`, async () => {
      const phase = progress("threat_model", 0, 8);
      using session = await progressSession();
      await session.parent.save(...saved(phase));
      session.deliver(live("earlier-phase", phase));
      await session.poll();
      await session.parent.saveAndPoll(...saved(inventory(9)));
      expect(session.latest).toEqual(inventory(9));
      session.deliver(live("current-inventory", inventory(9)));

      expect(await session.finish()).toEqual(inventory(9));
    });

    test.each([false, true])(
      `preserves proven inventory across legacy delivery gaps (${mode}, delayed shrink=%p)`,
      async (delayed) => {
        using session = await progressSession();
        await session.parent.saveAndPoll(...savedInventory(7));
        session.deliver(completedCommand("inventory", old));
        await session.parent.saveAndPoll(...saved(smaller));
        if (delayed) session.deliver(live("current-inventory", inventory(7)));
        await session.parent.save(...saved(validated));
        session.deliver(live("final-review", validated));

        expect(await session.finish()).toEqual(validated);
      },
    );

    test.each([false, true])(
      `preserves proven inventory across legacy delivery gaps (${mode}, oversized review after shrink=%p)`,
      async (shrink) => {
        const oversized = shrink ? complete : progress("discovery", 10, 10);
        using session = await progressSession();
        await session.parent.saveAndPoll(...savedInventory(9));
        session.deliver(completedCommand("inventory", old));
        if (shrink) {
          await session.parent.save(...saved(inventory(7)), ...saved(smaller));
          session.deliver(live("review-complete", smaller));
          await session.poll();
        }
        await session.parent.save(...saved(oversized));
        session.deliver(live("oversized-review", oversized));

        await session.finish();
        const { updates } = session;
        if (shrink) expect(updates.at(-1)).toEqual(smaller);
        // The old format has no saved command identity to date the stale
        // live inventory. The oversized review exceeds either inventory.
        else expect(updates.at(-1)?.filesCompleted).toBe(0);
        expect(
          updates.some(
            (update) => update.filesCompleted === oversized.filesCompleted,
          ),
        ).toBe(false);
      },
    );
  }
});

describe("retains parent facts across admission and batch boundaries", () => {
  const recovered = progress("validation", 3, 6);
  const first = progressReceipt(progress("attack_path", 3, 3), "first");
  const second = progressReceipt(progress("attack_path", 1, 8), "second");
  const scope = progressReceipt(inventory(6), "inventory6");
  const eligible = progressReceipt(recovered, "eligible");
  const oversized = progress("validation", 4, 8);

  test.each([false, true])(
    "replays a retried prefix before an ineligible receipt (early: %p)",
    async (early) => {
      const expected = progress("validation", 4, 5);
      const selected = progressCommand("eligible", expected);
      const stale = progressCommand(
        "ineligible",
        progress("attack_path", 4, 7),
      );
      const last = progressCommand("last-parent", progress("validation", 8, 8));
      using session = await progressSession();
      await session.worker.saveAndPoll(
        progressReceipt(progress("attack_path", 4, 4), "first"),
      );
      const replay = () =>
        session.parent.saveAndPoll(
          progressCommand("inventory", inventory(5)).saved,
          selected.saved,
        );
      if (early) await replay();
      // Buffered writes may be retried after the SDK received the events.
      session.deliver(selected.live, stale.live, last.live);
      if (!early) await replay();
      await session.parent.saveAndPoll(stale.saved);
      await session.parent.saveAndPoll(last.saved);

      await session.finish();
      const { updates } = session;
      const index = updates.findIndex(
        (u) =>
          u.filesTotal === 5 &&
          u.filesCompleted === 4 &&
          u.phase === "validation",
      );
      expect(index).toBeGreaterThanOrEqual(0);
      expect(updates.slice(index)).toEqual([expected]);
    },
  );

  test.each([false, true])(
    "recovers inventory omitted from live parent delivery (early: %p)",
    async (early) => {
      const expected = progress("validation", 4, 8);
      const selected = progressCommand("eligible", expected);
      const stale = progressCommand(
        "last-parent",
        progress("attack_path", 6, 9),
      );
      using session = await progressSession({ initialScope: 9 });
      {
        if (!early) await appendFile(session.parentPath, "\n");
        await using _reading = early ? undefined : await session.pauseRead();
        await session.parent.save(
          progressCommand("inventory", inventory(8)).saved,
          selected.saved,
          stale.saved,
        );
        if (early) await session.poll();
        session.deliver(selected.live, stale.live);
      }
      expect(await session.finish()).toEqual(expected);
    },
  );

  test.each([false, true])(
    "admits the eligible parent count after a worker (early: %p)",
    async (early) => {
      const item = progressCommand("inventory", inventory(6), "truncated");
      using session = await progressSession();
      await session.parent.save(item.saved);
      if (early) {
        session.deliver(item.live);
        expect(session.latest).toEqual(inventory(6));
      }
      await session.worker.saveAndPoll(first);
      await session.parent.saveAndPoll(eligible);
      await session.parent.saveAndPoll(progressReceipt(oversized, "oversized"));
      if (!early) session.deliver(item.live);

      expect(await session.finish()).toEqual(recovered);
    },
  );

  test.each([false, true])(
    "positions the selected live review after two corrections (early: %p)",
    async (early) => {
      const scopes = [progressReceipt(inventory(8), "inventory8"), scope];
      const previous = progressCommand(
        "first-parent",
        progress("attack_path", 3, 8),
        "truncated",
      );
      const current = progressCommand("last-parent", recovered, "truncated");
      using session = await progressSession({ initialScope: 4 });
      {
        if (early) {
          await session.parent.saveAndPoll(...scopes);
          expect(session.latest).toEqual(inventory(6));
        } else await appendFile(session.parentPath, "\n");
        await using _reading = early ? undefined : await session.pauseRead();
        if (!early) await session.parent.save(...scopes);
        await session.parent.save(previous.saved, current.saved);
        session.deliver(previous.live, current.live);
      }
      expect(await session.finish()).toEqual(recovered);
    },
  );

  test.each([
    ["fresh", false],
    ["fresh", true],
    ["active", false],
    ["active", true],
  ] as const)(
    "recovers pending parent facts from a %s batch (early: %p)",
    async (batch, early) => {
      const fresh = batch === "fresh";
      const last = progressCommand(
        "last-parent",
        fresh ? progress("attack_path", 4, 8) : oversized,
      );
      using session = await progressSession();
      {
        if (!fresh && early) await session.parent.saveAndPoll(scope);
        await (await session.newWorker("first")).saveAndPoll(first);
        await (await session.newWorker("second")).saveAndPoll(second);
        // A fresh batch arrives after the prior snapshot reached EOF.
        if (fresh) await appendFile(session.parentPath, "\n");
        else
          await session.parent.save(
            ...(early ? [eligible] : [scope, eligible]),
          );
        await using _reading = early ? undefined : await session.pauseRead();
        if (fresh) await session.parent.save(scope, eligible);
        if (early) await session.poll();
        await session.parent.save(last.saved);
        session.deliver(last.live);
      }
      expect(await session.finish()).toEqual(recovered);
    },
  );
});

describe("eligible live facts", () => {
  const scope = progressReceipt(inventory(7), "old-inventory");
  const parent = progress("validation", 3, 7);
  const frontier = progress("discovery", 8, 8);
  const recovered = progress("discovery", 8, 9);
  const greater = progress("validation", 9, 9);
  const boundary = (value: ScanProgress, format: "full" | "truncated") =>
    progressCommand("parent-boundary", value, format);
  const across = (count: number) => [
    progressCommand("inventory", inventory(9), "truncated"),
    progressCommand("review", progress("validation", count, 9), "truncated"),
    boundary(frontier, "full"),
  ];
  const review = progressCommand("next", progress("reporting", 6, 8));
  for (const early of [false, true]) {
    test.each([
      ...(early
        ? (["full", "truncated"] as const).flatMap((format) => [
            {
              name: `below eligible worker (${format})`,
              worker: 7,
              rows: [scope],
              commands: [boundary(parent, format)],
              next: null,
              expected: progress("preflight", 7, 7),
            },
            {
              name: `below oversized worker (${format})`,
              worker: 8,
              rows: [scope],
              commands: [boundary(parent, format)],
              next: null,
              expected: parent,
            },
          ])
        : []),
      {
        name: "below frontier",
        worker: 8,
        rows: [],
        commands: across(7),
        next: null,
        expected: recovered,
      },
      {
        name: "at frontier",
        worker: 8,
        rows: [],
        commands: across(8),
        next: null,
        expected: recovered,
      },
      {
        name: "above frontier",
        worker: 8,
        rows: [],
        commands: across(9),
        next: null,
        expected: greater,
      },
      {
        name: "inventory phase",
        worker: 0,
        rows: [scope, progressReceipt(inventory(8), "new-inventory")],
        commands: [boundary(progress("validation", 5, 8), "full")],
        expected: progress("reporting", 6, 8),
        next: review,
      },
    ])(
      `retains eligible live facts through inventory admission ($name, early=${early})`,
      async ({ worker: count, rows, commands, expected, next }) => {
        using session = await progressSession();
        if (count > 0) {
          await session.worker.saveAndPoll(
            progressReceipt(
              progress("discovery", count, count),
              "worker-reviewed",
            ),
          );
          expect(session.latest?.filesCompleted).toBe(count);
        }
        await session.parent.save(...rows, ...commands.map((c) => c.saved));
        const live = commands.map((c) => c.live);
        if (early) session.deliver(...live);
        await session.poll();
        if (!early) session.deliver(...live);
        if (next) {
          await session.parent.save(next.saved);
          session.deliver(next.live);
        }

        expect(await session.finish()).toEqual(expected);
      },
    );
  }
});

test.each(
  [7, 8].flatMap((workerCount) =>
    (["full", "truncated"] as const).flatMap((format) =>
      [false, true].map((split) => ({ workerCount, format, split })),
    ),
  ),
)(
  "keeps the newest proven inventory ahead of saved zeros (split: $split, $format, worker: $workerCount)",
  async ({ split, format, workerCount }) => {
    const old = progressCommand("old-inventory", inventory(7));
    const current = progressCommand("new-inventory", inventory(8), format);
    using session = await progressSession();
    await session.worker.saveAndPoll(
      progressReceipt(
        progress("validation", workerCount, workerCount),
        "worker-reviewed",
      ),
    );
    expect(session.latest?.filesCompleted).toBe(workerCount);
    await session.parent.save(old.saved);
    session.deliver(old.live);
    if (split) await session.poll();
    await session.parent.save(current.saved);
    session.deliver(current.live);
    await session.poll();
    const review = progressCommand("review", progress("discovery", 5, 8));
    const done = progressCommand("done", progress("validation", 8, 8));
    await session.parent.save(review.saved);
    session.deliver(review.live);
    await session.parent.save(done.saved);
    session.deliver(done.live);

    await session.finish();
    const { updates } = session;
    expect(updates.at(-1)).toEqual(progress("validation", 8, 8));
    if (!split)
      expect(updates.every((update) => update.filesTotal === 8)).toBe(true);
  },
);

test.each([
  [7, scanProgress("preflight", 7, 7)],
  [8, scanProgress("validation", 4, 7)],
] as const)(
  "recovers parent coverage suppressed by a provisional worker (%i files)",
  async (count, expected) => {
    using session = await progressSession();
    await session.parent.save(
      nativeCommand("inventory", persistedCommandOutput),
    );
    await session.worker.saveAndPoll(
      customToolOutput(
        progressMarker("discovery", count, count),
        "worker-review",
      ),
    );
    await session.parent.saveAndPoll(
      customToolOutput(progressMarker("validation", 4, 7), "parent-review"),
    );
    session.deliver(
      completedCommand(
        "inventory",
        commandOutput(progressMarker("discovery", 0, 7)),
        "live-inventory",
      ),
    );

    expect(await session.finish()).toEqual(expected);
  },
);

describe("inventory receipts and worker progress", () => {
  const live = (total: number, id = `inventory-${total}`) =>
    completedCommand(
      `scan-inventory ${total}`,
      commandOutput(progressText(inventory(total))),
      id,
    );
  const proof = (total: number) =>
    nativeCommand(
      ["scan-inventory", String(total)],
      persistedCommandOutput,
      `native-inventory-${total}`,
    );
  const count = (files: number, total: number) =>
    progress("discovery", files, total);
  const receipt = (update: ScanProgress) =>
    customToolOutput(progressText(update));
  const fallback = count(1, 8);
  const corrected = count(2, 9);
  const preview = receipt(inventory(8));
  const current = proof(9);
  test.each([
    {
      name: "legacy receipt without a saved completion",
      liveTotals: [8, 9],
      rows: [preview],
      expected: fallback,
    },
    {
      name: "only the current command retained",
      liveTotals: [8, 9],
      rows: [preview, current],
      expected: corrected,
    },
    {
      name: "both commands retained",
      liveTotals: [8, 9],
      rows: [proof(8), preview, current],
      expected: corrected,
    },
    {
      name: "only the current command delivered",
      liveTotals: [9],
      rows: [preview, current],
      expected: corrected,
    },
  ])(
    "reconciles inventory receipts and worker progress: $name",
    async ({ liveTotals, rows, expected }) => {
      using session = await progressSession();
      for (const total of liveTotals) session.deliver(live(total));
      await session.parent.saveAndPoll(...rows);
      await session.worker.saveAndPoll(receipt(count(1, 1)));
      await session.parent.save(receipt(corrected));

      await session.finish();
      const { updates } = session;
      // An uncorrelated legacy preview can be a fresh inventory.
      expect(updates).toContainEqual(inventory(9));
      expect(updates.at(-1)).toEqual(expected);
      if (expected === corrected) {
        const first = updates.findIndex((u) => u.filesTotal === 9);
        expect(updates.slice(first).every((u) => u.filesTotal === 9)).toBe(
          true,
        );
      }
    },
  );

  const full = progress("validation", 9, 9);
  test.each([
    ["late upward correction", 8, 9, count(1, 1), 2],
    ["late downward correction", 9, 8, count(1, 1), 2],
    ["pending full worker", 8, 9, full, 9],
    ["live inventory restores a pending worker", 8, 9, full, 9],
    ["exclude oversized shard", 9, 8, full, 2],
  ] as const)(
    "reconciles inventory receipts and worker progress: %s",
    async (name, initialScope, total, shard, expected) => {
      let proofIndex = 0;
      using session = await progressSession({ initialScope });
      session.deliver(live(total));
      await session.parent.saveAndPoll(receipt(inventory(initialScope)));
      await session.worker.saveAndPoll(receipt(shard));
      if (name === "live inventory restores a pending worker")
        session.deliver(live(total, "restored-inventory"));
      proofIndex = session.updates.length;
      await session.parent.save(proof(total), receipt(count(2, total)));

      await session.finish();
      const { updates } = session;
      expect(updates.at(-1)).toEqual(count(expected, total));
      expect(updates).toContainEqual(inventory(total));
      expect(updates.every((u) => u.filesCompleted <= u.filesTotal)).toBe(true);
      const afterProof = updates.slice(proofIndex);
      expect(afterProof.every((u) => u.filesTotal === total)).toBe(true);
      if (shard.filesTotal > total)
        expect(afterProof).toContainEqual(inventory(total));
    },
  );
});

test.each([false, true])(
  "retains saved parent coverage across idle polls (split inventory: %p)",
  async (split) => {
    const receipt = (id: string, count?: number) =>
      customToolOutput(
        count === undefined
          ? "Inspection continues."
          : progressMarker("discovery", count, 9),
        id,
      );
    const reviewed = scanProgress("discovery", 7, 9);
    using session = await progressSession();
    if (split) {
      await session.parent.saveAndPoll(receipt("inventory", 0));
    }
    await session.parent.saveAndPoll(
      ...(split ? [] : [receipt("inventory", 0)]),
      receipt("complete", 7),
    );
    expect(session.latest).toEqual(reviewed);
    await session.parent.save(receipt("idle"));
    await session.finish();
    const { updates } = session;
    const first = updates.findIndex((update) => update.filesCompleted === 7);
    expect(updates.slice(first)).toEqual([reviewed]);
  },
);

test.each([false, true])(
  "applies saved inventory before reconsidering live receipts (split correction: %p)",
  async (split) => {
    const marker = (count: number, total: number) =>
      progressMarker("discovery", count, total);
    const receipt = (id: string, total: number) =>
      customToolOutput(marker(0, total), id);
    using session = await progressSession({ initialScope: 9 });
    await session.parent.saveAndPoll(receipt("stale", 8));
    session.deliver(
      completedCommand(
        "inspect-source",
        commandOutput(marker(9, 9)),
        "completed-review",
      ),
    );
    if (split) {
      await session.parent.saveAndPoll(receipt("corrected", 9));
    }
    const completion = nativeCommand("inspect-source", persistedCommandOutput);
    await session.parent.save(
      ...(split ? [] : [receipt("corrected", 9)]),
      completion,
    );

    expect(await session.finish()).toEqual(scanProgress("discovery", 9, 9));
  },
);

test.each([0, 3])(
  "keeps the latest accepted inventory when only older proof arrives (%p reviewed)",
  async (count) => {
    using session = await progressSession();
    const command = (value: ScanProgress) =>
      completedCommand(
        `report-progress ${value.filesCompleted} ${value.filesTotal}`,
        commandOutput(progressText(value)),
        `progress-${value.filesCompleted}-${value.filesTotal}`,
      );
    const expected = progress("discovery", count, 9);
    session.deliver(command(inventory(8)), command(inventory(9)));
    if (count > 0) session.deliver(command(expected));
    expect(session.latest).toEqual(expected);
    const before = [...session.updates];
    await session.parent.save(
      nativeCommand(["report-progress", "0", "8"], persistedCommandOutput),
    );
    await session.finish();
    expect(session.updates).toEqual(before);
  },
);

test.each([
  ["rejected completion", 8, 9, 9],
  ["inventory followed by an accepted count", 9, 8, 1],
] as const)(
  "reconsiders parent receipts after inventory proof: %s",
  async (_scenario, oldTotal, total, count) => {
    const live = (completed: number) =>
      completedCommand(
        `report-progress ${completed}`,
        commandOutput(progressMarker("discovery", completed, total)),
        `live-${completed}`,
      );
    using session = await progressSession({ initialScope: oldTotal });
    session.deliver(live(0));
    await session.parent.saveAndPoll(
      customToolOutput(progressMarker("discovery", 0, oldTotal), "old-preview"),
    );
    session.deliver(live(count));
    for (const completed of [0, count]) {
      await session.parent.save(
        nativeCommand(
          ["report-progress", String(completed)],
          persistedCommandOutput,
          `native-${completed}`,
        ),
      );
    }

    expect(await session.finish()).toEqual(
      scanProgress("discovery", count, total),
    );
  },
);
test.each([
  ["saved first", false, false, false, batchPhases, batchPhases],
  [
    "saved first with a later tool receipt",
    false,
    true,
    false,
    batchPhases,
    withReceipt,
  ],
  [
    "ambiguous truncated preview uses the later receipt",
    false,
    true,
    true,
    batchPhases,
    ["discovery"],
  ],
  [
    "live first with a later tool receipt",
    true,
    true,
    false,
    batchPhases,
    withReceipt,
  ],
  [
    "live first with a truncated preview",
    true,
    true,
    true,
    batchPhases,
    withReceipt,
  ],
  [
    "repeated phases in a truncated completion",
    false,
    false,
    true,
    repeatedPhases,
    repeatedPhases,
  ],
] as const)(
  "orders markers within one native completion: %s",
  async (_scenario, liveFirst, preview, truncated, phases, expected) => {
    const marker = (phase: string) => progressMarker(phase, 8, 8);
    const text = commandOutput(phases.map(marker).join("\n"));
    const live = completedCommand("scan-batch", text, "live-command");
    using session = await progressSession();
    if (liveFirst) session.deliver(live);
    await session.parent.save(
      nativeCommand(
        "scan-batch",
        truncated ? persistedCommandOutput : text,
        "native-batch",
      ),
    );
    if (preview)
      await session.parent.save(customToolOutput(marker("discovery")));
    await session.poll();
    if (!liveFirst) session.deliver(live);

    await session.finish();
    const { updates } = session;
    expect(
      updates
        .filter((update) => update.filesCompleted === 8)
        .map((update) => update.phase),
    ).toEqual([...expected]);
  },
);

test("advances parent provenance after equal worker progress", async () => {
  const marker = (phase: string) => progressMarker(phase, 8, 8);
  const native = (id: string, phase: string) =>
    nativeCommand(["scan-phase", phase], marker(phase), id);
  using session = await progressSession();
  await session.parent.saveAndPoll(native("first", "discovery"));
  await session.worker.saveAndPoll(customToolOutput(marker("validation")));
  await session.parent.saveAndPoll(native("latest", "validation"));
  session.deliver(
    completedCommand("scan-phase discovery", marker("discovery"), "old-stream"),
  );

  await session.finish();
  const { updates } = session;
  expect(
    updates
      .filter((update) => update.filesCompleted === 8)
      .map((update) => update.phase),
  ).toEqual(["discovery", "validation"]);
});

test.each([
  [false, "discovery", "validation"],
  [true, "discovery", "validation"],
  [false, "attack_path", "discovery"],
  [true, "attack_path", "discovery"],
] as const)(
  "orders parked parent completions by source position (poll first: %p, first: %s, last: %s)",
  async (pollFirst, firstPhase, lastPhase) => {
    const scope = progressCommand("inventory", inventory(9), "truncated");
    const first = progressCommand("first", progress(firstPhase, 4, 9));
    const last = progressCommand("last", progress(lastPhase, 4, 9));
    using session = await progressSession();
    await session.parent.save(scope.saved, first.saved, last.saved);
    if (pollFirst) await session.poll();
    session.deliver(scope.live, first.live);
    await session.parent.saveAndPoll(
      customToolOutput("Poll boundary", "next-poll"),
    );
    session.deliver(last.live);

    expect(await session.finish()).toEqual(progress(lastPhase, 4, 9));
  },
);

test.each(
  [true, false].flatMap((pendingFirst) => [
    { pendingFirst, counts: [1, 2], expected: 7 },
    { pendingFirst, counts: [3, 4], expected: 7 },
    { pendingFirst, counts: [4, 4], expected: 8 },
  ]),
)(
  "selects recovered worker phase by aggregate coverage (pending first: $pendingFirst, shards: $counts)",
  async ({ pendingFirst, counts, expected }) => {
    using session = await progressSession();
    await session.parent.save(
      nativeCommand("inventory", persistedCommandOutput),
    );
    async function appendWorkers() {
      for (const [index, count] of counts.entries()) {
        const worker = await session.newWorker(`worker-${index}`);
        await worker.save(
          customToolOutput(
            progressMarker("discovery", count, 9),
            `worker-${index}`,
          ),
        );
      }
      await session.poll();
    }
    if (pendingFirst) await appendWorkers();
    await session.parent.saveAndPoll(
      customToolOutput(progressMarker("validation", 7, 8), "parent-review"),
    );
    expect(session.latest).toEqual(progress("validation", 7, 8));
    if (!pendingFirst) await appendWorkers();
    session.deliver(
      completedCommand("inventory", commandOutput(progressText(inventory(9)))),
    );

    expect(await session.finish()).toEqual(progress("validation", expected, 9));
  },
);

test.each([false, true])(
  "preserves the selected parent receipt through a second inventory correction (delayed: %p)",
  async (delayed) => {
    const expanded = progressCommand("inventory-9", inventory(9), "truncated");
    const narrowed = progressCommand("inventory-8", inventory(8), "truncated");
    const review = progress("validation", 3, 8);
    const parts = ["Review: ", progressText(review)];
    using session = await progressSession();
    await session.parent.save(
      expanded.saved,
      narrowed.saved,
      progressReceipt(progress("attack_path", 3, 9)),
      nativeMessage(parts.join("")),
      responseMessage(parts, "newer-review"),
    );
    if (delayed) await session.poll();
    session.deliver(expanded.live);
    if (delayed) {
      await session.poll();
      expect(session.latest).toMatchObject({
        filesCompleted: 3,
        filesTotal: 9,
      });
    }
    session.deliver(
      narrowed.live,
      completedMessage("newer-review", parts.join("")),
    );

    expect(await session.finish()).toEqual(review);
  },
);

test.each([
  [false, 3, progress("validation", 7, 9)],
  [true, 3, progress("validation", 7, 9)],
  [false, 7, progress("validation", 7, 9)],
  [true, 7, progress("validation", 7, 9)],
  [false, 9, progress("validation", 9, 9)],
  [true, 9, progress("preflight", 9, 9)],
] as const)(
  "selects eligible parent and worker recovery candidates (split: %p, worker count: %p)",
  async (split, count, expected) => {
    const review = progressCommand(
      "review",
      progress("validation", 7, 9),
      "truncated",
    );
    using session = await progressSession({ workerFirst: false });
    {
      // The worker row can arrive after this read has reached parent EOF.
      if (split) await appendFile(session.parentPath, "\n");
      await using _reading = split ? await session.pauseRead() : undefined;
      await session.parent.save(progressReceipt(inventory(9)), review.saved);
      if (!split) {
        await session.poll();
        expect(session.latest).toEqual(inventory(9));
      }
      session.deliver(review.live);
      await session.worker.save(
        progressReceipt(progress("discovery", count, 9), "worker-reviewed"),
      );
    }
    expect(await session.finish()).toEqual(expected);
  },
);

test.each([
  [false, "discovery", "validation"],
  [true, "discovery", "validation"],
  [false, "attack_path", "discovery"],
  [true, "attack_path", "discovery"],
] as const)(
  "keeps newer parent phases across a session close (split: %p, first: %s, next: %s)",
  async (split, firstPhase, nextPhase) => {
    const next = progress(nextPhase, 8, 8);
    using session = await progressSession();
    {
      await session.parent.save(
        progressReceipt(progress(firstPhase, 8, 8), "first-review"),
      );
      await using _reading = split ? await session.pauseRead() : undefined;
      if (!split) await session.poll();
      await session.parent.save(nativeMessage(progressText(next)));
      session.deliver(completedMessage("next-review", progressText(next)));
    }
    await session.finish();
    const { updates } = session;
    const first = updates.findIndex(
      (update) => update.phase === nextPhase && update.filesCompleted === 8,
    );
    expect(first).toBeGreaterThanOrEqual(0);
    expect(updates.slice(first)).toEqual([next]);
  },
);

describe("parent and worker phases after a scope correction", () => {
  const smaller = inventory(6);
  const reviewed = progress("validation", 3, 6);
  const largerReview = progress("validation", 4, 8);
  const first = progressReceipt(progress("attack_path", 3, 3));
  const second = progressReceipt(progress("attack_path", 1, 8));
  const hiddenScope = (total: number) =>
    commandOutput(progressText(inventory(total)));

  // Four files before the correction, three when the second worker no
  // longer fits within the new scope.
  async function addWorkers(
    session: Awaited<ReturnType<typeof progressSession>>,
  ) {
    await session.worker.saveAndPoll(first);
    const other = await session.newWorker("second-worker");
    await other.saveAndPoll(second);
  }

  test("a delayed live review sets the phase while a worker keeps its original shard size", async () => {
    using session = await progressSession();
    const parent = progressText(progress("validation", 3, 8));
    await session.save("inventory", persistedCommandOutput);
    await session.parent.saveAndPoll(nativeMessage(parent, "review"));
    await session.worker.saveAndPoll(first);
    await session.worker.saveAndPoll(
      progressReceipt(progress("attack_path", 4, 4)),
    );
    session.stream("inventory", hiddenScope(6));
    expect(await session.poll()).toMatchObject({
      filesCompleted: 3,
      filesTotal: 6,
    });
    session.deliver(completedMessage("review", parent));
    expect(await session.poll()).toEqual(reviewed);
    await session.worker.save(first);
    expect(await session.finish()).toEqual(reviewed);
  });

  test("a saved correction during close admits the live parent review within its scope", async () => {
    using session = await progressSession();
    await addWorkers(session);
    await appendFile(session.parentPath, "\n");
    {
      await using _read = await session.pauseRead();
      await session.parent.save(progressReceipt(smaller));
      await session.save("review", persistedCommandOutput);
      await session.save("larger", largerReview);
      session.stream("review", commandOutput(progressText(reviewed)));
      session.stream("larger", largerReview);
    }
    expect(await session.finish()).toEqual(reviewed);
  });

  const reported = progress("reporting", 3, 6);
  const lower = progress("validation", 2, 6);
  test.each([
    ["a review matching worker coverage", [reviewed], reviewed],
    [
      "the later of two eligible reviews",
      [reviewed, reported, largerReview],
      reported,
    ],
    [
      "the parent phase with a higher worker count",
      [lower, largerReview],
      reviewed,
    ],
  ] as const)(
    "a late scope correction recovers %s",
    async (_, history, expected) => {
      using session = await progressSession();
      await session.save("inventory", persistedCommandOutput);
      await addWorkers(session);
      await session.parent.saveAndPoll(
        ...history.map((p) => progressReceipt(p)),
      );
      session.stream("inventory", hiddenScope(6));
      expect(await session.finish()).toEqual(expected);
    },
  );

  test("a smaller review cannot replace current worker coverage under an already confirmed scope", async () => {
    using session = await progressSession();
    await session.save("inventory", persistedCommandOutput);
    session.stream("inventory", hiddenScope(6));
    await addWorkers(session);
    await session.parent.save(
      progressReceipt(lower),
      progressReceipt(largerReview),
    );
    expect(await session.finish()).toEqual(progress("discovery", 3, 6));
  });

  test("each of three delayed inventory callbacks selects the review for its scope", async () => {
    using session = await progressSession();
    for (let i = 0; i < 3; i++)
      await session.save("inventory", persistedCommandOutput);
    await addWorkers(session);
    await session.parent.saveAndPoll(
      progressReceipt(reviewed),
      progressReceipt(largerReview),
    );
    session.stream("inventory", hiddenScope(6));
    expect(await session.poll()).toEqual(reviewed);
    session.stream("inventory", hiddenScope(8));
    expect(await session.poll()).toEqual(largerReview);
    session.stream("inventory", hiddenScope(6));
    expect(await session.finish()).toEqual(reviewed);
  });

  test("a restored scope admits a larger parent review after both callbacks arrived ahead of polling", async () => {
    using session = await progressSession();
    await session.save("inventory", persistedCommandOutput);
    await session.save("inventory", persistedCommandOutput);
    session.stream("inventory", hiddenScope(6));
    session.stream("inventory", hiddenScope(8));
    await addWorkers(session);
    await session.parent.saveAndPoll(progressReceipt(reviewed));
    await session.parent.save(progressReceipt(largerReview));
    expect(await session.finish()).toEqual(largerReview);
  });
});

test.each(["command", "message"] as const)(
  "keeps the current parent phase while polling observes equal workers (%s)",
  async (kind) => {
    const expected = progress("validation", 8, 8);
    const text = progressText(expected);
    const source =
      kind === "command"
        ? progressCommand("review-phase", expected)
        : {
            saved: nativeMessage(text),
            live: completedMessage("live-parent", text),
          };
    const receipt = progressReceipt(progress("discovery", 8, 8));
    const observed: ScanSessionEvent["event"][] = [];
    using session = await progressSession({
      workerFirst: false,
      onSessionEvent: ({ threadId, event }) => {
        if (threadId === "worker-thread") observed.push(event);
      },
    });

    await session.worker.save(receipt);
    await session.parent.saveAndPoll(source.saved);
    session.deliver(source.live);

    await session.finish();
    const { updates } = session;
    expect(observed).toContainEqual(receipt);
    expect(updates.filter((update) => update.filesCompleted === 8)).toEqual([
      expected,
    ]);
  },
);

describe("inventory correction around the first parent review", () => {
  const worker = progressReceipt(progress("discovery", 1, 9));
  const prior = progress("discovery", 1, 9);
  const smaller = inventory(7);
  const reviewed = progress("validation", 7, 7);

  test.each([false, true])(
    "the first parent review can use the corrected scope (arrives during close: %p)",
    async (split) => {
      using session = await progressSession();
      await session.worker.saveAndPoll(worker);
      await session.saveAndStream("old", inventory(9));
      expect(await session.poll()).toEqual(prior);
      await session.save("corrected", smaller);
      {
        await using _read = split ? await session.pauseRead() : undefined;
        await session.save("review", reviewed);
        session.stream("corrected", smaller);
        session.stream("review", reviewed);
      }
      expect(await session.finish()).toEqual(reviewed);
    },
  );

  test("a legacy tool receipt can confirm the correction when review arrives before the next poll", async () => {
    using session = await progressSession();
    await session.worker.saveAndPoll(worker);
    await session.parent.save(progressReceipt(inventory(9)));
    session.stream("old", inventory(9));
    expect(await session.poll()).toEqual(prior);
    await session.parent.save(
      progressReceipt(smaller),
      progressReceipt(reviewed),
    );
    session.stream("corrected", smaller);
    session.stream("review", reviewed);
    expect(await session.finish()).toEqual(reviewed);
  });

  test("saved parent review protects its original scope against a later correction", async () => {
    using session = await progressSession();
    const old = progress("validation", 3, 9);
    const next = progress("validation", 7, 9);
    await session.worker.saveAndPoll(worker);
    await session.saveAndStream("inventory", inventory(9));
    expect(await session.poll()).toEqual(prior);
    await session.saveAndStream("old", old);
    await session.poll();
    await session.save("corrected", smaller);
    {
      await using _read = await session.pauseRead();
      await session.save("review", next);
      session.stream("corrected", smaller);
      session.stream("review", next);
    }
    expect(await session.finish()).toEqual(next);
    expect(
      session.updates.filter((u) => u.filesCompleted > 0 && u.filesTotal !== 9),
    ).toEqual([]);
  });
});

describe("deferred receipts with a newer parent or worker", () => {
  const below = progress("validation", 7, 9);
  const equal = progress("validation", 8, 9);
  const higher = progress("validation", 9, 9);
  const start = progress("preflight", 8, 9);
  const attack = progress("attack_path", 8, 9);
  const discovery = progress("discovery", 8, 9);
  for (const liveFirst of [false, true]) {
    test.each([
      ["worker", below, "attack_path", liveFirst ? equal : start],
      ["worker", equal, "attack_path", equal],
      ["worker", higher, "attack_path", higher],
      ["worker", attack, "discovery", attack],
      ["parent", below, "attack_path", attack],
      ["parent", equal, "attack_path", attack],
      ["parent", higher, "attack_path", higher],
      ["parent", attack, "discovery", discovery],
    ] as const)(
      `reconciles deferred parent receipts with newer phases (live first=${liveFirst}, source=%s, parent=%j, newer=%s)`,
      async (source, parent, phase, expected) => {
        const scope = progressCommand("inventory", inventory(9), "truncated");
        const text = progressMarker(phase, 8, 8);
        const parts = ["Review progress: ", text];
        const tied = parent.filesCompleted === 8;
        using session = await progressSession();
        await session.parent.save(
          scope.saved,
          progressReceipt(parent, "parent-reviewed"),
        );
        if (liveFirst) session.deliver(scope.live);
        await session.poll();
        if (source === "worker")
          await session.worker.saveAndPoll(
            customToolOutput(text, "worker-reviewed"),
          );
        else
          await session.parent.saveAndPoll(
            nativeMessage(parts.join("")),
            responseMessage(parts, "newer-message"),
          );
        if (!liveFirst) session.deliver(scope.live);
        if (source === "parent")
          session.deliver(completedMessage("newer-message", parts.join("")));
        await session.poll();
        expect(session.latest).toEqual(expected);
        if (!liveFirst && parent.filesCompleted <= 8) {
          const covered = session.updates.findIndex((u) =>
            source === "worker" ? u.filesCompleted >= 8 : u.phase === phase,
          );
          expect(covered).toBeGreaterThanOrEqual(0);
          expect(
            session.updates
              .slice(covered)
              .every(
                (u) =>
                  (source === "worker" || u.phase === phase) &&
                  u.filesCompleted >= 8,
              ),
          ).toBe(true);
        }
        if (tied)
          await session.parent.save(progressReceipt(parent, "parent-later"));

        expect(await session.finish()).toEqual(tied ? parent : expected);
      },
    );
  }
});

describe("durable counts and inventory delivered out of order", () => {
  const smaller = progress("validation", 3, 7);
  const greater = progress("validation", 4, 9);
  const earlier = progress("validation", 3, 8);
  const later = progress("validation", 4, 8);
  const shrink = progressCommand("inventory", inventory(7), "truncated");
  const growth = progressCommand("inventory", inventory(9), "truncated");
  const shrunk = [shrink.saved, progressReceipt(smaller, "review-count")];
  const grown = [growth.saved, progressReceipt(greater, "review-count")];
  const reversed = [progressReceipt(earlier, "review-count"), growth.saved];
  test.each([
    ["shrinking before live review", false, shrink, shrunk, smaller],
    ["shrinking before poll", true, shrink, shrunk, smaller],
    ["growing before live review", false, growth, grown, greater],
    ["growing before poll", true, growth, grown, greater],
    ["inventory after accepted count", false, growth, reversed, earlier],
    [
      "review on each side of inventory",
      false,
      growth,
      [...reversed, progressReceipt(later, "later-count")],
      later,
    ],
  ] as const)(
    "recovers inventory and saved counts when polling leads live delivery (%s)",
    async (_name, liveFirst, scope, rows, expected) => {
      using session = await progressSession();
      await session.parent.save(...rows);
      if (!liveFirst) await session.poll();
      session.deliver(scope.live);
      await session.finish();
      const { updates } = session;
      const first = updates.findIndex(
        (update) => update.filesCompleted === expected.filesCompleted,
      );
      expect(first).toBeGreaterThanOrEqual(0);
      expect(updates.at(-1)).toEqual(expected);
      for (const update of updates.slice(first)) {
        expect(update.phase).toBe(expected.phase);
        expect(update.filesCompleted).toBe(expected.filesCompleted);
      }
    },
  );
});

test.each([
  [false, false],
  [false, true],
  [true, false],
  [true, true],
])(
  "admits queued inventory before retained phases (projected: %p, raw copy: %p)",
  async (projected, raw) => {
    function command(id: string, value: ScanProgress, changed = false) {
      const text = progressText(value);
      return {
        rows: [
          nativeCommand(nativeArgv, text, id),
          ...(raw ? [customToolOutput(text, id)] : []),
        ],
        live: completedCommand(commandDisplay(changed), text, id),
      };
    }
    const first = command("initial", inventory(10), projected);
    const middle = command("middle", inventory(9));
    const current = command("inventory", inventory(6), projected);
    const phase = command("phase", progress("threat_model", 0, 6));
    const review = command("review", progress("reporting", 6, 6));
    using session = await progressSession();
    await session.parent.save(
      ...[first, middle, current, phase].flatMap((item) => item.rows),
    );
    session.deliver(first.live);
    await session.poll();
    session.deliver(middle.live);
    await session.parent.saveAndPoll(...review.rows);
    session.deliver(current.live, phase.live, review.live);

    expect(await session.finish()).toEqual(progress("reporting", 6, 6));
  },
);

test.each([
  ["projected", 6],
  ["unchanged command", 6],
  ["complete output", 6],
  ["newer inventory", 9],
  ["newer inventory pending", 8],
  ["repeated output", 8],
  ["different review total", 8],
] as const)(
  "corroborates lost inventory with a positioned review (%s)",
  async (scenario, total) => {
    const text = progressText(inventory(6));
    const pending = scenario === "newer inventory pending";
    const full = scenario === "complete output";
    const review = progressCommand(
      "review",
      progress("validation", 1, scenario === "different review total" ? 7 : 6),
    );
    const rows = [
      nativeCommand(
        nativeArgv,
        full ? text : persistedCommandOutput,
        "inventory",
      ),
    ];
    if (scenario === "newer inventory" || pending)
      rows.push(
        nativeCommand("newer", progressText(inventory(total)), "newer"),
      );
    if (scenario === "repeated output")
      rows.push(nativeCommand("other", persistedCommandOutput, "other"));
    rows.push(review.saved);
    using session = await progressSession();
    {
      if (pending) {
        await session.worker.save(
          progressReceipt(progress("discovery", 1, 8), "worker"),
        );
        await session.parent.saveAndPoll(
          nativeCommand("ready", "Synthetic ready.", "ready"),
        );
        expect(session.latest).toMatchObject({
          filesCompleted: 1,
          filesTotal: 8,
        });
      }
      await session.parent.save(...rows);
      await using _reading = pending ? await session.pauseRead() : undefined;
      if (!pending) await session.poll();
      session.deliver(
        completedCommand(
          commandDisplay(scenario !== "unchanged command"),
          full ? text : commandOutput(text),
          "inventory",
        ),
        review.live,
      );
    }
    await session.finish();
    const { updates } = session;
    expect(updates.at(-1)).toEqual(progress("validation", 1, total));
    const first = updates.findIndex((update) => update.filesCompleted > 0);
    expect(
      updates.slice(first).every((update) => update.filesCompleted > 0),
    ).toBe(true);
  },
);

test.each(
  [false, true].flatMap((changedDisplay) =>
    [false, true].flatMap((rawCopy) =>
      [false, true].map((pollAhead) => ({
        changedDisplay,
        rawCopy,
        pollAhead,
      })),
    ),
  ),
)(
  "restores live parent phase across raw receipts (changed=$changedDisplay, raw=$rawCopy, pollAhead=$pollAhead)",
  async ({ changedDisplay, rawCopy, pollAhead }) => {
    const old = progressMarker("discovery", 3, 8);
    const latest = progress("validation", 3, 8);
    using session = await progressSession();
    await session.parent.save(
      nativeCommand(nativeArgv, old, "old"),
      nativeCommand("validate", progressText(latest), "current"),
      ...(rawCopy ? [progressReceipt(latest, "current")] : []),
    );
    if (pollAhead) await session.poll();
    session.deliver(
      completedCommand(commandDisplay(changedDisplay), old, "item_0"),
      completedCommand("validate", progressText(latest), "item_1"),
    );

    expect(await session.finish()).toEqual(latest);
  },
);

describe("copies of the same saved message", () => {
  const discovery = progress("discovery", 4, 8);
  const validation = progress("validation", 4, 8);
  const discovered = progressText(discovery);
  const reviewed = progressText(validation);
  const both = progressText([discovery, validation]);

  test("a response can skip a copy and report a new occurrence of the skipped phase", async () => {
    using session = await progressSession();
    await session.parent.saveAndPoll(
      nativeMessage(discovered),
      nativeMessage(reviewed),
    );
    await session.parent.save(
      responseMessage(reviewed),
      responseMessage(discovered),
    );
    expect(await session.reportedChanges()).toEqual([
      discovery,
      validation,
      discovery,
    ]);
  });

  test("each message format catches up independently when two phases repeat", async () => {
    using session = await progressSession();
    await session.parent.save(
      nativeMessage(both),
      legacyMessage(both),
      responseMessage(both),
    );
    await session.parent.saveAndPoll(
      legacyMessage(both),
      responseMessage(both),
    );
    await session.parent.save(nativeMessage(both));
    expect(await session.reportedChanges()).toEqual([
      discovery,
      validation,
      discovery,
      validation,
    ]);
  });

  test("a response after an intervening phase reports both markers before its native copy arrives", async () => {
    const next = progress("attack_path", 4, 8);
    using session = await progressSession();
    await session.parent.saveAndPoll(
      nativeMessage(both),
      responseMessage(progressText(next)),
    );
    await session.parent.saveAndPoll(responseMessage(both));
    const expected = [discovery, validation, next, discovery, validation];
    expect(session.updates.slice(1)).toEqual(expected);
    await session.parent.save(nativeMessage(both));
    expect(await session.reportedChanges()).toEqual(expected);
  });

  test("different review messages can carry the same markers", async () => {
    using session = await progressSession();
    await session.parent.save(
      nativeMessage("First review\n" + both),
      responseMessage("Second review\n" + both),
    );
    expect(await session.reportedChanges()).toEqual([
      discovery,
      validation,
      discovery,
      validation,
    ]);
  });

  test("the original response can expose an additional marker in the same message text", async () => {
    const parts = [discovered + "\nNext phase: ", reviewed];
    using session = await progressSession();
    await session.parent.saveAndPoll(nativeMessage(parts.join("")));
    expect(session.latest).toEqual(discovery);
    await session.parent.save(responseMessage(parts));
    expect(await session.finish()).toEqual(validation);
  });

  test("a resumed turn can reuse text whose native copy was missing from the previous turn", async () => {
    using session = await progressSession();
    await session.parent.saveAndPoll(
      legacyMessage(both),
      responseMessage(both),
    );
    session.beginTurn();
    await session.parent.save(nativeMessage(both));
    expect(await session.reportedChanges()).toEqual([
      discovery,
      validation,
      discovery,
      validation,
    ]);
  });

  test("a response containing two markers recovers both phases from a legacy log", async () => {
    using session = await progressSession();
    await session.parent.save(
      legacyMessage(discovered + reviewed),
      responseMessage([discovered, reviewed]),
    );
    expect(await session.reportedChanges()).toEqual([discovery, validation]);
  });

  test("a multipart response keeps a newer phase when a truncated command streams late", async () => {
    const parts = ["Review: ", reviewed];
    using session = await progressSession();
    await session.save("earlier", persistedCommandOutput);
    await session.parent.saveAndPoll(
      nativeMessage(parts.join("")),
      responseMessage(parts),
    );
    session.stream("earlier", commandOutput(discovered));
    session.deliver(completedMessage("review", parts.join("")));
    expect(await session.reportedChanges()).toEqual([validation]);
  });

  test("a later multipart review can repeat an earlier command's phase", async () => {
    const parts = ["Follow-up: ", discovered];
    using session = await progressSession();
    await session.saveAndStream("first", discovery);
    await session.saveAndStream("second", validation);
    await session.parent.saveAndPoll(
      nativeMessage(parts.join("")),
      responseMessage(parts),
    );
    session.deliver(completedMessage("follow-up", parts.join("")));
    expect(await session.reportedChanges()).toEqual([
      discovery,
      validation,
      discovery,
    ]);
  });

  test("old message copies stay retired when a resumed turn begins", async () => {
    const next = progress("attack_path", 4, 8);
    using session = await progressSession();
    session.deliver(
      completedMessage("start", discovered),
      completedMessage("next", reviewed),
    );
    await session.parent.saveAndPoll(
      legacyMessage("Earlier phase\n" + discovered),
      responseMessage(discovered),
    );
    session.beginTurn();
    expect(await session.poll()).toEqual(validation);
    await session.parent.save(progressReceipt(next));
    expect(await session.reportedChanges()).toEqual([
      discovery,
      validation,
      next,
    ]);
  });

  test("a multipart worker response recovers both phases in a deep scan", async () => {
    const initial = progress("discovery", 1, 8);
    const parts = [progressText(initial), reviewed];
    using session = await progressSession({ mode: "deep" });
    await session.worker.save(
      nativeMessage(parts.join("")),
      responseMessage(parts),
    );
    expect(await session.reportedChanges()).toEqual([initial, validation]);
  });
});

describe("receipts from saved tool output", () => {
  const review = progress("validation", 3, 8);
  const report = progress("reporting", 3, 8);
  const text = progressText(review);
  const output = (type: string, output: unknown, status = "completed") => ({
    type: "response_item",
    payload: { type, output, status },
  });

  test("shell text and parts can repeat live progress after an intervening function receipt", async () => {
    const first = output("local_shell_call_output", text);
    const next = output("function_call_output", progressText(report));
    const parts = [
      { type: "output_text", text: "Review:" },
      { type: "output_text", text },
    ];
    using session = await progressSession();
    session.stream("review", review);
    await session.parent.saveAndPoll(next, first);
    await session.parent.save(next, output("local_shell_call_output", parts));
    await session.parent.save(
      output("local_shell_call_output", progressText(report), "failed"),
    );
    expect(await session.reportedChanges()).toEqual([
      review,
      report,
      review,
      report,
      review,
    ]);
  });

  test("a tool can repeat a phase with the same call ID after an older message copy is skipped", async () => {
    using session = await progressSession();
    session.stream("live", review);
    const receipt = (value: ScanProgress) => progressReceipt(value, "review");
    await session.parent.saveAndPoll(receipt(report), responseMessage(text));
    expect(session.latest).toEqual(report);
    const final = progress("reporting", 8, 8);
    await session.parent.save(receipt(review), receipt(final));
    expect(await session.reportedChanges()).toEqual([
      review,
      report,
      review,
      final,
    ]);
  });

  test("a tool started before an overlapping command reports progress in completion order", async () => {
    using session = await progressSession();
    const call = {
      type: "response_item",
      payload: {
        type: "custom_tool_call",
        call_id: "outer",
        name: "exec",
        input: "inspect files",
      },
    };
    const full = commandOutput(text);
    await session.parent.save(call);
    await session.save("command", full);
    const last = progress("attack_path", 3, 8);
    await session.parent.saveAndPoll(
      nativeMessage(progressText(report)),
      progressReceipt(last, "outer"),
    );
    session.stream("command", full);
    expect(await session.reportedChanges()).toEqual([review, report, last]);
  });

  test("a completed tool receipt outranks a truncated earlier command that streams late", async () => {
    using session = await progressSession();
    await session.save("review", persistedCommandOutput);
    await session.parent.saveAndPoll(progressReceipt(report));
    session.stream("review", commandOutput(text));
    expect(await session.reportedChanges()).toEqual([report]);
  });

  test("a command with an unfinished quote cannot supersede a later saved count", async () => {
    using session = await progressSession();
    session.stream("'unfinished", review);
    const later = progress("validation", 4, 8);
    await session.parent.save(responseMessage(progressText(later)));
    await session.save("different", review);
    expect(await session.finish()).toEqual(later);
  });

  test("quoted arguments identify a delayed command in a series of repeated completions", async () => {
    const argv = ["/tool with spaces", "a b", "it's", "C:\\work"];
    const display = `'/tool with spaces' 'a b' 'it'"'"'s' 'C:\\work'`;
    using session = await progressSession();
    session.stream(display, review);
    session.stream(display, report);
    const rows = [review, report, review].map((p, i) => {
      const row = nativeCommand(argv, progressText(p), "item-" + i);
      Object.assign(row.payload, {
        started_at_ms: [20, 10, 30][i],
        completed_at_ms: 40 + i,
      });
      return row;
    });
    await session.parent.saveAndPoll(...rows);
    await session.parent.save(progressReceipt(report));
    expect(await session.reportedChanges()).toEqual([
      review,
      report,
      review,
      report,
    ]);
  });

  test.each([940, 944])(
    "a custom tool reporting %p files replaces the estimate of 942 before review",
    async (total) => {
      using session = await progressSession({ initialScope: 942 });
      const input = (p: ScanProgress) =>
        output("custom_tool_call_output", [
          { type: "input_text", text: "Script completed\nOutput:" },
          { type: "input_text", text: progressText(p) },
        ]);
      const scope = inventory(total);
      const reviewed = progress("discovery", 49, total);
      const next = progress("validation", 49, total);
      await session.parent.saveAndPoll(input(scope), input(reviewed));
      await session.worker.saveAndPoll(progressReceipt(reviewed));
      await session.parent.save(
        input(next),
        input(inventory(total + 1)),
        input(progress("discovery", 50, total + 1)),
      );
      expect(await session.reportedChanges()).toEqual([scope, reviewed, next]);
    },
  );
});

describe("missed callbacks and overlapping session reads", () => {
  const previous = progress("discovery", 8, 8);
  const latest = progress("validation", 8, 8);

  test.each([
    ["legacy", legacyMessage],
    ["native", nativeMessage],
  ] as const)(
    "a %s message after a missing callback still matches its saved position",
    async (_, message) => {
      const before = progressText(previous);
      const review = progressText(latest);
      using session = await progressSession();
      await session.parent.save(message(before), responseMessage(before));
      {
        await using _read = await session.pauseRead();
        await session.parent.save(message(review), responseMessage(review));
        session.deliver(completedMessage("review", review));
      }
      expect(await session.finish()).toEqual(latest);
    },
  );

  test("the later of two identical completions matches after the first callback is lost", async () => {
    using session = await progressSession();
    await session.save("first", previous);
    await session.saveAndStream("second", latest);
    await session.saveAndStream("first", previous);
    expect(await session.reportedChanges()).toEqual([latest, previous]);
  });

  test.each([true, false])(
    "a missing command callback before a worker tie preserves the parent phase (worker first: %p)",
    async (workerFirst) => {
      using session = await progressSession({ workerFirst });
      await session.worker.save(progressReceipt(progress("attack_path", 8, 8)));
      await session.save("review", previous);
      {
        await using _read = await session.pauseRead();
        await session.saveAndStream("review", latest);
      }
      expect(await session.finish()).toEqual(latest);
    },
  );

  test("a delayed worker copy keeps the phase announced by the parent", async () => {
    const text = progressText([previous, latest]);
    using session = await progressSession();
    await session.worker.saveAndPoll(legacyMessage(text));
    session.deliver(
      completedMessage("review", progressText(progress("attack_path", 8, 8))),
    );
    await session.worker.save(responseMessage(text));
    expect(await session.reportedChanges()).toEqual([
      progress("preflight", 8, 8),
      progress("attack_path", 8, 8),
    ]);
  });

  test("recovering a truncated scope uncaps the sum of two worker shards", async () => {
    const parent = progress("validation", 6, 6);
    using session = await progressSession({ initialScope: 6 });
    await session.save("scope", persistedCommandOutput);
    await session.parent.saveAndPoll(progressReceipt(parent));
    await session.worker.saveAndPoll(
      progressReceipt(progress("discovery", 4, 4)),
    );
    const other = await session.newWorker("other");
    await other.saveAndPoll(progressReceipt(progress("attack_path", 5, 5)));
    expect(session.latest).toEqual(parent);
    session.stream("scope", commandOutput(progressText(inventory(10))));
    expect(await session.finish()).toEqual(progress("validation", 9, 10));
  });

  const worker = (n: number) => progressReceipt(progress("attack_path", n, 9));
  test.each([true, false])(
    "a snapshot taken before expansion never restores the smaller total (worker first: %p)",
    async (workerFirst) => {
      using session = await progressSession({ workerFirst });
      await session.save("before", inventory(8));
      await session.worker.save(worker(5));
      {
        await using _read = await session.pauseRead();
        await session.saveAndStream("after", inventory(9));
      }
      await session.poll();
      const review = progress("validation", 5, 9);
      await session.saveAndStream("review", review);
      await session.worker.save(worker(6));
      expect(await session.reportedChanges()).toEqual([
        inventory(9),
        progress("discovery", 5, 9),
        review,
        progress("validation", 6, 9),
      ]);
    },
  );

  test("a delayed completion for a larger scope yields to a saved shrink before the worker advances", async () => {
    using session = await progressSession({ workerFirst: true });
    await session.save("before", inventory(9));
    await session.save("after", inventory(8));
    await session.worker.save(worker(5));
    {
      await using _read = await session.pauseRead();
      session.stream("before [redacted]", inventory(9));
    }
    await session.poll();
    const review = progress("validation", 5, 8);
    await session.saveAndStream("review", review);
    await session.worker.save(worker(6));
    expect(await session.finish()).toEqual(review);
  });
});

describe("matching delayed review commands", () => {
  const first = progress("attack_path", 1, 8);
  const review = progress("validation", 1, 8);
  const report = progress("reporting", 1, 8);
  const preview = commandWithPreview(progressText(review));

  test.each([
    ["review", report],
    ["review [redacted]", review],
  ] as const)(
    "waits for evidence of a repeated %s before reporting a later phase",
    async (display, beforeMatch) => {
      using session = await progressSession();
      await session.save("other", review);
      await session.save("review", first);
      session.stream(display, review);
      expect(await session.poll()).toEqual(review);
      await session.parent.save(progressReceipt(review));
      await session.save("review", review);
      expect(await session.poll()).toEqual(review);
      await session.save("review", report);
      await session.parent.save(progressReceipt(report));
      expect(await session.poll()).toEqual(beforeMatch);
      await session.saveAndStream("end", "done");
      expect(await session.poll()).toEqual(report);
      const next = progress("reporting", 2, 8);
      await session.parent.save(progressReceipt(next));
      expect(await session.finish()).toEqual(next);
    },
  );

  test.each([
    ["review", report],
    ["review [redacted]", review],
  ] as const)(
    "distinguishes %s from another command with the same truncated preview",
    async (display, expected) => {
      using session = await progressSession();
      await session.save("review", preview.saved);
      await session.save("report", report);
      await session.save("other", preview.saved);
      session.stream(display, preview.full);
      await session.saveAndStream("end", "done");
      expect(await session.finish()).toEqual(expected);
    },
  );

  test("a saved prefix cannot hide the later live phase omitted from its preview", async () => {
    using session = await progressSession();
    const preview = commandWithPreview(
      progressText(review),
      progressText(first),
    );
    await session.save("prior", progress("discovery", 1, 8));
    await session.save("review", preview.saved);
    session.stream("review", preview.full);
    await session.poll();
    await session.saveAndStream("end", "done");
    await session.finish();
    expect(session.updates.slice(1)).toEqual([first, review]);
  });

  test("a delayed read of a previous review cannot roll back a truncated live phase", async () => {
    using session = await progressSession();
    await session.save("first", first);
    {
      await using _read = await session.pauseRead();
      await session.save("review", preview.saved);
      session.stream("review [redacted]", preview.full);
    }
    await session.finish();
    expect(session.updates.slice(1)).toEqual([review]);
  });
});

describe("scope of workers after a live inventory", () => {
  const scope = inventory(9);
  const review = progress("validation", 1, 9);
  const preview = commandWithPreview(progressText(scope));
  const worker = progressReceipt(progress("discovery", 2, 9));

  test.each(["inventory", "inventory [redacted]"])(
    "a rejected zero after review leaves the worker in the scope of %s",
    async (display) => {
      using session = await progressSession();
      await session.saveAndStream("old", inventory(8));
      await session.save("inventory", preview.saved);
      session.stream(display, preview.full);
      await session.saveAndStream("review", review);
      await session.saveAndStream("ignored", inventory(10));
      expect(await session.poll()).toEqual(review);
      await session.worker.save(worker);
      expect(await session.finish()).toEqual(progress("validation", 2, 9));
    },
  );

  test("an ordinary completion after a truncated inventory keeps the worker eligible", async () => {
    using session = await progressSession();
    await session.saveAndStream("old", inventory(8));
    await session.save("inventory", preview.saved);
    session.stream("inventory [redacted]", preview.full);
    await session.saveAndStream("end", "done");
    expect(await session.poll()).toEqual(scope);
    await session.worker.save(worker);
    expect(await session.finish()).toEqual(progress("discovery", 2, 9));
  });
});

describe("resolving outstanding inventories", () => {
  const large = inventory(9);
  const small = inventory(8);
  const worker = progressReceipt(progress("attack_path", 5, 9));
  const counted = progress("discovery", 5, 9);

  test.each([
    ["unchanged", small],
    ["different", large],
  ] as const)(
    "reserves saved copies for two live commands when the hidden output is %s",
    async (middle, expected) => {
      using session = await progressSession();
      const prefix = progressText(large);
      const first = commandWithPreview("unchanged".repeat(32), prefix);
      session.stream("displayed", first.full);
      session.stream(
        "displayed",
        commandWithPreview(middle.repeat(32), prefix).full,
      );
      session.stream("anchor", "done");
      await session.save("original", first.full);
      await session.save("original", first.saved);
      await session.save("later", small);
      await session.save("anchor", "done");
      expect(await session.finish()).toEqual(expected);
    },
  );

  test("a later larger scope admits a worker only after matching the repeated smaller inventory", async () => {
    using session = await progressSession();
    session.stream("first", small);
    session.stream("middle displayed", large);
    session.stream("latest", small);
    await session.save("first", small);
    await session.poll();
    await session.save("middle", large);
    await session.worker.save(worker);
    expect(await session.poll()).toEqual(small);
    await session.save("latest", small);
    await session.save("newer", large);
    expect(await session.finish()).toEqual(counted);
  });

  test("an anchor arriving during close confirms the inventory omitted from a saved command", async () => {
    using session = await progressSession({ workerFirst: true });
    const preview = commandWithPreview(progressText(large));
    await session.save("previous", small);
    await session.save("original", preview.saved);
    await session.save("anchor", "done");
    await session.worker.save(worker);
    {
      await using _read = await session.pauseRead();
      session.stream("redacted", preview.full);
      session.stream("anchor", "done");
    }
    expect(await session.finish()).toEqual(counted);
  });

  test("a later exact anchor places an old live inventory before the next saved shrink", async () => {
    using session = await progressSession();
    await session.save("original", large);
    await session.worker.save(worker);
    {
      await using _read = await session.pauseRead();
      session.stream("redacted", large);
    }
    expect(session.latest).toEqual(counted);
    await session.saveAndStream("anchor", "done");
    await session.save("newer", small);
    expect(await session.poll()).toEqual(small);
    await session.worker.save(progressReceipt(progress("attack_path", 6, 9)));
    expect(await session.finish()).toEqual(small);
  });

  test("matching the anchor in a later poll keeps a raw copy from undoing the shrink", async () => {
    using session = await progressSession();
    await session.save("original", large);
    await session.parent.save(progressReceipt(large));
    session.stream("original changed", large);
    await session.save("final", small);
    await session.poll();
    await session.save("anchor", "done");
    session.stream("final changed", small);
    {
      await using _read = await session.pauseRead();
      session.stream("anchor", "done");
    }
    await session.worker.save(progressReceipt(progress("attack_path", 5, 8)));
    expect(await session.finish()).toEqual(progress("discovery", 5, 8));
  });

  test("a later command shrinking and restoring scope preserves the worker count", async () => {
    using session = await progressSession();
    await session.save("original", large);
    session.stream("redacted", large);
    await session.worker.saveAndPoll(worker);
    expect(session.latest).toEqual(counted);
    await session.save("rescope", [small, large]);
    await session.poll();
    await session.worker.save(progressReceipt(progress("attack_path", 6, 9)));
    expect(await session.finish()).toEqual(progress("discovery", 6, 9));
  });

  test("a zero-count phase between inventories preserves worker eligibility when scope returns", async () => {
    using session = await progressSession();
    await session.save("original", large);
    session.stream("redacted", large);
    await session.poll();
    const phase = progress("threat_model", 0, 9);
    await session.save("phase", phase);
    await session.worker.save(worker);
    {
      await using _read = await session.pauseRead();
      session.stream("phase displayed", phase);
    }
    await session.save("smaller", small);
    await session.save("restored", large);
    expect(await session.finish()).toEqual(progress("threat_model", 5, 9));
  });

  test("duplicate inventory copies preserve the newest saved phase when an earlier review streams", async () => {
    using session = await progressSession();
    const first = progress("attack_path", 3, 8);
    const latest = progress("validation", 3, 8);
    const text = progressText(inventory(8));
    await session.parent.save(responseMessage(text), nativeMessage(text));
    await session.save("earlier", first);
    await session.save("later", latest);
    session.stream("unsaved", progress("discovery", 3, 8));
    await session.poll();
    expect(await session.poll()).toEqual(latest);
    session.stream("earlier", first);
    expect(session.latest).toEqual(latest);
    expect(await session.finish()).toEqual(latest);
  });

  test("an exact anchor received during close separates workers in the new scope from the old one", async () => {
    using session = await progressSession({ workerFirst: true });
    const pending = progress("validation", 0, 8);
    await session.save("original", large);
    await session.save("shrink", [small, pending]);
    await session.save("anchor", "done");
    await session.worker.save(worker);
    {
      await using _read = await session.pauseRead();
      session.stream("redacted", large);
      session.stream("anchor", "done");
    }
    await session.poll();
    await session.worker.save(progressReceipt(progress("attack_path", 6, 9)));
    const other = await session.newWorker("eligible");
    await other.save(progressReceipt(progress("attack_path", 2, 8)));
    expect(await session.finish()).toEqual(progress("validation", 2, 8));
  });

  test("an inventory rejected after a worker increment can still confirm a saved shrink", async () => {
    using session = await progressSession({ workerFirst: true });
    await session.save("original", large);
    await session.save("shrink", inventory(7));
    await session.parent.save(progressReceipt(inventory(7)));
    await session.worker.save(progressReceipt(progress("attack_path", 5, 5)));
    {
      await using _read = await session.pauseRead();
      session.stream("redacted", large);
    }
    expect(session.latest).toEqual(counted);
    session.stream("shrink", inventory(7));
    expect(await session.finish()).toEqual(progress("discovery", 5, 7));
  });

  test("a zero-count phase cannot restore the old scope during close", async () => {
    using session = await progressSession({ workerFirst: true });
    await session.save("scope", inventory(5));
    await session.worker.save(progressReceipt(progress("attack_path", 3, 8)));
    {
      await using _read = await session.pauseRead();
      await session.saveAndStream("phase", progress("threat_model", 0, 8));
    }
    expect(await session.finish()).toEqual(inventory(5));
  });

  test("a smaller live scope survives a partial saved row and a worker from the older scope", async () => {
    using session = await progressSession();
    await session.save("original", large);
    const line =
      jsonLines([nativeCommand("shrink", progressText(small))]) + "\n";
    await appendFile(session.parentPath, line.slice(0, 30));
    session.stream("redacted", large);
    session.stream("shrink", small);
    await session.worker.saveAndPoll(worker);
    await appendFile(session.parentPath, line.slice(30));
    await session.finish();
    expect(session.updates.slice(1)).toEqual([large, small]);
  });

  test("a delayed phase omitted by truncation survives a rejected inventory", async () => {
    using session = await progressSession();
    const first = progress("discovery", 3, 9);
    const review = progress("validation", 3, 9);
    const preview = commandWithPreview(progressText(review));
    await session.saveAndStream("inventory", large);
    await session.poll();
    session.stream("unmatched", first);
    await session.parent.save(responseMessage(progressText(first)));
    await session.save("review", preview.saved);
    await session.parent.saveAndPoll(
      responseMessage(progressText(large)),
      nativeMessage(progressText(large)),
    );
    session.stream("review", preview.full);
    expect(session.latest).toEqual(review);
    expect(await session.finish()).toEqual(review);
  });
});

describe("worker counts and parent phases at inventory changes", () => {
  const scope = inventory(10);
  const preview = commandWithPreview(progressText(scope));
  const review = progress("validation", 8, 9);

  test("a tied worker keeps its contribution when another shard advances the parent count", async () => {
    using session = await progressSession({ initialScope: 9 });
    session.stream("review", review);
    await session.worker.saveAndPoll(
      progressReceipt(progress("discovery", 8, 8)),
    );
    const report = progress("reporting", 8, 9);
    await session.parent.saveAndPoll(progressReceipt(report));
    const extra = await session.newWorker("extra");
    await extra.save(progressReceipt(progress("attack_path", 1, 1)));
    await session.finish();
    expect(session.updates.slice(1)).toEqual([
      review,
      report,
      progress("reporting", 9, 9),
    ]);
  });

  test("a newly eligible worker adds its files to the existing shard after a recovered scope increase", async () => {
    using session = await progressSession({ initialScope: 9 });
    const other = await session.newWorker("accepted-worker");
    await session.save("scope", preview.saved);
    const review = progress("validation", 4, 9);
    await session.parent.saveAndPoll(progressReceipt(review));
    await session.worker.saveAndPoll(
      progressReceipt(progress("discovery", 3, 10)),
    );
    await other.saveAndPoll(progressReceipt(progress("attack_path", 3, 3)));
    expect(session.latest).toEqual(review);
    session.stream("scope", preview.full);
    expect(await session.finish()).toEqual(progress("validation", 6, 10));
  });

  test.each([8, 9])(
    "a worker reporting %p files keeps the parent phase after a scope increase",
    async (count) => {
      using session = await progressSession({ initialScope: 9 });
      await session.save("scope", preview.saved);
      await session.parent.saveAndPoll(progressReceipt(review));
      await session.worker.saveAndPoll(
        progressReceipt(progress("attack_path", count, 10)),
      );
      await session.parent.save(progressReceipt(review));
      expect(session.latest).toEqual(review);
      session.stream("scope", preview.full);
      await session.finish();
      expect(session.updates.slice(1)).toEqual([
        review,
        progress("validation", count, 10),
      ]);
    },
  );

  test("a worker increment after a stale preview keeps the live total", async () => {
    using session = await progressSession();
    session.stream("old", commandOutput(progressText(inventory(8))));
    session.stream("new", preview.full);
    await session.parent.save(responseMessage(progressText(inventory(8))));
    await session.poll();
    await session.worker.saveAndPoll(
      progressReceipt(progress("attack_path", 1, 1)),
    );
    const done = progress("validation", 2, 10);
    await session.parent.save(progressReceipt(done));
    await session.finish();
    expect(session.updates.slice(2)).toEqual([
      scope,
      progress("discovery", 1, 10),
      done,
    ]);
  });

  test("marker-free copies of a message keep a stale receipt before the truncated inventory", async () => {
    using session = await progressSession();
    const text = "Continuing";
    await session.parent.saveAndPoll(legacyMessage(text), nativeMessage(text));
    session.deliver(completedMessage("first", text));
    session.stream("scope", preview.full);
    session.deliver(completedMessage("second", text));
    await session.parent.save(progressReceipt(inventory(8)));
    await session.save("scope", preview.saved);
    await session.parent.saveAndPoll(nativeMessage(text));
    const done = progress("validation", 2, 10);
    await session.parent.save(progressReceipt(done));
    await session.finish();
    expect(session.updates.slice(1)).toEqual([scope, done]);
  });
});

describe("inventory with missing parent callbacks", () => {
  test("saved inventory followed by two zero-count phases uses the later phase", async () => {
    using session = await progressSession();
    const earlier = progress("validation", 0, 5);
    const later = progress("reporting", 0, 5);
    await session.save("scope", inventory(5));
    await session.save("earlier", earlier);
    await session.save("later", later);
    session.stream("displayed earlier", earlier);
    await session.saveAndStream("anchor", "done");
    await session.poll();
    await session.worker.save(progressReceipt(progress("attack_path", 6, 8)));
    expect(await session.finish()).toEqual(later);
  });

  test("restores a repeated inventory saved beyond the latest displayed command", async () => {
    using session = await progressSession();
    await session.worker.saveAndPoll(
      progressReceipt(progress("attack_path", 2, 5)),
    );
    await session.save("first", inventory(9));
    session.stream("displayed first", inventory(9));
    await session.poll();
    await session.save("second", inventory(8));
    session.stream("displayed second", inventory(8));
    await session.poll();
    await session.save("repeat", inventory(9));
    await session.saveAndStream("anchor", "done");
    expect(await session.finish()).toEqual(progress("preflight", 2, 9));
  });

  test("a delayed saved copy can repeat a live inventory after an intervening shrink", async () => {
    using session = await progressSession();
    const original = inventory(9);
    await session.saveAndStream("first", original);
    session.stream("displayed last", original);
    await session.save("middle", inventory(5));
    await session.poll();
    await session.save("last", original);
    await session.poll();
    await session.saveAndStream("anchor", "done");
    await session.poll();
    await session.worker.save(progressReceipt(progress("attack_path", 5, 9)));
    expect(await session.finish()).toEqual(progress("discovery", 5, 9));
  });
});

describe("new live progress after dropped callbacks", () => {
  const larger = inventory(9);
  const smaller = inventory(8);
  const worker = progressReceipt(progress("attack_path", 5, 9));
  const reviewed = progress("discovery", 5, 9);

  test.each([
    ["growth", larger, smaller, reviewed],
    ["shrink", smaller, larger, smaller],
  ] as const)(
    "an unsaved scope %s can repeat the output of an older saved command",
    async (_, current, saved, expected) => {
      using session = await progressSession();
      await session.save("old", current);
      await session.save("later", saved);
      session.stream("new", current);
      await session.poll();
      await session.worker.save(worker);
      expect(await session.finish()).toEqual(expected);
    },
  );

  test.each([false, true])(
    "an unsaved phase can repeat a command before a later saved phase (already polled: %p)",
    async (polled) => {
      using session = await progressSession();
      const validation = progress("validation", 3, 8);
      await session.save("old", validation);
      await session.save("later", progress("reporting", 3, 8));
      if (polled) await session.poll();
      session.stream("new", validation);
      expect(await session.finish()).toEqual(validation);
    },
  );

  test.each([
    ["a complete row", larger, smaller, 0, reviewed],
    ["the end of a partial row", smaller, larger, 50, smaller],
  ] as const)(
    "%s appended during close precedes the new live command",
    async (_, current, older, split, expected) => {
      using session = await progressSession();
      await session.save("old", current);
      const row =
        jsonLines([nativeCommand("older", progressText(older), "older")]) +
        "\n";
      await appendFile(session.parentPath, row.slice(0, split));
      {
        await using _read = await session.pauseRead();
        await appendFile(session.parentPath, row.slice(split));
        session.stream("new", current);
      }
      await session.poll();
      await session.worker.save(worker);
      expect(await session.finish()).toEqual(expected);
    },
  );

  test("delayed callbacks for both saved corrections retire the earlier scope", async () => {
    using session = await progressSession();
    await session.save("middle", smaller);
    await session.save("corrected", inventory(5));
    await session.save("repeat", inventory(5));
    await session.poll();
    session.stream("middle displayed", smaller);
    session.stream("corrected", inventory(5));
    session.stream("repeat", inventory(5));
    await session.poll();
    await session.worker.save(progressReceipt(progress("attack_path", 6, 8)));
    expect(await session.finish()).toEqual(inventory(5));
  });

  test("a saved tool receipt confirms the correction after a delayed scope increase", async () => {
    using session = await progressSession();
    await session.save("growth", larger);
    await session.save("corrected", inventory(5));
    await session.parent.saveAndPoll(progressReceipt(inventory(5)));
    session.stream("growth displayed", larger);
    session.stream("corrected", inventory(5));
    await session.poll();
    await session.worker.save(worker);
    expect(await session.finish()).toEqual(inventory(5));
  });

  test("changed command displays can replace previously reported worker coverage in a larger scope", async () => {
    using session = await progressSession();
    await session.saveAndStream("first", larger);
    await session.worker.saveAndPoll(worker);
    expect(session.latest).toEqual(reviewed);
    const review = progress("validation", 1, 8);
    await session.save("corrected", smaller);
    await session.save("review", review);
    session.stream("corrected displayed", smaller);
    session.stream("review displayed", review);
    expect(await session.finish()).toEqual(review);
  });
});

describe("recovering progress after a scope change", () => {
  test("a native copy of an earlier response preserves the newer scope", async () => {
    using session = await progressSession();
    const original = progressText(inventory(8));
    await session.parent.saveAndPoll(responseMessage(original));
    session.stream("displayed", inventory(6));
    await session.save("smaller", inventory(6));
    await session.save("larger", inventory(9));
    await session.parent.save(nativeMessage(original));
    const review = progress("validation", 1, 6);
    await session.saveAndStream("review", review);
    expect(await session.finish()).toEqual(progress("validation", 1, 9));
  });

  test("reconsiders oversized worker coverage once the scope grows", async () => {
    using session = await progressSession({ workerFirst: false });
    await session.worker.save(
      progressReceipt(progress("attack_path", 1, 7)),
      progressReceipt(progress("attack_path", 4, 7)),
      progressReceipt(progress("attack_path", 2, 7)),
    );
    await session.save("smaller", inventory(5));
    await session.poll();
    const phase = progress("threat_model", 0, 5);
    session.stream("phase", phase);
    session.stream("final", inventory(9));
    await session.save("old", progress("validation", 0, 5));
    session.stream("anchor", "done");
    await session.poll();
    await session.save("phase", phase);
    await session.poll();
    await session.save("final", inventory(9));
    await session.save("anchor", "done");
    expect(await session.finish()).toEqual(progress("discovery", 4, 9));
  });

  test.each(["same poll", "next poll"])(
    "a zero-count phase cannot block a larger inventory located in the %s",
    async (when) => {
      using session = await progressSession();
      await session.save("initial", inventory(8));
      await session.poll();
      await session.save("old", progress("threat_model", 0, 8));
      await session.save("inventory", inventory(9));
      await session.save("anchor", "done");
      session.stream("displayed inventory", inventory(9));
      if (when === "next poll") await session.poll();
      session.stream("anchor", "done");
      await session.poll();
      await session.worker.save(progressReceipt(progress("attack_path", 5, 9)));
      expect(await session.finish()).toEqual(progress("discovery", 5, 9));
    },
  );

  test("an unlocated phase can repeat at the same count after a different phase", async () => {
    using session = await progressSession();
    const report = progress("reporting", 2, 8);
    await session.saveAndStream("first", report);
    await session.poll();
    session.stream("displayed last", report);
    await session.save("middle", progress("validation", 2, 8));
    await session.poll();
    await session.save("last", report);
    await session.saveAndStream("anchor", "done");
    expect(await session.finish()).toEqual(report);
  });

  test.each(["together", "separately"])(
    "a live inventory keeps its scope when its matching phase and anchor arrive %s",
    async (when) => {
      using session = await progressSession();
      await session.save("first", inventory(9));
      await session.poll();
      const phase = progress("validation", 0, 9);
      session.stream("phase", phase);
      session.stream("displayed scope", inventory(6));
      await session.save("intermediate", progress("threat_model", 0, 9));
      await session.poll();
      await session.save("phase", phase);
      await session.save("last", inventory(6));
      if (when === "separately") await session.poll();
      await session.saveAndStream("anchor", "done");
      await session.poll();
      await session.worker.save(progressReceipt(progress("attack_path", 5, 9)));
      expect(await session.finish()).toEqual(inventory(6));
    },
  );

  test("a restored scope holds through the delayed saved copy of a report", async () => {
    using session = await progressSession();
    const scope = inventory(5);
    const report = progress("reporting", 2, 5);
    await session.saveAndStream("scope", scope);
    await session.save("phase", progress("threat_model", 0, 5));
    await session.poll();
    await session.save("growth", inventory(9));
    session.stream("report", report);
    session.stream("anchor", "done");
    await session.save("restored", scope);
    await session.poll();
    await session.save("report", report);
    await session.save("anchor", "done");
    await session.poll();
    await session.worker.save(progressReceipt(progress("attack_path", 3, 6)));
    expect(await session.finish()).toEqual(report);
  });
});

describe("matching parent commands at a scope boundary", () => {
  const markers = [inventory(8), progress("threat_model", 0, 8)];
  const review = progress("validation", 1, 5);
  const worker = progressReceipt(progress("attack_path", 6, 8));

  test.each(["parent first", "worker first", "late worker"])(
    "resolves a smaller inventory on the first matched review (%s)",
    async (source) => {
      const lateWorker = source === "late worker";
      using session = await progressSession({
        workerFirst: source !== "parent first",
      });
      session.stream("displayed", markers);
      await session.save("original", markers);
      await session.save("scope", inventory(5));
      await session.save("review", review);
      await session.save("anchor", "done");
      if (lateWorker) await session.poll();
      session.stream("anchor", "done");
      await session.worker.save(worker);
      expect(await session.finish()).toEqual(review);
    },
  );

  test.each([
    ["original", review],
    ["displayed", progress("preflight", 6, 8)],
  ] as const)(
    "a truncated %s command releases prior worker coverage only when matched",
    async (command, expected) => {
      using session = await progressSession();
      await session.worker.saveAndPoll(worker);
      session.stream(command, commandOutput(progressText(markers)));
      await session.save("original", persistedCommandOutput);
      await session.save("scope", inventory(5));
      await session.save("review", review);
      await session.saveAndStream("anchor", "done");
      expect(await session.finish()).toEqual(expected);
    },
  );

  test("a late matching report supersedes a saved review at equal coverage", async () => {
    using session = await progressSession();
    const report = progress("reporting", 3, 5);
    session.stream("scope", inventory(5));
    session.stream("report", report);
    await session.save("scope", inventory(5));
    await session.save("review", progress("validation", 3, 5));
    await session.poll();
    await session.save("report", report);
    expect(await session.finish()).toEqual(report);
  });
});

describe("progress after recovering an earlier inventory", () => {
  const scope = inventory(5);
  const oversized = progress("validation", 2, 8);

  test.each([
    ["matching commands", "review", oversized, oversized],
    ["omitted callback", "displayed review", null, oversized],
    ["unsaved output", "displayed review", oversized, null],
    [
      "truncated output",
      "displayed review",
      commandOutput(progressText(oversized)),
      persistedCommandOutput,
    ],
  ] as const)(
    "withdraws review outside the recovered scope (%s)",
    async (_, first, streamed, saved) => {
      using session = await progressSession();
      session.stream(first, oversized);
      session.stream("scope", scope);
      if (streamed !== null) session.stream("last", streamed);
      expect(session.latest).toEqual(oversized);

      await session.save("initial", scope);
      await session.save("review", oversized);
      await session.save("scope", scope);
      if (saved !== null) await session.save("last", saved);
      expect(await session.finish()).toEqual(scope);
    },
  );

  test("keeps the worker's eligible count when the parent count is withdrawn", async () => {
    using session = await progressSession();
    session.stream("displayed", oversized);
    session.stream("scope", scope);
    session.stream("last", oversized);
    await session.worker.saveAndPoll(
      progressReceipt(progress("attack_path", 1, 5)),
    );

    await session.save("initial", scope);
    await session.save("review", oversized);
    await session.save("scope", scope);
    await session.save("last", oversized);
    expect(await session.finish()).toEqual(progress("validation", 1, 5));
  });

  test("publishes the first recovered scope when registration omitted it", async () => {
    using session = await progressSession({ initialScope: null });
    const review = progress("validation", 3, 5);
    await session.save("inventory", scope);
    await session.saveAndStream("review", review);
    expect(await session.poll()).toEqual(review);

    await session.worker.save(progressReceipt(progress("attack_path", 4, 6)));
    expect(await session.finish()).toEqual(review);
  });

  const growth = commandOutput(progressText(inventory(10)));

  test.each([
    ["truncated", persistedCommandOutput],
    ["complete", growth],
  ])(
    "admits reporting under a streamed inventory after reading a %s saved command",
    async (_, saved) => {
      using session = await progressSession();
      await session.save("original", saved);
      await session.poll();
      session.stream("displayed", growth);
      const complete = progress("reporting", 10, 10);
      await session.parent.save(progressReceipt(complete));
      expect(await session.finish()).toEqual(complete);
    },
  );

  test("the review after a truncated inventory uses the expanded scope", async () => {
    using session = await progressSession();
    await session.save("original", persistedCommandOutput);
    session.stream("displayed", growth);
    await session.save("early", progress("discovery", 1, 8));
    const review = progress("validation", 6, 10);
    await session.saveAndStream("review", review);
    expect(await session.finish()).toEqual(review);
  });

  test("resolving a prior inventory preserves a later phase with zero completed files", async () => {
    using session = await progressSession();
    const first = progress("threat_model", 0, 6);
    const latest = progress("validation", 0, 6);
    session.stream("displayed inventory", inventory(6));
    await session.save("original", inventory(6));
    await session.saveAndStream("first", first);
    session.stream("displayed review", commandOutput(progressText(latest)));
    expect(await session.poll()).toEqual(latest);

    await session.save("review", persistedCommandOutput);
    await session.saveAndStream("anchor", "done");
    expect(await session.poll()).toEqual(latest);
    await session.worker.save(progressReceipt(progress("attack_path", 2, 6)));
    expect(await session.finish()).toEqual(progress("validation", 2, 6));
  });
});

describe("delayed inventory in a truncated command", () => {
  const older = commandOutput(progressText(inventory(9)));
  const scope = inventory(8);
  const { full: current, saved: preview } = commandWithPreview(
    progressText(progress("validation", 1, 8)),
    progressText(scope),
  );
  const report = progress("reporting", 1, 8);
  const worker = progressReceipt(progress("attack_path", 6, 9));

  test("publishes a saved inventory and review together when registration supplied no total", async () => {
    using session = await progressSession({ initialScope: null });
    const review = progress("validation", 1, 8);
    await session.save("review", [scope, review]);
    expect(await session.finish()).toEqual(review);
  });

  test.each(["current", "displayed current"])(
    "uses the visible prefix when the live command arrives as %s",
    async (name) => {
      using session = await progressSession();
      await session.save("old", persistedCommandOutput);
      await session.save("current", preview);
      await session.poll();
      await session.save("report", report);
      session.stream("displayed old", older);
      await session.poll();
      session.stream(name, current);
      session.stream("report", report);
      expect(await session.poll()).toEqual(report);

      await session.worker.save(worker);
      expect(await session.poll()).toEqual(report);
      const eligible = await session.newWorker("different-worker");
      await eligible.save(progressReceipt(progress("attack_path", 2, 8)));
      expect(await session.finish()).toEqual(progress("reporting", 2, 8));
    },
  );

  test.each(["repeated preview", "previous turn"])(
    "preserves the live scope when the prefix belongs to a %s",
    async (source) => {
      using session = await progressSession({ initialScope: null });
      await session.save("old", persistedCommandOutput);
      await session.save("current", preview);
      if (source === "repeated preview") await session.save("repeat", preview);
      expect(await session.poll()).toEqual(scope);
      if (source === "previous turn") session.beginTurn();

      await session.save("report", report);
      session.stream("displayed old", older);
      await session.poll();
      session.stream("displayed current", current);
      session.stream("report", report);
      expect(await session.poll()).toEqual(progress("reporting", 1, 9));
      await session.worker.save(worker);
      expect(await session.finish()).toEqual(progress("reporting", 6, 9));
    },
  );
});

describe("matching saved inventories to live progress", () => {
  test.each(["before", "after"])(
    "an inventory remains valid when the same output streams %s the saved copy",
    async (timing) => {
      using session = await progressSession();
      const markers = [progress("validation", 1, 9), inventory(9)];
      if (timing === "before") session.stream("displayed batch", markers);
      await session.save("batch", markers);
      expect(await session.poll()).toMatchObject({
        filesCompleted: 0,
        filesTotal: 9,
      });

      if (timing === "after") session.stream("displayed batch", markers);
      const done = progress("reporting", 9, 9);
      await session.saveAndStream("report", done);
      expect(await session.poll()).toEqual(done);
      await session.save("batch", markers);
      await session.save("late expansion", inventory(10));
      expect(await session.finish()).toEqual(done);
    },
  );

  const first = progress("validation", 1, 8);
  const last = progress("reporting", 3, 5);
  test("one matched review establishes the scope of a later unsaved message", async () => {
    using session = await progressSession();
    session.stream("first", first);
    session.deliver(completedMessage("latest", progressText(last)));
    await session.save("inventory", inventory(5));
    await session.save("first", first);
    expect(await session.poll()).toEqual(last);
    await session.saveAndStream("anchor", "done");
    await session.worker.save(progressReceipt(progress("attack_path", 5, 8)));
    expect(await session.finish()).toEqual(last);
  });

  test("retains the registered scope until an earlier inventory is ordered by a match", async () => {
    using session = await progressSession();
    session.stream("displayed first", first);
    session.stream("displayed latest", last);
    await session.save("inventory", inventory(5));
    await session.save("first", first);
    expect(await session.poll()).toEqual(progress("reporting", 3, 8));

    await session.saveAndStream("latest", last);
    expect(await session.finish()).toEqual(last);
  });

  test("a matched review preserves an independent unsaved inventory", async () => {
    using session = await progressSession();
    session.stream("independent", inventory(9));
    session.stream("first", first);
    session.stream("latest", last);
    await session.save("earlier", inventory(5));
    await session.save("first", first);
    expect(await session.poll()).toEqual(progress("reporting", 3, 9));
    await session.saveAndStream("anchor", "done");
    expect(await session.finish()).toEqual(progress("reporting", 3, 9));
  });
});

describe("review counts constrained by the preceding inventory", () => {
  const review = progress("validation", 3, 10);

  test.each(["in one poll", "across polls"])(
    "repeating an inventory cannot validate an oversized review %s",
    async (when) => {
      using session = await progressSession();
      session.stream("initial", inventory(10));
      session.stream("review", review);
      expect(session.latest).toEqual(review);
      await session.save("initial", inventory(10));
      await session.save("correction", inventory(8));
      await session.save("review", review);
      await session.save("repeat", inventory(10));
      if (when === "across polls") await session.poll();
      await session.saveAndStream("anchor", "done");
      await session.save("final", inventory(5));
      expect(await session.finish()).toEqual(inventory(5));
    },
  );

  test("rechecks the source scope after a poll provisionally locates review", async () => {
    using session = await progressSession();
    session.stream("initial", inventory(10));
    session.stream("displayed review", review);
    await session.save("initial", inventory(10));
    await session.save("correction", inventory(8));
    await session.poll();
    await session.save("review", review);
    await session.save("repeat", inventory(10));
    await session.poll();
    await session.saveAndStream("anchor", "done");
    await session.save("final", inventory(5));
    expect(await session.finish()).toEqual(inventory(5));
  });

  test("rejected coverage after review cannot displace a recovered inventory", async () => {
    using session = await progressSession();
    const prior = progress("validation", 3, 8);
    const rejected = progress("reporting", 4, 10);
    session.stream("displayed review", prior);
    session.stream("displayed report", rejected);
    await session.save("scope", inventory(5));
    await session.save("review", prior);
    await session.save("report", rejected);
    await session.saveAndStream("anchor", "done");
    await session.worker.save(progressReceipt(progress("attack_path", 2, 5)));
    expect(await session.finish()).toEqual(progress("discovery", 2, 5));
  });

  test.each(["streamed", "saved only"])(
    "uses a zero-count report after oversized review is ruled out (%s)",
    async (source) => {
      using session = await progressSession();
      const prior = progress("validation", 6, 8);
      const report = progress("reporting", 0, 3);
      await session.saveAndStream("initial", inventory(8));
      session.stream("displayed review", prior);
      if (source === "streamed") session.stream("displayed report", report);
      await session.save("scope", inventory(3));
      await session.save("review", prior);
      await session.save("report", report);
      await session.saveAndStream("anchor", "done");
      expect(await session.poll()).toEqual(report);
      await session.worker.save(progressReceipt(progress("attack_path", 2, 3)));
      expect(await session.finish()).toEqual(progress("reporting", 2, 3));
    },
  );

  const smallReview = progress("discovery", 1, 7);
  const largeReview = progress("threat_model", 9, 10);
  test.each([
    [6, "review", largeReview],
    [6, "displayed review", largeReview],
    [7, "review", smallReview],
  ] as const)(
    "within a scope of %d, only an eligible %s can block growth",
    async (size, name, expected) => {
      using session = await progressSession();
      session.stream(name, smallReview);
      await session.save("scope", inventory(size));
      await session.save("review", smallReview);
      await session.poll();
      await session.saveAndStream("growth", inventory(10));
      await session.poll();
      await session.saveAndStream("large review", largeReview);
      expect(await session.poll()).toEqual(expected);
      await session.worker.save(progressReceipt(progress("attack_path", 8, 9)));
      expect(await session.finish()).toEqual(expected);
    },
  );

  test.each(["", "displayed "])(
    "the %sreview freezes the intermediate scope between repeated inventories",
    async (prefix) => {
      using session = await progressSession();
      const report = progress("reporting", 3, 8);
      session.stream(prefix + "first", inventory(10));
      session.stream(prefix + "review", report);
      session.stream(prefix + "repeat", inventory(10));
      await session.save("first", inventory(10));
      await session.save("middle", inventory(8));
      await session.save("review", report);
      await session.save("repeat", inventory(10));
      await session.saveAndStream("anchor", "done");
      await session.poll();
      await session.worker.save(progressReceipt(progress("attack_path", 6, 9)));
      expect(await session.finish()).toEqual(report);
    },
  );

  test("a saved review corrects oversized counts from both parent and worker", async () => {
    using session = await progressSession();
    const late = progress("reporting", 6, 8);
    const valid = progress("validation", 3, 5);
    await session.worker.saveAndPoll(
      progressReceipt(progress("attack_path", 5, 8)),
    );
    session.stream("late inventory", inventory(5));
    await session.save("first inventory", inventory(5));
    session.stream("late review", late);
    await session.save("review", valid);
    expect(await session.poll()).toEqual(valid);
    await session.save("late inventory", inventory(5));
    await session.save("late review", late);
    expect(await session.finish()).toEqual(valid);
  });

  test.each([
    [5, progress("validation", 3, 5)],
    [8, progress("validation", 7, 8)],
  ] as const)(
    "a live inventory located after review preserves the reviewed scope of %d",
    async (size, expected) => {
      using session = await progressSession();
      await session.save("first", inventory(size));
      await session.save("review", progress("validation", 3, size));
      await session.save("late", inventory(5));
      await session.save("final", inventory(8));
      session.stream("displayed late", inventory(5));
      session.stream("final", inventory(8));
      await session.poll();
      await session.worker.save(progressReceipt(progress("attack_path", 7, 8)));
      expect(await session.finish()).toEqual(expected);
    },
  );
});

describe("marker order within truncated commands", () => {
  const review = progress("validation", 3, 9);
  const report = progress("reporting", 4, 9);

  test.each([
    [
      "between inventories",
      "displayed",
      [inventory(9), review, inventory(5)],
      report,
    ],
    ["after an exact inventory", "original", [inventory(9), review], report],
    [
      "before expansion",
      "displayed",
      [progress("validation", 3, 8), inventory(9)],
      progress("validation", 3, 8),
    ],
  ] as const)(
    "uses the scope in effect at review (%s)",
    async (_, name, markers, expected) => {
      using session = await progressSession();
      session.stream(name, commandOutput(progressText(markers)));
      await session.save("original", persistedCommandOutput);
      await session.poll();
      await session.saveAndStream("anchor", "done");
      await session.poll();
      await session.save("report", report);
      expect(await session.finish()).toEqual(expected);
    },
  );

  test("a subsequent review establishes the inventory from an omitted command marker", async () => {
    using session = await progressSession();
    session.stream("expanded", commandOutput(progressText(inventory(9))));
    session.stream("displayed review", review);
    await session.save("original", persistedCommandOutput);
    await session.save("review", review);
    await session.save("report", report);
    await session.saveAndStream("anchor", "done");
    expect(await session.finish()).toEqual(report);
  });

  test("later growth cannot precede review when both commands have identical truncated previews", async () => {
    using session = await progressSession();
    const review = progress("validation", 3, 8);
    session.stream(
      "early",
      commandOutput(progressText(progress("discovery", 1, 8))),
    );
    session.stream("late", commandOutput(progressText(inventory(9))));
    await session.save("first", persistedCommandOutput);
    await session.poll();
    await session.save("second", persistedCommandOutput);
    await session.poll();
    await session.saveAndStream("review", review);
    await session.poll();
    await session.save("report", report);
    expect(await session.finish()).toEqual(review);
  });
});

describe("ordering saved inventory by matching a live completion", () => {
  test.each([
    ["", progress("preflight", 7, 8)],
    ["displayed ", progress("validation", 7, 8)],
  ] as const)(
    "updates the worker phase only when a late %sreview has no exact saved match",
    async (prefix, expected) => {
      using session = await progressSession();
      await session.worker.saveAndPoll(
        progressReceipt(progress("attack_path", 7, 8)),
      );
      const review = progress("validation", 2, 5);
      await session.save("review", review);
      await session.save("late", inventory(5));
      await session.save("final", inventory(8));
      await session.poll();
      session.stream(prefix + "review", review);
      await session.poll();
      session.stream(prefix + "late", inventory(5));
      await session.poll();
      session.stream(prefix + "final", inventory(8));
      await session.saveAndStream("anchor", "done");
      expect(await session.finish()).toEqual(expected);
    },
  );

  test.each([
    [9, true],
    [5, true],
    [5, false],
  ] as const)(
    "a marker after a zero-count phase changes the scope to %d (late callback=%p)",
    async (total, late) => {
      using session = await progressSession();
      const markers = [progress("threat_model", 0, 8), inventory(total)];
      await session.save("old", inventory(8));
      await session.save("anchor", inventory(8));
      await session.save("current", markers);
      await session.poll();
      if (late) session.stream("displayed old", inventory(8));
      session.stream("anchor", inventory(8));
      await session.poll();
      session.stream("current", markers);
      expect(await session.finish()).toEqual(inventory(total));
    },
  );

  test("a later command locates an inventory from a missing message", async () => {
    using session = await progressSession();
    session.deliver(completedMessage("scope", progressText(inventory(10))));
    await session.saveAndStream("anchor", "done");
    await session.poll();
    const review = progress("validation", 9, 10);
    await session.save("review", review);
    expect(await session.finish()).toEqual(review);
  });
});

describe("rechecking inventory after matching a later command", () => {
  test("a dropped callback restores the smaller scope before an oversized review", async () => {
    using session = await progressSession();
    await session.saveAndStream("initial", inventory(8));
    await session.saveAndStream("expanded", inventory(10));
    await session.save("restored", inventory(8));
    const oversized = progress("validation", 3, 10);
    await session.save("review", oversized);
    await session.poll();
    session.stream("review", oversized);
    session.stream("new scope", inventory(10));
    const report = progress("reporting", 8, 10);
    session.stream("report", report);
    await session.save("new scope", inventory(10));
    await session.poll();
    await session.save("report", report);
    expect(await session.finish()).toEqual(report);
  });

  test.each([
    [5, progress("reporting", 4, 5)],
    [7, progress("reporting", 4, 4)],
  ] as const)(
    "an inventory hidden by truncation decides whether review for %d files can start",
    async (size, expected) => {
      using session = await progressSession();
      await session.save("old", persistedCommandOutput);
      await session.save("note", "done");
      session.stream(
        "displayed old",
        commandOutput(progressText(inventory(5))),
      );
      await session.save("review", progress("discovery", 3, size));
      await session.poll();

      session.stream("note", "done");
      session.stream("scope", inventory(4));
      const report = progress("reporting", 4, 4);
      session.stream("report", report);
      await session.save("scope", inventory(4));
      await session.save("report", report);
      expect(await session.finish()).toEqual(expected);
    },
  );

  test("matching a smaller inventory invalidates an intervening review for a larger scope", async () => {
    using session = await progressSession();
    const report = progress("reporting", 4, 4);
    await session.saveAndStream("old", inventory(5));
    session.stream("new", inventory(4));
    session.stream("report", report);
    await session.save("review", progress("discovery", 3, 7));
    await session.poll();
    await session.save("new", inventory(4));
    await session.save("report", report);
    expect(await session.finish()).toEqual(report);
  });

  test.each([6, 9])(
    "withdraws a provisional scope of %d once its saved command follows review",
    async (total) => {
      using session = await progressSession();
      await session.worker.saveAndPoll(
        progressReceipt(progress("attack_path", 2, 5)),
      );
      session.stream("inventory", inventory(total));
      await session.poll();
      const review = progress("validation", 3, 8);
      await session.save("review", review);
      await session.poll();
      await session.save("inventory", inventory(total));
      expect(await session.finish()).toEqual(review);
    },
  );

  test("saving a response copy preserves the scope set by its live message", async () => {
    using session = await progressSession();
    await session.parent.save(progressReceipt(inventory(5), "scope"));
    session.deliver(completedMessage("scope", progressText(inventory(6))));
    session.stream("review", progress("discovery", 1, 6));
    await session.parent.save(responseMessage(progressText(inventory(6))));
    await session.poll();
    const report = progress("reporting", 2, 6);
    await session.parent.save(progressReceipt(report, "report"));
    expect(await session.poll()).toEqual(report);
    const next = progress("reporting", 3, 6);
    await session.save("next", next);
    expect(await session.finish()).toEqual(next);
  });

  test.each(["before", "after"])(
    "an expansion saved %s the next poll cannot admit an earlier oversized native count",
    async (when) => {
      using session = await progressSession();
      const oversized = progress("validation", 9, 10);
      await session.saveAndStream("oversized", oversized);
      await session.poll();

      const batch = [inventory(10), progress("threat_model", 0, 8)];
      await session.worker.save(progressReceipt(progress("attack_path", 5, 5)));
      session.stream("batch", batch);
      if (when === "before") await session.save("batch", batch);
      await session.poll();
      session.stream("scope", inventory(8));
      if (when === "after") await session.save("batch", batch);
      session.stream("small count", progress("discovery", 3, 8));
      await session.save("scope", inventory(8));
      await session.save("small count", progress("discovery", 3, 8));
      expect(await session.finish()).toEqual(progress("threat_model", 5, 8));
    },
  );

  test("a review omitted by truncation blocks a later inventory when the commands are ordered", async () => {
    using session = await progressSession();
    await session.saveAndStream("initial", inventory(5));
    await session.poll();
    const review = progress("validation", 3, 5);
    const expansion = [inventory(8), progress("reporting", 3, 8)];
    session.stream("displayed review", commandOutput(progressText(review)));
    session.stream("later", expansion);
    await session.save("review", persistedCommandOutput);
    await session.save("later", expansion);
    expect(await session.finish()).toEqual(review);
  });

  test("a repeated review on either side of a late inventory retains its earlier scope", async () => {
    using session = await progressSession();
    const review = progress("attack_path", 6, 8);
    await session.saveAndStream("initial", inventory(8));
    await session.poll();
    await session.save("review", review);
    await session.saveAndStream("anchor", "done");
    await session.save("late", inventory(10));
    session.stream("displayed late", inventory(10));
    await session.save("last", review);
    session.stream("displayed last", review);
    await session.saveAndStream("after", "done");
    expect(await session.finish()).toEqual(review);
  });
});

describe("progress after a delayed scope correction", () => {
  test("a queued inventory cannot reopen a scope after a matched review", async () => {
    using session = await progressSession({ workerFirst: true });
    await session.save("initial", inventory(8));
    await session.poll();
    session.stream("displayed initial", inventory(8));
    await session.worker.saveAndPoll(
      progressReceipt(progress("attack_path", 4, 7)),
    );
    const review = progress("validation", 1, 5);
    await session.save("smaller", inventory(5));
    await session.poll();
    await session.save("review", review);
    await session.poll();
    await session.save("expansion", inventory(9));
    session.stream("review", review);
    session.stream("expansion", inventory(9));
    expect(await session.poll()).toEqual(review);
    const worker = await session.newWorker("in-scope");
    await worker.save(progressReceipt(progress("attack_path", 1, 5)));
    expect(await session.finish()).toEqual(review);
  });

  test("a complete command proves a smaller scope after an older truncated inventory", async () => {
    using session = await progressSession();
    session.stream("older", commandOutput(progressText(inventory(9))));
    await session.save("original", persistedCommandOutput);
    await session.poll();
    const review = progress("validation", 2, 5);
    await session.save("current", [inventory(5), review]);
    await session.poll();
    session.stream("displayed current", [inventory(5), review]);
    await session.saveAndStream("anchor", "done");
    expect(await session.finish()).toEqual(review);
  });

  test.each(["expansion", "displayed expansion"])(
    "the %s supersedes a truncated inventory despite a worker at equal coverage",
    async (name) => {
      using session = await progressSession();
      await session.worker.save(progressReceipt(progress("attack_path", 2, 5)));
      session.stream("displayed", commandOutput(progressText(inventory(5))));
      await session.save("initial", persistedCommandOutput);
      await session.poll();
      const batch = [inventory(8), progress("validation", 2, 5)];
      session.stream(name, batch);
      await session.save("expansion", batch);
      const report = progress("reporting", 5, 8);
      await session.saveAndStream("anchor", report);
      await session.poll();
      const next = progress("reporting", 6, 8);
      await session.save("next", next);
      expect(await session.finish()).toEqual(next);
    },
  );

  test("a report missing from its saved preview replaces an oversized worker", async () => {
    using session = await progressSession({ workerFirst: true });
    await session.save("initial", inventory(5));
    await session.poll();
    await session.worker.save(progressReceipt(progress("attack_path", 4, 5)));
    await session.save("scope", inventory(3));
    await session.poll();

    const review = progress("validation", 1, 3);
    await session.save("review", review);
    await session.poll();

    session.stream("displayed initial", inventory(5));
    await session.save("report", persistedCommandOutput);

    await session.save("anchor", "done");
    session.stream("displayed scope", inventory(3));
    session.stream("displayed review", review);
    const report = progress("reporting", 2, 3);
    session.stream("displayed report", commandOutput(progressText(report)));
    await session.poll();
    session.stream("anchor", "done");
    expect(await session.poll()).toEqual(report);
    await session.worker.save(progressReceipt(progress("attack_path", 4, 5)));
    expect(await session.finish()).toEqual(report);
  });

  test("later exact progress outranks a truncated report with the same count", async () => {
    using session = await progressSession();
    await session.save("initial", inventory(5));
    await session.worker.saveAndPoll(
      progressReceipt(progress("attack_path", 4, 5)),
    );
    await session.save("scope", inventory(3));
    session.stream("displayed scope", inventory(3));
    session.stream(
      "displayed old",
      commandOutput(progressText(progress("reporting", 2, 3))),
    );
    await session.save("old", persistedCommandOutput);
    const review = progress("validation", 2, 3);
    await session.saveAndStream("review", review);
    expect(await session.finish()).toEqual(review);
  });

  test("retains a scope and report from response-only rows after a native message is matched", async () => {
    using session = await progressSession();
    const initial = progressText(inventory(8));
    session.deliver(completedMessage("inventory", initial));
    await session.parent.saveAndPoll(responseMessage(initial));
    const report = progress("reporting", 3, 10);
    await session.parent.save(
      responseMessage(progressText(inventory(10))),
      responseMessage(progressText(report)),
    );
    expect(await session.poll()).toEqual(report);

    await session.parent.save(nativeMessage("Done.", "native"));
    session.deliver(completedMessage("anchor", "Done."));
    expect(await session.finish()).toEqual(report);
  });
});

describe("scope changes within a saved batch", () => {
  const scope = inventory(5);
  const oversized = progress("validation", 3, 8);
  const eligible = progress("validation", 3, 5);
  const final = progress("reporting", 2, 7);

  test.each([
    [8, final],
    [5, eligible],
  ] as const)(
    "a review for %d files prevents expansion only when the five-file inventory admits it",
    async (total, expected) => {
      using session = await progressSession({ workerFirst: false });
      await session.worker.save(progressReceipt(progress("attack_path", 6, 8)));
      await session.save("initial", scope);
      await session.save("review", progress("validation", 3, total));
      await session.poll();
      await session.save("expansion", inventory(7));
      await session.poll();
      await session.save("report", final);
      expect(await session.finish()).toEqual(expected);
    },
  );

  test("a message's later expansion cannot justify its earlier oversized count", async () => {
    using session = await progressSession();
    await session.saveAndStream("initial", scope);
    await session.poll();
    const report = progress("reporting", 2, 8);
    const text = progressText([oversized, inventory(8), report]);
    session.deliver(completedMessage("message", text));
    await session.parent.save(nativeMessage(text, "native"));
    expect(await session.finish()).toEqual(report);
  });

  test.each([
    ["unmatched review", undefined],
    ["review", progress("threat_model", 0, 5)],
  ] as const)(
    "a live %s becomes eligible when the saved inventory expands again",
    async (name, phase) => {
      using session = await progressSession();
      session.stream(name, oversized);
      await session.save("smaller", scope);
      if (phase) await session.save("zero", phase);
      await session.save("current", inventory(8));
      await session.poll();
      await session.save("review", oversized);
      await session.saveAndStream("anchor", "done");
      expect(await session.finish()).toEqual(oversized);
    },
  );

  test("a repeated zero marker in the truncated middle cannot erase intervening review", async () => {
    using session = await progressSession();
    const review = progress("validation", 3, 9);
    const { full, saved } = commandWithPreview(
      progressText([review, inventory(9)]),
      progressText(inventory(9)),
    );
    session.stream("original", full);
    await session.save("original", saved);
    await session.save("smaller", scope);
    await session.save("report", progress("reporting", 1, 5));
    await session.saveAndStream("anchor", "done");
    expect(await session.finish()).toEqual(review);
  });

  test("a changed command display still orders a review after the smaller inventory", async () => {
    using session = await progressSession();
    await session.saveAndStream("initial", inventory(8));
    await session.poll();
    const markers = [progress("threat_model", 0, 5), oversized];
    session.stream("displayed", markers);
    await session.save("scope", scope);
    await session.save("original", markers);
    const review = progress("validation", 2, 6);
    await session.save("growth", inventory(6));
    await session.save("review", review);
    await session.poll();
    await session.saveAndStream("anchor", "done");
    expect(await session.finish()).toEqual(review);
  });
});

describe("eligibility of individual markers in a command", () => {
  test.each(["original", "displayed"])(
    "rejects a late inventory in the %s command even if its review is ruled out",
    async (name) => {
      using session = await progressSession();
      await session.saveAndStream("initial", inventory(8));
      await session.poll();
      const first = progress("threat_model", 0, 5);
      const markers = [first, progress("validation", 3, 8), inventory(4)];
      session.stream(name, markers);
      await session.save("earlier", inventory(5));
      await session.save("original", markers);
      await session.saveAndStream("anchor", "done");
      expect(await session.finish()).toEqual(first);
    },
  );

  const zero = progress("validation", 0, 5);
  const oversized = progress("validation", 9, 10);
  test.each([
    ["both oversized", 8, oversized, inventory(5)],
    ["worker oversized", 8, zero, zero],
    ["worker in scope", 5, zero, progress("preflight", 5, 5)],
  ] as const)(
    "reconciles the last marker with prior worker coverage (%s)",
    async (_, workerTotal, last, expected) => {
      using session = await progressSession();
      await session.worker.saveAndPoll(
        progressReceipt(progress("attack_path", 5, workerTotal)),
      );
      const markers = [inventory(5), last];
      session.stream("displayed", markers);
      await session.poll();
      await session.save("original", markers);
      await session.saveAndStream("anchor", "done");
      expect(await session.finish()).toEqual(expected);
    },
  );

  test("an earlier saved expansion admits a previously oversized live review", async () => {
    using session = await progressSession();
    await session.saveAndStream("initial", inventory(8));
    await session.poll();
    session.stream("review", oversized);
    await session.save("expanded", inventory(10));
    await session.save("review", oversized);
    expect(await session.finish()).toEqual(oversized);
  });

  test("an inventory after review cannot block the next review under the original scope", async () => {
    using session = await progressSession();
    await session.saveAndStream("initial", inventory(8));
    await session.save("first", progress("discovery", 1, 8));
    await session.poll();
    await session.save("late", inventory(5));
    await session.poll();
    const review = progress("validation", 2, 8);
    await session.saveAndStream("review", review);
    expect(await session.finish()).toEqual(review);
  });
});

describe("command progress across successive polls", () => {
  const validation = progress("validation", 3, 8);
  const reporting = progress("reporting", 3, 8);
  const worker = progressReceipt(progress("attack_path", 5, 9));

  test("a later saved phase supersedes a callback matched by output across polls", async () => {
    using session = await progressSession();
    await session.save("review", validation);
    await session.save("anchor", "done");
    await session.poll();
    session.stream("review displayed", validation);
    session.stream("anchor", "done");
    await session.save("final", reporting);
    expect(await session.finish()).toEqual(reporting);
  });

  test.each([
    [
      "scope growth",
      "first displayed",
      inventory(8),
      inventory(9),
      progress("discovery", 5, 9),
    ],
    ["scope shrink", "first", inventory(9), inventory(8), inventory(8)],
  ] as const)(
    "%s supersedes an earlier command whose saved output omitted progress",
    async (_, display, earlier, later, expected) => {
      using session = await progressSession({ workerFirst: true });
      const preview = commandWithPreview(progressText(earlier));
      await session.save("first", preview.saved);
      await session.save("anchor", "done");
      await session.poll();
      session.stream(display, preview.full);
      session.stream("anchor", "done");
      await session.save("final", later);
      await session.worker.save(worker);
      expect(await session.finish()).toEqual(expected);
    },
  );

  test.each(["repeat", "repeat displayed"])(
    "a repeated phase streamed as %s can be saved two polls later",
    async (display) => {
      using session = await progressSession();
      await session.saveAndStream("first", validation);
      await session.poll();
      session.stream(display, validation);
      await session.poll();
      await session.save("middle", reporting);
      await session.poll();
      await session.save("repeat", validation);
      await session.saveAndStream("anchor", "done");
      expect(await session.finish()).toEqual(validation);
    },
  );

  test.each([
    ["first", "repeat"],
    ["first displayed", "repeat displayed"],
  ])(
    "scope repeated by %s then %s excludes workers from an intervening larger scope",
    async (first, repeat) => {
      using session = await progressSession();
      await session.save("first", inventory(8));
      session.stream(first, inventory(8));
      await session.poll();
      session.stream(repeat, inventory(8));
      await session.poll();
      await session.save("middle", inventory(9));
      await session.poll();
      await session.save("repeat", inventory(8));
      await session.poll();
      await session.worker.save(worker);
      expect(await session.finish()).toEqual(inventory(8));
    },
  );
});

test.each([false, true])(
  "restores saved scope after a delayed live inventory fails the API count guard (workers first: %p)",
  async (workerFirst) => {
    const initial = progressText(inventory(8));
    const larger = progressText(inventory(9));
    using session = await progressSession({ workerFirst });
    await session.parent.save(nativeCommand("initial", initial, "initial"));
    session.deliver(
      completedCommand("initial changed", initial, "live-initial"),
    );
    await session.poll();
    await session.parent.save(
      nativeCommand("larger", larger, "larger"),
      nativeCommand("final", initial, "final"),
    );
    await session.worker.saveAndPoll(
      progressReceipt(progress("attack_path", 5, 9), "worker-progress"),
    );
    expect(session.latest).toEqual(inventory(8));
    session.deliver(completedCommand("larger changed", larger, "live-larger"));
    await session.poll();
    expect(session.latest).toEqual(progress("discovery", 5, 9));
    session.deliver(completedCommand("final", initial, "live-final"));

    expect(await session.finish()).toEqual(inventory(8));
  },
);

test.each([false, true])(
  "recovers worker coverage when a newer saved inventory returns to a live total (changed=%p)",
  async (changed) => {
    const initial = progressText(inventory(9));
    const receipt = (completed: number) =>
      progressReceipt(
        progress("attack_path", completed, 9),
        `worker-${completed}`,
      );
    const accepted = progress("discovery", 5, 9);
    using session = await progressSession();
    await session.parent.save(
      nativeCommand(nativeArgv, initial, "initial-nine"),
    );
    session.deliver(
      completedCommand(commandDisplay(changed), initial, "item_initial_nine"),
    );
    await session.worker.saveAndPoll(receipt(5));
    expect(session.latest).toEqual(accepted);
    const text = "Inventory batch finished.";
    await session.parent.save(nativeMessage(text, "inventory-anchor"));
    session.deliver(completedMessage("item_anchor", text));
    await session.parent.saveAndPoll(
      nativeCommand("later-eight", progressText(inventory(8)), "later-eight"),
    );
    expect(session.latest).toEqual(inventory(8));
    await session.parent.saveAndPoll(
      nativeCommand("latest-nine", initial, "latest-nine"),
    );
    expect(session.latest).toEqual(accepted);
    await session.worker.save(receipt(6));

    expect(await session.finish()).toEqual(progress("discovery", 6, 9));
  },
);

test("matches a progress command after an identical retained non-progress completion", async () => {
  const native = (id: string) =>
    nativeCommand("scan-inventory", persistedCommandOutput, id);
  using session = await progressSession();
  await session.parent.saveAndPoll(
    native("first-command"),
    customToolOutput(
      progressMarker("threat_model", 0, 8),
      "prior-tool-progress",
    ),
  );
  session.deliver(
    completedCommand(
      "scan-inventory",
      commandOutput("no progress marker"),
      "command-0",
    ),
    completedCommand(
      "scan-inventory",
      commandOutput(progressMarker("discovery", 0, 9)),
      "command-1",
    ),
  );
  await session.parent.save(
    native("second-command"),
    customToolOutput(progressMarker("discovery", 1, 9)),
  );

  expect(await session.finish()).toEqual(scanProgress("discovery", 1, 9));
});

test("preserves fresh worker receipts after another shard advances", async () => {
  using session = await progressSession();
  const first = await session.newWorker("worker-first");
  const second = await session.newWorker("worker-second");
  const receipt = (completed: number) =>
    customToolOutput(progressMarker("validation", completed, 2), "first");
  await first.saveAndPoll(receipt(1));
  await second.saveAndPoll({
    type: "response_item",
    payload: {
      type: "function_call_output",
      call_id: "second",
      output: progressMarker("attack_path", 1, 6),
    },
  });
  // Repeated and stale receipts from the first worker must preserve its
  // contribution when the second worker advances.
  // The first worker can still report a larger count with the same call ID.
  await first.saveAndPoll(receipt(1));
  await first.saveAndPoll(receipt(0));
  await second.saveAndPoll(
    progressReceipt(progress("attack_path", 2, 6), "second"),
  );
  await first.saveAndPoll(receipt(2));

  await session.finish();
  const { updates } = session;
  expect(updates).toEqual([
    progress("preflight", 0, 8),
    progress("preflight", 1, 8),
    progress("preflight", 2, 8),
    progress("preflight", 3, 8),
    progress("preflight", 4, 8),
  ]);
});

test("a deferred expansion supersedes an older truncated bound before later workers report", async () => {
  using session = await progressSession({ workerFirst: true });
  const report = (count: number) => progress("reporting", count, 8);
  await session.worker.save(progressReceipt(progress("attack_path", 2, 5)));
  session.stream(
    "initial displayed",
    commandOutput(progressText(inventory(5))),
  );
  await session.save("initial", persistedCommandOutput);
  await session.poll();
  const expansion = [inventory(8), progress("validation", 2, 8)];
  session.stream("expansion displayed", expansion);
  await session.save("expansion", expansion);
  await session.saveAndStream("anchor", report(5));
  await session.poll();
  await session.save("report", report(6));
  expect(await session.poll()).toEqual(report(6));
  await session.worker.save(progressReceipt(progress("attack_path", 9, 10)));
  expect(await session.poll()).toEqual(report(6));
  await session.save("followup", report(7));
  expect(await session.poll()).toEqual(report(7));
  const second = await session.newWorker("second-worker");
  await second.save(progressReceipt(progress("attack_path", 8, 8)));
  expect(await session.finish()).toEqual(report(8));
});
