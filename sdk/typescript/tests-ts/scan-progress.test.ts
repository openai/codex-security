import { expect, mock, test } from "bun:test";
import {
  ScanProgressTracker,
  deepScanProgressFromWorkbench,
  scanProgressFromWorkbench,
  type DeepScanProgress,
  type SavedScanProgress,
} from "../src/scan-progress.js";

const reviews = { completed: 0, active: 2, maximum: 40 };
const coverage = { filesTotal: 8, closedRows: 11, worklistRows: 13 };
const state = { phase: "discovery", coverage, independentReviews: reviews };
const response = (progress: unknown) => ({ scan: { progress } });

test("each observer receives changes to its own workbench projection", async () => {
  let progress = {};
  const saved: SavedScanProgress[] = [];
  const deep: DeepScanProgress[] = [];
  const tracker = new ScanProgressTracker({
    read: async () => response(progress),
    onProgress: (value) => saved.push(value),
    onDeepProgress(value) {
      deep.push({ ...value });
      // Editing an observer's copy must not change which receipts look new.
      value.active = 0;
    },
  });
  async function poll(update = {}) {
    progress = { ...progress, ...update };
    await tracker.refresh();
  }
  await poll();
  await poll({
    phase: "preflight",
    coverage: { filesTotal: null, closedRows: 0, worklistRows: 0 },
  });
  await poll(state);
  await poll();
  await poll({ coverage: { ...coverage, closedRows: 12 } });
  await poll({ phase: "validation" });
  const changes = [
    { ...reviews, active: 0 },
    { ...reviews, active: 0, completed: 2 },
    { completed: 2, active: 0, maximum: 5 },
  ];
  for (const update of changes) await poll({ independentReviews: update });
  const final = { completed: 2, active: 0, maximum: 5 };
  const reducing = { ...final, consolidating: true };
  const reviewing = { ...final, consolidating: false };
  for (const update of [reviewing, reducing, reducing, reviewing])
    await poll({ independentReviews: update });
  expect(saved).toEqual([
    {
      phase: "preflight",
      filesTotal: null,
      reviewItems: { completed: 0, total: 0 },
    },
    {
      phase: "discovery",
      filesTotal: 8,
      reviewItems: { completed: 11, total: 13 },
    },
    {
      phase: "discovery",
      filesTotal: 8,
      reviewItems: { completed: 12, total: 13 },
    },
    {
      phase: "validation",
      filesTotal: 8,
      reviewItems: { completed: 12, total: 13 },
    },
  ]);
  expect(deep).toEqual([reviews, ...changes, reviewing, reducing, reviewing]);
});

test.each([
  { ...state, phase: "unknown" },
  { ...state, coverage: { ...coverage, closedRows: -1 } },
  { ...state, coverage: { ...coverage, closedRows: 14 } },
])("rejects invalid review items or phase %p", (progress) => {
  expect(() => scanProgressFromWorkbench(response(progress))).toThrow(
    "invalid scan progress",
  );
});

test.each([
  { completed: -1 },
  { active: "two" },
  { maximum: 0 },
  { consolidating: "false" },
  { consolidating: null },
])("rejects invalid Deep review counts or flag %p", (values) => {
  expect(() =>
    deepScanProgressFromWorkbench(
      response({ independentReviews: { ...reviews, ...values } }),
    ),
  ).toThrow("invalid Deep Scan progress");
});

test("an absent workbench scan has neither progress projection", () => {
  expect(scanProgressFromWorkbench({})).toBeNull();
  expect(deepScanProgressFromWorkbench({ scan: {} })).toBeNull();
});

test.each(["receipt", "error"])(
  "stop aborts the shared poll before a late %s",
  async (late) => {
    const pending = Promise.withResolvers<unknown>();
    const read = mock((_signal: AbortSignal) => pending.promise);
    const notify = mock();
    const tracker = new ScanProgressTracker({
      read,
      onProgress: notify,
      onDeepProgress: notify,
      onError: notify,
    });
    tracker.start();
    const joined = tracker.refresh();
    tracker.stop();
    expect(read.mock.calls[0]![0].aborted).toBe(true);
    if (late === "receipt") pending.resolve(response(state));
    else pending.reject(new Error("poll aborted"));
    await joined;
    tracker.start();
    await tracker.refresh();
    expect(read).toHaveBeenCalledTimes(1);
    expect(notify).not.toHaveBeenCalled();
  },
);

test("stopping from the saved progress observer prevents a subsequent Deep notification", async () => {
  const notified: string[] = [];
  const tracker = new ScanProgressTracker({
    read: async () => response(state),
    onProgress: () => {
      notified.push("saved");
      tracker.stop();
    },
    onDeepProgress: () => notified.push("deep"),
  });
  await tracker.refresh();
  expect(notified).toEqual(["saved"]);
});

test.each(["throws", "rejects"])(
  "shares a reentrant poll and retries after its reader %s",
  async (failure) => {
    const reason = new Error("workbench unavailable");
    const errors: unknown[] = [];
    const seen: string[] = [];
    let first = true;
    let reentrant: Promise<void> | undefined;
    const tracker = new ScanProgressTracker({
      read() {
        if (!first) return Promise.resolve(response(state));
        first = false;
        reentrant = tracker.refresh();
        if (failure === "throws") throw reason;
        return Promise.reject(reason);
      },
      onError: (error) => errors.push(error),
      onProgress: (update) => seen.push(update.phase),
    });
    tracker.start();
    try {
      const poll = tracker.refresh();
      await expect(poll).rejects.toBe(reason);
      expect(reentrant).toBe(poll);
      await tracker.refresh();
      expect(errors).toEqual([reason]);
      expect(seen).toEqual(["discovery"]);
    } finally {
      tracker.stop();
    }
  },
);
