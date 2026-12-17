import { expect, mock, spyOn, test } from "bun:test";
import {
  ScanProgressTracker,
  scanProgressFromWorkbench,
  type SavedScanProgress,
} from "../src/scan-progress.js";

function savedProgress(
  phase: string,
  completed: number,
  total: number,
  filesTotal: number | null = 8,
) {
  return {
    scan: {
      progress: {
        phase,
        coverage: { filesTotal, closedRows: completed, worklistRows: total },
      },
    },
  };
}

test("saved progress keeps review items distinct from files", () => {
  expect(
    scanProgressFromWorkbench(savedProgress("validation", 11, 13)),
  ).toEqual({
    phase: "validation",
    filesTotal: 8,
    reviewItems: { completed: 11, total: 13 },
  });
  expect(
    scanProgressFromWorkbench(savedProgress("preflight", 0, 0, null)),
  ).toEqual({
    phase: "preflight",
    filesTotal: null,
    reviewItems: { completed: 0, total: 0 },
  });
  expect(scanProgressFromWorkbench({})).toBeNull();
});

test.each([
  ["unknown", 0, 13],
  ["discovery", -1, 13],
  ["discovery", 14, 13],
] as const)(
  "rejects invalid saved progress (%s, %p/%p)",
  (phase, completed, total) => {
    expect(() =>
      scanProgressFromWorkbench(savedProgress(phase, completed, total)),
    ).toThrow("invalid scan progress");
  },
);

test("publishes saved phase and count changes without model progress markers", async () => {
  const snapshots = [
    {},
    savedProgress("discovery", 1, 13),
    savedProgress("discovery", 1, 13),
    savedProgress("discovery", 2, 13),
    savedProgress("validation", 2, 13),
  ];
  const updates: SavedScanProgress[] = [];
  const read = mock(async () => snapshots.shift());
  const tracker = new ScanProgressTracker({
    read,
    onProgress: (update) => updates.push(update),
  });
  for (let index = 0; index < 5; index++) await tracker.refresh();
  expect(
    updates.map(({ phase, reviewItems }) => [phase, reviewItems.completed]),
  ).toEqual([
    ["discovery", 1],
    ["discovery", 2],
    ["validation", 2],
  ]);
  tracker.stop();
  await tracker.refresh();
  expect(read).toHaveBeenCalledTimes(5);
});

test.each(["throw", "reject"])(
  "reports one error for overlapping polls and recovers (%s)",
  async (failure) => {
    const error = new Error("workbench unavailable");
    const read = mock(async () => savedProgress("validation", 13, 13));
    read.mockImplementationOnce(() => {
      if (failure === "throw") throw error;
      return Promise.reject(error);
    });
    const onProgress = mock();
    const onError = mock();
    const tracker = new ScanProgressTracker({ read, onProgress, onError });
    using timer = spyOn(globalThis, "setInterval");
    tracker.start();
    try {
      const [tick] = timer.mock.calls[0]!;
      tick();
      await expect(tracker.refresh()).rejects.toBe(error);
      expect(onError.mock.calls).toEqual([[error]]);
      tick();
      expect(read).toHaveBeenCalledTimes(2);
      await tracker.refresh();
      expect(onProgress.mock.calls).toMatchObject([[{ phase: "validation" }]]);
    } finally {
      tracker.stop();
    }
  },
);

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
    if (late === "receipt") pending.resolve(savedProgress("discovery", 1, 3));
    else pending.reject(new Error("poll aborted"));
    await joined;
    tracker.start();
    await tracker.refresh();
    expect(read).toHaveBeenCalledTimes(1);
    expect(notify).not.toHaveBeenCalled();
  },
);
