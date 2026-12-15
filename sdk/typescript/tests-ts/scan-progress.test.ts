import { expect, jest, mock, test } from "bun:test";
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

test("overlapping polls report a failed read only once", async () => {
  jest.useFakeTimers();
  const pending = Promise.withResolvers<unknown>();
  const read = mock(() => pending.promise);
  const onError = mock();
  const tracker = new ScanProgressTracker({ read, onError });
  try {
    tracker.start();
    jest.advanceTimersToNextTimer();
    jest.advanceTimersToNextTimer();
    expect(read).toHaveBeenCalledTimes(1);
    const error = new Error("workbench unavailable");
    pending.reject(error);
    await expect(tracker.refresh()).rejects.toBe(error);
    expect(onError.mock.calls).toEqual([[error]]);
  } finally {
    tracker.stop();
    jest.useRealTimers();
  }
});

test.each(["throw", "reject"])(
  "recovers on the next refresh after a progress read fails (%s)",
  async (failure) => {
    const error = new Error("workbench unavailable");
    const read = mock(async () => savedProgress("validation", 13, 13));
    read.mockImplementationOnce(() => {
      if (failure === "throw") throw error;
      return Promise.reject(error);
    });
    const onProgress = mock();
    const tracker = new ScanProgressTracker({ read, onProgress });
    await expect(tracker.refresh()).rejects.toBe(error);
    await tracker.refresh();
    expect(onProgress.mock.calls).toMatchObject([[{ phase: "validation" }]]);
  },
);
