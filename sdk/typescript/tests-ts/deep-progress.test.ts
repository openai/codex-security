import { once } from "node:events";
import { describe, expect, test, mock } from "bun:test";
import {
  ScanProgressTracker,
  deepScanProgressFromWorkbench,
  type DeepScanProgress,
} from "../src/scan-progress.js";

function workbenchResult(independentReviews?: unknown) {
  return { scan: { progress: { independentReviews } } };
}

describe("Deep Scan progress", () => {
  test("waits for the coordinator to create independent-review state", () => {
    expect(deepScanProgressFromWorkbench(workbenchResult())).toBeNull();
  });

  test.each([
    { completed: -1, active: 0, maximum: 40 },
    { completed: 0, active: 0, maximum: 0 },
    { completed: 0, active: "two", maximum: 40 },
    { completed: 2, active: 0, maximum: 40, consolidating: "false" },
    { completed: 2, active: 0, maximum: 40, consolidating: null },
  ])("rejects invalid workbench progress %#", (independentReviews) => {
    expect(() =>
      deepScanProgressFromWorkbench(workbenchResult(independentReviews)),
    ).toThrow("invalid Deep Scan progress");
  });

  test("emits a change in any review count or consolidation state once", async () => {
    const counts = { completed: 1, active: 0, maximum: 40 };
    const ready = { ...counts, consolidating: false };
    const updates = [
      { completed: 0, active: 1, maximum: 20 },
      { completed: 1, active: 1, maximum: 20 },
      { completed: 1, active: 0, maximum: 20 },
      counts,
      ready,
      { ...counts, consolidating: true },
      ready,
    ];
    let stored: DeepScanProgress | undefined;
    const progress: DeepScanProgress[] = [];
    const tracker = new ScanProgressTracker({
      read: async () => workbenchResult(stored),
      onDeepProgress: (update) => {
        progress.push({ ...update });
        // Consumer edits must leave the next poll's comparison intact.
        update.completed++;
      },
    });
    await tracker.refresh();
    for (const update of updates) {
      stored = update;
      await tracker.refresh();
      await tracker.refresh();
    }
    tracker.stop();
    expect(progress).toEqual(updates);
  });

  test("does not queue or await stalled polls during stop", async () => {
    const onDeepProgress = mock(() => {});
    const started = Promise.withResolvers<void>();
    const read = mock(async (signal: AbortSignal) => {
      started.resolve();
      await once(signal, "abort");
      return workbenchResult({ completed: 1, active: 0, maximum: 40 });
    });
    const tracker = new ScanProgressTracker({ read, onDeepProgress });

    const first = tracker.refresh();
    await started.promise;
    const second = tracker.refresh();
    tracker.stop();
    await Promise.all([first, second]);

    await tracker.refresh();
    expect(read).toHaveBeenCalledTimes(1);
    expect(read.mock.calls[0]![0].aborted).toBe(true);
    expect(onDeepProgress).not.toHaveBeenCalled();
  });
});
