import { afterEach, describe, expect, jest, mock, test } from "bun:test";
import { startHeadDriftMonitor } from "../src/target-drift.js";
import { repositoryRevision } from "../src/targets.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { git } from "./git-fixture.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures("target-drift-");
afterEach(cleanup);

describe("head drift monitor", () => {
  test.each(["stop", "abort"] as const)(
    "%s cancels an in-flight revision read",
    async (operation) => {
      const parent = new AbortController();
      const started = Promise.withResolvers<AbortSignal>();
      const revision = Promise.withResolvers<string>();
      const onDrift = mock();
      const stop = startHeadDriftMonitor({
        expectedRevision: "before",
        signal: parent.signal,
        readRevision: (signal) => {
          started.resolve(signal);
          return revision.promise;
        },
        onDrift,
      });
      try {
        const signal = await started.promise;
        const reason = new Error("Scan cancellation");
        if (operation === "abort") {
          parent.abort(reason);
          expect(signal.reason).toBe(reason);
        } else {
          stop();
          expect(signal.aborted).toBe(true);
          expect(parent.signal.aborted).toBe(false);
        }
        revision.resolve("after");
        await revision.promise;
        expect(onDrift).not.toHaveBeenCalled();
      } finally {
        stop();
      }
    },
  );

  test("retries failed reads without overlapping them and ignores observer failure", async () => {
    const parent = new AbortController();
    jest.useFakeTimers();
    const first = Promise.withResolvers<string | null>();
    const revisions = [first.promise, null, "before", "after"];
    let reads = 0;
    let warnings = 0;
    const stop = startHeadDriftMonitor({
      expectedRevision: "before",
      signal: parent.signal,
      readRevision: () => Promise.resolve(revisions[reads++]!),
      onDrift: () => {
        warnings++;
        throw new Error("Synthetic observer failure");
      },
    });
    try {
      jest.advanceTimersByTime(5_000);
      expect(reads).toBe(1);
      first.reject(new Error("Synthetic transient Git failure"));
      await Promise.resolve();
      const nextPoll = async () => {
        jest.advanceTimersByTime(1_000);
        await Promise.resolve();
      };
      await nextPoll(); // Missing revision.
      await nextPoll(); // Unchanged revision.
      expect(warnings).toBe(0);
      await nextPoll(); // Changed revision.
      jest.advanceTimersByTime(5_000);
      expect(reads).toBe(4);
      expect(warnings).toBe(1);
    } finally {
      stop();
      jest.useRealTimers();
    }
  });

  test("warns after a real Git HEAD change", async () => {
    const repository = await temporaryDirectory();
    git(repository, "init", "-q");
    const commit = () =>
      git(repository, "commit", "--allow-empty", "-qm", "Change revision");
    commit();
    const expectedRevision = git(repository, "rev-parse", "HEAD");
    const warned = Promise.withResolvers<void>();
    const stop = startHeadDriftMonitor({
      expectedRevision,
      readRevision: (signal) => repositoryRevision(repository, signal),
      signal: new AbortController().signal,
      onDrift: () => warned.resolve(),
    });
    try {
      commit();
      await warned.promise;
    } finally {
      stop();
    }
  });
});
