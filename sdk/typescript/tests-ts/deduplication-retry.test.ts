import { runTestInSubprocess } from "./support/test-subprocess.js";
import * as timers from "node:timers/promises";
import { afterEach, expect, jest, mock, spyOn, test } from "bun:test";
import { waitForRetry } from "../src/deduplication/retry.js";
import { FindingsClient } from "../src/findings-client.js";

const maximumDelay = 2_147_483_647;
const now = Date.UTC(2030, 0, 1);

afterEach(() => {
  mock.restore();
  jest.useRealTimers();
});

function retryClock(signal?: AbortSignal) {
  jest.useFakeTimers({ now });
  const timer = spyOn(timers, "setTimeout");
  return {
    expectDelays(delays: readonly number[]) {
      expect(timer.mock.calls.map(([delay]) => delay)).toEqual([...delays]);
      for (const [, , options] of timer.mock.calls) {
        expect(options?.signal).toBe(signal);
      }
    },
    async advance(delay: number) {
      jest.advanceTimersByTime(delay);
      await timers.setImmediate();
    },
  };
}

for (const [delay, intervals] of [
  [0, [0]],
  [100, [100]],
  [maximumDelay, [maximumDelay]],
  [maximumDelay + 1, [maximumDelay, 1]],
  [2 * maximumDelay, [maximumDelay, maximumDelay]],
  [2 * maximumDelay + 123, [maximumDelay, maximumDelay, 123]],
] as const) {
  const name = `waits for the full ${delay}ms using supported timers`;
  test(name, async () => {
    if (runTestInSubprocess(import.meta.path, name)) return;

    const clock = retryClock();
    const completed = mock();
    const waiting = waitForRetry(delay).then(completed);
    await timers.setImmediate();
    for (const [index, interval] of intervals.entries()) {
      expect(completed).not.toHaveBeenCalled();
      clock.expectDelays(intervals.slice(0, index + 1));
      await clock.advance(interval);
    }
    clock.expectDelays(intervals);
    expect(completed).toHaveBeenCalledTimes(1);
    await waiting;
  });
}

for (const [stage, intervals] of [
  ["before waiting", []],
  ["first interval", [maximumDelay]],
  ["later interval", [maximumDelay, maximumDelay]],
] as const) {
  const name = `preserves cancellation during ${stage}`;
  test(name, async () => {
    if (runTestInSubprocess(import.meta.path, name)) return;

    const controller = new AbortController();
    const clock = retryClock(controller.signal);
    const reason = new Error("Synthetic retry cancellation");
    if (stage === "before waiting") controller.abort(reason);
    const waiting = waitForRetry(
      2 * maximumDelay + 123,
      controller.signal,
    ).catch((error: unknown) => error);
    if (stage === "later interval") await clock.advance(maximumDelay);
    clock.expectDelays(intervals);
    controller.abort(reason);
    expect(await waiting).toBe(reason);
    clock.expectDelays(intervals);
  });
}

for (const kind of ["seconds", "HTTP date", "cancelled seconds"]) {
  const name = `honors a long Retry-After in ${kind} before another request`;
  test(name, async () => {
    if (runTestInSubprocess(import.meta.path, name)) return;

    const controller = new AbortController();
    const clock = retryClock(controller.signal);
    const retryAfter =
      kind === "HTTP date"
        ? new Date(now + 2_147_484_000).toUTCString()
        : "2147484";
    const request = mock(async () =>
      Response.json({
        finding: { findingId: "synthetic" },
        potentialDuplicates: [],
      }),
    ).mockResolvedValueOnce(
      new Response("busy", {
        status: 429,
        headers: { "Retry-After": retryAfter },
      }),
    );
    const client = new FindingsClient(
      "http://synthetic.test",
      controller.signal,
      request,
      { random: () => 0 },
    );
    const result = client
      .potentialDuplicates("synthetic", {
        repositoryId: "synthetic-repository",
      })
      .catch((error: unknown) => error);
    await timers.setImmediate();
    expect(request).toHaveBeenCalledTimes(1);
    clock.expectDelays([maximumDelay]);
    await clock.advance(maximumDelay);
    expect(request).toHaveBeenCalledTimes(1);
    clock.expectDelays([maximumDelay, 353]);
    if (kind === "cancelled seconds") {
      const reason = new Error("Synthetic request cancellation");
      controller.abort(reason);
      expect(await result).toBe(reason);
      expect(request).toHaveBeenCalledTimes(1);
    } else {
      await clock.advance(353);
      expect(request).toHaveBeenCalledTimes(2);
      expect(await result).toMatchObject({
        finding: { findingId: "synthetic" },
      });
    }
  });
}
