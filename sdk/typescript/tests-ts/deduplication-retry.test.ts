import { legacyFindings } from "./plugin-root.js";
import * as timers from "node:timers/promises";
import { expect, spyOn, test } from "bun:test";
import { runTestInSubprocess } from "./support/test-subprocess.js";

const name =
  "long Retry-After waits for each interval and can cancel the last one";
test(name, async () => {
  if (runTestInSubprocess(import.meta.path, name)) return;
  const maximum = 2_147_483_647;
  const now = Date.UTC(2030, 0, 1);
  using _clock = spyOn(Date, "now").mockReturnValue(now);
  const controller = new AbortController();
  const reason = new Error("Canceled");
  const events: (number | string)[] = [];
  const wait = timers.setTimeout;
  using _delay = spyOn(timers, "setTimeout").mockImplementation(
    async (ms, value, options) => {
      events.push(ms!);
      expect(options?.signal).toBe(controller.signal);
      const pending = wait(0, value, options);
      if (ms === 353) controller.abort(reason);
      const result = await pending;
      events.push("elapsed");
      return result;
    },
  );
  const { waitForRetry } = await import("../src/deduplication/retry.js");
  const { FindingsClient } = await import("../src/findings-client.js");
  await expect(waitForRetry(0, AbortSignal.abort(reason))).rejects.toBe(reason);
  await waitForRetry(maximum, controller.signal);
  expect(events.splice(0)).toEqual([maximum, "elapsed"]);

  const busy = (delay: string) =>
    new Response("busy", { status: 429, headers: { "Retry-After": delay } });
  const neighborhood = {
    finding: (await legacyFindings()).findings[0]!,
    potentialDuplicates: [],
  };
  const responses = [
    busy(new Date(now + 4_294_968_000).toUTCString()),
    Response.json(neighborhood),
    busy("2147484"),
  ];
  const client = new FindingsClient(
    "http://synthetic.test",
    controller.signal,
    async () => {
      events.push("request");
      return responses.shift()!;
    },
  );
  const lookup = () =>
    client.potentialDuplicates(neighborhood.finding.findingId, {
      repositoryId: "repo",
    });
  expect(await lookup()).toMatchObject(neighborhood);
  expect(events.splice(0)).toEqual([
    "request",
    maximum,
    "elapsed",
    maximum,
    "elapsed",
    706,
    "elapsed",
    "request",
  ]);
  await expect(lookup()).rejects.toBe(reason);
  expect(events).toEqual(["request", maximum, "elapsed", 353]);
});
