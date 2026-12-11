import assert from "node:assert/strict";
import { setImmediate } from "node:timers/promises";
import { after, test } from "node:test";
import type { DeepScanLogEvent } from "../src/deep-scan/types.js";
import {
  coordinatorFixture,
  startCoordinator,
  FakeExecutor,
  runCoordinator,
  temporaryDirectories,
} from "./deep_scan_coordinator_fixture.ts";

after(() => temporaryDirectories.cleanup());

function brokenLogger(events: DeepScanLogEvent[]) {
  const error = new Error("optional log sink unavailable");
  return (event: DeepScanLogEvent) => {
    events.push(event);
    if (
      event.event === "discovery_accepted" ||
      event.event === "coordinator_cleanup_settled"
    )
      return Promise.reject(error);
    throw error;
  };
}

test("throwing and rejecting loggers allow the scan to finish", async () => {
  const { fixture, store } = await coordinatorFixture();
  const executor = new FakeExecutor({
    discoveryCandidateId: "candidate-1",
  });
  const events: DeepScanLogEvent[] = [];
  const terminal = await runCoordinator(fixture, store, executor, {
    log: brokenLogger(events),
  });
  await setImmediate();
  assert.equal(terminal?.status, "succeeded", terminal?.error);
  assert.equal(executor.discoveryCalls, 1);
  assert.equal(store.iterations.length, 1);
  assert.deepEqual(
    events.filter(({ event }) => event === "dedup_committed"),
    [
      {
        event: "dedup_committed",
        scanId: fixture.run.scanId,
        workerId: store.iterations[0]!.id,
        pass: 1,
        count: 1,
        newFindings: 1,
        retainedFindings: 1,
      },
    ],
  );
  for (const event of [
    "coordinator_started",
    "discovery_accepted",
    "progress_updated",
    "coordinator_terminal",
  ]) {
    assert.ok(events.some((entry) => entry.event === event));
  }
});

test("logger failures allow cancellation and cleanup", async () => {
  const { fixture, store } = await coordinatorFixture();
  const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
  let workerSignal: AbortSignal | undefined;
  const events: DeepScanLogEvent[] = [];
  const coordinator = startCoordinator(
    fixture,
    store,
    {
      run(request) {
        workerSignal = request.signal;
        return executor.run(request);
      },
    },
    { log: brokenLogger(events) },
  );
  await executor.discoveryStarted.promise;
  const reason = "fixture cancellation\nwith diagnostic detail";
  coordinator.cancel(reason);
  assert.equal(workerSignal?.reason, reason);
  const terminal = await coordinator.wait(undefined, 5_000);
  await setImmediate();
  assert.equal(terminal.status, "canceled");
  assert.equal(executor.runningDiscovery, 0);
  assert.equal(
    events.find((entry) => entry.event === "coordinator_cancel_requested")
      ?.reason,
    reason,
  );
  assert.ok(
    events.some((entry) => entry.event === "coordinator_cleanup_settled"),
  );
});
