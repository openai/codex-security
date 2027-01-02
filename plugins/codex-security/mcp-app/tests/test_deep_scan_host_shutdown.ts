import assert from "node:assert/strict";
import { after, test } from "node:test";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import {
  connect,
  createCodexSecurityServer,
  WorkbenchDeepScanStore,
  workbench,
} from "./deep_scan_server_fixture.ts";
import {
  DeepScanCoordinatorRegistry,
  FakeExecutor,
  pausePoint,
  FakeStore,
  fixtureRun,
  eventually,
  immediateClock,
  startOrJoinDeepScanCoordinator,
  temporaryDirectories,
} from "./deep_scan_coordinator_fixture.ts";

after(() => temporaryDirectories.cleanup());

for (const stage of ["queued", "claim", "takeover"]) {
  test(`transport close prevents coordinator admission during ${stage}`, async (t) => {
    const fixture = await fixtureRun();
    const { run } = fixture;
    const shutdown = pausePoint();
    let claims = 0;
    let now = 0;
    workbench.root = run.scanDir;
    workbench.run = t.mock.fn(assert.fail);
    const store = WorkbenchDeepScanStore.prototype;
    t.mock.method(store, "begin", async () => {
      if (stage === "queued") await shutdown.pause();
      return run;
    });
    t.mock.method(store, "claimCoordinator", async () => {
      claims++;
      if (stage === "claim" || (stage === "takeover" && claims === 2))
        await shutdown.pause();
      return { run, acquired: stage !== "takeover" || claims > 1 };
    });
    if (stage === "takeover") {
      t.mock.method(Date, "now", () => now);
      t.mock.method(store, "get", async () => {
        now = 60_000;
        return run;
      });
    }

    const server = createCodexSecurityServer();
    // Closing the client rejects its calls immediately. Wait for server-side handlers too.
    const tool = server._registeredTools.start_codex_security_deep_scan;
    const handler = tool.handler;
    const handlers: Promise<CallToolResult>[] = [];
    const second = Promise.withResolvers<void>();
    tool.handler = (...args: unknown[]) => {
      const result = handler(...args);
      handlers.push(result);
      if (handlers.length === 2) second.resolve();
      return result;
    };
    const { client, start } = await connect(t, server);
    const requests = [start(run.targetPath)];
    try {
      await Promise.race([
        shutdown.entered,
        requests[0].then((result) =>
          assert.fail(JSON.stringify(result.content)),
        ),
      ]);
      if (stage === "queued") {
        requests.push(start(run.targetPath));
        await second.promise;
      }
      const canceled = Promise.allSettled(requests);
      await client.close();
      shutdown.release();
      assert.ok(
        (await canceled).every((result) => result.status === "rejected"),
      );
      assert.equal(handlers.length, requests.length);
      for (const result of await Promise.all(handlers)) {
        assert.equal(result.isError, true);
        assert.deepEqual(result._meta, {
          "codex/telemetry": { span: { target_id: run.scanId } },
        });
        assert.match(
          JSON.stringify(result.content),
          /coordinator host has closed/,
        );
      }
      assert.equal(workbench.run.mock.callCount(), 0);
      if (stage === "claim") {
        const fresh = new DeepScanCoordinatorRegistry();
        const resumed = fresh.start({
          ...fixture,
          store: new FakeStore(run),
          executor: new FakeExecutor(),
          clock: immediateClock,
        });
        assert.equal((await resumed.settled()).status, "succeeded");
      }
    } finally {
      shutdown.release();
      await Promise.allSettled([...handlers, ...requests]);
    }
  });
}

for (const reason of [
  "mcp_transport_closed",
  "cli_interrupted",
  "cli_engine_closed",
  "user_canceled_scan",
])
  test(`shutdown preserves waiter detachment and cleanup joins (${reason})`, () =>
    checkShutdown(reason));

async function checkShutdown(reason: string) {
  const user = reason === "user_canceled_scan";
  const workers = user ? 2 : 1;
  const fixture = await fixtureRun({ workers, maxDiscoveryRuns: workers });
  const store = new FakeStore(fixture.run);
  const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
  const registry = new DeepScanCoordinatorRegistry();
  const options = {
    ...fixture,
    store,
    executor,
    clock: immediateClock,
    threadId: "fixture-owner",
  };
  const coordinator = registry.start(options);
  try {
    await executor.discoveryStarted.promise;
    await eventually(() => executor.runningDiscovery === workers);
    const request = new AbortController();
    const detached = coordinator.wait(request.signal);
    request.abort("chat turn stopped");
    await assert.rejects(detached, { name: "AbortError" });
    if (user) assert.equal(await coordinator.wait(undefined, 1), undefined);
    assert.equal(executor.runningDiscovery, workers);
    registry.shutdown(reason);
    assert.equal(registry.start(options), coordinator);
    const joined = await startOrJoinDeepScanCoordinator({
      run: fixture.run,
      registry,
      options,
    });
    assert.equal(joined.coordinator, coordinator);
    assert.equal(joined.joined, true);
    const terminal = await coordinator.settled();
    assert.equal(terminal.status, "canceled");
    assert.deepEqual(await coordinator.wait(request.signal), terminal);
    assert.equal(registry.get(fixture.run.scanId), undefined);
    assert.equal(executor.runningDiscovery, 0);
    assert.equal(store.run.status, "running");
    const canceled = store.workerUpdates.filter((w) => w.status === "canceled");
    assert.equal(store.workers.size, workers);
    assert.equal(canceled.length, workers);
    for (const worker of store.workers.values())
      assert.equal(worker.status, "canceled");
    for (const worker of canceled) {
      assert.equal(!!worker.coordinatorShutdown, !user);
      assert.equal(
        worker.error,
        user ? undefined : `coordinator_shutdown: ${reason}`,
      );
    }
    assert.throws(() => registry.start(options), /coordinator host has closed/);
  } finally {
    registry.shutdown("fixture cleanup");
    await coordinator.settled();
  }
}
