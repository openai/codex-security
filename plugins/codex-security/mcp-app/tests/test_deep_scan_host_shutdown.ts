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
await test("shutdown preserves waiter detachment and cleanup joins", async () => {
  const fixture = await fixtureRun();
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
    const request = new AbortController();
    const detached = coordinator.wait(request.signal);
    request.abort();
    await assert.rejects(detached, { name: "AbortError" });
    assert.equal(executor.runningDiscovery, 1);
    registry.shutdown("fixture transport closed");
    assert.equal(registry.start(options), coordinator);
    const joined = await startOrJoinDeepScanCoordinator({
      run: fixture.run,
      registry,
      options,
    });
    assert.equal(joined.coordinator, coordinator);
    assert.equal(joined.joined, true);
    assert.equal((await coordinator.settled()).status, "canceled");
    assert.equal(registry.get(fixture.run.scanId), undefined);
    assert.equal(executor.runningDiscovery, 0);
    assert.equal(store.run.status, "running");
    assert.throws(() => registry.start(options), /coordinator host has closed/);
  } finally {
    registry.shutdown("fixture cleanup");
    await coordinator.settled();
  }
});

for (const reason of [
  "mcp_transport_closed",
  "cli_interrupted",
  "cli_engine_closed",
]) {
  test(`${reason} marks in-flight discovery as a coordinator shutdown`, async () => {
    const fixture = await fixtureRun({ workers: 2, maxDiscoveryRuns: 2 });
    const store = new FakeStore(fixture.run);
    const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
    const registry = new DeepScanCoordinatorRegistry();
    const coordinator = registry.start({
      ...fixture,
      store,
      executor,
      clock: immediateClock,
      threadId: "fixture-owner",
    });
    await executor.discoveryStarted.promise;
    registry.shutdown(reason);
    await coordinator.settled();
    assert.equal(store.run.status, "running");
    const canceled = store.workerUpdates.filter(
      (update) => update.kind === "discovery" && update.status === "canceled",
    );
    assert.ok(canceled.length > 0);
    for (const update of canceled)
      assert.equal(update.error, `coordinator_shutdown: ${reason}`);
  });
}
