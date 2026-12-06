import type { TestContext } from "node:test";
import {
  coordinatorFixture,
  createCoordinator,
  startCoordinator,
  DeepScanCoordinatorRegistry,
  FakeExecutor,
  FakeStore,
  pausePoint,
  fixtureRun,
  immediateClock,
} from "./deep_scan_coordinator_fixture.ts";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import { setImmediate as nextTurn } from "node:timers/promises";
import type { DeepScanRunState } from "../src/deep-scan/types.js";

export async function testDeepScanLifecycle(context: TestContext) {
  const config = {
    workers: 1,
    subagents: 0,
    stopAfterNoNew: 1,
    maxDiscoveryRuns: 1,
  };
  for (const check of [
    refusalBeforeStartSkipsSetup,
    onlyTheInitiatingRequestCanFailDiscovery,
    refusalStopsPublicationButPreservesCommittedSuccess,
    unavailableParentReadPermitsRetry,
    cancellationWaitsForPublicationAndPersistence,
    externalFailureDuringPublicationWins,
    failedParentStopsWorkerWhenCleanupReadFails,
    unpersistedWorkerFailureCanStillBeCanceled,
    lateAdmissionPreservesSavedFailure,
    staleHeartbeatCannotErasePersistedFailure,
    heartbeatObservesParentStop,
    settledDiscoveryDeclinesCancellation,
    canceledPublicationWaitsForHeartbeat,
    delayedIterationDoesNotReplaceStoppedState,
    replacementWaitsForTerminalResult,
    concurrentOwnershipReadsKeepReplacementResult,
    lateFailurePersistenceKeepsStoppedState,
    shutdownStopsReplacementObservation,
    orphanWorkerDirectoriesAreNotReused,
    ancestorNamesDoNotChooseWorkerSequence,
  ]) {
    await context.test(check.name, check);
  }

  async function refusalBeforeStartSkipsSetup(t: TestContext) {
    const refusal = "Request blocked by cyberPolicy.";
    const { fixture, store } = await coordinatorFixture(config);
    const checkFreshTarget = t.mock.fn(async () => {});
    const executor = new FakeExecutor();
    const coordinator = createCoordinator(fixture, store, executor, {
      checkFreshTarget,
    });
    coordinator.start(AbortSignal.abort(refusal));
    const result = await coordinator.settled();
    assert.equal(result.status, "failed");
    assert.equal(result.error, refusal);
    assert.equal(checkFreshTarget.mock.callCount(), 0);
    assert.equal(executor.discoveryCalls, 0);
  }

  async function onlyTheInitiatingRequestCanFailDiscovery() {
    const refusal = "This content was flagged for possible cybersecurity risk.";
    for (const [parent, reason, failed] of [
      [true, refusal, true],
      [true, "This content was flagged for possible biological risk.", true],
      [true, "The input was rejected by the content policy.", true],
      [true, "MCP request cancelled by caller", false],
      [true, `Command failed: ${refusal}`, false],
      [false, refusal, false],
    ] as const) {
      const { fixture, store } = await coordinatorFixture({
        ...config,
        stopAfterNoNew: 2,
        maxDiscoveryRuns: 2,
      });
      const executor = new FakeExecutor({
        discoveryCandidateId: "saved-candidate",
      });
      const request = new AbortController();
      const coordinator = createCoordinator(fixture, store, executor);
      coordinator.start(parent ? request.signal : undefined);
      await store.iterationCommitted.promise;
      request.abort(reason);
      await assert.rejects(coordinator.wait(request.signal), {
        name: "AbortError",
        cause: reason,
      });
      const stopped = await coordinator.settled();
      assert.equal(stopped.status, failed ? "failed" : "succeeded");
      assert.deepEqual(store.failureMessages, failed ? [reason] : []);
      assert.equal(store.iterations.length, failed ? 1 : 2);
      assert.equal(executor.discoveryCalls, failed ? 1 : 2);
    }
  }

  async function refusalStopsPublicationButPreservesCommittedSuccess() {
    const refusal = "Request blocked by cyberPolicy.";
    for (const during of ["publication", "committed", "lost-response"]) {
      const { fixture, store } = await coordinatorFixture(config);
      const gate = pausePoint();
      const finish = store.finish.bind(store);
      store.finish = async (input) => {
        const committed = await finish(input);
        await gate.pause();
        if (during === "lost-response") throw new Error("Finish response lost");
        return committed;
      };
      const coordinator = createCoordinator(
        fixture,
        store,
        new FakeExecutor(),
        {
          threadId: "fixture-owner",
          onComplete: () =>
            during === "publication" ? gate.pause() : Promise.resolve(),
        },
      );
      const caller = new AbortController();
      coordinator.start(caller.signal);
      const waiter = coordinator.wait(caller.signal);
      await gate.entered;
      // Queue publication's continuation, then cancel before it can start finish.
      gate.release();
      caller.abort(refusal);
      await assert.rejects(waiter, { name: "AbortError", cause: refusal });
      const stopped = await coordinator.settled();
      const failed = during === "publication";
      assert.equal(stopped.status, failed ? "failed" : "succeeded");
      assert.equal(stopped.status, store.run.status);
      assert.equal(stopped.manifestPath, store.run.manifestPath);
      assert.deepEqual(store.failureMessages, failed ? [refusal] : []);
    }
  }

  async function unavailableParentReadPermitsRetry(t: TestContext) {
    const { fixture, store } = await coordinatorFixture();
    const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
    const coordinator = startCoordinator(fixture, store, executor);
    await executor.discoveryStarted.promise;
    const admission = pausePoint();
    const persist = t.mock.fn(async () => {
      store.run.status = "canceled";
    });
    const read = t.mock.fn(async () => {
      await admission.pause();
      throw new Error("parent state unavailable");
    });
    const cancel = () =>
      coordinator.cancelAfterPersistence("stop", persist, read);
    const first = assert.rejects(cancel(), /parent state unavailable/);
    await admission.entered;
    const joined = assert.rejects(cancel(), /parent state unavailable/);
    admission.release();
    await Promise.all([first, joined]);
    assert.equal(read.mock.callCount(), 1);
    assert.equal(persist.mock.callCount(), 0);
    assert.equal(executor.runningDiscovery, 1);
    assert.equal(await coordinator.wait(undefined, 0), undefined);
    const retry = await coordinator.cancelAfterPersistence(
      "retry",
      persist,
      async () => store.run,
    );
    assert.equal(retry.status, "canceled");
    assert.equal(persist.mock.callCount(), 1);
    assert.equal(executor.runningDiscovery, 0);
  }

  async function cancellationWaitsForPublicationAndPersistence(t: TestContext) {
    const { fixture, store } = await coordinatorFixture();
    const publication = pausePoint();
    const writing = pausePoint();
    const onStopped = t.mock.fn(async () => {});
    const coordinator = startCoordinator(fixture, store, new FakeExecutor(), {
      threadId: "owner",
      onComplete: publication.pause,
      onStopped,
    });
    await publication.entered;
    const persist = t.mock.fn(async () => {
      await writing.pause();
      store.run.status = "canceled";
    });
    const cancel = coordinator.cancelAfterPersistence(
      "stop",
      persist,
      async () => store.run,
    );
    await nextTurn();
    assert.equal(persist.mock.callCount(), 0, "must wait for the draft writer");
    publication.release();
    await writing.entered;
    assert.equal(await coordinator.wait(undefined, 0), undefined);
    assert.equal(onStopped.mock.callCount(), 0);
    writing.release();
    assert.equal((await cancel).status, "canceled");
    assert.deepEqual(store.finishCalls, []);
    assert.equal(onStopped.mock.callCount(), 1);
  }

  async function externalFailureDuringPublicationWins(t: TestContext) {
    const { fixture, store } = await coordinatorFixture();
    const publication = pausePoint();
    const canceling = Promise.withResolvers<void>();
    const coordinator = startCoordinator(fixture, store, new FakeExecutor(), {
      threadId: "owner",
      onComplete: publication.pause,
      log: ({ event }) => {
        if (event === "coordinator_cancel_requested") canceling.resolve();
      },
    });
    await publication.entered;
    const persist = t.mock.fn(async () => {});
    const cancel = coordinator.cancelAfterPersistence(
      "stop",
      persist,
      async () => store.run,
    );
    await canceling.promise;
    coordinator.failExternallyPersisted("saved failure during cleanup");
    publication.release();
    const stopped = await cancel;
    assert.equal(stopped.status, "failed");
    assert.equal(stopped.error, "saved failure during cleanup");
    assert.equal(persist.mock.callCount(), 0);
  }

  async function failedParentStopsWorkerWhenCleanupReadFails(t: TestContext) {
    const { fixture, store } = await coordinatorFixture();
    const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
    const onStopped = t.mock.fn(async () => {});
    const coordinator = startCoordinator(fixture, store, executor, {
      threadId: "owner",
      onStopped,
    });
    await executor.discoveryStarted.promise;
    store.run.status = "failed";
    store.run.error = "saved parent failure";
    store.failNextTerminalGet = true;
    const canceled = await coordinator.cancelAfterPersistence(
      "stop",
      assert.fail,
      async () => ({
        status: "failed",
        failureMessage: store.run.error,
      }),
    );
    assert.equal(canceled.status, "failed");
    assert.equal(canceled.error, "saved parent failure");
    assert.equal(executor.runningDiscovery, 0);
    assert.equal(
      onStopped.mock.callCount(),
      0,
      "publication requires a confirmed generation",
    );
  }

  function failingWorker() {
    return new FakeExecutor({ nonRetryableDiscoveryMessage: "worker failure" });
  }

  async function unpersistedWorkerFailureCanStillBeCanceled(t: TestContext) {
    for (const threadId of ["owner", undefined]) {
      const { fixture, store } = await coordinatorFixture();
      store.rejectFailurePersistence = true;
      const writing = pausePoint();
      const onStopped = t.mock.fn(async () => {});
      let cancel: Promise<DeepScanRunState>;
      const persist = async () => {
        await writing.pause();
        store.run.status = "canceled";
      };
      const coordinator = startCoordinator(fixture, store, failingWorker(), {
        threadId,
        onStopped,
        log: ({ event }) => {
          if (event === "coordinator_failed") {
            cancel = coordinator.cancelAfterPersistence(
              "stop",
              persist,
              async () => store.run,
            );
          }
        },
      });
      await writing.entered;
      assert.equal(await coordinator.wait(undefined, 0), undefined);
      writing.release();
      assert.equal((await cancel!).status, "canceled");
      assert.equal(onStopped.mock.callCount(), threadId ? 1 : 0);
    }
  }

  async function lateAdmissionPreservesSavedFailure(t: TestContext) {
    for (const race of [
      "lost failure response",
      "unavailable parent",
      "external failure",
      "rejected cancellation",
    ]) {
      await t.test(race, async (t) => {
        const { fixture, store } = await coordinatorFixture();
        const finalRead = pausePoint();
        const admission = pausePoint();
        const onStopped = t.mock.fn(async () => {});
        const fail = store.fail.bind(store);
        const get = store.get.bind(store);
        store.fail = async (...args) => {
          if (race === "lost failure response" || race === "unavailable parent")
            await fail(...args);
          store.get = async () => {
            const saved = await get();
            await finalRead.pause();
            return saved;
          };
          throw new Error("failure response unavailable");
        };
        const coordinator = startCoordinator(fixture, store, failingWorker(), {
          threadId: "owner",
          onStopped,
        });
        await finalRead.entered;
        const persist = t.mock.fn(async () => {
          throw new Error("cancellation rejected");
        });
        const read = async () => {
          const { status, error } = store.run;
          await admission.pause();
          if (race === "unavailable parent")
            throw new Error("parent read failed");
          return { status, failureMessage: error };
        };
        const cancel = () =>
          coordinator.cancelAfterPersistence("stop", persist, read);
        const first = cancel();
        await admission.entered;
        const joined = cancel();
        if (race === "external failure") {
          await fail(store.run.scanId, "saved external failure");
          coordinator.failExternallyPersisted("saved external failure");
        }
        finalRead.release();
        assert.equal(await coordinator.wait(undefined, 0), undefined);
        admission.release();
        const terminal = coordinator.settled();
        if (race === "rejected cancellation") {
          await Promise.all(
            [first, joined, terminal].map((p) =>
              assert.rejects(p, /cancellation rejected/),
            ),
          );
          assert.equal(persist.mock.callCount(), 1);
          assert.equal(onStopped.mock.callCount(), 0);
          return;
        }
        if (race === "unavailable parent") {
          await Promise.all(
            [first, joined].map((p) => assert.rejects(p, /parent read failed/)),
          );
        } else {
          assert.equal((await first).status, "failed");
          assert.equal((await joined).status, "failed");
        }
        const saved = await terminal;
        assert.equal(saved.status, "failed");
        assert.match(
          saved.error,
          race === "external failure"
            ? /saved external failure/
            : /worker failure/,
        );
        assert.equal(persist.mock.callCount(), 0);
        assert.equal(onStopped.mock.callCount(), 1);
      });
    }
  }

  async function staleHeartbeatCannotErasePersistedFailure(t: TestContext) {
    const { fixture, store } = await coordinatorFixture();
    const writing = pausePoint();
    const stale = pausePoint();
    const final = pausePoint();
    const fail = store.fail.bind(store);
    store.fail = async (...args) => {
      await writing.pause();
      return fail(...args);
    };
    const coordinator = startCoordinator(fixture, store, failingWorker(), {
      threadId: "owner",
      onStopped: async () => {},
    });
    await writing.entered;
    const get = store.get.bind(store);
    store.get = async () => {
      const result = await get();
      await (result.status === "running" ? stale : final).pause();
      return result;
    };
    const heartbeat = coordinator.renewHeartbeat();
    await stale.entered;
    writing.release();
    await nextTurn();
    assert.equal(store.run.status, "failed");
    stale.release();
    await heartbeat;
    await final.entered;
    const persist = t.mock.fn(async () => {});
    const cancel = coordinator.cancelAfterPersistence(
      "stop",
      persist,
      async () => ({ status: "running" }),
    );
    final.release();
    assert.equal((await cancel).status, "failed");
    assert.equal(persist.mock.callCount(), 0);
  }

  async function heartbeatObservesParentStop(t: TestContext) {
    for (const status of ["failed", "interrupted"] as const) {
      const { fixture, store } = await coordinatorFixture();
      const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
      const onStopped = t.mock.fn(async () => {});
      const coordinator = startCoordinator(fixture, store, executor, {
        threadId: "owner",
        onStopped,
      });
      await executor.discoveryStarted.promise;
      store.run.status = status;
      await coordinator.renewHeartbeat();
      const stopped = await coordinator.cancelAfterPersistence(
        "stop",
        assert.fail,
        async () => ({ status: "running" }),
      );
      assert.equal(stopped.status, status);
      assert.equal(onStopped.mock.callCount(), status === "failed" ? 1 : 0);
    }
  }

  async function settledDiscoveryDeclinesCancellation(t: TestContext) {
    const { fixture, store } = await coordinatorFixture();
    const finalRead = pausePoint();
    const get = store.get.bind(store);
    store.get = async () => {
      const result = await get();
      if (result.status === "succeeded") {
        store.get = get;
        await finalRead.pause();
      }
      return result;
    };
    const persist = t.mock.fn(async () => {});
    let late: Promise<DeepScanRunState> | undefined;
    const coordinator = startCoordinator(fixture, store, new FakeExecutor(), {
      threadId: "owner",
      onStopped: async () => {},
      log: ({ event }) => {
        if (event === "coordinator_cleanup_settled")
          queueMicrotask(() => {
            late = coordinator.cancelAfterPersistence(
              "stop",
              persist,
              async () => ({ status: "running" }),
            );
          });
      },
    });
    await finalRead.entered;
    await coordinator.renewHeartbeat();
    finalRead.release();
    assert.equal((await coordinator.settled()).status, "succeeded");
    assert.equal((await late)?.status, "succeeded");
    assert.equal(persist.mock.callCount(), 0);
  }

  async function canceledPublicationWaitsForHeartbeat() {
    const fixture = await fixtureRun(config);
    fixture.run.coordinatorGeneration = 1;
    const store = new FakeStore(fixture.run);
    const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
    const publication = pausePoint();
    const coordinator = startCoordinator(fixture, store, executor, {
      threadId: "fixture-owner",
      heartbeatIntervalMs: 60_000,
      onStopped: async () => await publication.pause(),
    });
    await executor.discoveryStarted.promise;
    store.run.status = "canceled";
    coordinator.cancel("fixture cancellation");
    await publication.entered;
    try {
      await coordinator.renewHeartbeat();
      assert.equal(
        await coordinator.wait(undefined, 0),
        undefined,
        "heartbeat must not release waiters while saved results are being published",
      );
    } finally {
      publication.release();
      await coordinator.settled();
    }
  }

  async function delayedIterationDoesNotReplaceStoppedState() {
    for (const status of ["canceled", "failed"] as const) {
      const fixture = await fixtureRun(config);
      fixture.run.coordinatorGeneration = 1;
      const store = new FakeStore(fixture.run);
      const commitResponse = pausePoint();
      const commit = store.recordIteration.bind(store);
      store.recordIteration = async (input) => {
        const response = await commit(input);
        await commitResponse.pause();
        return response;
      };
      const coordinator = startCoordinator(fixture, store, new FakeExecutor(), {
        threadId: "fixture-owner",
        heartbeatIntervalMs: 60_000,
      });
      await commitResponse.entered;
      store.run.status = status;
      await coordinator.renewHeartbeat();
      commitResponse.release();
      assert.equal((await coordinator.settled()).status, status);
    }
  }

  async function replacementWaitsForTerminalResult() {
    const fixture = await fixtureRun(config);
    fixture.run.coordinatorGeneration = 1;
    const store = new FakeStore(fixture.run);
    const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
    const observing = Promise.withResolvers<void>();
    const replacement = Promise.withResolvers<DeepScanRunState>();
    const coordinator = startCoordinator(fixture, store, executor, {
      threadId: "fixture-owner",
      heartbeatIntervalMs: 60_000,
      observeReplacement: async () => {
        observing.resolve();
        return await replacement.promise;
      },
    });
    await executor.discoveryStarted.promise;
    store.run.coordinatorGeneration = 2;
    const heartbeat = coordinator.renewHeartbeat();
    await observing.promise;
    try {
      assert.equal(
        await coordinator.wait(undefined, 0),
        undefined,
        "the original caller must keep waiting for the replacement coordinator",
      );
    } finally {
      replacement.resolve({
        ...store.run,
        status: "succeeded",
        terminalReason: "capped",
      });
      await heartbeat;
    }
    assert.equal((await coordinator.settled()).status, "succeeded");
  }

  async function concurrentOwnershipReadsKeepReplacementResult() {
    for (const readFails of [false, true]) {
      const fixture = await fixtureRun(config);
      fixture.run.coordinatorGeneration = 2;
      const store = new FakeStore(fixture.run);
      const progressWrite = pausePoint();
      const heartbeatReadStarted = Promise.withResolvers<void>();
      const failureReadStarted = Promise.withResolvers<void>();
      const heartbeatRead = Promise.withResolvers<DeepScanRunState>();
      const failureRead = Promise.withResolvers<DeepScanRunState>();
      const observing = Promise.withResolvers<void>();
      const replacement = Promise.withResolvers<DeepScanRunState>();
      const releaseStaleFailure = Promise.withResolvers<void>();
      let reads = 0;
      let failureCalls = 0;
      let observations = 0;
      store.updateProgress = async () => {
        await progressWrite.pause();
        throw new Error(
          "Deep Scan coordinator lease belongs to a newer generation.",
        );
      };
      store.get = async () => {
        reads += 1;
        if (reads === 1) {
          heartbeatReadStarted.resolve();
          return await heartbeatRead.promise;
        }
        failureReadStarted.resolve();
        return await failureRead.promise;
      };
      store.fail = async () => {
        failureCalls += 1;
        await releaseStaleFailure.promise;
        throw new Error(
          "Deep Scan coordinator lease belongs to a newer generation.",
        );
      };
      const coordinator = startCoordinator(fixture, store, new FakeExecutor(), {
        threadId: "fixture-owner",
        heartbeatIntervalMs: 60_000,
        observeReplacement: async () => {
          observations += 1;
          observing.resolve();
          return await replacement.promise;
        },
      });
      await progressWrite.entered;
      const heartbeat = coordinator.renewHeartbeat();
      await heartbeatReadStarted.promise;
      progressWrite.release();
      await failureReadStarted.promise;
      const newer = { ...store.run, coordinatorGeneration: 3 };
      store.run = newer;
      heartbeatRead.resolve(structuredClone(newer));
      await observing.promise;
      if (readFails) failureRead.reject(new Error("database is locked"));
      else failureRead.resolve(structuredClone(newer));
      replacement.resolve({
        ...newer,
        status: "succeeded",
        terminalReason: "capped",
      });
      await heartbeat;
      // A stale failure response must arrive only after replacement observation.
      releaseStaleFailure.resolve();
      const terminal = await coordinator.settled();
      assert.equal(terminal.status, "succeeded");
      assert.equal(terminal.coordinatorGeneration, 3);
      assert.equal(
        failureCalls,
        0,
        "a replaced coordinator must not fail the scan",
      );
      assert.equal(observations, 1, "concurrent reads must share one observer");
    }
  }

  async function lateFailurePersistenceKeepsStoppedState() {
    for (const status of ["succeeded", "canceled", "failed"] as const) {
      for (const rejectFailure of [false, true]) {
        const fixture = await fixtureRun(config);
        fixture.run.coordinatorGeneration = 2;
        const store = new FakeStore(fixture.run);
        store.failNextProgress = true;
        const failureWrite = pausePoint();
        store.fail = async (_scanId, message) => {
          const stale = {
            ...store.run,
            status: "failed" as const,
            error: message,
          };
          await failureWrite.pause();
          if (rejectFailure) throw new Error("fixture stale failure rejected");
          return stale;
        };
        const coordinator = startCoordinator(
          fixture,
          store,
          new FakeExecutor(),
          {
            threadId: "fixture-owner",
            heartbeatIntervalMs: 60_000,
            observeReplacement: async (run) => ({
              ...run,
              status: "succeeded",
              terminalReason: "capped",
            }),
          },
        );
        await failureWrite.entered;
        try {
          if (status === "succeeded") {
            store.run.coordinatorGeneration = 3;
            await coordinator.renewHeartbeat();
          } else if (status === "canceled") {
            store.run.status = "canceled";
            coordinator.cancel("fixture cancellation");
          } else {
            store.run.status = "failed";
            coordinator.failExternallyPersisted("fixture external failure");
          }
        } finally {
          failureWrite.release();
        }
        const terminal = await coordinator.settled();
        assert.equal(terminal.status, status);
        assert.equal(
          terminal.coordinatorGeneration,
          status === "succeeded" ? 3 : 2,
        );
        assert.equal(
          terminal.error,
          status === "failed" ? "fixture external failure" : undefined,
          "stale failure persistence must not replace the stopped result",
        );
      }
    }
  }

  async function shutdownStopsReplacementObservation() {
    const fixture = await fixtureRun(config);
    fixture.run.coordinatorGeneration = 1;
    const store = new FakeStore(fixture.run);
    const executor = new FakeExecutor({ blockDiscoveryAfterCalls: 0 });
    const registry = new DeepScanCoordinatorRegistry();
    const coordinator = registry.start({
      run: fixture.run,
      store,
      executor,
      pluginRoot: fixture.pluginRoot,
      clock: immediateClock,
      threadId: "fixture-owner",
      heartbeatIntervalMs: 60_000,
    });
    await executor.discoveryStarted.promise;
    store.run.coordinatorGeneration = 2;
    const heartbeat = coordinator.renewHeartbeat();
    await new Promise(setImmediate);
    registry.shutdown("fixture transport closed");
    const terminal = await coordinator.wait(undefined, 100);
    // Release the old implementation's detached observer even on failure.
    store.run.status = "succeeded";
    await heartbeat;
    assert.equal(terminal?.status, "canceled");
  }

  async function orphanWorkerDirectoriesAreNotReused() {
    for (const [suffix, next] of [
      ["0001", "0002"],
      ["9007199254740992", "9007199254740993"],
    ]) {
      const fixture = await fixtureRun(config);
      const savedPrompts: string[] = [];
      for (const [directory, kind] of [
        ["workers", "discovery"],
        ["dedup", "dedup"],
      ]) {
        const root = path.join(
          fixture.run.scanDir,
          "artifacts",
          "deep_discovery",
          directory,
          `${kind}-${suffix}`,
        );
        await mkdir(root, { recursive: true });
        const prompt = path.join(root, "prompt.md");
        savedPrompts.push(prompt);
        await writeFile(prompt, "interrupted before worker registration\n");
      }
      const store = new FakeStore(fixture.run);
      const executor = new FakeExecutor();
      const coordinator = startCoordinator(fixture, store, executor);
      const terminal = await coordinator.wait(undefined, 5_000);
      assert.equal(terminal?.status, "succeeded", terminal?.error);
      for (const kind of ["discovery", "dedup"]) {
        assert.ok(
          [...store.workers.values()].some((worker) =>
            worker.promptPath.includes(`${kind}-${next}`),
          ),
        );
      }
      for (const prompt of savedPrompts) {
        assert.equal(
          await readFile(prompt, "utf8"),
          "interrupted before worker registration\n",
        );
      }
    }
  }

  async function ancestorNamesDoNotChooseWorkerSequence() {
    const fixture = await fixtureRun({ ...config, maxDiscoveryRuns: 3 });
    const scanDir = path.join(
      path.dirname(fixture.run.scanDir),
      "service-discovery-2",
    );
    await mkdir(fixture.run.scanDir, { recursive: true });
    await rename(fixture.run.scanDir, scanDir);
    fixture.run.scanDir = scanDir;
    const root = path.join(
      scanDir,
      "artifacts",
      "deep_discovery",
      "workers",
      "discovery-0003",
    );
    await mkdir(root, { recursive: true });
    await writeFile(path.join(root, "prompt.md"), "previous worker\n");
    fixture.run.dispatchedCount = 2;
    fixture.run.persistedWorkers = [
      {
        id: randomUUID(),
        kind: "discovery",
        status: "canceled",
        attempt: 0,
        promptPath: path.join(root, "prompt.md"),
        artifactDir: path.join(root, "output"),
        mergeState: "none",
      },
    ];
    const store = new FakeStore(fixture.run);
    const coordinator = startCoordinator(fixture, store, new FakeExecutor());
    const terminal = await coordinator.wait(undefined, 5_000);
    assert.equal(terminal?.status, "succeeded", terminal?.error);
    assert.ok(
      [...store.workers.values()].some((worker) =>
        worker.promptPath.includes("discovery-0004"),
      ),
    );
  }
}
