import assert from "node:assert/strict";
import { mock, test } from "node:test";
import type {
  CodexWorkerRequest,
  CodexWorkerResult,
  DeepScanRunState,
  DeepScanWorkerMutation,
} from "../src/deep-scan/types.js";
import type { DeepScanCoordinator } from "../src/deep-scan/coordinator.js";
import {
  DeepScanCoordinatorRegistry,
  DeepScanNonRetryableError,
  FakeExecutor,
  WorkbenchDeepScanStore,
  fixtureRun,
  temporaryDirectories,
} from "./deep_scan_coordinator_fixture.ts";

try {
  for (const scenario of [
    "deadline",
    "concurrent",
    "acceptance",
    "acceptance canceled",
    "user cancellation",
    "terminal state",
    "ordinary failure",
  ] as const) {
    await test(`preserves coordinator authority through ${scenario}`, async () => {
      const concurrent = scenario === "concurrent";
      const acceptance = scenario.startsWith("acceptance");
      const userCanceled = [
        "user cancellation",
        "acceptance canceled",
      ].includes(scenario);
      const fixture = await fixtureRun({
        workers: concurrent || acceptance ? 2 : 1,
        maxDiscoveryRuns: concurrent || acceptance ? 2 : 1,
      });
      const run = { ...fixture.run, coordinatorGeneration: 2 };
      const replacement: DeepScanRunState =
        scenario === "terminal state"
          ? { ...run, status: "succeeded", terminalReason: "capped" }
          : { ...run, coordinatorGeneration: 3 };
      const diagnostic =
        scenario === "ordinary failure"
          ? "Permission denied: /fixture/Deep Scan coordinator lease belongs to a newer generation./lock\nSynthetic diagnostic detail."
          : "Deep Scan coordinator lease belongs to a newer generation.";
      let reads = 0;
      let failureWrites = 0;
      let metadataMutations = 0;
      let queuedFailureSeen = false;
      const workers = new Map<string, Record<string, unknown>>();
      const runWorkbench = async (
        command: string,
        fields: Record<string, unknown>,
      ) => {
        switch (command) {
          case "claim-deep-scan-coordinator":
            return { deepScan: run, coordinatorDisposition: "claimed" };
          case "update-progress":
            return { deepScan: run };
          case "upsert-deep-scan-worker": {
            const { workerId, status, promptPath, artifactDir } = fields;
            assert.ok(typeof workerId === "string");
            const hasThread = fields.sdkThreadId !== undefined;
            if (
              acceptance
                ? status === "succeeded"
                : hasThread || (concurrent && metadataMutations > 0)
            ) {
              if (hasThread && status === "running") metadataMutations += 1;
              else if (concurrent && !hasThread) queuedFailureSeen = true;
              throw new Error(diagnostic);
            }
            workers.set(workerId, {
              id: workerId,
              kind: "discovery",
              status,
              mergeState: "none",
              promptPath,
              artifactDir,
              attempt: 1,
            });
            return { deepScan: { ...run, workers: [...workers.values()] } };
          }
          case "get-deep-scan":
            reads += 1;
            if (reads === (scenario === "ordinary failure" ? 1 : 2))
              throw new Error("database is locked");
            return {
              deepScan:
                scenario === "ordinary failure"
                  ? run
                  : reads === 1
                    ? replacement
                    : {
                        ...replacement,
                        status: "succeeded",
                        terminalReason: "capped",
                      },
            };
          case "fail-deep-scan":
            failureWrites += 1;
            if (scenario !== "ordinary failure")
              throw new Error(
                "Deep Scan mutation requires the current coordinator lease.",
              );
            return {
              deepScan: {
                ...run,
                status: "failed",
                error: fields.message,
              },
            };
          default:
            throw new Error(`Unexpected fixture operation: ${command}`);
        }
      };
      const store = new WorkbenchDeepScanStore(runWorkbench);
      await store.claimCoordinator({
        scanId: run.scanId,
        threadId: "fixture-owner",
      });
      const secondQueued = Promise.withResolvers<void>();
      const firstMetadata = Promise.withResolvers<void>();
      const acceptanceConfirmed = Promise.withResolvers<void>();
      let acceptanceSignal: AbortSignal;
      const updateWorker = store.updateWorker.bind(store);
      let queued = 0;
      store.updateWorker = async (update: DeepScanWorkerMutation) => {
        if (concurrent && update.status === "queued" && ++queued === 2) {
          secondQueued.resolve();
          await firstMetadata.promise;
        }
        try {
          return await updateWorker(update);
        } catch (error) {
          if (acceptance && update.status === "succeeded") {
            acceptanceConfirmed.resolve();
            await new Promise<void>((resolve) => {
              if (acceptanceSignal.aborted) resolve();
              else
                acceptanceSignal.addEventListener("abort", () => resolve(), {
                  once: true,
                });
            });
          }
          throw error;
        }
      };
      const executorErrors: Error[] = [];
      let executions = 0;
      let coordinator: DeepScanCoordinator;
      const executor = {
        async run(request: CodexWorkerRequest): Promise<CodexWorkerResult> {
          const sequence = ++executions;
          if (acceptance) {
            if (sequence === 1) {
              acceptanceSignal = request.signal;
              return new FakeExecutor().run(request);
            }
            await acceptanceConfirmed.promise;
            if (userCanceled)
              coordinator.cancel("Synthetic user cancellation.");
            throw new DeepScanNonRetryableError(
              "Synthetic independent worker failure.",
            );
          }
          if (concurrent) await secondQueued.promise;
          try {
            const mutation = request.onThreadStarted!(
              `fixture-worker-${sequence}`,
            );
            if (sequence === 1) firstMetadata.resolve();
            await mutation;
          } catch (error) {
            assert.ok(error instanceof Error);
            executorErrors.push(error);
            if (scenario === "deadline") {
              mock.timers.tick(1);
              assert.equal(request.signal.aborted, true);
              mock.timers.reset();
            } else if (scenario === "user cancellation") {
              coordinator.cancel("Synthetic user cancellation.");
            }
            throw error;
          }
          throw new Error("The synthetic metadata mutation must reject.");
        },
      };
      if (scenario === "deadline") mock.timers.enable({ apis: ["setTimeout"] });
      try {
        coordinator = new DeepScanCoordinatorRegistry().start({
          run,
          store,
          executor,
          pluginRoot: fixture.pluginRoot,
          threadId: "fixture-owner",
          heartbeatIntervalMs: 60_000,
          discoveryTimeoutMs: scenario === "deadline" ? 1 : 60_000,
          retryDelaysMs: [],
        });
        const terminal = await coordinator.wait(undefined, 5_000);
        assert.equal(
          terminal?.status,
          userCanceled
            ? "canceled"
            : scenario === "ordinary failure"
              ? "failed"
              : "succeeded",
        );
        assert.equal(
          terminal?.coordinatorGeneration,
          userCanceled ||
            ["terminal state", "ordinary failure"].includes(scenario)
            ? 2
            : 3,
        );
        assert.equal(failureWrites, scenario === "ordinary failure" ? 1 : 0);
        if (scenario === "ordinary failure") {
          assert.ok(terminal?.error?.includes(diagnostic));
          assert.equal(
            reads,
            2,
            "diagnostic text must not establish ownership loss",
          );
        } else {
          assert.equal(
            reads,
            scenario === "terminal state" || userCanceled ? 1 : 3,
          );
          if (acceptance) assert.equal(executions, 2);
          if (concurrent) {
            assert.equal(queuedFailureSeen, true);
            assert.equal(executions, 1);
            assert.equal(metadataMutations, 1);
            assert.equal(executorErrors.length, 1);
            assert.equal(
              executorErrors[0].name,
              "DeepScanOwnershipChangedError",
            );
          }
        }
      } finally {
        mock.timers.reset();
      }
    });
  }
} finally {
  await temporaryDirectories.cleanup();
}
