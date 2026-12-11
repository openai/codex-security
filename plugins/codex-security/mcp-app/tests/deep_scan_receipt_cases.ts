import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import type { JsonObject } from "../src/types.js";
import type {
  CodexWorkerRequest,
  CodexWorkerResult,
} from "../src/deep-scan/types.js";
import {
  coordinatorFixture,
  eventually,
  promptContext,
  standardScanDraft,
  recordCodexSecurityWorkerScanDraft,
  createCoordinator,
} from "./deep_scan_coordinator_fixture.ts";

export async function testSharedReceiptSurvivesWorkerRetry() {
  const { fixture, store } = await coordinatorFixture({
    workers: 3,
    maxDiscoveryRuns: 3,
    stopAfterNoNew: 10,
  });
  const published = Promise.withResolvers<string>();
  let retryAttempts = 0;
  let observedArchive = false;
  let sharedRef: string;
  let publishedRefs: unknown[] = [];
  const executor = {
    async run(request: CodexWorkerRequest): Promise<CodexWorkerResult> {
      const info = await promptContext(request.promptPath);
      await request.onThreadStarted?.(randomUUID());
      const context = {
        ...request.artifactContext,
        scanId: fixture.run.scanId,
        repoRoot: fixture.run.targetPath,
      };
      const draft = standardScanDraft(
        fixture.run.scanId,
        undefined,
        info.workerLabel,
      );
      if (info.workerLabel === "discovery-0003") {
        if (++retryAttempts === 1) {
          const result = path.join(request.workingDirectory, "result.json");
          await writeFile(result, "{}\n");
          sharedRef = path
            .relative(fixture.run.scanDir, result)
            .split(path.sep)
            .join("/");
          published.resolve(request.workingDirectory);
          // Admission validates receipt files before a later retry can archive them.
          await eventually(
            () =>
              [...store.workers.values()].filter(
                (worker) =>
                  worker.kind === "discovery" && worker.status === "succeeded",
              ).length === 2,
          );
          return {};
        }
      } else {
        await published.promise;
        (draft.reviewState.surfaces as JsonObject[])[0].receiptRefs = [
          sharedRef,
        ];
      }
      await recordCodexSecurityWorkerScanDraft(context, draft);
      return {};
    },
  };
  const coordinator = createCoordinator(fixture, store, executor, {
    onComplete: async (draft) => {
      publishedRefs = draft.reviewState.surfaces.flatMap(
        (surface) => surface.receiptRefs ?? [],
      );
    },
    retryDelaysMs: [1],
    clock: {
      now: () => 1_700_000_000_000,
      async sleep(_delay, signal) {
        signal.throwIfAborted();
        const output = await published.promise;
        await assert.rejects(readFile(path.join(output, "result.json")), {
          code: "ENOENT",
        });
        assert.equal(
          await readFile(
            path.join(path.dirname(output), "attempts/attempt-01/result.json"),
            "utf8",
          ),
          "{}\n",
        );
        observedArchive = true;
        signal.throwIfAborted();
      },
    },
  });
  try {
    coordinator.start();
    const terminal = await coordinator.wait(undefined, 5_000);
    assert.equal(observedArchive, true);
    assert.equal(terminal?.status, "succeeded", terminal?.error);
    assert.equal(retryAttempts, 2);
    assert.deepEqual(publishedRefs, [sharedRef!, sharedRef!]);
  } finally {
    coordinator.cancel("test cleanup");
  }
}
