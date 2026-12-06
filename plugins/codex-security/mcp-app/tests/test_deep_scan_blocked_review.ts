import assert from "node:assert/strict";
import { after, test } from "node:test";
import {
  coordinatorFixture,
  recordCodexSecurityWorkerScanDraft,
  runCoordinator,
  temporaryDirectories,
} from "./deep_scan_coordinator_fixture.ts";
import { workerDraft } from "./scan-draft-fixture.ts";
import { readJson } from "./support/json.ts";

after(() => temporaryDirectories.cleanup());

const blocked = {
  id: "source-access",
  reason: "Source access was denied before review.",
};
const resolved = {
  id: "source-access",
  reason: "Access restored. Review finished.",
};
const empty = workerDraft([]);

for (const [name, attempts] of [
  ["an empty checkpoint blocks publication", [false]],
  ["a stream warning allows completed empty results", [true]],
  ["a retry can close a blocked checkpoint and publish", [false, true]],
] as const) {
  test(name, async (t) => {
    const { fixture, store } = await coordinatorFixture();
    const { scanId, targetPath } = fixture.run;
    let attempt = 0;
    const onComplete = t.mock.fn(async () => {});
    const terminal = await runCoordinator(
      fixture,
      store,
      {
        async run({ artifactContext }) {
          const complete = attempts[attempt++];
          await recordCodexSecurityWorkerScanDraft(
            { ...artifactContext!, scanId, repoRoot: targetPath },
            {
              ...empty,
              scanId,
              complete,
              threatModel: { summary: "Source review" },
              reviewState: {
                ...empty.reviewState,
                deferred: complete ? [] : [blocked],
                resolvedDeferred: attempt === 2 ? [resolved] : [],
              },
            },
          );
          return {
            diagnostics: [
              { code: "worker_error", message: "A stream retry occurred." },
            ],
          };
        },
      },
      { retryDelaysMs: attempts.length === 2 ? [0] : [], onComplete },
    );

    assert.equal(attempt, attempts.length);
    if (!attempts[0]) {
      assert.ok(
        store.workerUpdates.some((update) =>
          update.error?.includes("only a checkpoint"),
        ),
      );
    }
    if (attempts.at(-1)) {
      assert.equal(terminal.status, "succeeded", terminal.error);
      assert.equal(onComplete.mock.callCount(), 1);
    } else {
      assert.equal(terminal.status, "failed");
      assert.match(terminal.error!, /only a checkpoint/);
      assert.equal(onComplete.mock.callCount(), 0);
      assert.deepEqual(store.iterations, []);
      const [worker] = store.workers.values();
      assert.notEqual(worker.status, "succeeded");
      const head = await readJson(worker.artifactDir, "checkpoint-head.json");
      const saved = await readJson(
        worker.artifactDir,
        "checkpoints",
        head.checkpoint,
      );
      assert.equal(saved.complete, false);
      assert.deepEqual(saved.reviewState.deferred, [blocked]);
    }
  });
}
