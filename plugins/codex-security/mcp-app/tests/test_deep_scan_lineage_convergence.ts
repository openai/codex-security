import assert from "node:assert/strict";
import path from "node:path";
import { writeJson } from "./support/json.ts";
import {
  iterationInputs,
  coordinatorFixture,
  captureDrafts,
  FakeExecutor,
  runCoordinator,
  standardScanDraft,
  workerIdFromPrompt,
  temporaryDirectories,
} from "./deep_scan_coordinator_fixture.ts";

try {
  const { fixture, store } = await coordinatorFixture({
    workers: 1,
    stopAfterNoNew: 2,
    maxDiscoveryRuns: 4,
  });
  const anchors = ["root-a", "alias-b", "root-a", "root-a"];
  const { drafts, onComplete } = captureDrafts();
  const terminal = await runCoordinator(
    fixture,
    store,
    {
      async run({ promptPath, workingDirectory }) {
        const anchor = anchors.shift()!;
        const workerId = await workerIdFromPrompt(promptPath);
        const draft = standardScanDraft(fixture.run.scanId, anchor, workerId);
        draft.findings[0].identity = { anchor };
        await writeJson(path.join(workingDirectory, "result.json"), draft);
        return {};
      },
    },
    { onComplete },
  );
  assert.equal(terminal?.status, "succeeded", terminal?.error);
  assert.equal(terminal.terminalReason, "saturated");
  assert.equal(store.run.noNewStreak, 2);
  assert.equal(drafts.length, 1);
  assert.deepEqual(
    drafts[0].findings.map((f) => [
      f.identity?.anchor,
      f.provenance.sourceFindingIds?.length,
    ]),
    [
      ["root-a", 3],
      ["alias-b", 1],
    ],
  );

  store.run = {
    ...store.run,
    status: "running",
    terminalReason: undefined,
    manifestPath: undefined,
    persistedWorkers: structuredClone([...store.workers.values()]),
    persistedDedupInputs: store.iterations.flatMap(iterationInputs),
  };
  const replacement = new FakeExecutor();
  const resumed = await runCoordinator(fixture, store, replacement, {
    run: store.run,
    onComplete,
  });
  assert.equal(resumed?.status, "succeeded", resumed?.error);
  assert.equal(resumed.terminalReason, "saturated");
  assert.equal(store.run.noNewStreak, 2);
  assert.equal(replacement.discoveryCalls, 0);
  assert.equal(drafts.length, 2);
  assert.deepEqual(drafts[1].findings, drafts[0].findings);
} finally {
  await temporaryDirectories.cleanup();
}

console.log("deep scan lineage convergence tests passed");
