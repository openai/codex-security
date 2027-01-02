import assert from "node:assert/strict";
import { once } from "node:events";
import { rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { after, test } from "node:test";
import {
  captureDrafts,
  coordinatorFixture,
  recordCodexSecurityWorkerScanDraft,
  runCoordinator,
  temporaryDirectories,
  workerIdFromPrompt,
} from "./deep_scan_coordinator_fixture.ts";
import { finding, workerDraft } from "./scan-draft-fixture.ts";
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

const critical = {
  ...finding("login", "src/login.ts"),
  title: "SQL injection in login",
  severity: { level: "critical" as const },
  provenance: { source: "local_plugin", candidateId: "login-query" },
};
const partial = workerDraft([critical]);

// The first worker saves its drafts and never finishes. Its sibling does.
async function unfinishedWorker(
  attempts: readonly (ReturnType<typeof workerDraft> | string | undefined)[],
  {
    sibling = [] as (typeof critical)[],
    stopAfterNoNew = 5,
    maxDiscoveryRuns = 2,
  } = {},
) {
  const { fixture, store } = await coordinatorFixture({
    workers: 2,
    maxDiscoveryRuns,
    stopAfterConsecutiveErrors: 3,
    stopAfterNoNew,
  });
  const { scanId, targetPath } = fixture.run;
  const { drafts, onComplete } = captureDrafts();
  let attempt = 0;
  const run = (options: Parameters<typeof runCoordinator>[3] = {}) =>
    runCoordinator(
      fixture,
      store,
      {
        async run({ artifactContext, promptPath, signal, workingDirectory }) {
          const worker = await workerIdFromPrompt(promptPath);
          const first = worker === "discovery-0001";
          // Later batches keep working until the time limit.
          if (!first && worker !== "discovery-0002") {
            if (!signal.aborted) await once(signal, "abort");
            throw signal.reason;
          }
          const save = first ? attempts[attempt++] : workerDraft(sibling);
          if (typeof save === "string")
            await writeFile(
              join(workingDirectory, "checkpoint-head.json"),
              save,
            );
          else if (save)
            await recordCodexSecurityWorkerScanDraft(
              { ...artifactContext!, scanId, repoRoot: targetPath },
              { ...save, scanId, complete: !first },
            );
          if (first) throw new Error("The context window is full.");
          return { threadId: "sibling" };
        },
      },
      { retryDelaysMs: attempts.slice(1).map(() => 0), onComplete, ...options },
    );
  return { drafts, run, scanDir: fixture.run.scanDir, store };
}

const titles = (draft: { findings: { title: string }[] }) =>
  draft.findings.map(({ title }) => title);
const reported = { ...critical, title: "Missing login rate limit" };

for (const [reason, stopAfterNoNew] of [
  ["saturated", 1],
  ["capped", 5],
] as const) {
  test(`a ${reason} scan says where an unfinished worker left findings without reporting them`, async () => {
    // The last attempt can end before it saves anything.
    const { drafts, run, scanDir } = await unfinishedWorker(
      [partial, undefined],
      { sibling: reason === "capped" ? [reported] : [], stopAfterNoNew },
    );
    const terminal = await run();
    assert.equal(terminal.status, "succeeded", terminal.error);
    const [draft] = drafts;
    assert.equal(terminal.terminalReason, reason);
    assert.deepEqual(
      titles(draft),
      reason === "capped" ? [reported.title] : [],
    );
    assert.deepEqual(draft.reviewState.deferred, []);
    const [note, ...others] = draft.scope!.limitations!;
    assert.deepEqual(others, []);
    const path =
      /^Discovery worker discovery-0001 stopped before finishing its review\. Review its 1 saved finding in (\S+)\.$/.exec(
        note,
      )?.[1];
    assert.ok(path, note);
    assert.deepEqual(titles(await readJson(scanDir, path)), [critical.title]);
  });
}

for (const state of [
  "selected",
  "missing head",
  "interrupted retry",
  "changed",
]) {
  test(`a resumed scan checks the saved worker checkpoint (${state})`, async () => {
    const retry = state === "interrupted retry";
    const saved = workerDraft([critical, reported]);
    const { drafts, run, store, scanDir } = await unfinishedWorker(
      retry ? [saved, empty] : [saved],
    );
    const interrupted = await run({
      async onComplete() {
        throw new Error("The host stopped before publication.");
      },
    });
    assert.equal(interrupted.status, "failed");
    const worker = "artifacts/deep_discovery/workers/discovery-0001";
    const output = worker + (retry ? "/attempts/attempt-01" : "/output");
    const { checkpoint } = await readJson(
      scanDir,
      output,
      "checkpoint-head.json",
    );
    if (retry || state === "missing head")
      await rm(join(scanDir, worker, "output/checkpoint-head.json"));
    const path = `${output}/checkpoints/${checkpoint}`;
    if (state === "changed") {
      const changed = await readJson(scanDir, path);
      changed.findings[0].title = "Changed after recording";
      await writeFile(join(scanDir, path), JSON.stringify(changed));
    }
    await store.reopen();
    store.run.error = undefined;
    const terminal = await run({ run: await store.get() });
    assert.equal(terminal.status, "succeeded", terminal.error);
    assert.deepEqual(drafts[0].findings, []);
    assert.equal(drafts[0].scope?.limitations?.length, 1);
    const [note] = drafts[0].scope.limitations;
    if (state === "changed") {
      assert.match(note, /could not be read/);
    } else {
      assert.ok(note.endsWith(`Review its 2 saved findings in ${path}.`), note);
      assert.deepEqual(titles(await readJson(scanDir, path)), [
        critical.title,
        reported.title,
      ]);
    }
  });
}

const rejected = workerDraft([], {
  reviewState: {
    ...empty.reviewState,
    surfaces: [
      {
        label: "Login query",
        disposition: "rejected",
        candidateId: "login-query",
      },
    ],
  },
});
for (const [name, attempts] of [
  ["saved no findings", [empty]],
  ["later rejected its finding", [partial, rejected]],
] as const) {
  test(`an unfinished worker that ${name} adds no note`, async () => {
    const { drafts, run } = await unfinishedWorker(attempts);
    const terminal = await run();
    assert.equal(terminal.status, "succeeded", terminal.error);
    assert.deepEqual(drafts[0].findings, []);
    assert.equal(drafts[0].scope?.limitations, undefined);
  });
}

for (const [name, raw] of [
  ["unreadable checkpoint head", "{"],
  [
    "reference to a sibling's merged result",
    JSON.stringify({
      checkpoint: "../../../discovery-0002/output/result.json",
    }),
  ],
] as const) {
  test(`an unfinished worker's ${name} cannot change the scan result`, async () => {
    const { drafts, run } = await unfinishedWorker([raw], {
      sibling: [reported],
    });
    const terminal = await run();
    assert.equal(terminal.status, "succeeded", terminal.error);
    assert.deepEqual(titles(drafts[0]), [reported.title]);
    assert.deepEqual(drafts[0].scope?.limitations, [
      "Discovery worker discovery-0001 stopped before finishing its review. Its saved results could not be read.",
    ]);
  });
}

test("the time limit still leaves saved findings to the workbench", async () => {
  const { drafts, run } = await unfinishedWorker([partial], {
    maxDiscoveryRuns: 4,
  });
  const terminal = await run({ discoveryTimeoutMs: 1_000 });
  assert.equal(terminal.status, "succeeded", terminal.error);
  assert.equal(drafts[0].scope?.limitations, undefined);
});
