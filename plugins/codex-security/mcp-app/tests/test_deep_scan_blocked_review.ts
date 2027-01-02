import assert from "node:assert/strict";
import { once } from "node:events";
import { writeFile } from "node:fs/promises";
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
type Save = {
  complete: boolean;
  findings?: (typeof critical)[];
  rejected?: boolean;
  raw?: string;
};

// The first worker saves its drafts and never finishes. Its sibling does.
async function unfinishedWorker(
  attempts: (Save | undefined)[],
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
          const save: Save | undefined = first
            ? attempts[attempt++]
            : { complete: true, findings: sibling };
          if (save?.raw !== undefined)
            await writeFile(
              join(workingDirectory, "checkpoint-head.json"),
              save.raw,
            );
          else if (save)
            await recordCodexSecurityWorkerScanDraft(
              { ...artifactContext!, scanId, repoRoot: targetPath },
              {
                ...empty,
                scanId,
                complete: save.complete,
                findings: save.findings ?? [],
                reviewState: {
                  ...empty.reviewState,
                  surfaces: save.rejected
                    ? [
                        {
                          label: "Login query",
                          disposition: "rejected",
                          candidateId: "login-query",
                        },
                      ]
                    : [],
                },
              },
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
      [{ complete: false, findings: [critical] }, undefined],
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
      /^Discovery worker discovery-0001 stopped before finishing its review\. Its 1 saved finding was not merged into this report\. Review it in (\S+)\.$/.exec(
        note,
      )?.[1];
    assert.ok(path, note);
    assert.deepEqual(titles(await readJson(scanDir, path)), [critical.title]);
  });
}

for (const changed of [false, true]) {
  test(`a resumed scan ${changed ? "flags a changed checkpoint" : "links to the saved findings"}`, async () => {
    const { drafts, run, store, scanDir } = await unfinishedWorker([
      { complete: false, findings: [critical, reported] },
    ]);
    const interrupted = await run({
      async onComplete() {
        throw new Error("The host stopped before publication.");
      },
    });
    assert.equal(interrupted.status, "failed");
    const output = "artifacts/deep_discovery/workers/discovery-0001/output";
    const { checkpoint } = await readJson(
      scanDir,
      output,
      "checkpoint-head.json",
    );
    const path = `${output}/checkpoints/${checkpoint}`;
    if (changed) {
      const saved = await readJson(scanDir, path);
      saved.findings[0].title = "Changed after recording";
      await writeFile(join(scanDir, path), JSON.stringify(saved));
    }
    await store.reopen();
    store.run.error = undefined;
    const terminal = await run({ run: await store.get() });
    assert.equal(terminal.status, "succeeded", terminal.error);
    assert.deepEqual(drafts[0].findings, []);
    assert.equal(drafts[0].scope?.limitations?.length, 1);
    const [note] = drafts[0].scope.limitations;
    if (changed) {
      assert.match(note, /could not be read/);
    } else {
      assert.match(note, /2 saved findings were not merged/);
      assert.ok(note.endsWith(`Review them in ${path}.`), note);
      assert.deepEqual(titles(await readJson(scanDir, path)), [
        critical.title,
        reported.title,
      ]);
    }
  });
}

const silent: [string, Save[]][] = [
  ["saved no findings", [{ complete: false }]],
  [
    "later rejected its finding",
    [
      { complete: false, findings: [critical] },
      { complete: false, rejected: true },
    ],
  ],
];
for (const [name, attempts] of silent) {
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
    const { drafts, run } = await unfinishedWorker([{ complete: false, raw }], {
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
  const { drafts, run } = await unfinishedWorker(
    [{ complete: false, findings: [critical] }],
    { maxDiscoveryRuns: 4 },
  );
  const terminal = await run({ discoveryTimeoutMs: 1_000 });
  assert.equal(terminal.status, "succeeded", terminal.error);
  assert.equal(drafts[0].scope?.limitations, undefined);
});
