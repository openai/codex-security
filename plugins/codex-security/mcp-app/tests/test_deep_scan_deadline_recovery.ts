import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { existsSync } from "node:fs";
import { readFile, utimes, writeFile } from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import { test, type TestContext } from "node:test";
import { importPluginSource, importSource } from "./import-module.ts";
import {
  finding,
  apiSurface,
  reviewSurface,
  scanId,
} from "./scan-draft-fixture.ts";
import {
  createWorkerFixture,
  writePrivateFile,
  writeWorkerCheckpoint,
  createDeepScan,
  insertWorker,
} from "./workbench-command-fixture.ts";
const { deepScanCommand } = await importPluginSource(
  "src/workbench/deep-state.ts",
);
const { completionCommand } = await importPluginSource(
  "src/workbench/scan-completion.ts",
);
const {
  saveScanDraftCheckpoint,
  scanDraftCheckpointName,
  recordCodexSecurityWorkerScanDraft,
} = await importPluginSource("src/artifact-scan-draft.ts");
const { deadlineHistory, readWorkerDraft } = await importSource(
  "src/workbench/deep-worker-history.ts",
);
const linux = {
  skip: process.platform !== "linux" || !existsSync("/usr/bin/flock"),
};

test("deadline checkpoints accept omitted bound paths but reject conflicting scope", async () => {
  const { matchesParentCheckpoints } = await importSource(
    "src/workbench/parent-checkpoints.ts",
  );
  const reviewState = { deferred: [{ id: "stopped", reason: "Deadline" }] };
  const metadata = { limitations: ["Deadline"] };
  const canonical = {
    scanId: "scan",
    findings: [],
    reviewState,
    scope: { ...metadata, includePaths: ["src"], excludePaths: ["build"] },
  };
  function matches(scope: object) {
    const input = {
      ...canonical,
      scope,
      publication: { previousCheckpoint: null, previousInputCheckpoint: null },
    };
    return matchesParentCheckpoints(
      new Map<string, unknown>([
        ["projection", canonical],
        ["input", input],
      ]),
      { checkpoint: "projection", inputCheckpoint: "input" },
      canonical,
      reviewState,
    );
  }
  assert.ok(matches(metadata));
  assert.ok(matches({ ...metadata, includePaths: ["src"] }));
  assert.ok(!matches({ ...metadata, includePaths: ["."] }));
  assert.ok(!matches({ ...metadata, excludePaths: [] }));
  assert.ok(!matches({ limitations: ["Different"] }));
});

test("legacy worker coverage and publication links are separate checkpoint exceptions", async () => {
  const { onlyDraftFields } = (await importSource(
    "src/workbench/parent-checkpoints.ts",
  )) as typeof import("../src/workbench/parent-checkpoints");
  for (const extra of [undefined, "coverage", "publication"] as const) {
    assert.equal(
      onlyDraftFields({ coverage: {} }, extra),
      extra === "coverage",
    );
    assert.equal(
      onlyDraftFields({ publication: {} }, extra),
      extra === "publication",
    );
    assert.ok(!onlyDraftFields({ handoffClaimToken: "fixture" }, extra));
    assert.ok(!onlyDraftFields({ constructor: {} }, extra));
  }
});

function task(candidateId: string, id = candidateId) {
  return { id, candidateId, reason: "Check " + id };
}

function pendingIds(tasks: { candidateId?: string }[]) {
  return tasks
    .map((task) => task.candidateId)
    .filter(Boolean)
    .sort();
}

function candidate(candidateId: string) {
  return {
    ...finding(candidateId, "fixture.py"),
    provenance: { source: "local_plugin", candidateId },
  };
}

async function writeDecisions(root: string, ids: string[]) {
  for (const id of ids)
    await writePrivateFile(join(root, "artifacts", id + ".md"), "Decision");
}

function rejection(candidateId: string) {
  const receipt = "artifacts/" + candidateId + ".md";
  return {
    ...reviewSurface(candidateId, candidateId, "rejected", [receipt]),
    candidateId,
  };
}

async function fixture(t: TestContext, reduced = true) {
  const run = await createDeepScan(t);
  const { scanId, scanDir, state, db } = run;
  const file = (name: string) => join(scanDir, name);
  if (reduced) {
    const w = await createWorkerFixture(run, "accepted", "dedup");
    insertWorker(db, w, "succeeded");
  }
  const originals = new Map<string, string>();
  // Order synthetic selections and results even on a coarse filesystem clock.
  // Tests for interrupted or tied writes override these times explicitly.
  let timestamp = 1_000;
  async function stamp(...paths: string[]) {
    const time = ++timestamp;
    for (const path of paths) await utimes(path, time, time);
  }
  async function worker(label: string, archived = false) {
    const w = await createWorkerFixture(run, label, "discovery");
    insertWorker(db, w, "canceled", archived ? 2 : 1);
    const output = archived
      ? join(dirname(w.artifactDir), "attempts/attempt-1")
      : w.artifactDir;
    const head = join(output, "checkpoint-head.json");
    const draft = (complete: boolean, findings: unknown[], review = {}) => ({
      scanId,
      complete,
      findings,
      reviewState: {
        surfaces: [],
        deferred: [],
        explicitExclusions: [],
        ...review,
      },
    });
    const record = (complete: boolean, findings: unknown[], review: object) =>
      recordCodexSecurityWorkerScanDraft(
        {
          layout: "worker",
          root: output,
          repoRoot: scanDir,
          scanRoot: scanDir,
          scanId,
        },
        draft(complete, findings, review),
      );
    const saveUnselected = async (value: object) => {
      await saveScanDraftCheckpoint(
        { layout: "worker", root: output },
        value,
        false,
      );
      return join(output, "checkpoints", scanDraftCheckpointName(value));
    };
    const select = async (value: object, directory = output) => {
      const data = JSON.stringify(value);
      const name = await writeWorkerCheckpoint(directory, data);
      const path = join(directory, "checkpoints", name);
      await stamp(path, join(directory, "checkpoint-head.json"));
      originals.set(path, data);
      return path;
    };
    const checkpoint = (
      findings: unknown[],
      review = {},
      directory = output,
      threatModel?: { summary: string },
    ) => select({ ...draft(false, findings, review), threatModel }, directory);
    const result = async (
      complete: unknown,
      findings: unknown[],
      coverage: unknown,
    ) => {
      const data = JSON.stringify({ scanId, complete, findings, coverage });
      const path = join(output, "result.json");
      await writePrivateFile(path, data);
      await stamp(path);
      originals.set(path, data);
    };
    return {
      id: w.id,
      output,
      current: w.artifactDir,
      head,
      draft,
      select,
      saveUnselected,
      checkpoint,
      result,
      record,
    };
  }
  const manifestPath = file("scan-manifest.json");
  const findings = async (reports: unknown[]) =>
    writeFile(file("findings.json"), JSON.stringify({ findings: reports }));
  await findings(reduced ? [finding("parent", "fixture.py")] : []);
  const parent = async (surfaces: unknown[]) =>
    writeFile(
      manifestPath,
      JSON.stringify({
        scan: {
          target: { kind: "directory_snapshot" },
          scope: { includePaths: ["."], excludePaths: [] },
          mode: "deep_repository",
          complete: reduced,
          reviewState: { surfaces, deferred: [], explicitExclusions: [] },
        },
      }),
    );
  await parent([]);
  db.prepare(
    "UPDATE deep_scan_runs SET created_at='2000-01-01T00:00:00Z',completion_sequence=?",
  ).run(Number(reduced));
  const finish = async () => {
    const args = { scanId, manifestPath, terminalReason: "capped" };
    const result = await deepScanCommand("finish-deep-scan", state, args);
    assert.equal(result.deepScan?.status, "succeeded", JSON.stringify(result));
    const manifest = JSON.parse(await readFile(manifestPath, "utf8")).scan;
    for (const [name, source] of originals) {
      assert.equal(await readFile(name, "utf8"), source);
      assert.ok(manifest.preservedSources[relative(scanDir, name)]);
    }
    const { scan } = await completionCommand(db, state, "complete-scan", {
      scanId,
    });
    const { findings }: { findings: ReturnType<typeof finding>[] } = JSON.parse(
      await readFile(file("findings.json"), "utf8"),
    );
    return {
      warnings: scan.warnings as string[],
      findings,
      anchors: findings.map((row) => row.identity.anchor).sort(),
      review: manifest.reviewState,
      threatModel: manifest.threatModel,
    };
  };
  const dir = scanDir as string;
  return { worker, file, finish, parent, findings, scanId, dir };
}

for (const reduced of [true, false]) {
  test(
    `a deadline recovers an ${reduced ? "active" : "archived"} worker checkpoint saved before its head`,
    linux,
    async (t) => {
      const f = await fixture(t, reduced);
      const w = await f.worker("interrupted", !reduced);
      await writeDecisions(w.output, ["closed", "earlier"]);
      const selected = {
        scanId: f.scanId,
        complete: reduced,
        findings: [candidate("earlier")],
        threatModel: { summary: "Selected model" },
        reviewState: {
          surfaces: [rejection("closed"), rejection("unverified")],
          deferred: [{ id: "verify", reason: "Verify the selected caller." }],
        },
      };
      await w.select(selected);
      await utimes(w.head, 100, 100);
      const pending = {
        threatModel: { summary: "Pending model" },
        ...w.draft(true, ["pending", "closed", "unverified"].map(candidate), {
          surfaces: [
            rejection("earlier"),
            {
              ...reviewSurface("closed", "closed", "reported"),
              candidateId: "closed",
            },
          ],
          deferred: [{ id: "verify", reason: "Check a different caller." }],
        }),
      };
      const path = await w.saveUnselected(pending);
      const bytes = await readFile(path);
      await writeFile(path, JSON.stringify({ ...pending, findings: [] }));
      await assert.rejects(f.finish(), /saved Deep Scan state/);
      await writeFile(path, bytes);
      if (reduced) {
        // A copy of the selected result can tie with the next checkpoint.
        const result = join(w.output, "result.json");
        await writePrivateFile(result, JSON.stringify(selected));
        await utimes(result, 101, 101);
        await utimes(path, 101, 101);
      }
      const { anchors, review, threatModel } = await f.finish();
      assert.equal(threatModel.summary, "Selected model");
      assert.deepEqual(
        anchors,
        reduced
          ? ["earlier", "parent", "pending", "unverified"]
          : ["earlier", "pending", "unverified"],
      );
      assert.partialDeepStrictEqual(review.deferred, [
        { reason: "Verify the selected caller." },
      ]);
      const disposition = (id: string) =>
        review.surfaces.findLast(
          (row: { candidateId: string }) => row.candidateId === id,
        )?.disposition;
      assert.equal(disposition("closed"), "rejected");
      assert.equal(disposition("earlier"), "needs_follow_up");
    },
  );
}

test(
  "a result alone cannot claim a scan receipt over local evidence",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const ref = "artifacts/review.txt";
    await writePrivateFile(f.file(ref), "shared");
    const surface = {
      ...apiSurface("no_issue_found", [ref]),
      provenance: { scanReceiptRefs: [ref] },
    };
    const recorded = await f.worker("recorded");
    const direct = await f.worker("direct", true);
    for (const w of [recorded, direct])
      await writePrivateFile(join(w.output, ref), "local");
    await recorded.checkpoint([], { surfaces: [surface] });
    await direct.result(false, [], { surfaces: [surface] });
    const { review } = await f.finish();
    const refs = (workerId: string) =>
      review.surfaces.find((s: { workerId: string }) => s.workerId === workerId)
        .receiptRefs;
    assert.deepEqual(refs(recorded.id), [ref]);
    assert.deepEqual(refs(direct.id), [
      relative(f.dir, join(direct.output, ref)),
    ]);
  },
);

for (const reduced of [true, false])
  test(
    `A deadline ${reduced ? "after" : "before"} reduction keeps current and archived receipts bound to their own surfaces`,
    linux,
    async (t) => {
      const f = await fixture(t, reduced);
      const workers = [];
      for (const label of ["archived", "current"]) {
        const w = await f.worker(label, label === "archived");
        const receipt = "artifacts/review.txt";
        await writePrivateFile(join(w.output, receipt), label);
        if (label === "archived")
          await writePrivateFile(join(w.current, receipt), "replacement");
        await w.checkpoint([], {
          surfaces: [apiSurface("no_issue_found", [receipt])],
          deferred: [{ id: "later", reason: label, surfaceIds: ["api"] }],
        });
        workers.push({ ...w, label, receipt });
      }
      if (reduced) {
        await writePrivateFile(f.file("artifacts/reduced.txt"), "accepted");
        await f.parent([
          {
            ...apiSurface("no_issue_found", ["artifacts/reduced.txt"]),
            id: workers[0].id + "/api",
          },
        ]);
      }
      const { review } = await f.finish();
      assert.equal(review.surfaces.length, workers.length + Number(reduced));
      for (const w of workers) {
        const selected = review.surfaces.find(
          (s: { workerId: string }) => s.workerId === w.id,
        );
        const deferred = review.deferred.find(
          (s: { workerId: string }) => s.workerId === w.id,
        );
        assert.equal(deferred.id, w.id + "/later");
        assert.deepEqual(deferred.surfaceIds, [selected.id]);
        assert.deepEqual(selected.receiptRefs, [
          relative(f.dir, join(w.output, w.receipt)),
        ]);
        assert.equal(
          await readFile(f.file(selected.receiptRefs[0]), "utf8"),
          w.label,
        );
      }
    },
  );

for (const reduced of [false, true])
  test(
    `A canceled retry can recover a checkpoint after an interrupted first write, reduced=${reduced}`,
    linux,
    async (t) => {
      const f = await fixture(t, reduced);
      const w = await f.worker("retry", true);
      const path = join(w.output, "result.json");
      const incomplete = '{"scanId":';
      await writePrivateFile(path, incomplete);
      await w.checkpoint([finding("current", "fixture.py")], {}, w.current);
      const { findings, warnings } = await f.finish();
      assert.deepEqual(
        findings.map((item) => item.identity.anchor),
        reduced ? ["parent", "current"] : ["current"],
      );
      assert.match(warnings.join("\n"), /Skipped incomplete worker result/);
      assert.equal(await readFile(path, "utf8"), incomplete);
    },
  );

test(
  "A canceled retry still rejects a corrupt archive without a checkpoint",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("retry", true);
    await writePrivateFile(join(w.output, "result.json"), "{broken");
    await w.checkpoint([finding("current", "fixture.py")], {}, w.current);
    await assert.rejects(f.finish(), /saved Deep Scan state/);
  },
);

test(
  "A deadline retains pending work from both attempts of one discovery",
  linux,
  async (t) => {
    const f = await fixture(t);
    const w = await f.worker("retry", true);
    const tasks = [
      { id: "prior", reason: "Verify the earlier finding." },
      { id: "current", reason: "Verify the retry finding." },
    ];
    await w.checkpoint([finding("prior", "fixture.py")], {
      deferred: [tasks[0]],
    });
    await w.checkpoint(
      [finding("current", "fixture.py")],
      { deferred: tasks },
      w.current,
    );

    const { anchors, review } = await f.finish();
    assert.deepEqual(anchors, ["current", "parent", "prior"]);
    assert.deepEqual(
      review.deferred
        .filter((row: { workerId: string }) => row.workerId === w.id)
        .map((row: { reason: string }) => row.reason)
        .sort(),
      tasks.map((task) => task.reason).sort(),
    );
  },
);

const staleIds = {
  findingId: "previous",
  occurrenceId: "old-occurrence",
  fingerprints: { exact: "old" },
};

test(
  "A deadline ignores stale host IDs within one attempt",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("updates");
    const report = finding("prior", "fixture.py");
    await w.checkpoint([report, finding("pending", "fixture.py")]);
    await w.checkpoint([{ ...report, ...staleIds }]);
    // A result with host-owned fields cannot supersede the pending report.
    await w.result(true, [{ ...report, ...staleIds }], {});

    const { anchors } = await f.finish();
    assert.deepEqual(anchors, ["pending", "prior"]);
  },
);

test(
  "A deadline counts an archived finding carried into the retry only once",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("retry", true);
    const prior = finding("prior", "fixture.py");
    await w.checkpoint([prior]);
    await w.checkpoint(
      [
        finding("current", "fixture.py"),
        { ...prior, ...staleIds },
        finding("prior", "other.py"),
      ],
      {},
      w.current,
    );
    const other = await f.worker("other");
    await other.checkpoint([prior]);

    const { findings } = await f.finish();
    assert.deepEqual(
      findings
        .map((item) => [
          item.identity.anchor,
          item.locations[0].path,
          (item.provenance as { workerId?: string }).workerId,
        ])
        .sort(),
      [
        ["current", "fixture.py", w.id],
        ["prior", "fixture.py", w.id],
        ["prior", "other.py", w.id],
        ["prior", "fixture.py", other.id],
      ].sort(),
    );
  },
);

test(
  "A deadline keeps conflicting retry surfaces and task links local to each attempt",
  linux,
  async (t) => {
    const f = await fixture(t);
    const w = await f.worker("retry", true);
    const ref = "artifacts/review.txt";
    for (const dir of [w.output, w.current]) {
      await writePrivateFile(join(dir, ref), dir);
      await w.checkpoint(
        [],
        {
          surfaces: [apiSurface("no_issue_found", [ref])],
          deferred: [
            { id: "later", reason: relative(f.dir, dir), surfaceIds: ["api"] },
          ],
        },
        dir,
      );
    }
    const { review } = await f.finish();
    assert.equal(review.surfaces.length, 2);
    for (const dir of [w.output, w.current]) {
      const task = review.deferred.find(
        (row: { reason: string }) => row.reason === relative(f.dir, dir),
      );
      const surface = review.surfaces.find(
        (row: { id: string }) => row.id === task.surfaceIds[0],
      );
      assert.deepEqual(surface.receiptRefs, [relative(f.dir, join(dir, ref))]);
    }
  },
);

test(
  "An archived terminal result with a malformed sibling does not suppress a retry",
  linux,
  async (t) => {
    const f = await fixture(t);
    const w = await f.worker("retry", true);
    const { remediation: _, ...invalid } = finding("invalid", "fixture.py");
    await w.result(true, [finding("prior", "fixture.py"), invalid], {});
    await w.checkpoint([finding("current", "fixture.py")], {}, w.current);
    const { anchors, warnings } = await f.finish();
    assert.deepEqual(anchors, ["current", "parent", "prior"]);
    assert.ok(warnings.some((text) => text.includes("remediation")));
  },
);

test("an anonymous surface cannot overwrite an explicit ID in another checkpoint", async () => {
  const { id, ...surface } = apiSurface("needs_follow_up", []);
  const draft = (row: object) => ({
    path: "checkpoint",
    value: { scanId, reviewState: { surfaces: [row] } },
  });
  const first = draft(surface);
  const generated = deadlineHistory([first], [])[0].updates[0].id;
  const named = draft({ ...surface, id: generated, label: "Named" });
  const [a, b] = deadlineHistory([first, named], []);
  assert.equal(a.updates[0].id, generated + "-2");
  assert.equal(b.updates[0].id, generated);
});

test("an out-of-scope terminal revision cannot replace the selected finding", async () => {
  const earlier = finding("same", "src/file.ts");
  const outside = finding("same", "elsewhere.ts");
  const history = deadlineHistory(
    [earlier, outside].map((report, index) => ({
      path: String(index),
      value: { scanId, findings: [report], complete: !!index, reviewState: {} },
    })),
    [],
  );
  const scan = { mode: "deep", scope: "src", recipe_json: null };
  const draft = readWorkerDraft(
    {},
    history,
    (review: unknown) => review,
    true,
    scan,
  );
  const { registeredFindings } = await importSource(
    "src/workbench/completion-binding.ts",
  );
  assert.deepEqual(registeredFindings(scan, draft.findings), [earlier]);
});

test("a generated or later surface cannot claim a missing task link", async () => {
  const surface = apiSurface("needs_follow_up", []);
  const task = { id: "task", reason: "Verify", surfaceIds: ["api-2"] };
  const draft = (surfaces: object[], deferred: object[] = []) => ({
    scanId,
    complete: false,
    findings: [],
    reviewState: { surfaces, deferred },
  });
  const first = draft([{ ...surface, candidateId: "first" }], [task]);
  const second = { ...surface, candidateId: "second" };
  const duplicate = draft([surface, second], [task]);
  const prepare = (review: unknown) => review;
  assert.equal(readWorkerDraft(duplicate, undefined, prepare, true), undefined);
  for (const drafts of [
    [first, draft([second])],
    [first, draft([{ ...second, id: "api-2" }])],
    [duplicate, draft([])],
  ]) {
    const history = deadlineHistory(
      drafts.map((value, i) => ({ path: String(i), value })),
      [],
    );
    assert.equal(readWorkerDraft({}, history, prepare), undefined);
  }
});

test(
  "A retry reserves explicit surface IDs before suffixing conflicting ones",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("retry", true);
    const surface = apiSurface("needs_follow_up", []);
    await w.checkpoint([], { surfaces: [surface] });
    await w.checkpoint(
      [],
      {
        surfaces: [
          { ...surface, label: "New" },
          { ...surface, label: "New", id: "api-2" },
        ],
        deferred: [
          { id: "check", reason: "Verify", surfaceIds: ["api", "api-2"] },
        ],
      },
      w.current,
    );
    const { review } = await f.finish();
    const task = review.deferred.find(
      (item: { workerId?: string }) => item.workerId === w.id,
    );
    assert.equal(review.surfaces.length, 3);
    assert.deepEqual(task.surfaceIds, [w.id + "/api-3", w.id + "/api-2"]);
  },
);

test(
  "A deadline preserves surface links when a candidate is attached or removed",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("candidate");
    const surface = apiSurface("needs_follow_up", []);
    for (const [id, row] of [
      ["initial", surface],
      ["candidate", { ...surface, candidateId: "candidate" }],
      ["other", { ...surface, candidateId: "other" }],
      ["reopened", surface],
    ] as const) {
      await w.checkpoint([finding("saved", "fixture.py")], {
        surfaces: [row],
        deferred: [{ id, reason: id, surfaceIds: ["api"] }],
      });
    }
    const { findings, review } = await f.finish();
    assert.deepEqual(
      findings.map((item) => item.identity.anchor),
      ["saved"],
    );
    assert.equal(review.surfaces.length, 3);
    for (const id of ["initial", "candidate", "other", "reopened"]) {
      const task = review.deferred.find(
        (row: { reason: string }) => row.reason === id,
      );
      const linked = review.surfaces.find(
        (row: { id: string }) => row.id === task.surfaceIds[0],
      );
      assert.equal(
        linked.candidateId,
        ["initial", "reopened"].includes(id) ? undefined : id,
      );
    }
  },
);

for (const later of [false, true])
  test(
    `Repeated surface IDs keep the first link and reserve IDs from ${later ? "a later" : "the same"} checkpoint`,
    linux,
    async (t) => {
      const f = await fixture(t, false);
      const w = await f.worker("duplicate");
      const surfaces = ["first", "second"].map((label) =>
        reviewSurface("api", label, "needs_follow_up"),
      );
      const reserved = reviewSurface("api-2", "reserved", "needs_follow_up");
      await w.checkpoint([], {
        surfaces: later ? surfaces : [...surfaces, reserved],
        deferred: [{ id: "follow", reason: "Pending", surfaceIds: ["api"] }],
      });
      if (later) await w.checkpoint([], { surfaces: [reserved] });
      const { review } = await f.finish();
      assert.deepEqual(
        review.surfaces.map((row: { id: string }) => row.id),
        ["api", "api-3", "api-2"].map((id) => w.id + "/" + id),
      );
      assert.deepEqual(
        review.deferred.find(
          (row: { workerId: string }) => row.workerId === w.id,
        ).surfaceIds,
        [w.id + "/api"],
      );
    },
  );

test(
  "A retry retains an archived model and keeps a reopened task separate from the earlier closure",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("retry", true);
    const model = { summary: "Worker model" };
    const task = { id: "later", reason: "Verify the retry." };
    await w.checkpoint([], { deferred: [task] }, w.output, model);
    await w.result(true, [], {
      resolvedDeferred: [{ id: "later", reason: "Verified earlier work." }],
    });
    await w.checkpoint(
      [finding("current", "fixture.py")],
      { deferred: [task] },
      w.current,
    );
    const { review, threatModel } = await f.finish();
    assert.equal(threatModel.summary, model.summary);
    const active = review.deferred.find(
      (row: { workerId: string }) => row.workerId === w.id,
    );
    assert.equal(active.reason, task.reason);
    assert.notEqual(active.id, review.resolvedDeferred[0].id);
  },
);

test(
  "A deadline retains named and anonymous questions and exclusions with the worker owner",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("metadata");
    const question = { id: "open", question: "Which routes?" };
    const exclusion = {
      id: "dep",
      pattern: "src/vendor",
      reason: "Third party",
    };
    await w.checkpoint([finding("saved", "fixture.py")], {
      openQuestions: [
        { ...question, question: "Which paths?" },
        "Which hosts?",
      ],
      explicitExclusions: [
        { ...exclusion, reason: "Generated" },
        { pattern: "test", reason: "Fixtures" },
      ],
    });
    await w.checkpoint([], {
      openQuestions: [question],
      explicitExclusions: [exclusion],
    });
    const { findings, review } = await f.finish();
    assert.deepEqual(
      findings.map((item) => item.identity.anchor),
      ["saved"],
    );
    assert.deepEqual(review.openQuestions, [
      { ...question, workerId: w.id },
      { question: "Which hosts?", workerId: w.id },
    ]);
    assert.deepEqual(review.explicitExclusions[0], {
      ...exclusion,
      workerId: w.id,
      id: w.id + "/dep",
    });
    assert.ok(review.explicitExclusions[1].id.startsWith(w.id + "/saved-"));
  },
);

test(
  "Deadline recovery retains findings and shared receipts without worker-only links",
  linux,
  async (t) => {
    const f = await fixture(t);
    const w = await f.worker("linked");
    const receipt = "artifacts/review.md";
    await writePrivateFile(f.file(receipt), "Shared");
    await writeDecisions(w.output, ["duplicate"]);
    const groupedFinding = {
      candidateId: "saved",
      summaryExcerpt: "Same check.",
    };
    await w.record(false, [candidate("saved")], {
      surfaces: [
        { ...rejection("duplicate"), groupedFinding },
        {
          ...apiSurface("no_issue_found", [receipt]),
          candidateId: null,
          provenance: { source: "worker" },
        },
      ],
      deferred: [{ id: "gap", reason: "Caller?", receiptRefs: [receipt] }],
      openQuestions: [{ question: "Who calls it?", candidateId: "saved" }],
      explicitExclusions: [
        { pattern: "test", reason: "Fixtures", relatedFindings: ["saved"] },
      ],
    });
    await writePrivateFile(join(w.output, receipt), "Local");
    const { anchors, review } = await f.finish();
    assert.deepEqual(anchors, ["parent", "saved"]);
    const [duplicate, shared] = review.surfaces;
    assert.ok(!("groupedFinding" in duplicate));
    assert.ok(!("candidateId" in shared));
    assert.deepEqual(shared.receiptRefs, [receipt]);
    assert.equal(review.deferred[0].reason, "Caller?");
    assert.ok(!("receiptRefs" in review.deferred[0]));
    assert.ok(!("candidateId" in review.openQuestions[0]));
    assert.ok(!("relatedFindings" in review.explicitExclusions[0]));
  },
);

test(
  "Malformed receipt ownership cannot retire a worker finding",
  linux,
  async (t) => {
    const f = await fixture(t);
    const w = await f.worker("ambiguous");
    const owners = {
      malformed: { scanReceiptRefs: "bad" },
      stale: { scanReceiptRefs: ["artifacts/other.md"] },
      unknown: "invalid",
    };
    const ids = Object.keys(owners);
    await writeDecisions(w.output, ids);
    await w.checkpoint(ids.map(candidate));
    await w.checkpoint([], {
      surfaces: Object.entries(owners).map(([id, provenance]) => ({
        ...rejection(id),
        provenance,
      })),
    });
    const { anchors, review } = await f.finish();
    assert.deepEqual(anchors, ["malformed", "parent", "stale", "unknown"]);
    for (const row of review.surfaces)
      assert.equal(row.disposition, "needs_follow_up");
  },
);

test(
  "Malformed terminal reviews cannot supersede a checkpoint",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    for (const [index, coverage] of [null, { surfaces: "invalid" }].entries()) {
      const name = "saved-" + index;
      const w = await f.worker(name);
      await w.checkpoint([finding(name, "fixture.py")]);
      await w.result(true, [], coverage);
    }
    const { anchors, warnings } = await f.finish();
    assert.deepEqual(anchors, ["saved-0", "saved-1"]);
    assert.ok(warnings.some((text) => text.includes("Invalid worker review")));
  },
);

test(
  "A generic closure cannot withdraw reports or tasks sharing a candidate task ID",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("pending");
    for (const candidateId of ["first", "second"])
      await w.checkpoint([candidate(candidateId)], {
        deferred: [{ id: "gap", candidateId, reason: "Review " + candidateId }],
      });
    await w.result(true, [], {
      resolvedDeferred: [{ id: "gap", reason: "Done" }],
    });
    const { anchors, review } = await f.finish();
    assert.deepEqual(anchors, ["first", "second"]);
    assert.deepEqual(
      review.deferred
        .filter((row: { candidateId?: string }) => row.candidateId)
        .map((row: { id: string }) => row.id)
        .sort(),
      [w.id + "/gap", w.id + "/gap-2"],
    );
    assert.equal(review.resolvedDeferred?.length ?? 0, 0);
  },
);

test(
  "Unverified worker receipts cannot support a terminal review",
  linux,
  async (t) => {
    const f = await fixture(t);
    const w = await f.worker("unsafe");
    await writePrivateFile(join(w.output, "notes.txt"), "not an artifact");
    await w.checkpoint([], {
      surfaces: [
        apiSurface("no_issue_found", [
          "notes.txt",
          "../review.txt",
          "/artifacts/review.txt",
        ]),
      ],
    });
    const { review, warnings } = await f.finish();
    assert.deepEqual(review.surfaces[0].receiptRefs, []);
    assert.equal(review.surfaces[0].disposition, "needs_follow_up");
    assert.equal(
      warnings.filter((text) => text.includes("malformed coverage receipt"))
        .length,
      3,
    );
  },
);

test(
  "Worker findings survive shared and missing identities and a malformed sibling",
  linux,
  async (t) => {
    const f = await fixture(t);
    const w = await f.worker("siblings");
    const { identity: _, ...generated } = finding("generated", "fixture.py");
    const { remediation: _remediation, ...invalid } = finding(
      "shared",
      "missing.ts",
    );
    await w.checkpoint([
      generated,
      finding("shared", "first.ts"),
      finding("shared", "second.ts"),
      invalid,
    ]);
    const { warnings, findings, review } = await f.finish();
    const pending = review.deferred.find((row: { reason: string }) =>
      row.reason.includes("remediation"),
    );
    assert.equal(pending.workerId, w.id);
    assert.equal(findings.length, 4);
    const shared = findings.filter((item) => item.identity.anchor === "shared");
    assert.deepEqual(
      shared.map((item) => item.locations[0].path),
      ["first.ts", "second.ts"],
    );
    assert.ok(warnings.some((text) => text.includes("remediation")));
  },
);

test(
  "Worker writeups never inherit a different parent file with the same path",
  linux,
  async (t) => {
    const f = await fixture(t);
    const reportPath = "findings/review/review.md";
    const report = (id: string) => ({
      ...finding(id, "fixture.py"),
      writeup: { reportPath },
    });
    await writePrivateFile(f.file(reportPath), "parent");
    await f.findings([report("parent")]);
    for (const label of ["present", "missing"]) {
      const w = await f.worker(label, label === "missing");
      if (label === "present")
        await writePrivateFile(join(w.output, reportPath), label);
      await w.checkpoint([report(label)]);
    }
    const { warnings, findings } = await f.finish();
    assert.equal(findings.length, 3);
    assert.deepEqual(
      findings
        .filter((item) => "writeup" in item)
        .map((item) => item.identity.anchor),
      ["parent"],
    );
    assert.equal(await readFile(f.file(reportPath), "utf8"), "parent");
    assert.ok(
      warnings.some((text) => text.includes("Retained worker writeup at")),
    );
    assert.ok(
      warnings.some((text) => text.includes("Skipped malformed writeup")),
    );
  },
);

const decisionErrors = {
  conflict: [{ receiptRefs: ["artifacts/A.txt"] }, "duplicate artifact path"],
  missing: [{ receiptRefs: ["artifacts/missing.txt"] }, "missing artifact"],
  invalid: [{ disposition: ["rejected"] }, "review disposition"],
} as const;
const decisionCases = {
  before: [
    ["conflict", "partial"],
    ["missing", "partial"],
    ["missing", "terminal"],
    ["invalid", "partial"],
    ["invalid", "terminal"],
  ],
  after: [
    ["conflict", "terminal"],
    ["missing", "partial"],
    ["invalid", "terminal"],
  ],
} as const;
for (const [phase, cases] of Object.entries(decisionCases)) {
  test(
    `invalid decisions cannot erase worker findings ${phase} reduction`,
    linux,
    async (t) => {
      const reduced = phase === "after";
      const f = await fixture(t, reduced);
      // Saved workers are read in ID order. Reserve the lowercase path first.
      let peer = await f.worker("peer");
      let conflict = await f.worker("conflict");
      if (peer.id > conflict.id) [peer, conflict] = [conflict, peer];
      for (const file of ["artifacts/a.txt", "artifacts/A.txt"])
        await writePrivateFile(f.file(file), file);
      await peer.checkpoint([], {
        surfaces: [apiSurface("no_issue_found", ["artifacts/a.txt"])],
      });

      const expected = [];
      for (const [kind, outcome] of cases) {
        const [patch, warning] = decisionErrors[kind];
        const id = `${kind}-${outcome}`;
        const w = kind === "conflict" ? conflict : await f.worker(id);
        const report = candidate(id);
        report.identity.anchor = "earlier-" + id;
        await w.checkpoint([report]);
        const surface = {
          ...apiSurface("rejected", []),
          candidateId: id,
          ...patch,
        };
        const decision = {
          surfaces: [surface],
          deferred: [],
          explicitExclusions: [],
        };
        if (w === conflict) await w.checkpoint([], decision);
        await w.result(outcome === "terminal", [], decision);
        expected.push({ w, id, warning });
      }
      const { anchors, findings, review, warnings } = await f.finish();
      if (reduced) assert.equal(findings[0].identity.anchor, "parent");
      const earlier = expected.map(({ id }) => "earlier-" + id).sort();
      assert.deepEqual(anchors, reduced ? [...earlier, "parent"] : earlier);
      for (const { w, id, warning } of expected) {
        const path = relative(f.dir, w.output);
        assert.partialDeepStrictEqual(review.surfaces, [
          { workerId: w.id, candidateId: id, disposition: "needs_follow_up" },
        ]);
        assert.ok(
          warnings.some((s) => s.includes(path) && s.includes(warning)),
          id,
        );
      }
    },
  );
}

test(
  "a deadline verifies worker rejections before replacing earlier findings",
  linux,
  async (t) => {
    const f = await fixture(t);
    const w = await f.worker("source");
    const ids = ["reviewed", "missing"];
    await w.record(false, ids.map(candidate), {
      deferred: ["settled", "pending", "reported"].map((candidateId) => ({
        ...task(candidateId),
        candidate: { summary: "Partial proof" },
      })),
    });
    await writeDecisions(w.output, ["reviewed", "settled"]);
    await w.record(true, [candidate("reported")], {
      surfaces: [...ids, "settled"].map(rejection),
    });
    const { anchors, review } = await f.finish();
    assert.deepEqual(anchors, ["missing", "parent", "reported"]);
    assert.deepEqual(pendingIds(review.deferred), ["pending"]);
  },
);

test(
  "worker result completion markers preserve each worker's pending history",
  linux,
  async (t) => {
    const f = await fixture(t);
    const markers = {
      legacy: undefined,
      done: true,
      gap: false,
      text: "false",
      zero: 0,
    };
    const pending = [];
    for (const [label, marker] of Object.entries(markers)) {
      const w = await f.worker(label);
      const candidateId = "rejected-" + label;
      const open = task("open-" + label, "verify");
      const generic = { id: "review", reason: "Review " + label };
      pending.push({
        workerId: w.id,
        candidateId: open.candidateId,
        reason: open.reason,
      });
      if (marker !== true && marker !== undefined)
        pending.push({ workerId: w.id, reason: generic.reason });
      const earlier = finding("prior-" + label, "fixture.py");
      await w.checkpoint([earlier, candidate(candidateId)], {
        deferred: [generic, open],
      });
      await w.result(marker, [finding(label, "fixture.py")], {
        surfaces: [{ ...apiSurface("rejected", []), candidateId }],
        deferred: [],
        explicitExclusions: [],
        resolvedDeferred: [
          { id: "review", reason: "Review completed." },
          { id: "verify", reason: "Review completed." },
        ],
      });
    }
    const { anchors, review, warnings } = await f.finish();
    const labels = Object.keys(markers).sort();
    assert.deepEqual(
      anchors,
      [...labels, "parent", "prior-gap", "prior-text", "prior-zero"].sort(),
    );
    const tasks = review.deferred.filter(
      (task: { workerId?: string }) => task.workerId,
    );
    assert.equal(tasks.length, pending.length);
    for (const task of pending) assert.partialDeepStrictEqual(tasks, [task]);
    const invalid = warnings.filter((s) =>
      s.includes("Invalid complete marker"),
    );
    assert.equal(invalid.length, 2);
    for (const label of ["text", "zero"])
      assert.ok(invalid.some((s) => s.includes("/" + label + "/output/")));
  },
);

test(
  "A malformed terminal sibling cannot displace a valid earlier observation",
  linux,
  async (t) => {
    const f = await fixture(t);
    const w = await f.worker("malformed");
    const prior = finding("earlier", "fixture.py");
    await w.checkpoint([prior], {
      deferred: [{ id: "review", reason: "Review remains." }],
    });
    const { remediation: _, ...invalid } = prior;
    await w.result(true, [finding("latest", "fixture.py"), invalid], {
      surfaces: [],
      deferred: [],
      explicitExclusions: [],
      resolvedDeferred: [{ id: "review", reason: "Review completed." }],
    });
    const { anchors, review } = await f.finish();
    assert.deepEqual(anchors, ["earlier", "latest", "parent"]);
    assert.equal(
      review.deferred.some(
        (row: { reason: string }) => row.reason === "Review remains.",
      ),
      false,
    );
  },
);

test(
  "Superseded rejections need evidence and only settle earlier observations",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("history");
    const ids = ["missing", "reopened", "settled"];
    const candidates = ids.map(candidate);
    await w.checkpoint(candidates);
    const receipt = "artifacts/decision.txt";
    await writePrivateFile(join(w.output, receipt), "decision");
    await w.checkpoint([], {
      surfaces: ids.map((id) => ({
        ...reviewSurface(id, id, "rejected", [
          id === "missing" ? "artifacts/missing.txt" : receipt,
        ]),
        candidateId: id,
      })),
    });
    await w.result(false, [candidates[1]], {
      surfaces: ids.map((id) => ({
        ...reviewSurface(id, id, "needs_follow_up"),
        candidateId: id,
      })),
      deferred: [{ candidateId: "settled", reason: "Reopened task" }],
      explicitExclusions: [],
    });
    const { anchors, review } = await f.finish();
    assert.partialDeepStrictEqual(review.deferred, [
      { reason: "Reopened task" },
    ]);
    assert.deepEqual(anchors, ["missing", "reopened"]);
  },
);

test(
  "a deadline keeps distinct reports and counts an exact parent copy once",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const report = finding("same", "fixture.py");
    await f.findings([report]);
    const w = await f.worker("one");
    await w.checkpoint([finding("different", "fixture.py"), report]);
    assert.deepEqual((await f.finish()).anchors, ["different", "same"]);
  },
);

test(
  "a deadline keeps different evidence at the same anchor and location",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const report = finding("same", "fixture.py");
    await f.findings([report]);
    const w = await f.worker("one");
    const other = { ...report, summary: "A second input reaches this output." };
    await w.checkpoint([other]);
    const { findings } = await f.finish();
    assert.deepEqual(
      findings.map((row) => row.summary).sort(),
      [report.summary, other.summary].sort(),
    );
  },
);

test(
  "A deadline matches a parent copy once and keeps both workers' review links",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const report = finding("same", "fixture.py");
    await f.findings([report]);
    const workers = [await f.worker("one"), await f.worker("two")];
    for (const w of workers) {
      await w.checkpoint([report], {
        surfaces: [apiSurface("needs_follow_up", [])],
        deferred: [{ id: "check", reason: "Verify", surfaceIds: ["api"] }],
      });
    }
    const { findings, review } = await f.finish();
    assert.equal(findings.length, 2);
    const owners = findings.map(
      (row) => (row.provenance as { workerId?: string }).workerId,
    );
    assert.ok(owners.includes(undefined));
    assert.ok(workers.some((w) => owners.includes(w.id)));
    for (const w of workers) {
      const task = review.deferred.find(
        (row: { workerId: string }) => row.workerId === w.id,
      );
      assert.deepEqual(task.surfaceIds, [w.id + "/api"]);
    }
  },
);

test(
  "A worker interrupted during an atomic checkpoint write retains the previous draft",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("interrupted");
    await w.checkpoint([finding("earlier", "fixture.py")]);
    await writePrivateFile(
      join(w.output, "checkpoints", ".interrupted.tmp"),
      '{"scanId":',
    );
    const { anchors } = await f.finish();
    assert.deepEqual(anchors, ["earlier"]);
  },
);

for (const selected of [true, false]) {
  test(
    `Interrupted worker observations retain independent findings ${selected ? "without reversing the selected decisions" : "before a head is selected"}`,
    linux,
    async (t) => {
      const f = await fixture(t, selected);
      const w = await f.worker("interrupted");
      const rejected = (candidateId: string) => ({
        ...apiSurface("rejected", []),
        candidateId,
      });
      if (selected) {
        await w.result(true, [candidate("approved")], {
          surfaces: [rejected("withdrawn")],
        });
        await utimes(join(w.output, "result.json"), 1, 1);
        // A later partial observation does not have to repeat decisions.
        await utimes(await w.checkpoint([candidate("middle")]), 2, 2);
        await utimes(w.head, 2, 2);
      }
      const raw = (ids: string[], surfaces: object[]) =>
        w.saveUnselected(w.draft(true, ids.map(candidate), { surfaces }));
      const first = await raw(
        ["first"],
        selected ? [rejected("approved")] : [],
      );
      // Tie the first interrupted write with the head, if present.
      await utimes(first, 2, 2);
      // A receipt from the next interrupted write cannot settle the first.
      await writeDecisions(w.output, ["first"]);
      await raw(selected ? ["withdrawn", "second"] : ["second"], [
        rejection("first"),
      ]);
      const { anchors } = await f.finish();
      assert.deepEqual(
        anchors,
        selected
          ? ["approved", "first", "middle", "parent", "second"]
          : ["first", "second"],
      );
    },
  );
}

test(
  "A deadline keeps distinct tasks for the same candidate across checkpoints",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("tasks");
    const tasks = ["caller", "sink"].map((id) => task("candidate", id));
    await w.checkpoint([], { deferred: tasks.slice(0, 1) });
    await w.checkpoint([], {
      deferred: [
        ...tasks,
        { candidateId: "candidate", reason: "Check context" },
      ],
    });
    const { review } = await f.finish();
    assert.deepEqual(
      review.deferred
        .filter((row: { workerId: string }) => row.workerId === w.id)
        .map((row: { reason: string }) => row.reason)
        .sort(),
      ["Check caller", "Check context", "Check sink"],
    );
  },
);

test(
  "a loose candidate task can reuse a closed generic task's name",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("reopen");
    const closed = w.draft(true, [], {
      resolvedDeferred: [{ id: "gap", reason: "Done" }],
    });
    await w.select(closed);
    await utimes(w.head, 100, 100);
    await w.saveUnselected(
      w.draft(false, [], { deferred: [task("suspect", "gap")] }),
    );
    const { review } = await f.finish();
    assert.partialDeepStrictEqual(review.deferred, [
      { id: w.id + "/gap-2", candidateId: "suspect" },
    ]);
    assert.equal(review.resolvedDeferred[0].id, w.id + "/gap");
  },
);

test(
  "withdrawing a worker finding restores its deferred task at the deadline",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("withdrawal");
    const deferred = ["withdrawn", "reported", "closed"].map((id) => task(id));
    await w.checkpoint([], { deferred });
    await writeDecisions(w.output, ["closed"]);
    await w.checkpoint(["withdrawn", "reported", "pending"].map(candidate), {
      surfaces: [rejection("closed")],
    });
    await w.result(true, [candidate("reported")], {
      surfaces: [],
      deferred: [
        { id: "follow-up", candidateId: "pending", reason: "Verify impact" },
      ],
      explicitExclusions: [],
    });
    const { anchors, review } = await f.finish();
    assert.deepEqual(anchors, ["pending", "reported"]);
    assert.deepEqual(pendingIds(review.deferred), ["pending", "withdrawn"]);
  },
);

test(
  "unselected reports and rejections cannot settle earlier candidate tasks",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("pending");
    const ids = ["reported", "rejected"];
    await w.record(false, [], {
      deferred: ids.map((id) => task(id)),
    });
    await writeDecisions(w.output, ["rejected"]);
    const { interruptDraftWrite } =
      await import("./scan-draft-recovery-fixture.ts");
    await interruptDraftWrite(w.head, () =>
      w.record(true, [candidate("reported")], {
        surfaces: [rejection("rejected")],
      }),
    );
    const { review, anchors } = await f.finish();
    assert.ok(anchors.includes("reported"));
    assert.deepEqual(pendingIds(review.deferred), ids.sort());
  },
);

for (const tied of [true, false])
  test(
    "verify unselected draft names with " +
      (tied ? "tied timestamps" : "no head"),
    linux,
    async (t) => {
      const f = await fixture(t, false);
      const w = await f.worker("interrupted");
      const draft = w.draft(true, [candidate("original")]);
      if (tied) {
        // A complete head must not discard a tied draft when replayed.
        await w.select({ ...draft, findings: [] });
        await utimes(w.head, 100, 100);
      }
      const bytes = JSON.stringify(draft, null, 2);
      const name = tied
        ? scanDraftCheckpointName(draft)
        : hash("sha256", bytes) + ".json";
      const path = join(w.output, "checkpoints", name);
      await writePrivateFile(
        path,
        JSON.stringify({ ...draft, findings: [candidate("changed")] }),
      );
      await utimes(path, 100, 100);
      await assert.rejects(f.finish(), /saved Deep Scan state/);
      await writeFile(path, bytes);
      await utimes(path, 100, 100);
      assert.deepEqual((await f.finish()).anchors, ["original"]);
    },
  );

test(
  "a selected reopening keeps the earlier model and admits an interrupted finding",
  linux,
  async (t) => {
    const f = await fixture(t, false);
    const w = await f.worker("reopen");
    const ids = ["reopened", "closed"];
    await writeDecisions(w.output, ids);
    const reviewClosed = { surfaces: ids.map(rejection) };
    const model = { summary: "Selected model" };
    const earlier = await w.checkpoint([], reviewClosed, w.output, model);
    await utimes(earlier, 1, 1);
    await w.checkpoint([], {
      surfaces: [{ ...rejection("reopened"), disposition: "needs_follow_up" }],
      deferred: [{ candidateId: "reopened", reason: "Verify caller" }],
    });
    await utimes(w.head, 2, 2);
    await w.saveUnselected({
      scanId: f.scanId,
      complete: true,
      findings: ids.map(candidate),
      reviewState: {},
      threatModel: { summary: "Interrupted model" },
    });
    const { anchors, review, threatModel } = await f.finish();
    assert.partialDeepStrictEqual(review.deferred, [
      { candidateId: "reopened", reason: "Verify caller" },
    ]);
    assert.deepEqual(anchors, ["reopened"]);
    assert.equal(threatModel.summary, "Selected model");
  },
);

for (const repeated of [true, false])
  test(
    repeated
      ? "a tied copy of an older checkpoint cannot supersede the head"
      : "a distinct tied worker result can supersede the head",
    linux,
    async (t) => {
      const f = await fixture(t, false);
      const w = await f.worker("tied");
      const snapshot = (id: string) => ({
        ...w.draft(true, [candidate(id)]),
        threatModel: { summary: id },
      });
      const older = snapshot("older");
      await utimes(await w.select(older), 1, 1);
      const result = join(w.output, "result.json");
      if (repeated) await writePrivateFile(result, JSON.stringify(older));
      await w.select(snapshot("selected"));
      if (!repeated)
        await writePrivateFile(result, JSON.stringify(snapshot("terminal")));
      const pending = await w.saveUnselected(snapshot("pending"));
      for (const file of [result, w.head, pending]) await utimes(file, 2, 2);
      const { anchors, threatModel } = await f.finish();
      const chosen = repeated ? "selected" : "terminal";
      assert.deepEqual(anchors, ["pending", chosen]);
      assert.equal(threatModel.summary, chosen);
    },
  );
