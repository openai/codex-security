import assert from "node:assert/strict";
import {
  link,
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import test, { type TestContext } from "node:test";
import type { ScanUnion } from "../src/deep-scan/artifact-validation.ts";
import type { JsonObject } from "../src/types.ts";
import { importSource } from "./import-module.ts";
import {
  apiSurface,
  finding,
  reviewSurface,
  scanId,
  workerDraft as draft,
} from "./scan-draft-fixture.ts";
import { snapshotFiles } from "./scan-draft-recovery-fixture.ts";
import { writeJsonLine } from "./support/json.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const { addScanCoverage, scanCoverage, validateDiscoveryArtifacts } =
  await importSource("src/deep-scan/artifact-validation.ts");
const {
  recordCodexSecurityWorkerScanDraft,
  parseScanDraft,
  saveScanDraftCheckpoint,
} = await importSource("src/artifact-scan-draft.ts");

const prefix = "artifacts/deep_discovery/workers/first/output";
const receipt = "artifacts/review.md";
const replacement = "artifacts/replacement.md";
const task = (id: string) => ({
  id,
  reason: "Review remains.",
  surfaceIds: [id],
});
const close = (id: string) => ({ id, reason: "Review completed." });
const candidate = (id: string) => ({
  ...finding(id, "src/fixture.py"),
  provenance: { source: "local_plugin", candidateId: id },
});
function review(surfaces: JsonObject[], extra: JsonObject = {}) {
  return draft([], {
    reviewState: { surfaces, explicitExclusions: [], deferred: [], ...extra },
  });
}
async function worker(t: TestContext, outputPrefix = prefix) {
  const scanDir = await temporaryDirectory("discovery-validation-", true);
  t.after(() => rm(scanDir, { recursive: true, force: true }));
  const output = path.join(scanDir, outputPrefix);
  const workersRoot = path.join(scanDir, "artifacts/deep_discovery/workers");
  const resultPath = path.join(output, "result.json");
  const context = { root: output, repoRoot: scanDir, layout: "worker", scanId };
  await mkdir(output, { recursive: true });
  const validate = () =>
    validateDiscoveryArtifacts({ workersRoot, scanDir }, resultPath, scanId);
  const projectResult = (result: JsonObject) =>
    scanCoverage({ id: "first", attempt: 1, resultPath, result }, scanDir);
  return {
    output,
    resultPath,
    scanDir,
    context,
    validate,
    write: (value: unknown) => writeJsonLine(resultPath, value),
    record: (value: unknown) =>
      recordCodexSecurityWorkerScanDraft(context, value),
    async put(ref: string, contents: string) {
      const file = path.join(output, ref);
      await mkdir(path.dirname(file), { recursive: true });
      await writeFile(file, contents);
    },
    projectResult,
    project: async () => projectResult(await validate()),
    async archive(attempt: number) {
      const destination = path.resolve(
        output,
        "../attempts/attempt-0" + attempt,
      );
      await mkdir(path.dirname(destination), { recursive: true });
      await rename(output, destination);
      await mkdir(output);
      return destination;
    },
  };
}

test("legacy worker receipts use the same owner at admission and projection", async (t) => {
  const legacy = path.posix.dirname(prefix);
  const w = await worker(t, legacy);
  const sibling = "artifacts/deep_discovery/workers/attempts/review.md";
  await w.put(receipt, "review");
  await w.put(sibling, "local");
  const refs = [legacy + "/" + receipt, sibling];
  await w.write(review([apiSurface("no_issue_found", refs)]));
  assert.deepEqual((await w.project()).surfaces[0].receiptRefs, [
    refs[0],
    legacy + "/" + sibling,
  ]);
});

test("only a list can bind recorded receipts to the shared scan root", async (t) => {
  const w = await worker(t);
  await w.put(receipt, "local");
  await writeFile(path.join(w.scanDir, receipt), "shared");
  const result = review([
    {
      ...apiSurface("no_issue_found", [receipt]),
      provenance: { scanReceiptRefs: receipt + "/other" },
    },
  ]);
  await w.write(result);
  // Unrecorded results cannot supply host ownership.
  assert.deepEqual((await w.project()).surfaces[0].receiptRefs, [
    `${prefix}/${receipt}`,
  ]);
  await saveScanDraftCheckpoint(w.context, result);
  await assert.rejects(w.validate(), /scanReceiptRefs/);
  assert.throws(() => w.projectResult(result), /scanReceiptRefs/);
});

test("a legacy completed worker can publish findings alongside unfinished optional reviews", async (t) => {
  const w = await worker(t);
  const payload = {
    ...review([{ label: "Pending review", disposition: "needs_follow_up" }], {
      deferred: [{ reason: "Review more routes." }],
    }),
    findings: [finding("shared", "src/a.js")],
    scope: { summary: "Public API routes." },
    threatModel: { summary: "Requests reach shared code." },
  };
  await w.write(payload);
  assert.deepEqual(await w.validate(), payload);
});

for (const [field, extra, error] of [
  [
    "findings",
    {
      findings: [
        { ...finding("api", "api/source.py"), title: "invalid \ud800 text" },
      ],
    },
    /findings\[0\]\["title"\]: expected well-formed Unicode/,
  ],
  [
    "scope",
    { scope: { metrics: { "count\nraw": Number.MAX_SAFE_INTEGER + 1 } } },
    /scope\["metrics"\]\["count\\nraw"\]: unsafe integer/,
  ],
  [
    "threatModel",
    { threatModel: { summary: "Model", metadata: { "\udc00": true } } },
    /well-formed Unicode/,
  ],
] as const) {
  test(`worker tool and direct result both reject unpublishable ${field} metadata`, async (t) => {
    const w = await worker(t);
    const payload = draft([], { complete: true, ...extra });
    await assert.rejects(w.record(payload), error);
    assert.deepEqual(await readdir(w.output), []);
    await w.write(payload);
    await assert.rejects(w.validate(), error);
  });
}

test("worker admission rejects incomplete, misbound and malformed reports without altering the payload", async (t) => {
  const w = await worker(t);
  const report = finding("shared", "src/a.js");
  for (const [payload, error] of [
    [{ ...draft([]), complete: false }, /only a checkpoint/],
    [{ ...draft([]), findings: undefined }, /findings/],
    [
      review([{ id: "HTTP API", label: "Routes", disposition: "reported" }]),
      /id/,
    ],
    [
      { ...draft([]), scanId: "12c17317-9594-49e0-b06a-d72fd7e14bba" },
      /different scan/,
    ],
    [
      draft([
        {
          ...report,
          locations: [{ path: "src/a.js", startLine: 3, endLine: 2 }],
        },
      ]),
      /endLine/,
    ],
    [
      draft([
        { ...report, code_evidence: [{ id: "legacy", code: "source()" }] },
      ]),
      /code_evidence/,
    ],
    [draft([{ ...report, root_cause: "Old cause" }]), /root_cause/],
    [
      draft([
        {
          ...report,
          validation: { method: null, limitations: "Legacy limitation." },
        },
      ]),
      /validation/,
    ],
    [
      draft([{ ...report, validation: { evidence: { kind: "trace" } } }]),
      /validation/,
    ],
    [
      draft([{ ...report, attackPath: { steps: { first: "upload" } } }]),
      /attackPath/,
    ],
  ] as const) {
    await w.write(payload);
    const original = await readFile(w.resultPath);
    await assert.rejects(w.validate(), error);
    assert.deepEqual(await readFile(w.resultPath), original);
  }
  await writeFile(w.resultPath, "{invalid JSON");
  await assert.rejects(w.validate(), /Invalid Deep Scan JSON artifact/);
});

test(
  "a worker result symlink outside the bound workers is rejected",
  { skip: process.platform === "win32" },
  async (t) => {
    const w = await worker(t);
    const file = path.join(w.scanDir, "outside.json");
    await writeJsonLine(file, draft([]));
    await symlink(file, w.resultPath);
    await assert.rejects(
      w.validate(),
      /escaped its scan directory|canonical non-symlink path/,
    );
  },
);

test("only safe regular receipts qualify as worker evidence", async (t) => {
  const w = await worker(t);
  await w.write(review([apiSurface("no_issue_found", [receipt])]));
  await assert.rejects(w.validate(), /coverage receipt.*unavailable/);
  await w.put(receipt, "Real review");
  await w.validate();
  const file = path.join(w.output, receipt);
  await rm(file);
  await symlink(w.resultPath, file);
  await assert.rejects(w.validate(), /safe regular file/);
});

test("invalid coverage fails admission before any parent IDs are allocated", async (t) => {
  const w = await worker(t);
  const closed = close("api");
  for (const [extra, error] of [
    [
      {
        deferred: [{ reason: "Review still pending", paths: ["/repo/api.ts"] }],
      },
      /safe repository-relative/,
    ],
    [
      { deferred: [{ reason: "Review still pending", paths: ["\u0085"] }] },
      /safe repository-relative|Invalid string: must match pattern/,
    ],
    [
      {
        surfaces: [
          {
            ...apiSurface("needs_follow_up", []),
            metrics: { samples: Number.MAX_SAFE_INTEGER + 1 },
          },
        ],
      },
      /unsafe integer/,
    ],
    [
      { openQuestions: [{ question: "Review \ud800 deployment?" }] },
      /well-formed Unicode/,
    ],
    [
      { resolvedDeferred: [{ ...closed, reason: "Invalid \ud800 text." }] },
      /well-formed Unicode/,
    ],
    [
      {
        deferred: [{ id: "api", reason: "Still pending." }],
        resolvedDeferred: [closed],
      },
      /deferred work is still active/,
    ],
    [
      {
        deferred: [
          { id: "other", candidateId: "api", reason: "Still pending." },
        ],
        resolvedDeferred: [closed],
      },
      /deferred work is still active/,
    ],
  ] as const) {
    await w.write(review([], extra));
    await assert.rejects(w.validate(), error);
  }
  for (const ref of [
    "artifacts/review?.md",
    "artifacts/rev\tiew.md",
    "artifacts/conİn$",
    "artifacts/conın$",
  ]) {
    await w.write(review([apiSurface("no_issue_found", [ref])]));
    await assert.rejects(
      w.validate(),
      ref.includes("\t") ? /safe repository-relative/ : /safe scan-relative/,
    );
  }
  await w.put(receipt, "Review");
  await w.put("artifacts/Review.md", "Other review");
  await w.write(
    review([
      apiSurface("no_issue_found", [receipt, prefix + "/artifacts/Review.md"]),
    ]),
  );
  await assert.rejects(w.validate(), /duplicate artifact path/);
});

test("projection normalizes receipt aliases and qualifies linked surfaces while leaving opaque metadata alone", async (t) => {
  const w = await worker(t);
  await w.put(receipt, "Review");
  const opaque = { external: "opaque metadata" };
  const exclusion = {
    pattern: "vendor/**",
    reason: "External code.",
    receiptRefs: ["missing.md"],
    surfaceIds: ["opaque-id"],
  };
  await w.write(
    review(
      [
        apiSurface("no_issue_found", ["artifacts/.//review.md"]),
        reviewSurface("other", "Other", "no_issue_found", [
          prefix.replace("/workers/", "/./workers//") + "/" + receipt,
        ]),
      ],
      {
        deferred: [
          {
            ...task("api"),
            paths: [".", "./src//api.ts", "é:helper.ts"],
            receiptRefs: opaque,
          },
        ],
        explicitExclusions: [exclusion],
      },
    ),
  );
  const coverage = await w.project();
  const refs = [prefix + "/" + receipt];
  assert.deepEqual(
    coverage.surfaces.map((row: JsonObject) => row.receiptRefs),
    [refs, refs],
  );
  assert.deepEqual(coverage.deferred[0].surfaceIds, [
    "first-attempt-1-surface-1",
  ]);
  assert.deepEqual(coverage.deferred[0].receiptRefs, opaque);
  assert.deepEqual(coverage.explicitExclusions[0].receiptRefs, ["missing.md"]);
  assert.deepEqual(coverage.explicitExclusions[0].surfaceIds, ["opaque-id"]);
});

test("a worker's dangling reference cannot claim the dependency verdict", async (t) => {
  const w = await worker(t);
  const id = "dependency-chain-review";
  await w.write(
    review([apiSurface("no_issue_found", [])], { deferred: [task(id)] }),
  );
  const [pending] = (await w.project()).deferred;
  assert.deepEqual(pending.surfaceIds, [`first-attempt-1-${id}`]);
});

test("legacy tasks sharing an authored ID all reach the parent", async (t) => {
  const w = await worker(t);
  const tasks = [
    { id: "review", reason: "Authentication" },
    { id: "review", reason: "Authorization" },
    { id: "review-2", reason: "Routing" },
  ];
  await w.write(review([], { deferred: tasks }));
  const parent = parseScanDraft({
    ...draft([]),
    reviewState: await w.project(),
  });
  assert.deepEqual(
    parent.reviewState.deferred.map((r: JsonObject) => [r.id, r.reason]),
    [
      ["first-attempt-1-deferred-1", "Authentication"],
      ["first-attempt-1-deferred-2", "Authorization"],
      ["first-attempt-1-deferred-3", "Routing"],
    ],
  );
});

test("each worker attempt retains its own closed tasks and distinct threat model", () => {
  const first = { summary: "An unauthenticated caller can reach the service." };
  const other = {
    format: "markdown",
    content: "A worker can also submit a job.",
  };
  const aggregate: ScanUnion = { scanId, findings: [] };
  const source = review([], {
    deferred: [{ id: "pending", reason: "Other review" }],
    resolvedDeferred: [close("1")],
  });
  for (const [id, attempt, threatModel] of [
    ["a", 1, first],
    ["b", 1, { ...first }],
    ["a", 2, other],
  ] as const) {
    addScanCoverage(
      aggregate,
      {
        id,
        attempt,
        resultPath: "worker/output/result.json",
        result: { ...source, threatModel },
      },
      ".",
    );
  }
  const { reviewState } = parseScanDraft({
    ...draft([]),
    reviewState: aggregate.sourceCoverage,
  });
  assert.equal(reviewState.deferred.length, 3);
  assert.equal(
    new Set(reviewState.resolvedDeferred.map((r: JsonObject) => r.id)).size,
    3,
  );
  assert.deepEqual(
    reviewState.resolvedDeferred.map((r: JsonObject) => r.reason),
    Array(3).fill("Review completed."),
  );
  assert.deepEqual((source.reviewState as JsonObject).resolvedDeferred, [
    close("1"),
  ]);
  assert.deepEqual(aggregate.threatModel, first);
  assert.deepEqual(reviewState.reviews, [
    { workerId: "a", attempt: 1 },
    { workerId: "b", attempt: 1 },
    { workerId: "a", attempt: 2, threatModel: other },
  ]);
});

test("unpublishable exclusions are rejected before replacing a valid checkpoint", async (t) => {
  const w = await worker(t);
  const exclusion = { pattern: "vendor/**", reason: "External code." };
  const withSamples = (samples: unknown, complete: boolean) => ({
    ...review([], {
      explicitExclusions: [{ ...exclusion, metrics: { samples } }],
    }),
    findings: [finding("preserved", "fixture.py")],
    complete,
  });
  await assert.rejects(
    w.record(withSamples(Number.MAX_SAFE_INTEGER + 1, false)),
    /unsafe integer/,
  );
  assert.deepEqual(await readdir(w.output), []);
  await w.record(withSamples(1, false));
  const saved = await snapshotFiles(w.output);
  await assert.rejects(
    w.record(withSamples("\ud800", true)),
    /well-formed Unicode/,
  );
  assert.deepEqual(await snapshotFiles(w.output), saved);
  await w.archive(1);
  await w.record(draft([]));
  const accepted = await w.validate();
  assert.equal(accepted.findings[0].identity.anchor, "preserved");
  assert.deepEqual(accepted.reviewState.explicitExclusions, [
    { ...exclusion, metrics: { samples: 1 } },
  ]);
});

test("retaining archived evidence replaces the destination without changing other links", async (t) => {
  const w = await worker(t);
  await w.put(receipt, "Original review");
  await w.write(review([apiSurface("no_issue_found", [receipt])]));
  await w.archive(1);
  const copy = path.join(
    w.output,
    "artifacts/archived-receipts/attempt-01",
    receipt,
  );
  const other = path.join(w.scanDir, "unrelated");
  await mkdir(path.dirname(copy), { recursive: true });
  await writeFile(other, "Unrelated evidence");
  await link(other, copy);
  await w.record(draft([]));
  assert.equal(await readFile(copy, "utf8"), "Original review");
  assert.equal(await readFile(other, "utf8"), "Unrelated evidence");
});

for (const validCheckpoint of [false, true]) {
  test(`an archived absolute receipt is discarded${validCheckpoint ? " in favor of its relative checkpoint" : ""}`, async (t) => {
    const w = await worker(t);
    const withReceipt = (ref: string) =>
      review([apiSurface("no_issue_found", [ref])]);
    await w.write(withReceipt("/" + receipt));
    await w.put(receipt, "Original review");
    if (validCheckpoint)
      await saveScanDraftCheckpoint(
        w.context,
        { ...withReceipt(receipt), complete: false },
        false,
      );
    const archive = await w.archive(1);
    const saved = await snapshotFiles(archive);
    await w.record(draft([]));
    const { surfaces } = (await w.validate()).reviewState;
    if (validCheckpoint) {
      const copied =
        prefix + "/artifacts/archived-receipts/attempt-01/" + receipt;
      assert.deepEqual(surfaces[0].receiptRefs, [copied]);
      assert.equal(
        await readFile(path.join(w.scanDir, copied), "utf8"),
        "Original review",
      );
    } else {
      assert.deepEqual(surfaces, []);
      await assert.rejects(
        readFile(
          path.join(
            w.output,
            "artifacts/archived-receipts/attempt-01",
            receipt,
          ),
        ),
        { code: "ENOENT" },
      );
    }
    assert.deepEqual(await snapshotFiles(archive), saved);
  });
}

for (const source of [
  "archived result",
  "active checkpoint",
  "active result",
]) {
  test(`a repair replaces missing evidence in an ${source} and retains the valid shared review after a retry`, async (t) => {
    const w = await worker(t);
    const archived = source === "archived result";
    const checkpoint = source === "active checkpoint";
    const missing = "artifacts/missing.md";
    const prior = apiSurface(
      "needs_follow_up",
      archived ? [receipt, missing] : [missing, receipt],
    );
    const second = {
      ...reviewSurface("candidate", "Candidate", "needs_follow_up", [missing]),
      candidateId: "candidate",
    };
    await w.put(receipt, "Original valid evidence");
    const original = review(archived ? [prior, second] : [second, prior], {
      deferred: [
        task("api"),
        { ...task("candidate"), candidateId: "candidate" },
      ],
    });
    await w.record({ ...original, complete: !checkpoint });
    await assert.rejects(
      w.validate(),
      checkpoint ? /only a checkpoint/ : /coverage receipt.*unavailable/,
    );
    const old = archived ? await w.archive(1) : w.output;
    const files = await snapshotFiles(path.join(old, "checkpoints"));
    const repair = {
      ...review([apiSurface("no_issue_found", [replacement])], {
        resolvedDeferred: [close("api")],
      }),
      findings: [candidate("candidate")],
    };
    if (archived)
      await assert.rejects(
        w.record(repair),
        /replacement coverage receipt.*unavailable/,
      );
    await w.put(replacement, "Current evidence");
    if (checkpoint)
      await w.record({
        ...review([{ ...prior, receiptRefs: [replacement] }], {
          deferred: [task("api")],
        }),
        complete: false,
      });
    const { warnings } = await w.record(repair);
    assert.match(
      warnings.join("\n"),
      archived
        ? /Replaced missing archived coverage receipt/
        : /Replaced missing saved coverage receipt/,
    );
    assert.equal(
      await readFile(path.join(old, receipt), "utf8"),
      "Original valid evidence",
    );
    for (const [file, bytes] of files)
      assert.deepEqual(await readFile(file), bytes);
    for (const retry of [false, true]) {
      if (retry) {
        await w.archive(2);
        await w.record(draft([]));
      }
      const accepted = await w.validate();
      assert.deepEqual(accepted.reviewState.deferred, []);
      assert.equal(accepted.findings[0].provenance.candidateId, "candidate");
      const [surface] = accepted.reviewState.surfaces;
      assert.equal(surface.id, "api");
      assert.equal(surface.disposition, "no_issue_found");
      const bytes = await Promise.all(
        surface.receiptRefs.map((ref: string) =>
          readFile(path.join(w.scanDir, ref), "utf8"),
        ),
      );
      if (!retry) assert.equal(bytes.length, 2);
      assert.deepEqual(
        new Set(bytes),
        new Set(["Current evidence", "Original valid evidence"]),
      );
    }
  });
}

test("a shared missing reference can be repaired independently in history and restored from its archive", async (t) => {
  const w = await worker(t);
  const absent = "artifacts/shared-missing.md";
  const missing = (id: string) =>
    reviewSurface(id, id, "needs_follow_up", [absent]);
  const writer = reviewSurface("writer", "writer", "no_issue_found", [receipt]);
  const reader = reviewSurface("reader", "reader", "no_issue_found", [
    replacement,
  ]);
  const closed = { resolvedDeferred: [close("writer")] };
  await saveScanDraftCheckpoint(
    w.context,
    review([missing("writer")], { deferred: [task("writer")] }),
    false,
  );
  for (const [file] of await snapshotFiles(path.join(w.output, "checkpoints")))
    await utimes(file, 100, 100);
  await w.put(receipt, "Earlier writer review");
  await saveScanDraftCheckpoint(w.context, review([writer], closed), false);
  await w.write(
    review([missing("reader"), writer], {
      ...closed,
      deferred: [task("reader")],
    }),
  );
  const archive = await w.archive(1);
  const original = await snapshotFiles(archive);
  await w.put(replacement, "Current reader review");
  await w.record(review([reader], { resolvedDeferred: [close("reader")] }));
  const accepted = await w.validate();
  assert.deepEqual(accepted.reviewState.deferred, []);
  const restored = `${prefix}/artifacts/archived-receipts/attempt-01/${receipt}`;
  const refs: Record<string, string[]> = {};
  for (const row of accepted.reviewState.surfaces) {
    assert.equal(row.disposition, "no_issue_found");
    refs[row.id] = row.receiptRefs;
  }
  assert.deepEqual(refs, {
    writer: [restored],
    reader: [prefix + "/" + replacement],
  });
  assert.equal(
    await readFile(path.join(w.scanDir, refs.reader[0]), "utf8"),
    "Current reader review",
  );
  const copy = path.join(w.scanDir, restored);
  await rm(copy);
  await w.record(accepted);
  assert.equal(await readFile(copy, "utf8"), "Earlier writer review");
  await writeFile(copy, "Updated writer review");
  await w.record(accepted);
  assert.equal(await readFile(copy, "utf8"), "Updated writer review");
  assert.deepEqual(await snapshotFiles(archive), original);
  await rm(path.join(archive, receipt));
  await w.record(accepted);
  assert.equal(await readFile(copy, "utf8"), "Updated writer review");
  await w.validate();
});

test("anonymous current reviews own their selected case on replay after closing an older task", async (t) => {
  const w = await worker(t);
  const upper = "artifacts/Review.md";
  const second = "artifacts/Evidence.md";
  const old = review(
    [apiSurface("needs_follow_up", [upper, second.toLowerCase()])],
    { deferred: [task("api")] },
  );
  for (const ref of [upper, second.toLowerCase(), receipt, second, replacement])
    await w.put(ref, ref);
  await w.write(old);
  await saveScanDraftCheckpoint(w.context, old, false);
  const files = await snapshotFiles(path.join(w.output, "checkpoints"));
  const saved = await snapshotFiles(path.join(w.output, "artifacts"));
  const next = review(
    [
      apiSurface("no_issue_found", [replacement]),
      {
        label: "Current",
        disposition: "no_issue_found",
        receiptRefs: [receipt],
      },
      {
        label: "Current candidate",
        candidateId: "anon",
        disposition: "no_issue_found",
        receiptRefs: [second],
      },
    ],
    { resolvedDeferred: [close("api")] },
  );
  for (const _ of [1, 2]) {
    await w.record(next);
    const { surfaces } = (await w.validate()).reviewState;
    assert.equal(surfaces.length, 3);
    const refs: Record<string, string[]> = {};
    for (const row of surfaces) {
      assert.equal(row.disposition, "no_issue_found");
      refs[row.label] = row.receiptRefs;
    }
    assert.deepEqual(refs, {
      API: [prefix + "/" + replacement],
      Current: [prefix + "/" + receipt],
      "Current candidate": [prefix + "/" + second],
    });
  }
  for (const [file, bytes] of [...saved, ...files])
    assert.deepEqual(await readFile(file), bytes);
});

test("archived case collisions preserve the independent receipt while a linked task closes or a candidate becomes a report", async (t) => {
  const w = await worker(t);
  const retained = [
    "artifacts/Unavailable.md",
    "artifacts/writer.md",
    "artifacts/shared.md",
  ];
  const pending = [
    "artifacts/unavailable.md",
    "artifacts/Writer.md",
    "artifacts/Shared.md",
  ];
  const keep = retained.map((ref, i) =>
    reviewSurface("retained-" + i, ref, "no_issue_found", [ref]),
  );
  const old = pending.map((ref, i) => ({
    ...reviewSurface("old-" + i, ref, "needs_follow_up", [ref]),
    ...(i ? { candidateId: "old-" + i } : {}),
  }));
  for (const ref of [...pending, ...retained]) await w.put(ref, ref);
  await w.write(
    review([old[0], keep[0], keep[1], old[1], old[2], keep[2]], {
      deferred: [
        task("old-0"),
        { ...task("old-1"), candidateId: "old-1" },
        { ...task("old-2"), id: "linked", candidateId: "old-2" },
      ],
    }),
  );
  const archive = await w.archive(1);
  const original = await snapshotFiles(archive);
  await w.put(replacement, "Replacement");
  const { warnings } = await w.record({
    ...review(
      [reviewSurface("old-0", "Reader", "no_issue_found", [replacement])],
      { resolvedDeferred: [close("old-0")] },
    ),
    findings: [candidate("old-1"), candidate("old-2")],
  });
  assert.match(
    warnings.join("\n"),
    /Replaced invalid archived coverage receipt/,
  );
  const accepted = await w.validate();
  assert.deepEqual(
    accepted.findings.map((row: JsonObject) => row.title).sort(),
    ["Unsafe request output old-1", "Unsafe request output old-2"],
  );
  assert.deepEqual(accepted.reviewState.deferred, []);
  const { surfaces } = accepted.reviewState;
  assert.equal(surfaces.length, 4);
  for (const surface of keep) {
    const ref = surface.receiptRefs[0];
    const copied = prefix + "/artifacts/archived-receipts/attempt-01/" + ref;
    assert.deepEqual(
      surfaces.find((s: JsonObject) => s.id === surface.id)?.receiptRefs,
      [copied],
    );
    assert.equal(await readFile(path.join(w.scanDir, copied), "utf8"), ref);
  }
  assert.deepEqual(
    surfaces.find((s: JsonObject) => s.id === "old-0")?.receiptRefs,
    [prefix + "/" + replacement],
  );
  assert.deepEqual(await snapshotFiles(archive), original);
});
