import { hash } from "node:crypto";
import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import {
  mkdir,
  readdir,
  readFile,
  rm,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { importSource } from "./import-module.ts";
import {
  fixture,
  claimToken,
  scanId,
  draftApi,
  snapshotFiles,
  submittedDraft,
} from "./scan-draft-recovery-fixture.ts";
import { reviewSurface } from "./scan-draft-fixture.ts";
import { readJson, writeJson, snapshotScanDraft } from "./support/json.ts";

const { archiveDirectory } = await importSource("src/deep-scan/artifacts.ts");
const {
  recordCodexSecurityScanDraftViaWorkbench,
  recordCodexSecurityWorkerScanDraft,
  saveScanDraftCheckpoint,
  getCodexSecurityCompletedScan,
  scanDraftInputSchema,
} = draftApi;
const finding = {
  ruleId: "path-traversal.archive-extraction",
  title: "Unsafe archive extraction",
  summary: "An untrusted archive entry reaches a filesystem write.",
  severity: { level: "high", score: 8.1, scoringSystem: "CVSS:3.1" },
  confidence: {
    level: "high",
    rationale: "Source evidence establishes reachability.",
  },
  taxonomy: { category: "path-traversal", cwe: ["CWE-22"] },
  locations: [{ path: "src/extract.py", startLine: 41, endLine: 44 }],
  remediation: "Validate each output path before writing.",
  provenance: {
    source: "local_plugin",
    candidateId: "candidate-b5b7a3d14a148f6a",
    workerId: "discovery-worker-1",
  },
  extensions: {
    preserved: "semantic extension",
    candidateId: "candidate-b5b7a3d14a148f6a",
  },
};

const reviewState = {
  surfaces: [
    {
      id: "surface_archive-extraction",
      label: "Archive extraction",
      disposition: "reported",
      notes: "Reviewed.",
      receiptRefs: [],
    },
  ],
  explicitExclusions: [],
  deferred: [],
  extensions: { preserved: true },
};

const input = {
  scanId,
  handoffClaimToken: claimToken,
  scope: { summary: "Archive handling" },
  threatModel: { summary: "Untrusted users may upload archives." },
  findings: [finding],
  reviewState,
};

const findingInput = (changes: Record<string, unknown>) => ({
  ...input,
  findings: [{ ...finding, ...changes }],
});
const coverageInput = (changes: Record<string, unknown>) => ({
  ...input,
  reviewState: { ...reviewState, ...changes },
});

const candidateId = finding.provenance.candidateId;
const elsewhere = "d7caa0cf-b785-47ef-95e7-e753dc288608";
const workerInput = {
  scanId,
  findings: [finding],
  reviewState,
  scope: input.scope,
  threatModel: input.threatModel,
};
const rejection = {
  candidateId,
  label: "Archive extraction",
  disposition: "rejected",
};
const evidence = {
  id: "archive-sink",
  label: "Extraction sink",
  path: "src/extract.py",
  startLine: 41,
  code: "extract_archive_entry(untrusted_entry, output_path)",
  explanation: "The reviewed entry reaches a filesystem write.",
};
const independent = {
  ...finding,
  title: "Checkpoint-only finding",
  identity: { anchor: "second" },
  provenance: { ...finding.provenance, candidateId: "independent" },
  extensions: { candidateId: "independent" },
};

async function readHead(root: string) {
  const head = await readJson(root, "checkpoint-head.json");
  return readJson(root, "checkpoints", head.checkpoint);
}
const archive = (root: string, name = "attempt-01") =>
  archiveDirectory(root, path.join(path.dirname(root), "attempts", name));

for (const code of ["ENOSPC", "EINTR"]) {
  test(`a scratch copy failure (${code}) leaves the original worker evidence archived`, async (t) => {
    const { root, write } = await fixture(t, "worker");
    await write(workerInput);
    await writeFile(path.join(root, "notes"), "original");
    const previous = path.join(path.dirname(root), "attempts", "attempt-01");
    t.mock.method(fs, "cp", async () => {
      await writeFile(path.join(root, "notes"), "partial");
      throw Object.assign(new Error("scratch copy failed"), { code });
    });
    await assert.rejects(archiveDirectory(root, previous, true), { code });
    assert.deepEqual(await readHead(previous), workerInput);
    assert.equal(
      await readFile(path.join(previous, "notes"), "utf8"),
      "original",
    );
    assert.deepEqual(await readdir(root), ["notes"]);
  });
}

test(
  "unreadable files and links in worker scratch space do not block a retry",
  { skip: process.platform === "win32" || process.getuid?.() === 0 },
  async (t) => {
    const { root, write } = await fixture(t, "worker");
    await write(workerInput);
    await writeFile(path.join(root, "notes"), "partial review");
    await writeFile(path.join(root, "blocked"), "unrelated", { mode: 0 });
    await symlink("notes", path.join(root, "link"));
    const attempts = path.join(path.dirname(root), "attempts");
    const previous = path.join(attempts, "attempt-01");
    await symlink(root, attempts);
    await assert.rejects(archiveDirectory(root, previous, true), /non-symlink/);
    await fs.unlink(attempts);
    await archiveDirectory(root, previous, true);
    assert.deepEqual(await readdir(root), ["notes"]);
    assert.equal(
      await readFile(path.join(root, "notes"), "utf8"),
      "partial review",
    );
    assert.ok((await fs.lstat(path.join(previous, "link"))).isSymbolicLink());
    assert.deepEqual(await readHead(previous), workerInput);
  },
);

test("a worker retains accepted findings and context until an explicit terminal rejection", async (t) => {
  const f = await fixture(t, "worker");
  const checkpoint = { ...workerInput, complete: false };
  await f.write(checkpoint);
  const originals = await snapshotFiles(path.join(f.root, "checkpoints"));
  assert.deepEqual(await readHead(f.root), checkpoint);
  const result = await f.writeReviewState({}, true);
  assert.equal(result.findingCount, 1);
  const saved = await readJson(f.findingsPath);
  assert.deepEqual(saved.findings, [finding]);
  assert.deepEqual(saved.threatModel, input.threatModel);
  assert.deepEqual(saved.scope, input.scope);
  assert.deepEqual(result.reviewState, saved.reviewState);
  const pending = { candidateId: "later", reason: "New review" };
  await f.writeReviewState({ surfaces: [rejection], deferred: [pending] });
  const late = await readHead(f.root);
  assert.equal(late.complete, false);
  assert.deepEqual(late.findings, [finding]);
  assert.ok(
    late.reviewState.deferred.some(
      (row: { candidateId: string }) => row.candidateId === "later",
    ),
  );
  await f.writeReviewState({ surfaces: [rejection] }, true);
  const rejected = await readJson(f.findingsPath);
  assert.deepEqual(rejected.findings, []);
  assert.deepEqual(rejected.reviewState.surfaces[0].finding, finding);
  for (const [filename, bytes] of originals)
    assert.deepEqual(await readFile(filename), bytes);
  assert.deepEqual(await snapshotScanDraft(f.root), [null, null, null]);
});

for (const layout of ["standard", "worker"] as const) {
  test(`${layout} restores an unselected checkpoint after the initial publication was interrupted`, async (t) => {
    const f = await fixture(t, layout);
    const task = {
      id: "pending",
      candidateId: "pending",
      reason: "Review was interrupted.",
    };
    await f.checkpoint({
      ...f.draft({ deferred: [task] }),
      findings: [independent],
      scope: input.scope,
      threatModel: input.threatModel,
    });
    await f.writeReviewState({}, true);
    assert.deepEqual((await readJson(f.findingsPath)).findings, [independent]);
    assert.deepEqual((await f.read()).deferred, [task]);
    const scan =
      layout === "worker"
        ? await readJson(f.findingsPath)
        : (await readJson(f.root, "scan-manifest.json")).scan;
    assert.equal(scan.scope.summary, input.scope.summary);
    assert.deepEqual(scan.threatModel, input.threatModel);
    const saved = await snapshotFiles(path.join(f.root, "checkpoints"));
    assert.ok(saved.length);
    for (const [, bytes] of saved) assert.ok(!bytes.includes(claimToken));
  });
}

test("a worker’s validated replacement supersedes renamed pending surfaces and questions, including a stale checkpoint", async (t) => {
  const f = await fixture(t, "worker");
  const stale = [
    { label: "ZIP entry", disposition: "needs_follow_up" },
    reviewSurface("old", "Original handler", "needs_follow_up"),
  ];
  const validated = reviewSurface("validated", "Extracted archive", "reported");
  await f.writeReviewState({
    surfaces: stale,
    deferred: [{ candidateId, reason: "Pending" }],
    openQuestions: ["Alternate handler?"],
  });
  const reported = {
    ...f.draft({ surfaces: [validated] }),
    findings: [finding],
  };
  await f.write(reported);
  assert.deepEqual((await f.read()).surfaces, [validated]);
  await f.checkpoint({
    ...f.draft({ surfaces: [validated, ...stale] }),
    findings: [finding],
  });
  await f.write({ ...reported, complete: true });
  const saved = await f.read();
  assert.deepEqual(saved.surfaces, [validated]);
  assert.deepEqual(saved.openQuestions ?? [], []);
});

test("a finding anchor and the literal candidate 'undefined' cannot consume unrelated deferred items", async (t) => {
  const f = await fixture(t, "worker");
  const anchored = {
    ...finding,
    identity: { anchor: "anchor" },
    extensions: {},
    provenance: { source: "local_plugin" },
  };
  const literal = {
    ...finding,
    extensions: { candidateId: "undefined" },
    provenance: { ...finding.provenance, candidateId: "undefined" },
  };
  const tasks = [
    { id: "anchor", reason: "Named task" },
    { reason: "Anonymous task" },
  ];
  await f.writeFindings([anchored]);
  await f.writeReviewState({ deferred: tasks });
  await f.writeFindings([literal]);
  const saved = await readJson(f.findingsPath);
  assert.ok(
    saved.findings.some(
      (row: typeof anchored) => row.identity?.anchor === "anchor",
    ),
  );
  assert.deepEqual(
    saved.reviewState.deferred.map(
      ({ reason, finding }: { reason: string; finding?: unknown }) => [
        reason,
        finding,
      ],
    ),
    [
      ["Named task", undefined],
      ["Anonymous task", undefined],
    ],
  );
});

test("reporting then rejecting a candidate transfers both partial proofs from its pending tasks", async (t) => {
  const f = await fixture(t, "worker");
  const candidate = { summary: "Original candidate", evidence: "Source trace" };
  const partial = { summary: "Partial evidence" };
  const pending = [
    { id: "first", candidateId, reason: "Verify caller", candidate },
    { id: "second", candidateId, reason: "Check sink", finding: partial },
  ];
  await f.writeReviewState({ deferred: pending });
  await f.write(workerInput);
  const reported = await readJson(f.findingsPath);
  assert.deepEqual(reported.reviewState.deferred, []);
  assert.deepEqual(reported.findings[0].provenance.originalCandidates, [
    candidate,
  ]);
  assert.deepEqual(reported.findings[0].provenance.previousFindings, [partial]);
  await rm(f.findingsPath);
  await f.writeReviewState({ deferred: pending });
  await f.writeReviewState({ surfaces: [rejection] }, true);
  const rejected = await f.read();
  assert.deepEqual(rejected.deferred, []);
  assert.deepEqual(rejected.surfaces[0].candidate, candidate);
});

test("opaque legacy history stays in its immutable checkpoint while the revised finding retains its proof", async (t) => {
  const f = await fixture(t, "worker");
  const original = { ...finding, summary: "Earlier proof" };
  const opaque = {
    ...original,
    provenance: { ...original.provenance, previousFindings: { opaque: true } },
  };
  await f.writeFindings([opaque]);
  const head = await readJson(f.root, "checkpoint-head.json");
  await f.writeFindings([finding]);
  assert.deepEqual(
    (await readJson(f.findingsPath)).findings[0].provenance.previousFindings,
    [original],
  );
  assert.deepEqual(
    (await readJson(f.root, "checkpoints", head.checkpoint)).findings,
    [opaque],
  );
});

test("two worker retries reconcile archived evidence, context and a repeated checkpoint after a stale deferral", async (t) => {
  const f = await fixture(t, "worker");
  const initial = { ...workerInput, complete: false };
  await f.write(initial);
  const head = await readJson(f.root, "checkpoint-head.json");
  const stale = { candidateId, reason: "Validation pending" };
  await f.write({
    ...f.draft({ deferred: [stale] }),
    scope: { summary: "Outdated scope" },
  });
  await utimes(path.join(f.root, "checkpoints", head.checkpoint), 1, 1);
  await saveScanDraftCheckpoint(f.context, initial);
  assert.deepEqual(await readHead(f.root), initial);
  await f.checkpoint({ ...initial, findings: [independent] });
  // Archive replay prefers the selected checkpoint over a result saved in the same clock tick.
  const checkpoints = path.join(f.root, "checkpoints");
  for (const name of await readdir(checkpoints))
    await utimes(path.join(checkpoints, name), 1, 1);
  await utimes(f.findingsPath, 2, 2);
  await utimes(path.join(f.root, "checkpoint-head.json"), 2, 2);
  await archive(f.root);
  await f.writeReviewState({ deferred: [stale] });
  await archive(f.root, "attempt-02");
  await f.writeReviewState({}, true);
  const result = await readJson(f.findingsPath);
  assert.deepEqual(new Set(result.findings), new Set([finding, independent]));
  assert.deepEqual(result.reviewState.deferred, []);
  assert.deepEqual(result.scope, input.scope);
  assert.deepEqual(result.threatModel, input.threatModel);
});

test("a valid checkpoint survives a malformed archived result", async (t) => {
  const f = await fixture(t, "worker");
  await f.write(workerInput);
  await writeFile(f.findingsPath, "{broken");
  await archive(f.root);
  await f.writeReviewState();
  assert.deepEqual((await readJson(f.findingsPath)).findings, [finding]);
});

test("a worker rejects foreign results in both authored and archived drafts", async (t) => {
  const f = await fixture(t, "worker");
  const foreign = { ...workerInput, scanId: elsewhere };
  await assert.rejects(f.write(foreign), /scanId does not match/);
  assert.deepEqual(await readdir(f.root), []);
  await f.write(workerInput);
  await writeJson(f.findingsPath, foreign);
  await archive(f.root);
  await assert.rejects(f.writeReviewState(), /scanId does not match/);
  await assert.rejects(readFile(f.findingsPath), { code: "ENOENT" });
});

test("worker recovery surfaces permission failures reading archived checkpoints", async (t) => {
  const f = await fixture(t, "worker");
  await f.checkpoint(workerInput);
  await archive(f.root);
  const blocked = path.join(f.root, "../attempts/attempt-01/checkpoints");
  const lstat = fs.lstat;
  t.mock.method(fs, "lstat", async (...args: Parameters<typeof lstat>) => {
    if (args[0] === blocked)
      throw Object.assign(new Error("permission denied"), { code: "EACCES" });
    return lstat(...args);
  });
  await assert.rejects(f.writeReviewState(), /permission denied/);
  await assert.rejects(readFile(f.findingsPath), { code: "ENOENT" });
});

test("a generic closure leaves independent tasks active and cannot close candidate-backed work", async (t) => {
  const f = await fixture(t, "standard");
  const generic = { id: "generic", reason: "Check caller" };
  const pending = [
    { id: "other", reason: "Check dependency" },
    { id: "candidate", candidateId: "candidate", reason: "Check source" },
    { id: "payload", candidate: { title: "Caller" }, reason: "Validate" },
    { id: "previous", finding, reason: "Check evidence" },
  ];
  const close = (id: string) => ({
    resolvedDeferred: [{ id, reason: "Verified" }],
  });
  await f.writeReviewState({ deferred: [generic, ...pending] });
  await f.writeReviewState(close(generic.id), true);
  assert.deepEqual((await f.read()).deferred, pending);
  const before = await snapshotFiles(f.root);
  await assert.rejects(
    f.writeReviewState(close("other")),
    /only on a terminal draft/,
  );
  await assert.rejects(
    f.writeReviewState(close("missing"), true),
    /no saved generic deferral/,
  );
  await assert.rejects(
    f.writeReviewState({ ...close("other"), deferred: [pending[0]] }, true),
    /still active/,
  );
  for (const candidate of pending.slice(1))
    await assert.rejects(
      f.writeReviewState(close(candidate.id), true),
      /cannot close candidate/,
    );
  f.context.mode = "deep";
  await assert.rejects(
    f.writeReviewState(close("other"), true),
    /terminal Deep drafts cannot resolve child deferred work/,
  );
  assert.deepEqual(await snapshotFiles(f.root), before);
});

test("terminal Deep publication replaces obsolete history and stages coordinator ownership separately", async (t) => {
  const f = await fixture(t, "deep");
  const scope = { includePaths: ["src", "lib"], excludePaths: ["vendor"] };
  Object.assign(f.context.targetContract!.scope as object, {
    requiredIncludePaths: scope.includePaths,
    requiredExcludePaths: scope.excludePaths,
  });
  const obsolete = f.draft({
    surfaces: [reviewSurface("old", "Obsolete", "needs_follow_up")],
    deferred: [{ candidateId: "stale", reason: "Review" }],
  });
  await f.write({ ...obsolete, findings: [finding] });
  await f.checkpoint({ ...obsolete, findings: [independent] });
  await f.writeReviewState();
  const previous = await readJson(f.findingsPath);
  assert.deepEqual(
    new Set(
      previous.findings.map(
        (row: typeof finding) => row.provenance.candidateId,
      ),
    ),
    new Set([candidateId, "independent"]),
  );
  assert.equal(await f.readComplete(), false);
  const checkpoints = path.join(f.root, "checkpoints");
  const saved = await snapshotFiles(checkpoints);
  await writeFile(path.join(checkpoints, "obsolete.json"), "{broken");
  const accepted = {
    ...f.findingsDraft([finding], { complete: true }),
    threatModel: input.threatModel,
  };
  const publication = {
    coordinatorGeneration: 3,
    resultPath: path.join(f.root, "reducer/result.json"),
  };
  const write = t.mock.fn(async (args: string[]) => {
    const draft = await readJson(args[args.indexOf("--draft-path") + 1]);
    const checkpoint = await readJson(
      args[args.indexOf("--checkpoint-path") + 1],
    );
    assert.deepEqual(draft.deepScanPublication, publication);
    assert.equal(args[args.indexOf("--claim-token") + 1], claimToken);
    assert.ok(!args.includes("--expected-draft-digest"));
    assert.equal(checkpoint.deepScanPublication, undefined);
    assert.equal(checkpoint.handoffClaimToken, undefined);
    assert.deepEqual(checkpoint.findings, [finding]);
    assert.deepEqual(draft.findings.findings, [
      { ...finding, identity: { anchor: candidateId } },
    ]);
    assert.deepEqual(draft.reviewState.surfaces, []);
    assert.deepEqual(draft.reviewState.deferred, []);
    for (const projected of [draft.reviewState, draft.manifest.scan.scope]) {
      assert.deepEqual(projected.includePaths, scope.includePaths);
      assert.deepEqual(projected.excludePaths, scope.excludePaths);
    }
  });
  await recordCodexSecurityScanDraftViaWorkbench(
    f.context,
    accepted,
    write,
    undefined,
    publication,
  );
  assert.equal(write.mock.callCount(), 1);
  for (const [filename, bytes] of saved)
    assert.deepEqual(await readFile(filename), bytes);
  assert.deepEqual(await readdir(path.join(f.root, "drafts")), []);
});

test("no checkpoint or canonical artifact becomes visible before the workbench accepts publication", async (t) => {
  const f = await fixture(t, "standard");
  const stop = new Error("Scan stopped");
  await assert.rejects(
    recordCodexSecurityScanDraftViaWorkbench(
      f.context,
      input,
      async (args: string[]) => {
        assert.deepEqual(args.slice(0, 3), [
          "write-scan-draft",
          "--scan-id",
          scanId,
        ]);
        assert.equal(args[args.indexOf("--claim-token") + 1], claimToken);
        const draft = await readJson(args[args.indexOf("--draft-path") + 1]);
        const checkpoint = await readJson(
          args[args.indexOf("--checkpoint-path") + 1],
        );
        assert.deepEqual(draft.manifest.scan.threatModel, input.threatModel);
        assert.equal(checkpoint.handoffClaimToken, undefined);
        assert.deepEqual(checkpoint.findings, [finding]);
        const files = await snapshotFiles(f.root);
        assert.ok(
          files.every(([filename]) =>
            path.relative(f.root, filename).startsWith("drafts" + path.sep),
          ),
        );
        throw stop;
      },
    ),
    (e) => e === stop,
  );
  assert.deepEqual(await snapshotFiles(f.root), []);
});

for (const mode of ["standard", "diff"] as const) {
  test(`${mode}: splitting saved findings preserves both revisions of the sibling`, async (t) => {
    const f = await fixture(t, mode);
    const first = { ...finding, identity: independent.identity };
    const revised = { ...independent, summary: "Updated evidence." };
    const receipt = await f.writeFindings([first, independent]);
    assert.match(
      (receipt.warnings ?? []).join(),
      /findings\[0\] and findings\[1\].*identity\.instance.*provenance\.previousFindings/,
    );

    const split = {
      ...revised,
      identity: { ...revised.identity, instance: "restore" },
      provenance: {
        ...revised.provenance,
        previousFindings: [independent, revised],
      },
    };
    await f.writeFindings([first, revised], { complete: true });
    // A progress save cannot replace a final draft with no pending work.
    const late = await f.writeFindings([first, split]);
    assert.match(late.warnings.join(), /complete: true/);
    const repaired = await f.writeFindings([first, split], { complete: true });
    assert.doesNotMatch((repaired.warnings ?? []).join(), /identity\.instance/);
    const { findings } = await readJson(f.findingsPath);
    assert.equal(findings.length, 2);
    assert.partialDeepStrictEqual(findings, [first, split]);
  });
}

const conflict = Object.assign(new Error("Conflict"), {
  stderr: "scan_draft_conflict",
});
test("repeated publication conflicts re-read the winning terminal and never revert it to stale progress", async (t) => {
  const f = await fixture(t, "standard");
  const pending = reviewSurface("api", "API", "needs_follow_up");
  const stale = { ...f.draft({ surfaces: [pending] }), findings: [finding] };
  const terminal = { ...pending, disposition: "reported" };
  let attempts = 0;
  const result = await recordCodexSecurityScanDraftViaWorkbench(
    f.context,
    stale,
    async (args: string[]) => {
      if (++attempts <= 8) throw conflict;
      if (attempts === 9) {
        await f.write({
          ...f.draft({ surfaces: [terminal] }, true),
          findings: [finding],
        });
        throw new Error(
          "scan_draft_conflict: final draft won the canonical write",
        );
      }
      const staged = await readJson(args[args.indexOf("--draft-path") + 1]);
      assert.notEqual(staged.manifest.scan.complete, false);
      assert.deepEqual(staged.reviewState.surfaces, [terminal]);
    },
  );
  assert.equal(result.status, "draft_written");
  assert.equal(result.complete, true);
  assert.equal(attempts, 10);
  assert.deepEqual(await readdir(path.join(f.root, "drafts")), []);
});

test("aborting a conflicted publication releases staged files and stops the retry", async (t) => {
  const f = await fixture(t, "standard");
  const controller = new AbortController();
  const write = t.mock.fn(async () => {
    controller.abort(new Error("Canceled"));
    throw conflict;
  });
  await assert.rejects(
    recordCodexSecurityScanDraftViaWorkbench(
      f.context,
      input,
      write,
      controller.signal,
    ),
    (e) => e === controller.signal.reason,
  );
  assert.equal(write.mock.callCount(), 1);
  assert.deepEqual(await snapshotFiles(f.root), []);
});

test("the parent rejects an unbound owner, scan or target before replacing its saved draft", async (t) => {
  const f = await fixture(t, "standard");
  await f.write(input);
  const before = await snapshotFiles(f.root);
  const rejected = { ...input, findings: [independent] };
  await assert.rejects(
    f.write({ ...rejected, scanId: elsewhere }),
    /scanId does not match/,
  );
  await assert.rejects(
    f.write({ ...rejected, handoffClaimToken: elsewhere }),
    /handoffClaimToken/,
  );
  await assert.rejects(
    recordCodexSecurityWorkerScanDraft(f.context, workerInput),
    /bound worker context/,
  );
  f.context.layout = "worker";
  await assert.rejects(f.write(rejected), /authoritative parent scan context/);
  f.context.layout = "scan";
  f.context.status = "complete";
  await assert.rejects(f.write(rejected), /running workbench scan/);
  f.context.status = "running";
  Object.assign(f.context.targetContract!.target as object, {
    allowedKinds: [],
  });
  await assert.rejects(f.write(rejected), /no allowed target kind/);
  assert.deepEqual(await snapshotFiles(f.root), before);
});

test("malformed semantic inputs and host-owned fields fail at the schema and preserve prior files", async (t) => {
  const f = await fixture(t, "standard");
  await f.write(input);
  const before = await snapshotFiles(f.root);
  const invalid = [
    { ...input, reviewState: undefined },
    { ...input, findings: undefined },
    { ...input, scanId: "invalid" },
    { ...input, scope: { includePaths: ["outside"] } },
    { ...input, scope: { excludePaths: ["vendor"] } },
    ...[
      { ruleId: "CWE-1321" },
      { taxonomy: { category: "prototype-pollution", cweIds: ["CWE-1321"] } },
      { provenance: { candidateId } },
      { severity: { level: "moderate" } },
      { confidence: "high" },
      { locations: [{ path: "../outside.py", startLine: 1 }] },
      { codeEvidence: [{ ...evidence, code: "" }] },
      { code_evidence: [{ id: "legacy", code: "source()" }] },
      { root_cause: "Legacy" },
      { rootCause: { summary: "Cause", code: "source()" } },
      { rootCause: { summary: "Cause", language: "python" } },
      { rootCause: { summary: "Cause", evidence_refs: [] } },
      { validation: { evidence_refs: [] } },
      { attackPath: { dataFlow: "Legacy" } },
      { attackPath: { data_flow: "Legacy" } },
      { attackPath: { evidence_refs: [] } },
      { attackPath: { dataflow: { evidence_refs: [] } } },
      { attackPath: { reachability: { evidence_refs: [] } } },
      { findingId: "csf_0123456789abcdef01234567" },
      { occurrenceId: "cso_0123456789abcdef01234567" },
      {
        fingerprints: {
          algorithm: "codex-security/v1",
          primary: "codex-security/v1:sha256:" + "a".repeat(64),
        },
      },
    ].map(findingInput),
    ...[
      { mode: "repository" },
      { inventoryStrategy: "directory" },
      { includePaths: ["src"] },
      { excludePaths: ["vendor"] },
      { receiptRefs: ["artifacts/review.jsonl"] },
      { surfaces: [{ surface: "API", outcome: "reported" }] },
      { surfaces: [{ label: "API", disposition: "unreviewed" }] },
      {
        surfaces: [
          reviewSurface("api", "API", "reported", [
            "artifacts/../../outside.jsonl",
          ]),
        ],
      },
      { deferred: [{ id: "explicit" }] },
      { deferred: [{ reason: "  \t\n  " }] },
      { openQuestions: ["  \t  "] },
      { openQuestions: [{ followUpPrompt: "Check caller" }] },
      { openQuestions: [{ question: "  \n  " }] },
    ].map(coverageInput),
    ...[
      "   ",
      "..",
      "candidate/nested",
      "candidate\\nested",
      "control\u0001character",
      "a".repeat(513),
    ].map((candidateId) =>
      coverageInput({
        deferred: [{ id: "explicit", candidateId, reason: "Check source" }],
      }),
    ),
  ];
  for (const draft of invalid) {
    const message = JSON.stringify(draft);
    assert.equal(scanDraftInputSchema.safeParse(draft).success, false, message);
    await assert.rejects(f.write(draft), Error, message);
  }
  assert.deepEqual(await snapshotFiles(f.root), before);
});

test("semantic validation rejects inconsistent scores, reversed ranges and dangling evidence", async (t) => {
  const f = await fixture(t, "standard");
  const missing = { evidenceRefs: ["missing"] };
  for (const [change, error] of [
    [{ severity: { level: "high", score: 8.1 } }, /severity\.scoringSystem/],
    [
      { locations: [{ path: "src/extract.py", startLine: 8, endLine: 2 }] },
      /endLine.*precede startLine/,
    ],
    [
      { codeEvidence: [{ ...evidence, endLine: 40 }] },
      /codeEvidence\[0\]\.endLine.*precede startLine/,
    ],
    [
      { codeEvidence: [evidence, evidence] },
      /codeEvidence\[1\]\.id duplicates/,
    ],
    [{ validation: missing }, /evidenceRefs must refer/],
    [
      { rootCause: { summary: "Cause", ...missing } },
      /rootCause\.evidenceRefs must refer/,
    ],
    [
      { attackPath: { dataflow: missing } },
      /attackPath\.dataflow\.evidenceRefs must refer/,
    ],
  ] as const)
    await assert.rejects(f.write(findingInput(change)), error);
  assert.deepEqual(await snapshotFiles(f.root), []);
});

test("parent publication builds the bound target and retains semantic finding, evidence and review fields", async (t) => {
  const f = await fixture(t, "standard");
  await mkdir(path.join(f.root, "src"));
  await writeFile(
    path.join(f.root, evidence.path),
    "\n".repeat(40) + evidence.code + "\n".repeat(4),
  );
  const refs = { evidenceRefs: [evidence.id] };
  const semantic = {
    ...finding,
    taxonomy: { category: "path-traversal", cwe: [] },
    remediationTests: ["Reject traversal"],
    preventiveControls: ["Use containment helper"],
    codeEvidence: [evidence],
    rootCause: { summary: "Unconstrained sink", ...refs },
    validation: refs,
    attackPath: refs,
  };
  const surface = {
    ...reviewState.surfaces[0],
    receiptRefs: ["artifacts/02_discovery/candidate_ledger.jsonl"],
  };
  const question = {
    question: "Does authorization protect uploads?",
    followUpPrompt: "Trace authorization",
    source: "review",
  };
  const state = {
    ...reviewState,
    completeness: "complete",
    surfaces: [surface],
    openQuestions: ["  Another sink?  ", question],
    deferred: [
      { id: "pending", reason: "Check runtime", paths: ["src/extract.py"] },
    ],
    explicitExclusions: [{ pattern: "vendor", reason: "Dependency" }],
  };
  const { draft, result } = await submittedDraft(f.context, {
    ...input,
    findings: [semantic],
    reviewState: state,
  });
  const { manifest, reviewState: published } = draft;
  assert.deepEqual(result, {
    scanId,
    complete: true,
    findingCount: 1,
    surfaceCount: 1,
    reviewState: published,
    operation: "replace",
    status: "draft_written",
  });
  assert.deepEqual(manifest.scan.target, {
    kind: "git_worktree",
    targetId: "target_example",
    displayName: "example",
    revision: "1234567890abcdef",
    snapshotDigest:
      "codex-security-snapshot/v1:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  });
  assert.deepEqual(manifest.scan.scope, {
    summary: "Archive handling",
    includePaths: ["."],
    excludePaths: [],
  });
  assert.deepEqual(manifest.scan.threatModel, input.threatModel);
  assert.equal("sealedAt" in manifest.scan, false);
  assert.equal("artifacts" in manifest.scan, false);
  assert.equal("producer" in manifest.scan, false);
  assert.equal("hardening" in manifest.scan, false);

  assert.deepEqual(draft.findings.findings, [
    { ...semantic, identity: { anchor: candidateId } },
  ]);
  assert.equal(published.mode, "repository");
  assert.equal(published.inventoryStrategy, "repository");
  assert.deepEqual(published.includePaths, ["."]);
  assert.deepEqual(published.excludePaths, []);
  assert.deepEqual(published.surfaces, [surface]);
  assert.deepEqual(published.extensions, reviewState.extensions);
  assert.deepEqual(published.openQuestions, [
    { question: "Another sink?" },
    question,
  ]);
  assert.equal(typeof state.openQuestions[0], "string");
  assert.deepEqual(published.deferred, state.deferred);
  assert.equal(published.completeness, undefined);
  assert.equal(published.explicitExclusions[0].pattern, "vendor");
});

async function submitTasks(
  f: Awaited<ReturnType<typeof fixture>>,
  deferred: unknown[],
) {
  const { draft } = await submittedDraft(f.context, f.draft({ deferred }));
  return draft.reviewState.deferred;
}

test("candidate-derived task IDs skip later explicit IDs and preserve every repeated candidate", async (t) => {
  const f = await fixture(t, "standard");
  const task = {
    candidateId: "reserved",
    reason: "First",
    evidence: "Keep evidence",
  };
  const explicit = {
    id: "reserved",
    candidateId: "other",
    reason: "Explicit",
    surfaceIds: ["api"],
  };
  const second = { candidateId: "reserved", reason: "Second" };
  const original = { candidateId: "unreserved", reason: "First submission" };
  assert.deepEqual(await submitTasks(f, [task, explicit, second, original]), [
    { ...task, id: "reserved-2" },
    explicit,
    { ...second, id: "reserved-3" },
    { ...original, id: "unreserved" },
  ]);
  assert.equal("id" in task, false);
});

test("anonymous tasks remain distinct across reordered drafts and their first checkpoints", async (t) => {
  const f = await fixture(t, "standard");
  const base = {
    reason: "Check caller",
    paths: ["src/extract.py"],
    surfaceIds: ["api"],
  };
  const tasks = [
    { reason: base.reason },
    { reason: base.reason, paths: [], surfaceIds: [] },
    base,
    { ...base, reason: "Check caller again" },
    { ...base, paths: ["src/other.py"] },
    { ...base, surfaceIds: ["upload"] },
    { ...base, evidence: "Separate caller" },
  ];
  const original = structuredClone(tasks);
  await f.writeReviewState({ deferred: tasks });
  const { deferred } = await f.read();
  const ids = deferred.map(({ id }: { id: string }) => id);
  assert.ok(ids.every((id: unknown) => typeof id === "string"));
  assert.equal(new Set(ids).size, tasks.length);
  assert.deepEqual(
    deferred.map(({ id, ...row }: { id: string }) => row),
    original,
  );
  assert.deepEqual(tasks, original);
  const checkpoints = await snapshotFiles(path.join(f.root, "checkpoints"));
  assert.ok(checkpoints.length);
  for (const [, bytes] of checkpoints)
    assert.deepEqual(
      JSON.parse(bytes.toString()).reviewState.deferred,
      deferred,
    );
  await f.writeReviewState({ deferred: [...tasks].reverse() });
  assert.deepEqual((await f.read()).deferred, deferred.reverse());
});

test("generated tasks reserve later explicit and candidate owners even when the IDs are genuine collisions", async (t) => {
  const first = { reason: "Check first caller" },
    second = { reason: "Check second caller" };
  const f = await fixture(t, "standard");
  const [{ id: reserved }, { id: candidate }] = await submitTasks(f, [
    first,
    second,
  ]);
  const explicit = { id: reserved, reason: "Authored task" };
  const owned = { candidateId: candidate, reason: "Candidate task" };
  assert.deepEqual(await submitTasks(f, [first, second, explicit, owned]), [
    { ...first, id: reserved + "-2" },
    { ...second, id: candidate + "-2" },
    explicit,
    { ...owned, id: candidate },
  ]);
  for (const row of [first, second, owned]) assert.ok(!("id" in row));
});

test("anonymous and candidate tasks with the same base fill different suffix gaps", async (t) => {
  const anonymous = { reason: "Review caller" };
  const f = await fixture(t, "standard");
  const [{ id }] = await submitTasks(f, [anonymous]);
  const tasks = [
    anonymous,
    { candidateId: id, reason: "Candidate" },
    { candidateId: id + "-2", reason: "Later candidate" },
    { id, candidateId: "owner", reason: "Explicit" },
    anonymous,
  ];
  assert.deepEqual(
    (await submitTasks(f, tasks)).map((row: { id: string }) => row.id),
    [id + "-3", id + "-2", id + "-2-2", id, id + "-4"],
  );
});

test("the manifest references an existing regular, readable hardening portfolio", async (t) => {
  const f = await fixture(t, "standard");
  const { root } = f;
  const hardeningDirectory = path.join(root, "hardening");
  const hardeningPortfolio = path.join(hardeningDirectory, "hardening.md");
  await mkdir(hardeningDirectory);
  await writeFile(hardeningPortfolio, "# Optional existing hardening\n");
  await f.write(input);
  assert.deepEqual(
    (await readJson(root, "scan-manifest.json")).scan.hardening,
    {
      portfolioPath: "hardening/hardening.md",
    },
  );

  if (process.platform !== "win32" && process.getuid?.() !== 0) {
    const beforePermissionFailure = await snapshotScanDraft(root);
    for (const [file, mode, message] of [
      [hardeningDirectory, 0o600, /artifact path cannot be inspected.*EACCES/],
      [hardeningPortfolio, 0o000, /requested artifact cannot be read.*EACCES/],
    ] as const) {
      try {
        await fs.chmod(file, mode);
        await assert.rejects(f.write(input), message);
        assert.deepEqual(
          await snapshotScanDraft(root),
          beforePermissionFailure,
        );
      } finally {
        await fs.chmod(file, file === hardeningDirectory ? 0o700 : 0o600);
      }
    }
  }

  await rm(hardeningPortfolio);
  await f.write(input);
  assert.equal(
    "hardening" in (await readJson(root, "scan-manifest.json")).scan,
    false,
  );

  const externalHardeningPortfolio = path.join(root, "external-hardening.md");
  await writeFile(
    externalHardeningPortfolio,
    "# Not a trusted hardening portfolio\n",
  );
  await symlink(externalHardeningPortfolio, hardeningPortfolio);
  const beforeUnsafeHardening = await readFile(
    path.join(root, "scan-manifest.json"),
    "utf8",
  );
  await assert.rejects(
    f.write(input),
    /hardening portfolio.*safe regular file/,
  );
  assert.equal(
    await readFile(path.join(root, "scan-manifest.json"), "utf8"),
    beforeUnsafeHardening,
  );
});

test("a worker refinement inherits the saved stable identity", async (t) => {
  const f = await fixture(t, "worker");
  const identity = { anchor: "authored" };
  await f.writeFindings([{ ...finding, identity }]);
  await f.writeFindings([finding]);
  assert.deepEqual((await readJson(f.findingsPath)).findings, [
    { ...finding, identity },
  ]);
});

test("sibling instances honor authored reservations within a rule and use report and ledger IDs", async (t) => {
  const f = await fixture(t, "standard");
  const authored = { anchor: "shared", instance: "report" };
  const tagged = (extensions: Record<string, string>) => ({
    ...finding,
    extensions: { candidateId: "shared", ...extensions },
  });
  const report = tagged({ reportId: "Report" });
  await f.writeFindings([
    { ...finding, identity: authored },
    report,
    tagged({ ledgerRowId: "Ledger" }),
    { ...report, ruleId: "path-traversal.other" },
    tagged({ candidateId: "singleton", reportId: "DSS-144-A" }),
  ]);
  const rows = (await readJson(f.findingsPath)).findings;
  assert.deepEqual(
    rows.map((r: { identity: unknown }) => r.identity),
    [
      authored,
      { anchor: "shared", instance: "report-2" },
      { anchor: "shared", instance: "ledger" },
      authored,
      { anchor: "singleton", instance: "dss-144-a" },
    ],
  );
});

for (const layout of ["standard", "deep"] as const) {
  test(`${layout} preserves authored evidence and resolves identity collisions according to publication mode`, async (t) => {
    const f = await fixture(t, layout);
    const base = {
      ...finding,
      title: "Review",
      provenance: { source: "local_plugin" },
      extensions: {},
    };
    const anchor = { anchor: "authored" };
    const parser = { anchor: "handler", instance: "parser" };
    const parser2 = { ...parser, instance: "parser-2" };
    const identities = [
      undefined,
      undefined,
      anchor,
      anchor,
      parser,
      parser,
      parser,
      parser2,
    ];
    const findings = identities.map((identity, i) => ({
      ...base,
      locations: [{ path: "src/" + i + ".py", startLine: 1 }],
      ...(identity ? { identity } : {}),
    }));
    const generated = [
      { anchor: "review", instance: "review" },
      { anchor: "review", instance: "review-2" },
    ];
    const expected =
      layout === "deep"
        ? [
            ...generated,
            anchor,
            { ...anchor, instance: "saved-2" },
            parser,
            { ...parser, instance: "parser-3" },
            { ...parser, instance: "parser-4" },
            parser2,
          ]
        : [...generated, anchor, anchor, parser, parser, parser, parser2];
    const preserved =
      layout === "deep"
        ? [
            undefined,
            undefined,
            undefined,
            anchor,
            undefined,
            parser,
            parser,
            undefined,
          ]
        : Array(8).fill(undefined);
    const receipt = await f.writeFindings(findings, { complete: true });
    const warnings = (receipt.warnings ?? []).join();
    assert.equal(
      warnings.match(/identity\.instance/g)?.length ?? 0,
      layout === "deep" ? 0 : 1,
    );
    const rows = (await readJson(f.findingsPath)).findings;
    assert.deepEqual(
      rows.map((r: { identity: unknown }) => r.identity),
      expected,
    );
    assert.deepEqual(
      rows.map(
        (r: { provenance: { preservedIdentity?: unknown } }) =>
          r.provenance.preservedIdentity,
      ),
      preserved,
    );
    assert.deepEqual(
      rows.map((r: { locations: unknown }) => r.locations),
      findings.map((r) => r.locations),
    );
    if (layout === "deep") {
      await f.writeFindings(findings, { complete: true });
      assert.deepEqual((await readJson(f.findingsPath)).findings, rows);
    }
  });
}

test("literal whitespace paths survive canonical finding revisions in locations and code evidence", async (t) => {
  const f = await fixture(t, "standard");
  const paths = ["\u2028", "\u2029", " ", "\u00a0", "\ufeff"];
  const rows = paths.map((path, index) => ({
    ...finding,
    ruleId: "review.path-" + index,
    locations: [{ path, startLine: 1 }],
    codeEvidence: [{ ...evidence, path }],
  }));
  await f.writeFindings(rows);
  await f.writeFindings(rows.map((row) => ({ ...row, summary: "Revised" })));
  const reloaded = draftApi.parseCanonicalScanDraft({
    scanId,
    manifest: await readJson(f.root, "scan-manifest.json"),
    findings: await readJson(f.findingsPath),
    reviewState: await f.read(),
  });
  assert.deepEqual(
    reloaded.findings.map((row: (typeof rows)[number]) => [
      row.locations[0].path,
      row.codeEvidence[0].path,
      row.summary,
    ]),
    paths.map((p) => [p, p, "Revised"]),
  );
});

test("duplicate surfaces reserve later explicit IDs and keep tasks linked to the first observation", async (t) => {
  const f = await fixture(t, "standard");
  const named = reviewSurface("api", "First API", "reported", [
    "artifacts/primary.json",
  ]);
  const other = { id: "api", label: "Other API", disposition: "reported" };
  const reserved = reviewSurface("api-2", "Reserved", "reported");
  const anonymous = { label: "Uploads", disposition: "reported" };
  const linked = { id: "task", reason: "Follow up", surfaceIds: ["api"] };
  const surfaces = [named, other, reserved, anonymous, anonymous];
  const before = structuredClone(surfaces);
  await f.writeReviewState({ surfaces, deferred: [linked] });
  const saved = await f.read();
  assert.deepEqual(saved.surfaces.slice(0, 3), [
    named,
    { ...other, id: "api-3", receiptRefs: [] },
    reserved,
  ]);
  assert.equal(
    new Set(saved.surfaces.map((s: { id: string }) => s.id)).size,
    5,
  );
  for (const row of saved.surfaces.slice(3))
    assert.match(row.id, /^[a-z0-9][a-z0-9._/-]*$/u);
  assert.deepEqual(saved.deferred, [linked]);
  assert.deepEqual(surfaces, before);
});

for (const [layout, mode, strategy] of [
  ["standard", "repository", "directory"],
  ["deep", "deep_repository", "repository"],
] as const) {
  test(`${layout} binds an unversioned directory snapshot to the ${strategy} inventory`, async (t) => {
    const f = await fixture(t, layout);
    f.context.targetRevision = "unversioned";
    Object.assign(f.context.targetContract!.target as object, {
      allowedKinds: ["directory_snapshot"],
    });
    const { draft, result: clean } = await submittedDraft(
      f.context,
      f.draft({}, true),
    );
    assert.equal(clean.findingCount, 0);
    assert.deepEqual(draft.findings.findings, []);
    const target = draft.manifest.scan.target;
    assert.equal(target.kind, "directory_snapshot");
    assert.equal(target.revision, undefined);
    const saved = draft.reviewState;
    assert.equal(saved.mode, mode);
    assert.equal(saved.inventoryStrategy, strategy);
  });
}
test("standard coverage reflects the bound include and exclude paths", async (t) => {
  const f = await fixture(t, "standard");
  const included = ["src", "lib"];
  Object.assign(f.context.targetContract!.scope as object, {
    requiredIncludePaths: included,
    requiredExcludePaths: ["vendor"],
  });
  const { draft } = await submittedDraft(f.context, input);
  const saved = draft.reviewState;
  assert.equal(saved.mode, "scoped_path");
  assert.equal(saved.inventoryStrategy, "scoped_path");
  assert.deepEqual(saved.includePaths, included);
  assert.deepEqual(saved.excludePaths, ["vendor"]);
});

for (const [kind, mode, digest] of [
  ["working_tree", "working_tree", "b".repeat(64)],
  [
    "commit",
    "commit",
    "b3a139db81c88119234e25dacdfc3a37bd1da506831e0158af18b4ea213e2470",
  ],
  [
    "range",
    "branch_diff",
    "ef022f152e521ecd776addfe710387f3cb68724d3c7218212ead069f3b723f4f",
  ],
]) {
  test(`${kind} binds its snapshot and both revisions in the manifest and threat model`, async (t) => {
    const f = await fixture(t, "diff");
    const revisions = { baseRevision: "base123", headRevision: "head456" };
    const snapshotDigest = "codex-security-snapshot/v1:sha256:" + digest;
    f.context.targetContract = {
      ...f.context.targetContract,
      diffTarget: {
        kind,
        ...revisions,
        ...(kind === "working_tree" ? { contentDigest: snapshotDigest } : {}),
      },
    };
    f.context.pluginRoot = path.resolve(import.meta.dirname, "../..");
    // A diff can reference a file deleted from the working tree.
    assert.equal((await f.write(input)).warnings, undefined);
    assert.deepEqual(
      (await readJson(f.root, "scan-manifest.json")).scan.target,
      {
        kind: "git_diff",
        targetId: "target_example",
        displayName: "example",
        ...revisions,
        snapshotDigest,
      },
    );
    const saved = await f.read();
    assert.equal(saved.mode, mode);
    assert.equal(saved.inventoryStrategy, "diff");
    const document = await readFile(
      path.join(f.root, "threatmodel.md"),
      "utf8",
    );
    const lines = document.split("\n");
    assert.ok(lines.includes("- Diff base: base123"));
    assert.ok(lines.includes("- Revision: head456"));
    assert.ok(lines.includes(`- Snapshot: ${snapshotDigest}`));
  });
}

test("completed scan reads use matching sealed documents and project legacy review counts and exclusions", async (t) => {
  const f = await fixture(t, "standard");
  const read = () =>
    getCodexSecurityCompletedScan(f.context, {
      scanId,
      handoffClaimToken: claimToken,
    });
  const pluginRoot = path.resolve(import.meta.dirname, "../..");
  const example = path.join(pluginRoot, "examples", "legacy-completed-scan");
  f.context.pluginRoot = pluginRoot;
  const manifest = await readJson(example, "scan-manifest.json");
  manifest.scan.id = scanId;
  delete manifest.scan.sealedAt;
  const findings = {
    documentType: "codex-security.findings",
    schemaVersion: "1.0",
    scanId,
    findings: [],
  };
  const coverage = {
    ...(await readJson(example, "coverage.json")),
    scanId,
    deferred: [{ id: "follow-up", reason: "Review the remaining files" }],
    explicitExclusions: [{ pattern: "vendor", reason: "Third-party files" }],
  };
  coverage.surfaces[0].disposition = "no_issue_found";
  const coveragePath = path.join(f.root, "coverage.json");
  await writeJson(f.findingsPath, findings);
  await writeJson(coveragePath, coverage);
  for (const record of manifest.scan.artifacts) {
    record.sha256 = hash(
      "sha256",
      await readFile(path.join(f.root, record.path)),
    );
  }
  await writeJson(path.join(f.root, "scan-manifest.json"), manifest);
  await assert.rejects(read(), /has not completed/);
  f.context.status = "complete";
  assert.deepEqual(await read(), {
    scanId,
    manifest,
    findings,
    review: { excludedPaths: ["vendor"], deferredCount: 1 },
  });
  await writeJson(f.findingsPath, { ...findings, scanId: elsewhere });
  await assert.rejects(read(), /scan IDs do not match/);
  await writeJson(f.findingsPath, findings);
  await writeFile(coveragePath, "{broken");
  await assert.rejects(read(), /malformed|invalid JSON/i);
  await writeJson(coveragePath, coverage);
  const external = path.join(f.root, "../other.json");
  await fs.rename(f.findingsPath, external);
  await symlink(external, f.findingsPath);
  await assert.rejects(
    read(),
    /file inside the scan directory|regular file|symbolic link/,
  );
});
