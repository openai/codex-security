import {
  captureSavedResults,
  mergeSavedResults,
  recoverUnsealedCoverage,
} from "./support/saved-results.ts";
import { readJson } from "./support/json.ts";
import assert from "node:assert/strict";
import {
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  utimes,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { importSource } from "./import-module.ts";
import {
  iterationInputs,
  FakeExecutor,
  FakeStore,
  fixtureRun,
  runCoordinator,
} from "./deep_scan_coordinator_fixture.ts";
import {
  finding,
  reviewSurface,
  scanId,
  workerDraft,
} from "./scan-draft-fixture.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

const { scanCoverage } = await importSource(
  "src/deep-scan/artifact-validation.ts",
);
const {
  parsePersistedScanDraft,
  recoverSavedDraft,
  retainRecordedReceiptOwnership,
  recordCodexSecurityWorkerScanDraft,
  saveScanDraftCheckpoint,
} = await importSource("src/artifact-scan-draft.ts");
const directories = createTemporaryDirectories(true);
test.afterEach(() => directories.cleanup());

const { archiveDirectory } = await importSource("src/deep-scan/artifacts.ts");

async function fixture() {
  const root = await directories.create("receipt-ownership-");
  const prefix = "artifacts/deep_discovery/workers/discovery-0001/output";
  const workerRoot = path.join(root, prefix);
  await mkdir(workerRoot, { recursive: true });
  const source = {
    id: "worker-1",
    attempt: 1,
    resultPath: path.join(workerRoot, "result.json"),
  };
  const worker = { root: workerRoot, repoRoot: root, scanId, layout: "worker" };
  return {
    root,
    prefix,
    workerRoot,
    worker,
    write: (input: unknown) =>
      recordCodexSecurityWorkerScanDraft(worker, input),
    // Project an archived worker exactly as the loop does after admission.
    async readCoverage(includePaths?: string[]) {
      const saved = await readJson(source.resultPath);
      await retainRecordedReceiptOwnership(
        { ...worker, ...(includePaths ? { includePaths } : {}) },
        saved,
      );
      return scanCoverage(
        { ...source, result: parsePersistedScanDraft(saved) },
        root,
      );
    },
  };
}

function draft(receiptRefs: string[], extra = {}) {
  return workerDraft([], {
    reviewState: {
      ...workerDraft([]).reviewState,
      surfaces: [
        {
          id: "reviewed-route",
          label: "Reviewed route",
          disposition: "no_issue_found",
          receiptRefs,
          ...extra,
        },
      ],
    },
  });
}

async function receipt(root: string, ref: string, contents: string) {
  await mkdir(path.dirname(path.join(root, ref)), { recursive: true });
  await writeFile(path.join(root, ref), contents);
}

async function recoverCoverage(
  f: Awaited<ReturnType<typeof fixture>>,
  complete = true,
  attempt = 1,
  includePaths = ["."],
) {
  const worker = {
    id: "worker-1",
    kind: "discovery",
    status: complete ? "succeeded" : "running",
    artifactDir: f.workerRoot,
    resultManifestPath: complete
      ? path.join(f.workerRoot, "result.json")
      : null,
    attempt,
  };
  const binding = {
    status: "interrupted",
    allowedTargetKinds: ["git_revision"],
    target: {
      kind: "git_revision",
      repository: "test",
      revision: "head",
      targetId: "synthetic",
      displayName: "Synthetic repository",
    },
    scope: { includePaths, excludePaths: [] },
    coverageMode: "deep_repository",
  };
  const merge = (options = {}) =>
    mergeSavedResults(f.root, scanId, binding, [worker], [], options);
  const [{ scan }, , coverage] = await merge();
  const [, , replay] = await merge({
    frozenSourceDigests: scan.preservedSources,
    checkpointHeads: scan.preservedCheckpointHeads,
  });
  assert.deepEqual(coverage, replay);
  const refs = [...coverage.surfaces[0].receiptRefs];
  const warnings: string[] = [];
  recoverUnsealedCoverage(coverage, f.root, warnings, []);
  return { refs, surfaces: coverage.surfaces, warnings };
}

for (const layout of ["flat", "output"]) {
  test(`recovery and replay use only the ${layout} worker's own attempts`, async () => {
    const { root, prefix } = await fixture();
    const worker = path.posix.dirname(prefix);
    const attempt = `${worker}/attempts/attempt-01`;
    const sibling = `${path.posix.dirname(worker)}/attempts/attempt-01/result.json`;
    const ref = "artifacts/evidence.txt";
    await receipt(root, `${attempt}/${ref}`, "Archived evidence");
    await receipt(
      root,
      `${attempt}/result.json`,
      JSON.stringify({
        ...draft([ref]),
        threatModel: { summary: "Archived model" },
        findings: [finding("saved", "src/route.ts")],
      }),
    );
    await receipt(
      root,
      sibling,
      JSON.stringify(workerDraft([finding("unrelated", "other.ts")])),
    );
    const merge = async (options = {}) => {
      const captured = await captureSavedResults(
        root,
        scanId,
        {
          scope: { includePaths: ["."], excludePaths: [] },
          coverageMode: "deep_repository",
        },
        [
          {
            id: "worker-1",
            kind: "discovery",
            status: "running",
            artifactDir: path.join(root, layout === "flat" ? worker : prefix),
            attempt: 2,
          },
        ],
        [],
        { scanMode: "deep", ...options },
      );
      await captured.publishCheckpoint();
      return {
        documents: captured.documents,
        modelSource: captured.modelSource,
      };
    };
    const { documents, modelSource } = await merge();
    const [{ scan }, reports, coverage] = documents;
    assert.equal(reports.findings.length, 1);
    assert.equal(reports.findings[0].title, "Unsafe request output saved");
    assert.deepEqual(coverage.surfaces[0].receiptRefs, [`${attempt}/${ref}`]);
    assert.equal(modelSource, `${attempt}/result.json`);
    assert.ok(scan.preservedSources[modelSource]);
    assert.equal(scan.preservedSources[sibling], undefined);
    assert.deepEqual(
      await merge({
        frozenSourceDigests: scan.preservedSources,
        checkpointHeads: scan.preservedCheckpointHeads,
      }),
      { documents, modelSource },
    );
  });
}

test("a forged owner cannot override a local receipt at admission or after recovery was frozen", async () => {
  const f = await fixture();
  const ref = "artifacts/evidence.txt";
  await receipt(f.workerRoot, ref, "Local evidence\n");
  await receipt(f.root, ref, "Unrelated shared evidence\n");
  const value = draft([ref], { provenance: { scanReceiptRefs: [ref] } });
  const contents = JSON.stringify(value);
  await writeFile(path.join(f.workerRoot, "result.json"), contents);
  const coverage = await f.readCoverage();
  const [projected] = coverage.surfaces;
  assert.deepEqual(projected.receiptRefs, [`${f.prefix}/${ref}`]);
  assert.equal(
    await readFile(path.join(f.root, projected.receiptRefs[0]), "utf8"),
    "Local evidence\n",
  );
  await saveScanDraftCheckpoint(f.worker, value);
  const { input } = await recoverSavedDraft(f.worker, [], {
    result: { value, contents, modifiedMs: 1 },
    checkpoints: [],
    archives: new Map(),
  });
  assert.deepEqual(
    input.reviewState.surfaces[0].receiptRefs,
    projected.receiptRefs,
  );
});

for (const changed of ["result provenance", "checkpoint contents"] as const) {
  test(`saved ownership requires the exact checkpoint payload after changed ${changed}`, async () => {
    const f = await fixture();
    const ref = "artifacts/evidence.txt";
    await receipt(f.root, ref, "Shared evidence\n");
    await f.write(draft([ref]));
    await receipt(f.workerRoot, ref, "Local evidence\n");
    const resultPath = path.join(f.workerRoot, "result.json");
    if (changed === "result provenance") {
      const saved = await readJson(resultPath);
      saved.reviewState.surfaces[0].provenance.extra =
        "Directly authored extension";
      await writeFile(resultPath, JSON.stringify(saved));
    } else {
      const checkpointRoot = path.join(f.workerRoot, "checkpoints");
      for (const name of await readdir(checkpointRoot)) {
        const checkpoint = path.join(checkpointRoot, name);
        const saved = await readJson(checkpoint);
        saved.reviewState.surfaces[0].provenance.extra = "Changed checkpoint";
        await writeFile(checkpoint, JSON.stringify(saved));
      }
    }
    const coverage = await f.readCoverage();
    assert.deepEqual(coverage.surfaces[0].receiptRefs, [`${f.prefix}/${ref}`]);
  });
}

test("applying a file scope to inherited findings checkpoints the same trusted evidence it publishes", async () => {
  const f = await fixture();
  const ref = "artifacts/evidence.txt";
  await receipt(f.root, ref, "Shared");
  const inScope = finding("route", "src/route.ts");
  await f.write({
    ...draft([ref]),
    findings: [
      inScope,
      finding("descendant", "src/route.ts/generated"),
      finding("unrelated", "elsewhere"),
    ],
  });
  await receipt(f.workerRoot, ref, "Unrelated");
  const scope = ["src/route.ts"];
  for (const complete of [false, true]) {
    await recordCodexSecurityWorkerScanDraft(
      { ...f.worker, includePaths: scope, filePaths: scope },
      { ...workerDraft([]), complete },
    );
    const published = await readJson(f.workerRoot, "result.json");
    assert.deepEqual(
      published.findings.map((f: { ruleId: string }) => f.ruleId),
      [inScope.ruleId],
    );
    const head = await readJson(f.workerRoot, "checkpoint-head.json");
    assert.deepEqual(
      await readJson(f.workerRoot, "checkpoints", head.checkpoint),
      published,
    );
    const recovered = await recoverCoverage(f, complete);
    assert.deepEqual(recovered.refs, [ref]);
    assert.equal(recovered.surfaces[0].disposition, "no_issue_found");
    assert.deepEqual(recovered.warnings, []);
  }
  assert.deepEqual((await f.readCoverage()).surfaces[0].receiptRefs, [ref]);
});

// The legacy writer saved both findings before applying the final scope filter.
function legacyReceipts(ref: string, id = scanId, outside = "other/route.ts") {
  function observation() {
    return {
      scanId: id,
      findings: [finding("retained", "src/route.ts")],
      coverage: {
        completeness: "complete",
        surfaces: [
          {
            ...reviewSurface(
              "reviewed-route",
              "Reviewed route",
              "no_issue_found",
              [ref],
            ),
            provenance: { scanReceiptRefs: [ref] },
          },
        ],
        explicitExclusions: [],
        deferred: [],
      },
    };
  }
  const checkpoint = observation();
  checkpoint.findings.push(finding("outside", outside));
  return { checkpoint, result: observation() };
}

for (const [scenario, resultIsNewer] of [
  ["scoped", true],
  ["wrong scope", true],
  ["changed finding", true],
  ["changed coverage", true],
  ["changed coverage", false],
] as const) {
  test(`legacy worker receipt ownership: ${scenario} (${resultIsNewer ? "newer result" : "tied observations"})`, async () => {
    const f = await fixture();
    const ref = "artifacts/evidence.txt";
    const { checkpoint, result } = legacyReceipts(ref);
    await receipt(f.root, ref, "Shared evidence\n");
    await receipt(f.workerRoot, ref, "Unrelated local evidence\n");
    await saveScanDraftCheckpoint(f.worker, checkpoint);
    if (scenario === "changed finding")
      result.findings[0].title = "Changed finding";
    if (scenario === "changed coverage")
      Object.assign(result.coverage.surfaces[0], { notes: "Changed review" });
    await writeFile(
      path.join(f.workerRoot, "result.json"),
      JSON.stringify(result),
    );
    const head = await readJson(f.workerRoot, "checkpoint-head.json");
    // Filesystems can give sequential writes equal mtimes. Bind the intended
    // observation order explicitly instead of depending on clock resolution.
    await Promise.all([
      utimes(path.join(f.workerRoot, "checkpoints", head.checkpoint), 1, 1),
      utimes(path.join(f.workerRoot, "checkpoint-head.json"), 1, 1),
      utimes(
        path.join(f.workerRoot, "result.json"),
        resultIsNewer ? 2 : 1,
        resultIsNewer ? 2 : 1,
      ),
    ]);
    const includePaths = scenario === "wrong scope" ? ["other"] : ["src"];
    const coverage = await f.readCoverage(includePaths);
    const recovered = await recoverCoverage(f, true, 1, includePaths);
    const expected = scenario === "scoped" ? ref : `${f.prefix}/${ref}`;
    assert.deepEqual(coverage.surfaces[0].receiptRefs, [expected]);
    if (resultIsNewer) {
      assert.deepEqual(recovered.refs, [expected]);
    } else {
      // Recovery keeps the separate trusted checkpoint when observations tie;
      // direct reducer admission still rejects the unrecorded result above.
      assert.deepEqual(recovered.refs, [ref]);
      assert.equal(recovered.surfaces[0].notes, undefined);
    }
  });
}

for (const [fileScope, localReceipt] of [
  [true, true],
  [false, false],
]) {
  test(`the coordinator binds the requested scope while reducing legacy receipt ownership (exact file: ${fileScope}, local receipt: ${localReceipt})`, async () => {
    const fixture = await fixtureRun();
    fixture.run.scope = fileScope ? "src/route.ts" : "src";
    fixture.run.includePaths = [fixture.run.scope];
    fixture.run.filePaths = fileScope ? [fixture.run.scope] : [];
    const store = new FakeStore(fixture.run);
    const executor = new FakeExecutor();
    const run = executor.run.bind(executor);
    const ref = "artifacts/evidence.txt";
    executor.run = async (request) => {
      const result = await run(request);
      if (request.kind === "discovery") {
        const legacy = legacyReceipts(
          ref,
          fixture.run.scanId,
          fileScope ? "src/route.ts/generated" : undefined,
        );
        await receipt(fixture.run.scanDir, ref, "Shared evidence\n");
        if (localReceipt)
          await receipt(
            request.workingDirectory,
            ref,
            "Unrelated local evidence\n",
          );
        await saveScanDraftCheckpoint(
          {
            ...request.artifactContext,
            scanId: fixture.run.scanId,
            repoRoot: fixture.run.targetPath,
          },
          legacy.checkpoint,
        );
        await writeFile(
          path.join(request.workingDirectory, "result.json"),
          JSON.stringify(legacy.result),
        );
      }
      return result;
    };
    try {
      for (const resume of [false, true]) {
        if (resume) {
          store.run = {
            ...store.run,
            status: "running",
            terminalReason: undefined,
            manifestPath: undefined,
            workers: structuredClone([...store.workers.values()]),
            dedupInputs: store.iterations.flatMap(iterationInputs),
          };
        }
        const activeExecutor = resume ? new FakeExecutor() : executor;
        const receiptRefs: unknown[] = [];
        const terminal = await runCoordinator(fixture, store, activeExecutor, {
          run: store.run,
          onComplete: async (draft) => {
            receiptRefs.push(
              ...(
                draft.reviewState.surfaces as { receiptRefs: string[] }[]
              ).flatMap((surface) => surface.receiptRefs),
            );
          },
        });
        assert.equal(terminal?.status, "succeeded", terminal?.error);
        assert.equal(activeExecutor.discoveryCalls, resume ? 0 : 1);
        assert.deepEqual(receiptRefs, [ref]);
      }
    } finally {
      await rm(path.dirname(fixture.run.scanDir), {
        recursive: true,
        force: true,
      });
    }
  });
}

test("a retained surface keeps only retained shared references and resolves new receipts locally", async () => {
  const f = await fixture();
  const retained = "artifacts/retained.txt";
  const removed = "artifacts/removed.txt";
  const added = "artifacts/added.txt";
  for (const ref of [retained, removed, added])
    await receipt(f.root, ref, "Shared evidence\n");
  await f.write(draft([retained, removed]));
  for (const ref of [retained, added])
    await receipt(f.workerRoot, ref, "Local evidence\n");
  const result = await f.write(
    draft([added, retained], { notes: "Updated review." }),
  );
  assert.deepEqual(result.reviewState.surfaces[0].provenance.scanReceiptRefs, [
    retained,
  ]);
  const coverage = await f.readCoverage();
  assert.deepEqual(coverage.surfaces[0].receiptRefs, [
    `${f.prefix}/${added}`,
    retained,
  ]);
});

test("ambiguous saved surface IDs do not transfer shared ownership to an edited observation", async () => {
  const f = await fixture();
  const ref = "artifacts/evidence.txt";
  await receipt(f.root, ref, "Shared evidence\n");
  await f.write(draft([ref]));
  const resultPath = path.join(f.workerRoot, "result.json");
  const previous = await readJson(resultPath);
  previous.reviewState.surfaces.push({
    ...previous.reviewState.surfaces[0],
    label: "Separate review with a reused ID",
  });
  await saveScanDraftCheckpoint(f.worker, previous);
  await writeFile(resultPath, JSON.stringify(previous));
  await receipt(f.workerRoot, ref, "Local evidence\n");
  await f.write(draft([ref], { notes: "Updated review." }));
  const coverage = await f.readCoverage();
  const edited = coverage.surfaces.find(
    (surface: { notes?: string }) => surface.notes === "Updated review.",
  );
  assert.deepEqual(edited.receiptRefs, [`${f.prefix}/${ref}`]);
});

for (const archived of [false, true]) {
  test(`an unrecorded ${archived ? "archived" : "current"} result cannot transfer shared ownership through a later draft`, async () => {
    const f = await fixture();
    const ref = "artifacts/evidence.txt";
    await receipt(f.root, ref, "Unrelated shared evidence\n");
    await receipt(f.workerRoot, ref, "Local evidence\n");
    await writeFile(
      path.join(f.workerRoot, "result.json"),
      JSON.stringify(draft([ref], { provenance: { scanReceiptRefs: [ref] } })),
    );
    let prefix = f.prefix;
    if (archived) {
      const archive = path.join(
        path.dirname(f.workerRoot),
        "attempts/attempt-01",
      );
      await mkdir(path.dirname(archive), { recursive: true });
      await rename(f.workerRoot, archive);
      await mkdir(f.workerRoot);
      prefix = `${f.prefix}/artifacts/archived-receipts/attempt-01`;
    }
    await f.write(
      archived ? workerDraft([]) : draft([ref], { notes: "Updated review." }),
    );
    const coverage = await f.readCoverage();
    const [surface] = coverage.surfaces;
    assert.deepEqual(surface.receiptRefs, [`${prefix}/${ref}`]);
    assert.equal(
      await readFile(path.join(f.root, surface.receiptRefs[0]), "utf8"),
      "Local evidence\n",
    );
  });
}

test("newly resolved shared receipts survive a later local collision alongside inherited receipts", async () => {
  const f = await fixture();
  const refs = ["artifacts/first.txt", "artifacts/second.txt"];
  for (const ref of refs) await receipt(f.root, ref, "Shared evidence\n");
  await f.write(draft([refs[0]!]));
  await f.write(draft([...refs].reverse()));
  await receipt(f.workerRoot, refs[1]!, "Unrelated local evidence\n");
  await f.write(draft(refs));
  const coverage = await f.readCoverage();
  assert.deepEqual(coverage.surfaces[0].receiptRefs, refs);
});

function assertMissingReceipt(
  recovered: Awaited<ReturnType<typeof recoverCoverage>>,
  expected: string[],
) {
  assert.deepEqual(recovered.refs, expected);
  assert.equal(recovered.surfaces[0].disposition, "needs_follow_up");
  assert.ok(
    recovered.warnings.some((warning) => warning.includes("coverage receipt")),
  );
}

for (const ownership of ["artifacts/evidence.txt", null])
  test(`malformed archived ownership (${ownership}) cannot adopt shared evidence on replay`, async () => {
    const f = await fixture();
    const ref = "artifacts/evidence.txt";
    await receipt(f.root, ref, "Unrelated");
    await saveScanDraftCheckpoint(
      f.worker,
      draft([ref], { provenance: { scanReceiptRefs: ownership } }),
    );
    const archive = path.resolve(f.workerRoot, "../attempts/attempt-01");
    await archiveDirectory(f.workerRoot, archive);
    const recovered = await recoverCoverage(f, false, 2);
    assertMissingReceipt(recovered, [
      path.relative(f.root, archive).split(path.sep).join("/") + "/" + ref,
    ]);
    await assert.rejects(f.write(workerDraft([])), /scanReceiptRefs/);
  });

test("losing a local receipt cannot silently approve a review using unrelated shared evidence", async () => {
  const f = await fixture();
  const ref = "artifacts/evidence.txt";
  await receipt(f.workerRoot, ref, "Local");
  await receipt(f.root, ref, "Unrelated");
  await f.write(draft([ref]));
  await rm(path.join(f.workerRoot, ref));
  const expected = [f.prefix + "/" + ref];
  assert.deepEqual((await f.readCoverage()).surfaces[0].receiptRefs, expected);
  const recovered = await recoverCoverage(f);
  assertMissingReceipt(recovered, expected);
});

test("a draft preserved after a malformed result keeps its local receipt after loss", async () => {
  const f = await fixture();
  const ref = "artifacts/evidence.txt";
  await receipt(f.workerRoot, ref, "Local evidence\n");
  await receipt(f.root, ref, "Unrelated shared evidence\n");
  const resultPath = path.join(f.workerRoot, "result.json");
  await writeFile(resultPath, "{broken");
  await assert.rejects(f.write(draft([ref])), /stored JSON is malformed/);
  await rm(resultPath);
  await rm(path.join(f.workerRoot, ref));
  await f.write(workerDraft([]));
  const coverage = await f.readCoverage();
  assert.deepEqual(coverage.surfaces[0].receiptRefs, [`${f.prefix}/${ref}`]);
});

test("an edited review inherits archived bytes across two retries unless fresh local evidence supersedes them", async () => {
  const f = await fixture();
  const original = "artifacts/original.txt",
    qualified = "artifacts/qualified.txt",
    fresh = "artifacts/updated.txt";
  for (const ref of [original, qualified, fresh]) {
    await receipt(f.root, ref, "Unrelated");
    await receipt(f.workerRoot, ref, ref);
  }
  const saved = await f.write(draft([original, qualified, fresh]));
  const returned = saved.reviewState.surfaces[0].receiptRefs[1];
  for (const attempt of [1, 2]) {
    const archive = path.join(
      path.dirname(f.workerRoot),
      "attempts",
      "attempt-0" + attempt,
    );
    const prior = await readFile(path.join(f.workerRoot, "result.json"));
    await archiveDirectory(f.workerRoot, archive);
    await receipt(f.workerRoot, fresh, "New " + attempt);
    await f.write(
      draft([original, returned, fresh], { notes: "Recheck " + attempt }),
    );
    assert.deepEqual(await readFile(path.join(archive, "result.json")), prior);
    const refs = (await f.readCoverage()).surfaces[0].receiptRefs;
    const bytes = await Promise.all(
      refs.map((ref: string) => readFile(path.join(f.root, ref), "utf8")),
    );
    assert.deepEqual(bytes, [original, qualified, "New " + attempt]);
    const recovered = await recoverCoverage(f, true, attempt + 1);
    assert.deepEqual(recovered.refs, refs);
    assert.equal(recovered.surfaces[0].disposition, "no_issue_found");
    assert.deepEqual(recovered.warnings, []);
  }
});

test("fresh observations cannot inherit archived local receipts from a different ID or disposition", async () => {
  const f = await fixture();
  const ref = "artifacts/evidence.txt";
  await receipt(f.root, ref, "Shared");
  await receipt(f.workerRoot, ref, "Local");
  const ordinaryRef = "artifacts/ordinary.txt";
  await receipt(f.root, ordinaryRef, "Shared");
  const previous = draft([ref]);
  previous.reviewState.surfaces.push(
    ...draft([ordinaryRef], { id: "ordinary", disposition: "needs_follow_up" })
      .reviewState.surfaces,
  );
  const first = await f.write(previous);
  const returned = first.reviewState.surfaces[0].receiptRefs[0];
  const archive = path.join(
    path.dirname(f.workerRoot),
    "attempts",
    "attempt-01",
  );
  await archiveDirectory(f.workerRoot, archive);
  const next = draft([ref], { disposition: "rejected" });
  next.reviewState.surfaces.push(
    ...draft([ref, returned], { id: "different" }).reviewState.surfaces,
  );
  await receipt(f.workerRoot, ordinaryRef, "Fresh");
  next.reviewState.surfaces.push(
    ...draft([ordinaryRef], { id: "ordinary" }).reviewState.surfaces,
  );
  await f.write(next);
  const [changed, added, ordinary] = (await f.readCoverage()).surfaces;
  assert.deepEqual(ordinary.receiptRefs, [f.prefix + "/" + ordinaryRef]);
  assert.deepEqual(changed.receiptRefs, [ref]);
  assert.deepEqual(added.receiptRefs, [ref, f.prefix + "/" + ref]);
  await assert.rejects(readFile(path.join(f.root, added.receiptRefs[1])), {
    code: "ENOENT",
  });
});

for (const spelling of ["original", "returned"] as const) {
  test(`resubmitted ${spelling} receipt cannot fall back to shared evidence after archived evidence is lost`, async () => {
    const f = await fixture();
    const ref = "artifacts/evidence.txt";
    await receipt(f.workerRoot, ref, "Original local evidence\n");
    await receipt(f.root, ref, "Unrelated shared evidence\n");
    const first = await f.write(draft([ref]));
    const archive = path.join(
      path.dirname(f.workerRoot),
      "attempts/attempt-01",
    );
    await archiveDirectory(f.workerRoot, archive);
    await rm(path.join(archive, ref));
    await f.write(
      draft([
        spelling === "original"
          ? ref
          : first.reviewState.surfaces[0].receiptRefs[0],
      ]),
    );
    const expected = `${path.relative(f.root, archive).split(path.sep).join("/")}/${ref}`;
    const coverage = await f.readCoverage();
    assert.deepEqual(coverage.surfaces[0].receiptRefs, [expected]);
    const recovered = await recoverCoverage(f, true, 2);
    assertMissingReceipt(recovered, [expected]);
  });
}

for (const [disposition, archived] of [
  ["rejected", true],
  ["not_applicable", false],
] as const) {
  test(`a ${disposition} decision cycle resolves fresh receipts (archived=${archived})`, async () => {
    const f = await fixture();
    const ref = "artifacts/evidence.txt";
    const candidateId = "candidate-1";
    await receipt(f.root, ref, "Old shared evidence\n");
    await f.write(draft([ref], { disposition, candidateId }));
    for (const [index, next] of ["needs_follow_up", disposition].entries()) {
      if (archived)
        await archiveDirectory(
          f.workerRoot,
          path.join(
            path.dirname(f.workerRoot),
            "attempts",
            `attempt-0${index + 1}`,
          ),
        );
      await receipt(
        f.workerRoot,
        ref,
        index ? "New final local evidence\n" : "Reopened local evidence\n",
      );
      const input = draft([ref], { disposition: next, candidateId });
      const result = await f.write({
        ...input,
        reviewState: {
          ...input.reviewState,
          ...(next === "needs_follow_up"
            ? {
                completeness: "partial",
                deferred: [
                  {
                    id: candidateId,
                    candidateId,
                    reason: "Revalidate the candidate.",
                  },
                ],
              }
            : {}),
        },
      });
      assert.deepEqual(result.reviewState.surfaces[0].receiptRefs, [
        `${f.prefix}/${ref}`,
      ]);
    }
    for (const reconstructed of [false, true]) {
      if (reconstructed) {
        await rm(path.join(f.workerRoot, "result.json"));
        await f.write(workerDraft([]));
      }
      const coverage = await f.readCoverage();
      assert.deepEqual(coverage.deferred, []);
      assert.equal(coverage.surfaces.length, 1);
      assert.equal(coverage.surfaces[0].disposition, disposition);
      assert.deepEqual(coverage.surfaces[0].receiptRefs, [
        `${f.prefix}/${ref}`,
      ]);
      assert.equal(
        await readFile(
          path.join(f.root, coverage.surfaces[0].receiptRefs[0]),
          "utf8",
        ),
        "New final local evidence\n",
      );
      const recovered = await recoverCoverage(f, true, archived ? 3 : 1);
      assert.deepEqual(recovered.refs, [`${f.prefix}/${ref}`]);
      assert.equal(recovered.surfaces[0].disposition, disposition);
      assert.deepEqual(recovered.warnings, []);
    }
  });
}
