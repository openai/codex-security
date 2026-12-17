import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { existsSync } from "node:fs";
import { readdir, readFile, unlink, writeFile, utimes } from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { importPluginSource, importSource } from "./import-module.ts";
import { scanCommand } from "./support/commands.ts";
import {
  assertRetained,
  captureWorkers,
  completionScan,
  stoppedBinding,
  insertRetainedWorker,
} from "./retention-reference.ts";
import { finding, apiSurface } from "./scan-draft-fixture.ts";
import {
  createRunningWorker,
  writeWorkerCheckpoint,
  createWorkerFixture,
  writePrivateFile,
  createDeepScan,
  insertWorker,
} from "./workbench-command-fixture.ts";

async function stoppedWorker(t: TestContext) {
  const { command, openDatabase, deepScan, worker } = await createRunningWorker(
    t,
    "one",
  );
  const { scanId, scanDir } = deepScan;
  const { artifactDir } = worker;
  const head = join(artifactDir, "checkpoint-head.json");
  const write = (...labels: string[]) => {
    const bytes = JSON.stringify({
      scanId,
      complete: false,
      findings: labels.map((label) => finding(label, "fixture.py")),
      reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
    });
    return writeWorkerCheckpoint(artifactDir, bytes);
  };
  const run = async (verb: string) => (await command(verb, { scanId })).scan;
  await write("first");
  const { scan } = await command("fail-scan", {
    scanId,
    message: "interrupted",
  });
  assert.ok(scan.sealManifestDigest);
  assert.equal(scan.resultsRecoveryNeeded, false);
  const manifest = () => readFile(join(scanDir, "scan-manifest.json"), "utf8");
  const original = await manifest();
  const second = await write("first", "second");
  return {
    head,
    write,
    run,
    manifest,
    original,
    second,
    openDatabase,
    deepScan,
  };
}

async function workerModelFixture(t: TestContext) {
  const run = await createDeepScan(t);
  const { db, scanDir, scanId } = run;
  const worker = {
    ...(await createWorkerFixture(run, "saved", "discovery")),
    status: "canceled",
    resultManifestPath: null,
    completedAt: null,
  };
  const workers = [worker];
  const binding = stoppedBinding(completionScan(db, scanId), "interrupted");
  const { captureSavedResults } = await importSource(
    "src/workbench/retained-coverage.ts",
  );
  const capture = (options = {}) =>
    captureSavedResults(scanDir, scanId, binding, workers, [], {
      scanMode: "deep",
      ...options,
    });
  return { scanDir, scanId, worker, workers, capture };
}

test("a missing frozen model cannot be borrowed from a different worker", async (t) => {
  const { scanId, scanDir, worker, workers, capture } =
    await workerModelFixture(t);
  const other = await createWorkerFixture(
    { scanId, scanDir },
    "other",
    "discovery",
  );
  workers.push({ ...worker, ...other });
  const draft = {
    scanId,
    complete: false,
    findings: [],
    reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
  };
  await writePrivateFile(worker.resultPath, JSON.stringify(draft));
  await writePrivateFile(
    other.resultPath,
    JSON.stringify({
      ...draft,
      threatModel: { summary: "Another worker's model." },
    }),
  );
  const saved = await capture();
  await saved.publishCheckpoint();
  const [{ scan }] = saved.documents;
  assert.equal(scan.threatModel.summary, "Another worker's model.");
  await assert.rejects(
    capture({
      frozenSourceDigests: scan.preservedSources,
      checkpointHeads: scan.preservedCheckpointHeads,
      modelSource: "artifacts/deep_discovery/saved/output/result.json",
    }),
    /model source is unavailable/,
  );
});

test("a frozen worker model survives a newer result at publication retry", async (t) => {
  const { scanDir, scanId, worker, capture } = await workerModelFixture(t);
  const payload = {
    scanId,
    complete: false,
    findings: [finding("saved", "fixture.py")],
    reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
    threatModel: { summary: "Model selected before publication." },
  };
  const checkpoint = await writeWorkerCheckpoint(
    worker.artifactDir,
    JSON.stringify(payload),
  );
  await utimes(join(worker.artifactDir, "checkpoint-head.json"), 1, 1);
  await writeFile(
    worker.resultPath,
    JSON.stringify({
      ...payload,
      complete: true,
      findings: [...payload.findings, finding("later", "fixture.py")],
      threatModel: { summary: "Another worker observation." },
    }),
  );
  const saved = await capture();
  assert.equal(
    saved.documents[0].scan.threatModel.summary,
    "Another worker observation.",
  );
  await saved.publishCheckpoint();
  const [{ scan }] = saved.documents;
  // The Python writer could pin the model independently of the latest finding.
  const modelSource =
    "artifacts/deep_discovery/saved/output/checkpoints/" + checkpoint;
  const frozen = {
    frozenSourceDigests: scan.preservedSources,
    checkpointHeads: scan.preservedCheckpointHeads,
    modelSource,
  };
  const replay = await capture(frozen);
  assert.equal(replay.modelSource, modelSource);
  assert.deepEqual(replay.documents[0].scan.threatModel, {
    ...payload.threatModel,
    origin: "recovered",
  });
  assert.equal(replay.documents[1].findings.length, 2);
  // The named source must carry a model even when its digest is valid.
  const withoutModel = Object.keys(scan.preservedSources).find((path) =>
    path.includes("/checkpoint-heads/"),
  );
  assert.ok(withoutModel);
  await assert.rejects(
    capture({ ...frozen, modelSource: withoutModel }),
    /model source is unavailable/,
  );
  await writeFile(join(scanDir, modelSource), "{}");
  await assert.rejects(capture(frozen), /checkpoint changed/i);
});

test("a recovery extension cannot overwrite a replacement of the prior seal", async (t) => {
  const { openDatabase, deepScan, original, manifest } = await stoppedWorker(t);
  const db = openDatabase();
  const { scanId, scanDir } = deepScan;
  const { prepareRetention } = await importPluginSource(
    "src/workbench/scan-retention.ts",
  );
  const scan = completionScan(db, scanId);
  const publish = await prepareRetention(db, scanId, {
    outcome: "failed",
    completedAt: String(scan.completed_at),
    recover: true,
  });
  assert.ok(publish);
  await writeFile(join(scanDir, "scan-manifest.json"), original + "\n");
  await assert.rejects(publish(), /changed/i);
  assert.equal(await manifest(), original + "\n");
  assert.equal(
    completionScan(db, scanId).seal_manifest_digest,
    scan.seal_manifest_digest,
  );
});

test("only explicit recovery can extend a stopped worker's selected checkpoints", async (t) => {
  const { run, manifest, original, openDatabase, deepScan } =
    await stoppedWorker(t);
  assert.equal((await run("get-scan")).resultsRecoveryNeeded, true);
  assert.equal((await run("preserve-scan-results")).findings.length, 1);
  assert.equal(await manifest(), original);
  const recovered = await run("recover-scan-results");
  assert.deepEqual(
    recovered.findings.map((item: { title: string }) => item.title).sort(),
    ["Unsafe request output first", "Unsafe request output second"],
  );
  assert.equal(recovered.resultsRecoveryNeeded, false);
  const published = await manifest();
  const selected = JSON.parse(published).scan;
  for (const [path, digest] of Object.entries(
    JSON.parse(original).scan.preservedSources,
  ))
    assert.equal(selected.preservedSources[path], digest);
  assert.deepEqual(await run("recover-scan-results"), recovered);
  assert.equal(await manifest(), published);

  // Another worker can finish after an earlier worker has changed its head.
  const late = await createWorkerFixture(deepScan, "late", "discovery");
  await writePrivateFile(
    late.resultPath,
    JSON.stringify({
      scanId: deepScan.scanId,
      findings: [finding("late", "fixture.py")],
      reviewState: { surfaces: [], deferred: [] },
    }),
  );
  insertWorker(openDatabase(), late, "canceled");
  const combined = await run("recover-scan-results");
  assert.deepEqual(
    combined.findings.map((item: { title: string }) => item.title).sort(),
    [
      "Unsafe request output first",
      "Unsafe request output late",
      "Unsafe request output second",
    ],
  );
  assert.equal(combined.resultsRecoveryNeeded, false);
  assert.deepEqual(await run("recover-scan-results"), combined);
});

test("a missing, ambiguous or malformed worker head cannot replace sealed evidence", async (t) => {
  const { run, head, second, manifest, original } = await stoppedWorker(t);
  await writeFile(head, "{");
  const sealed = await run("get-scan");
  assert.equal(sealed.resultsRecoveryNeeded, true);
  assert.deepEqual(
    sealed.findings.map((item: { title: string }) => item.title),
    ["Unsafe request output first"],
  );
  await assert.rejects(run("recover-scan-results"), /JSON|checkpoint/i);
  await unlink(head);
  await assert.rejects(
    run("recover-scan-results"),
    /ambiguous|could not be published/i,
  );
  for (const selection of [
    { checkpoint: "missing.json" },
    { checkpoint: second, extra: true },
  ]) {
    await writeFile(head, JSON.stringify(selection));
    await assert.rejects(
      run("recover-scan-results"),
      /checkpoint head is invalid/i,
    );
  }
  assert.equal(await manifest(), original);
});

test("a failed recovery replays its frozen worker selection before accepting another update", async (t) => {
  const { openDatabase, run, write, manifest, original } =
    await stoppedWorker(t);
  const db = openDatabase();
  db.exec(
    "CREATE TRIGGER block_recovery BEFORE INSERT ON scan_artifacts BEGIN SELECT RAISE(ABORT,'failed recovery'); END",
  );
  await assert.rejects(run("recover-scan-results"), /failed recovery/);
  assert.equal(await manifest(), original);
  db.exec("DROP TRIGGER block_recovery");
  await write("first", "second", "third");
  const replay = await run("recover-scan-results");
  assert.deepEqual(
    replay.findings.map((item: { title: string }) => item.title).sort(),
    ["Unsafe request output first", "Unsafe request output second"],
  );
  assert.equal(replay.resultsRecoveryNeeded, true);
  const latest = await run("recover-scan-results");
  assert.equal(latest.findings.length, 3);
  assert.equal(latest.resultsRecoveryNeeded, false);
});

test(
  "typed worker progress retains its model, receipts and generated identities across a stop",
  {
    skip: process.platform !== "linux" || !existsSync("/usr/bin/flock"),
  },
  async (t) => {
    const run = await createDeepScan(t);
    const { scanId, scanDir, command, state, db } = run;
    const worker = await createWorkerFixture(run, "workers/one", "discovery");
    insertRetainedWorker(db, worker, "succeeded");
    const { recordCodexSecurityWorkerScanDraft: write } = await importSource(
      "src/artifact-scan-draft.ts",
    );
    const scan = completionScan(db, scanId);
    const context = {
      root: worker.artifactDir,
      repoRoot: scan.target_path,
      scanId,
      layout: "worker",
      mode: "worker",
      scope: ".",
      status: "running",
    };
    const receipt = "artifacts/review.md";
    const shared = "artifacts/common.md";
    await writePrivateFile(join(worker.artifactDir, receipt), "API review");
    await writePrivateFile(join(scanDir, shared), "Parent context");
    const { identity, ...candidate } = finding("first", "fixture.py");
    const base = {
      scanId,
      threatModel: { format: "markdown", content: "Review public callbacks." },
      reviewState: {
        surfaces: [
          apiSurface("needs_follow_up", [receipt, shared]),
          {
            ...apiSurface("reported", [receipt]),
            id: "finding",
            candidateId: identity.anchor,
          },
        ],
        explicitExclusions: [{ pattern: "tests", reason: "Fixture" }],
        deferred: [
          { id: "todo", reason: "Inspect callback.", surfaceIds: ["api"] },
        ],
      },
      findings: [
        { ...candidate, extensions: { candidateId: identity.anchor } },
      ],
    };
    const binding = stoppedBinding(scan, "failed");
    function compare(labels: string[]) {
      const plan = captureWorkers(db, scan, binding);
      assert.ok(plan);
      assertRetained(plan.documents, labels);
      const [manifest, , review] = plan.documents;
      assert.deepEqual(manifest.scan.threatModel, {
        ...base.threatModel,
        origin: "recovered",
      });
      assert.ok(plan.modelSource in manifest.scan.preservedSources);
      assert.equal(review.surfaces.length, 2);
      assert.equal(review.deferred.length, 1);
      assert.deepEqual(review.deferred[0].surfaceIds, [review.surfaces[0].id]);
      return plan;
    }
    await write(context, { ...base, complete: false });
    await writePrivateFile(join(worker.artifactDir, shared), "Private shadow");
    compare(["first"]);
    const partial = await readFile(worker.resultPath);
    await write(context, {
      ...base,
      complete: true,
      findings: [...base.findings, finding("second", "fixture.py")],
    });
    assert.ok(
      (await readdir(join(worker.artifactDir, "checkpoints"))).length >= 2,
    );
    const complete = await readFile(worker.resultPath);
    await writeFile(worker.resultPath, partial);
    await utimes(worker.resultPath, 100, 100);
    compare(["first", "second"]);
    await writeFile(worker.resultPath, complete);
    const plan = compare(["first", "second"]);
    await unlink(join(worker.artifactDir, receipt));
    await assert.rejects(plan.publishCheckpoint(), /changed/);
    await writePrivateFile(join(worker.artifactDir, receipt), "API review");
    const stop = scanCommand(state, scanId)("fail-scan", {
      message: "stop",
      ...(scan.handoff_claim_token
        ? { claimToken: scan.handoff_claim_token }
        : {}),
    });
    assert.equal(stop.scan?.findings.length, 2);
    assert.equal(stop.scan.resultsRecoveryNeeded, false);
    assert.match(
      await readFile(join(scanDir, "threatmodel.md"), "utf8"),
      /public callbacks/,
    );
    assert.deepEqual(stop, await command("recover-scan-results", { scanId }));
  },
);

for (const other of ["unselected", "inherited", "partial", "terminal"]) {
  test(`worker model source survives a newer ${other} observation and frozen retry`, async (t) => {
    const { scanId, worker, capture } = await workerModelFixture(t);
    const first = {
      scanId,
      complete: false,
      findings: [finding("saved", "fixture.py")],
      reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
      threatModel: { summary: "Selected worker model." },
    };
    const checkpoint = await writeWorkerCheckpoint(
      worker.artifactDir,
      JSON.stringify(first),
    );
    const terminal = other === "terminal";
    const second = {
      ...first,
      complete: terminal,
      findings: [finding("later", "fixture.py")],
      threatModel:
        other === "inherited" ? undefined : { summary: "New model." },
    };
    const bytes = JSON.stringify(second);
    const output =
      other === "unselected" || other === "inherited"
        ? join(
            worker.artifactDir,
            "checkpoints",
            hash("sha256", bytes) + ".json",
          )
        : worker.resultPath;
    await writePrivateFile(output, bytes);
    await utimes(join(worker.artifactDir, "checkpoint-head.json"), 10, 10);
    await utimes(output, 20, 20);
    const source =
      "artifacts/deep_discovery/saved/output/" +
      (terminal ? "result.json" : "checkpoints/" + checkpoint);
    const saved = await capture();
    await saved.publishCheckpoint();
    const [{ scan }] = saved.documents;
    assert.equal(saved.modelSource, source);
    const retried = await capture({
      frozenSourceDigests: scan.preservedSources,
      checkpointHeads: scan.preservedCheckpointHeads,
      modelSource: saved.modelSource,
    });
    for (const result of [saved, retried]) {
      assert.equal(result.modelSource, source);
      assert.equal(
        result.documents[0].scan.threatModel.summary,
        terminal ? second.threatModel!.summary : first.threatModel.summary,
      );
      assert.equal(result.documents[1].findings.length, 2);
    }
  });
}

for (const canonical of [true, false]) {
  test(`parent model source survives a newer draft without one (${canonical ? "canonical" : "checkpoint"})`, async (t) => {
    const { db, scanDir, scanId } = await createDeepScan(t);
    const binding = stoppedBinding(completionScan(db, scanId), "interrupted");
    const { captureSavedResults } = await importSource(
      "src/workbench/retained-coverage.ts",
    );
    const capture = (options = {}) =>
      captureSavedResults(scanDir, scanId, binding, [], [], {
        scanMode: "deep",
        ...options,
      });
    const reviewState = { surfaces: [], explicitExclusions: [], deferred: [] };
    const model = { summary: "Original parent model." };
    const first = {
      scanId,
      complete: false,
      findings: [finding("saved", "fixture.py")],
      reviewState,
      threatModel: model,
    };
    if (canonical) {
      await writePrivateFile(
        join(scanDir, "scan-manifest.json"),
        JSON.stringify({
          scan: {
            complete: false,
            target: { kind: "directory_snapshot" },
            scope: { includePaths: ["."], excludePaths: [] },
            mode: "deep_repository",
            reviewState,
            threatModel: model,
          },
        }),
      );
      await writePrivateFile(
        join(scanDir, "findings.json"),
        JSON.stringify({ findings: first.findings }),
      );
    } else {
      await writeWorkerCheckpoint(scanDir, JSON.stringify(first));
    }
    const newest = await writeWorkerCheckpoint(
      scanDir,
      JSON.stringify({
        scanId,
        complete: false,
        findings: [finding("later", "fixture.py")],
        reviewState,
      }),
    );
    const saved = await capture();
    await saved.publishCheckpoint();
    const [{ scan }] = saved.documents;
    assert.ok(saved.modelSource);
    assert.notEqual(saved.modelSource, "checkpoints/" + newest);
    const pinned = JSON.parse(
      await readFile(join(scanDir, saved.modelSource), "utf8"),
    );
    assert.deepEqual(pinned.threatModel, model);
    const retried = await capture({
      frozenSourceDigests: scan.preservedSources,
      checkpointHeads: scan.preservedCheckpointHeads,
      modelSource: saved.modelSource,
    });
    assert.deepEqual(retried.documents[0].scan.threatModel, model);
    assert.equal(retried.documents[1].findings.length, 2);
    // Older saves could point at the findings-only draft. The frozen
    // checkpoint set still contains the model, independent of live heads.
    const legacy = await capture({
      frozenSourceDigests: scan.preservedSources,
      checkpointHeads: scan.preservedCheckpointHeads,
      modelSource: "checkpoints/" + newest,
    });
    assert.deepEqual(legacy.documents[0].scan.threatModel, model);
    assert.equal(legacy.documents[1].findings.length, 2);
  });
}
