import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { existsSync } from "node:fs";
import {
  readdir,
  readFile,
  rename,
  unlink,
  writeFile,
  utimes,
} from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import type { SavedWorker } from "../src/workbench/worker-observation.ts";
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

async function stoppedWorker(t: TestContext, parent?: "loose" | "selected") {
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
  if (parent) {
    const checkpoint = await writeWorkerCheckpoint(
      scanDir,
      JSON.stringify({
        scanId,
        complete: false,
        findings: [finding("parent", "fixture.py")],
        reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
      }),
    );
    const path = join(scanDir, "checkpoint-head.json");
    if (parent === "loose") await unlink(path);
    else
      await writeFile(
        path,
        JSON.stringify({ checkpoint, inputCheckpoint: checkpoint }),
      );
  }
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

const workerOutput = "artifacts/deep_discovery/saved/output/";
const archivedOutput = "artifacts/deep_discovery/saved/attempts/attempt-1/";
const { captureSavedResults } = await importSource(
  "src/workbench/retained-coverage.ts",
);

async function writeSelectedCheckpoint(dir: string, draft: object, time = 10) {
  const checkpoint = await writeWorkerCheckpoint(dir, JSON.stringify(draft));
  await utimes(join(dir, "checkpoint-head.json"), time, time);
  return checkpoint;
}

async function modelFixture(t: TestContext) {
  const run = await createDeepScan(t);
  const { db, scanDir, scanId } = run;
  const workers: SavedWorker[] = [];
  async function addWorker(label = "saved", attempt = 1) {
    const worker = await createWorkerFixture(run, label, "discovery");
    workers.push({
      ...worker,
      attempt,
      status: "canceled",
      resultManifestPath: null,
      completedAt: null,
    });
    return worker;
  }
  const binding = stoppedBinding(completionScan(db, scanId), "interrupted");
  const capture = (options = {}) =>
    captureSavedResults(scanDir, scanId, binding, workers, [], {
      scanMode: "deep",
      ...options,
    });
  async function save() {
    const saved = await capture();
    await saved.publishCheckpoint();
    const [{ scan }] = saved.documents;
    const replay = (modelSource = saved.modelSource) =>
      capture({
        frozenSourceDigests: scan.preservedSources,
        checkpointHeads: scan.preservedCheckpointHeads,
        modelSource,
      });
    return { saved, scan, replay };
  }
  const draft = {
    scanId,
    complete: false,
    reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
  };
  const first = {
    ...draft,
    findings: [finding("saved", "fixture.py")],
    threatModel: { summary: "Selected model." },
  };
  const second = { ...draft, findings: [finding("later", "fixture.py")] };
  async function checkReplay(source: string, model = first.threatModel) {
    const { saved, replay } = await save();
    for (const result of [saved, await replay()]) {
      assert.equal(result.modelSource, source);
      assert.deepEqual(
        result.documents[0].scan.threatModel,
        workers.length ? { ...model, origin: "recovered" } : model,
      );
      assertRetained(result.documents, ["later", "saved"]);
    }
  }
  return { scanDir, addWorker, save, first, second, checkReplay };
}

test("a missing frozen model cannot be borrowed from a different worker", async (t) => {
  const { addWorker, save, first, second } = await modelFixture(t);
  const worker = await addWorker();
  const other = await addWorker("other");
  await writePrivateFile(worker.resultPath, JSON.stringify(second));
  await writePrivateFile(other.resultPath, JSON.stringify(first));
  const { scan, replay } = await save();
  assert.equal(scan.threatModel.summary, first.threatModel.summary);
  await assert.rejects(
    replay(workerOutput + "result.json"),
    /model source is unavailable/,
  );
});

test("a frozen worker model survives a newer result at publication retry", async (t) => {
  const { scanDir, addWorker, first, save } = await modelFixture(t);
  const worker = await addWorker();
  const checkpoint = await writeSelectedCheckpoint(worker.artifactDir, first);
  await writeFile(
    worker.resultPath,
    JSON.stringify({
      ...first,
      complete: true,
      findings: [...first.findings, finding("later", "fixture.py")],
      threatModel: { summary: "Another worker observation." },
    }),
  );
  const { scan, replay } = await save();
  assert.equal(scan.threatModel.summary, "Another worker observation.");
  // The Python writer could pin the model independently of the latest finding.
  const modelSource = workerOutput + "checkpoints/" + checkpoint;
  const retry = await replay(modelSource);
  assert.equal(retry.modelSource, modelSource);
  assert.deepEqual(retry.documents[0].scan.threatModel, {
    ...first.threatModel,
    origin: "recovered",
  });
  assertRetained(retry.documents, ["saved", "later"]);
  // The named source must carry a model even when its digest is valid.
  const withoutModel = Object.keys(scan.preservedSources).find((path) =>
    path.includes("/checkpoint-heads/"),
  );
  assert.ok(withoutModel);
  await assert.rejects(replay(withoutModel), /model source is unavailable/);
  await writeFile(join(scanDir, modelSource), "{}");
  await assert.rejects(replay(modelSource), /checkpoint changed/i);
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

for (const parent of ["loose", "selected"] as const)
  test(`recover later worker evidence with an unchanged ${parent} parent checkpoint`, async (t) => {
    const { run, manifest, original, deepScan } = await stoppedWorker(
      t,
      parent,
    );
    const before = JSON.parse(original).scan;
    assert.equal(!!before.preservedCheckpointHeads["."], parent === "selected");
    const dir = deepScan.scanDir;
    const head = join(dir, "checkpoint-head.json");
    if (parent === "selected") await rename(head, head + ".saved");
    const extra = await writeWorkerCheckpoint(
      dir,
      JSON.stringify({
        scanId: deepScan.scanId,
        findings: [finding("extra", "fixture.py")],
      }),
    );
    await assert.rejects(run("recover-scan-results"));
    await unlink(head);
    if (parent === "selected") await rename(head + ".saved", head);
    await assert.rejects(run("recover-scan-results"));
    assert.equal(await manifest(), original);
    await unlink(join(dir, "checkpoints", extra));
    assert.equal((await run("get-scan")).resultsRecoveryNeeded, true);
    const recovered = await run("recover-scan-results");
    assert.deepEqual(
      recovered.findings.map((item: { title: string }) => item.title).sort(),
      [
        "Unsafe request output first",
        "Unsafe request output parent",
        "Unsafe request output second",
      ],
    );
    assert.equal(recovered.resultsRecoveryNeeded, false);
    const after = JSON.parse(await manifest()).scan;
    assert.equal(
      after.preservedCheckpointHeads["."],
      before.preservedCheckpointHeads["."],
    );
    for (const [path, digest] of Object.entries(before.preservedSources))
      assert.equal(after.preservedSources[path], digest);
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

async function writeLooseCheckpoint(root: string, draft: object) {
  const bytes = JSON.stringify(draft);
  const path = join(root, "checkpoints", hash("sha256", bytes) + ".json");
  await writePrivateFile(path, bytes);
  await utimes(path, 20, 20);
}

for (const [owner, prefix, loose = prefix] of [
  ["parent", ""],
  ["worker", workerOutput],
  ["archive", archivedOutput],
  ["prior attempt", archivedOutput, workerOutput],
] as const) {
  test(`${owner} model source survives a newer loose checkpoint`, async (t) => {
    const { scanDir, first, second, addWorker, checkReplay } =
      await modelFixture(t);
    if (prefix) await addWorker("saved", prefix === archivedOutput ? 2 : 1);
    const dir = join(scanDir, prefix);
    const checkpoint = await writeSelectedCheckpoint(dir, first);
    await writeLooseCheckpoint(join(scanDir, loose), {
      ...second,
      threatModel: { summary: "Loose model." },
    });
    await checkReplay(prefix + "checkpoints/" + checkpoint);
  });
}

for (const [owner, prefix] of Object.entries({
  active: workerOutput,
  archived: archivedOutput,
})) {
  for (const variant of ["terminal", "partial", "model-free head"]) {
    test(`${owner} worker model survives a loose checkpoint (${variant})`, async (t) => {
      const { scanDir, first, second, addWorker, checkReplay } =
        await modelFixture(t);
      const worker = await addWorker(
        "saved",
        prefix === archivedOutput ? 2 : 1,
      );
      if (prefix === archivedOutput && variant === "terminal") {
        // A new model-free attempt inherits the archived selection.
        await writePrivateFile(worker.resultPath, JSON.stringify(second));
      }
      const dir = join(scanDir, prefix);
      const result = join(dir, "result.json");
      await writePrivateFile(
        result,
        JSON.stringify({ ...first, complete: variant !== "partial" }),
      );
      await utimes(result, 10, 10);
      if (variant === "model-free head")
        await writeSelectedCheckpoint(dir, second, 15);
      await writeLooseCheckpoint(dir, {
        ...second,
        complete: true,
        threatModel: { summary: "Loose model." },
      });
      await checkReplay(prefix + "result.json");
    });
  }
}

for (const other of ["inherited", "partial", "terminal"]) {
  test(`worker model source survives a newer ${other} observation and frozen retry`, async (t) => {
    const { first, second, addWorker, checkReplay } = await modelFixture(t);
    const worker = await addWorker();
    const checkpoint = await writeSelectedCheckpoint(worker.artifactDir, first);
    const terminal = other === "terminal";
    const newer = { summary: "New model." };
    if (other === "inherited")
      await writeLooseCheckpoint(worker.artifactDir, second);
    else {
      await writePrivateFile(
        worker.resultPath,
        JSON.stringify({ ...second, complete: terminal, threatModel: newer }),
      );
      await utimes(worker.resultPath, 20, 20);
    }
    if (terminal) await checkReplay(workerOutput + "result.json", newer);
    else await checkReplay(workerOutput + "checkpoints/" + checkpoint);
  });
}

for (const canonical of [true, false]) {
  test(`parent model source survives a newer draft without one (${canonical ? "canonical" : "checkpoint"})`, async (t) => {
    const { scanDir, first, second, save } = await modelFixture(t);
    const { reviewState, threatModel: model } = first;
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
    const newest = await writeWorkerCheckpoint(scanDir, JSON.stringify(second));
    const { saved, replay } = await save();
    assert.ok(saved.modelSource);
    assert.notEqual(saved.modelSource, "checkpoints/" + newest);
    const pinned = JSON.parse(
      await readFile(join(scanDir, saved.modelSource), "utf8"),
    );
    assert.deepEqual(pinned.threatModel, model);
    // Older saves could point at the findings-only draft.
    for (const source of [saved.modelSource, "checkpoints/" + newest]) {
      const retry = await replay(source);
      assert.deepEqual(retry.documents[0].scan.threatModel, model);
      assertRetained(retry.documents, ["later", "saved"]);
    }
  });
}
