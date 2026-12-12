import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import { existsSync } from "node:fs";
import { readdir, readFile, unlink, writeFile, utimes } from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { bundledMcpUrl, importSource } from "./import-module.ts";
import { assertRetained } from "./retention-reference.ts";
import { finding, apiSurface } from "./scan-draft-fixture.ts";
import {
  createWorkbenchFixture,
  createWorkerFixture,
  writePrivateFile,
  pluginRoot,
} from "./workbench-command-fixture.ts";

async function stoppedWorker(t: TestContext) {
  const { command, request, openDatabase } = await createWorkbenchFixture(t);
  const { deepScan } = await command("begin-deep-scan", request);
  const { scanId, scanDir } = deepScan;
  const { id, artifactDir, promptPath } = await createWorkerFixture(
    deepScan,
    "one",
    "discovery",
  );
  await command("upsert-deep-scan-worker", {
    scanId,
    workerId: id,
    artifactDir,
    promptPath,
    kind: "discovery",
    status: "running",
  });
  const head = join(artifactDir, "checkpoint-head.json");
  const write = async (...labels: string[]) => {
    const bytes = JSON.stringify({
      scanId,
      complete: false,
      findings: labels.map((label) => finding(label, "fixture.py")),
      reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
    });
    const checkpoint = hash("sha256", bytes) + ".json";
    await writePrivateFile(join(artifactDir, "checkpoints", checkpoint), bytes);
    await writePrivateFile(head, JSON.stringify({ checkpoint }));
    return checkpoint;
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
  openDatabase()
    .prepare(
      `INSERT INTO deep_scan_workers(id,scan_id,kind,status,prompt_path,artifact_dir,attempt,created_at,updated_at)
     SELECT ?,scan_id,'discovery','canceled',?,?,1,updated_at,updated_at FROM deep_scan_runs WHERE scan_id=?`,
    )
    .run(late.id, late.promptPath, late.artifactDir, deepScan.scanId);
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
    const { state, command, request, openDatabase } =
      await createWorkbenchFixture(t);
    const { deepScan } = await command("begin-deep-scan", request);
    const { scanId, scanDir } = deepScan;
    const db = openDatabase();
    const worker = await createWorkerFixture(
      deepScan,
      "workers/one",
      "discovery",
    );
    db.prepare(
      `INSERT INTO deep_scan_workers(id,scan_id,kind,status,prompt_path,artifact_dir,result_manifest_path,attempt,created_at,updated_at)
    VALUES(?,?,'discovery','succeeded',?,?,?,1,?,?)`,
    ).run(
      worker.id,
      scanId,
      worker.promptPath,
      worker.artifactDir,
      worker.resultPath,
      new Date().toISOString(),
      new Date().toISOString(),
    );
    const { recordCodexSecurityWorkerScanDraft: write } = await importSource(
      "src/artifact-scan-draft.ts",
    );
    const { workbenchCompletionBinding, completionScan } = await importSource(
      "src/workbench/completion-binding.ts",
    );
    const { captureWorkers } = await importSource(
      "src/workbench/retained-workers.ts",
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
    const binding = {
      ...workbenchCompletionBinding(
        scan,
        new Date().toISOString(),
        undefined,
        pluginRoot,
      ),
      status: "failed",
    };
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
    const stop = JSON.parse(
      execFileSync(
        process.execPath,
        [fileURLToPath(bundledMcpUrl("helpers")), "fail-scan"],
        {
          encoding: "utf8",
          stdio: "pipe",
          env: { ...process.env, CODEX_HOME: join(state, "../codex-home") },
          input: JSON.stringify({
            stateDirectory: state,
            payload: {
              scanId,
              message: "stop",
              ...(scan.handoff_claim_token
                ? { claimToken: scan.handoff_claim_token }
                : {}),
            },
          }),
        },
      ),
    );
    assert.equal(stop.scan?.findings.length, 2);
    assert.equal(stop.scan.resultsRecoveryNeeded, false);
    assert.match(
      await readFile(join(scanDir, "threatmodel.md"), "utf8"),
      /public callbacks/,
    );
    assert.deepEqual(stop, await command("recover-scan-results", { scanId }));
  },
);
