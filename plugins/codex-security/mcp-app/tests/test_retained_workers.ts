import assert from "node:assert/strict";
import { hash } from "node:crypto";
import {
  chmod,
  mkdir,
  writeFile,
  readFile,
  unlink,
  utimes,
} from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { scanCommand } from "./support/commands.ts";
import { importSource } from "./import-module.ts";
import {
  createRunningWorker,
  createWorkerFixture,
  writeWorkerCheckpoint,
  createDeepScan,
} from "./workbench-command-fixture.ts";
import { readJson, writeJson } from "./support/json.ts";
import { captureSavedResults } from "./support/saved-results.ts";
import { finding, apiSurface, reviewSurface } from "./scan-draft-fixture.ts";
import {
  assertRetained,
  captureWorkers,
  completionScan,
  stoppedBinding,
  insertRetainedWorker,
} from "./retention-reference.ts";

const { savedWorkers } = await importSource(
  "src/workbench/worker-observation.ts",
);

const linux = {
  skip: process.platform !== "linux" || !existsSync("/usr/bin/flock"),
};

test(
  "partial retries compare retained findings and keep each local writeup separate",
  linux,
  async (t) => {
    const run = await createDeepScan(t);
    const { db, scanId } = run;
    const worker = await createWorkerFixture(run, "retry", "discovery");
    insertRetainedWorker(db, { ...worker, attempt: 3 }, "running");
    const scan = completionScan(db, scanId);
    const capture = () =>
      captureWorkers(db, scan, stoppedBinding(scan, "failed"));
    const base = "artifacts/deep_discovery/retry";
    const current = base + "/output";
    const archive = base + "/attempts/attempt-01";
    const other = base + "/attempts/attempt-02";
    const writeup = { reportPath: "report.md" };
    const result = (label: string) =>
      JSON.stringify({
        scanId,
        complete: false,
        findings: [{ ...finding(label, "fixture.py"), writeup }],
        reviewState:
          label === "current" ? {} : { openQuestions: ["Follow up?"] },
      });
    for (const dir of [current, archive, other]) {
      await mkdir(join(run.scanDir, dir), { recursive: true });
      await writeFile(join(run.scanDir, dir, "report.md"), "local writeup");
      await writeFile(join(run.scanDir, dir, "result.json"), result("same"));
    }
    assertRetained(capture().documents, ["same"]);
    await writeFile(worker.resultPath, result("current"));
    const { documents, warnings } = capture();
    assertRetained(documents, ["current", "same"]);
    assert.equal(documents[1].findings[0].writeup, undefined);
    for (const dir of [current, archive, other]) {
      assert.ok(documents[0].scan.preservedSources[dir + "/result.json"]);
      assert.ok(
        warnings.includes("Retained worker writeup at " + dir + "/report.md."),
      );
    }
    await writeFile(
      join(run.scanDir, archive, "result.json"),
      result("different"),
    );
    assert.equal(capture(), undefined);
  },
);

for (const withParent of [true, false])
  test(
    `stopping independent workers preserves ownership ${withParent ? "with" : "without"} an incomplete parent`,
    linux,
    async (t) => {
      const run = await createDeepScan(t);
      const { scanId, scanDir, command, state, db } = run;
      const invoke = scanCommand(state, scanId);
      let extra = "";
      let created = Date.now();
      for (const label of withParent
        ? ["finished", "pending"]
        : ["pending", "finished"]) {
        const worker = await createWorkerFixture(run, label, "discovery");
        const bytes = JSON.stringify({
          scanId,
          findings: [finding(label, "fixture.py")],
          reviewState: {
            surfaces: [
              {
                id: "api",
                label: "API",
                disposition: "needs_follow_up",
                receiptRefs: [],
              },
            ],
            deferred: [{ id: "later", reason: "pending", surfaceIds: ["api"] }],
            explicitExclusions: [],
            openQuestions: [label + " question"],
          },
        });
        const succeeded = label === "finished";
        if (succeeded) await writeFile(worker.resultPath, bytes);
        if (!succeeded || withParent) {
          const checkpoint = hash("sha256", bytes) + ".json";
          await mkdir(join(worker.artifactDir, "checkpoints"));
          await writeFile(
            join(worker.artifactDir, "checkpoints", checkpoint),
            bytes,
          );
          await writeJson(join(worker.artifactDir, "checkpoint-head.json"), {
            checkpoint,
          });
          extra = join(
            worker.artifactDir,
            "checkpoints",
            "0".repeat(64) + ".json",
          );
        }
        insertRetainedWorker(
          db,
          worker,
          succeeded ? "succeeded" : "running",
          created++,
        );
      }
      const scan = completionScan(db, scanId);
      const binding = stoppedBinding(scan, "failed");
      const manifest = withParent
        ? {
            scan: {
              complete: false,
              target: { kind: binding.allowedTargetKinds[0] },
              scope: binding.scope,
              mode: binding.coverageMode,
              reviewState: {
                surfaces: [],
                explicitExclusions: [],
                deferred: [],
              },
            },
          }
        : undefined;
      if (manifest) {
        await writeJson(join(scanDir, "scan-manifest.json"), manifest);
        await writeJson(join(scanDir, "findings.json"), {
          findings: [finding("parent", "fixture.py")],
        });
      }
      const plan = captureWorkers(db, scan, binding, manifest);
      const labels = withParent
        ? ["parent", "finished", "pending"]
        : ["pending", "finished"];
      assertRetained(plan.documents, labels);
      const review = plan.documents[2];
      assert.deepEqual(
        review.openQuestions.map((q: { question: string }) => q.question),
        labels.filter((l) => l !== "parent").map((l) => l + " question"),
      );
      assert.equal(review.surfaces.length, 2);
      assert.equal(review.deferred.length, 2);
      for (const item of review.deferred)
        assert.ok(
          review.surfaces.some(
            (s: { id: string }) => s.id === item.surfaceIds[0],
          ),
        );
      await writeFile(extra, "{}");
      await assert.rejects(plan.publishCheckpoint(), /changed/);
      const args = {
        message: "interrupted",
        ...(scan.handoff_claim_token
          ? { claimToken: scan.handoff_claim_token }
          : {}),
      };
      // A damaged worker must not leave the parent running. The same stop
      // request can publish the retained evidence after repair.
      const damaged = invoke("fail-scan", args);
      assert.equal(damaged.scan.progress.status, "failed");
      assert.equal(completionScan(db, scanId).failure_message, args.message);
      assert.match(
        damaged.scan.warnings.join("\n"),
        /publication needs follow-up/,
      );
      await unlink(extra);
      const stop = invoke("fail-scan", args);
      assert.equal(stop.scan?.progress.status, "failed");
      assert.equal(stop.scan.findings.length, withParent ? 3 : 2);
      assert.equal(stop.scan.resultsRecoveryNeeded, false);
      const sealed = await readFile(join(scanDir, "scan-manifest.json"));
      assert.deepEqual(stop, await command("recover-scan-results", { scanId }));
      assert.deepEqual(stop, invoke("recover-scan-results"));
      await writeFile(extra, "{}");
      assert.throws(
        () => invoke("recover-scan-results"),
        /could not be published or verified|changed after|checkpoint/i,
      );
      assert.deepEqual(
        await readFile(join(scanDir, "scan-manifest.json")),
        sealed,
      );
      if (withParent) return;
      await unlink(extra);
      const late = await createWorkerFixture(run, "late", "discovery");
      await writeJson(late.resultPath, {
        scanId,
        findings: [finding("late", "fixture.py")],
        reviewState: { surfaces: [], deferred: [] },
      });
      insertRetainedWorker(db, late, "canceled");
      const before = db
        .prepare("SELECT id FROM finding_occurrences WHERE scan_id=?")
        .all(scanId);
      const repaired = invoke("recover-scan-results");
      assert.equal(repaired.scan?.findings.length, 3);
      assert.equal(repaired.scan.resultsRecoveryNeeded, false);
      for (const row of before)
        assert.ok(
          db
            .prepare("SELECT 1 FROM finding_occurrences WHERE id=?")
            .get(row.id),
        );
      assert.deepEqual(
        repaired,
        await command("recover-scan-results", { scanId }),
      );
      assert.deepEqual(repaired, invoke("recover-scan-results"));
    },
  );

test(
  "a failed snapshot write cannot admit a later worker head after cancellation",
  { skip: process.platform === "win32" || process.getuid?.() === 0 },
  async (t) => {
    const { command, request, deepScan, worker } = await createRunningWorker(
      t,
      "partial",
    );
    const { scanId } = deepScan;
    const { artifactDir } = worker;
    const head = join(artifactDir, "checkpoint-head.json");
    const snapshots = join(artifactDir, "checkpoint-heads");
    const selected = { scanId, threadId: request.threadId };
    async function select(label: string) {
      const bytes = JSON.stringify({
        scanId,
        complete: false,
        findings: [finding(label, "fixture.py")],
        threatModel: {
          summary: "Original.",
          scope: { includePaths: ["fixture.py"] },
          origin: "generated",
        },
        reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
      });
      await writeWorkerCheckpoint(artifactDir, bytes);
    }
    await select("original");
    const original = await readFile(head);
    const observed = Math.ceil(Date.now() / 1000);
    await utimes(head, observed, observed);
    await mkdir(snapshots, { mode: 0o500 });
    try {
      const { results: scan } = await command("cancel-scan", selected);
      assert.equal(scan.progress.status, "canceled");
      assert.ok(
        scan.warnings.some((warning: string) =>
          warning.includes("publication needs follow-up"),
        ),
      );
    } finally {
      await chmod(snapshots, 0o700);
    }

    await select("late");
    const preserve = () => command("preserve-scan-results", selected);
    await assert.rejects(
      preserve,
      /Frozen stopped-scan checkpoint set is incomplete/,
    );
    await writeFile(head, original);
    await utimes(head, observed, observed);
    const { scan } = await preserve();
    assert.deepEqual(
      scan.findings.map((row: { title: string }) => row.title),
      [finding("original", "fixture.py").title],
    );
    assert.ok(scan.sealManifestDigest);
    assert.deepEqual((await preserve()).scan.findings, scan.findings);
  },
);

for (const payload of [true, false]) {
  test(
    `cancellation preserves a closed review after rejection, candidate payload=${payload}`,
    linux,
    async (t) => {
      const { command, worker, targetPath, deepScan, request, openDatabase } =
        await createRunningWorker(t, "inflight");
      const { scanId } = deepScan;
      const { recordCodexSecurityWorkerScanDraft: write } = await importSource(
        "src/artifact-scan-draft.ts",
      );
      const context = {
        root: worker.artifactDir,
        repoRoot: targetPath,
        scanId,
        layout: "worker",
        mode: "worker",
        scope: ".",
        status: "running",
      };
      const candidateId = "suspect";
      const pending = {
        id: "check",
        reason: "Review",
        surfaceIds: ["api"],
        candidateId,
      };
      const generic = {
        id: "more",
        reason: "More review",
        surfaceIds: ["api"],
      };
      const review = {
        surfaces: [apiSurface("needs_follow_up", [])],
        deferred: [pending, generic],
        explicitExclusions: [],
      };
      await write(context, {
        scanId,
        complete: false,
        findings: [],
        reviewState: review,
      });
      const closed = {
        surfaces: [
          reviewSurface("other", "Other", "needs_follow_up"),
          {
            ...apiSurface("rejected", []),
            candidateId,
            ...(payload ? { candidate: { candidateId } } : {}),
          },
        ],
        deferred: [
          { id: "remaining", reason: "Check other", surfaceIds: ["other"] },
        ],
        resolvedDeferred: [{ id: generic.id, reason: "Verified" }],
        explicitExclusions: [],
      };
      await write(context, {
        scanId,
        complete: true,
        findings: [],
        reviewState: closed,
      });
      const db = openDatabase();
      const { documents } = await captureSavedResults(
        deepScan.scanDir,
        scanId,
        stoppedBinding(completionScan(db, scanId), "failed"),
        savedWorkers(db, scanId),
        [],
        { scanMode: "deep" },
      );
      assert.deepEqual(documents[2].deferred[0].surfaceIds, [
        worker.id + "/other",
      ]);
      assert.deepEqual(documents[2].resolvedDeferred, [
        { id: worker.id + "/more", reason: "Verified" },
      ]);
      const args = { scanId, threadId: request.threadId };
      const { results } = await command("cancel-scan", args);
      assert.doesNotMatch(
        results.warnings.join("\n"),
        /publication needs follow-up/,
      );
      const { scan } = await command("preserve-scan-results", args);
      assert.ok(scan.sealManifestDigest);
      const manifest = await readJson(deepScan.scanDir, "scan-manifest.json");
      // The independent task and automatic scan-stopped task remain open.
      assert.equal(manifest.scan.review.deferredCount, 2);
    },
  );
}

test(
  "stopping retains a sibling after missing and truncated writes and warns only about the truncation",
  linux,
  async (t) => {
    const run = await createDeepScan(t);
    const { db, scanId, command } = run;
    let created = Date.now();
    const report = finding("finished", "fixture.py");
    for (const label of ["absent", "truncated", "finished"]) {
      const worker = await createWorkerFixture(run, label, "discovery");
      const finished = label === "finished";
      insertRetainedWorker(
        db,
        worker,
        finished ? "succeeded" : "running",
        created++,
      );
      if (label === "truncated")
        await writeFile(worker.resultPath, '{"scanId":"');
      if (!finished) continue;
      const bytes = JSON.stringify({
        scanId,
        complete: true,
        findings: [report],
        reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
      });
      await writeFile(worker.resultPath, bytes);
      await writeWorkerCheckpoint(worker.artifactDir, bytes);
    }
    const { scan } = await command("fail-scan", {
      scanId,
      message: "interruption",
    });
    assert.deepEqual(
      scan.findings.map((row: { title: string }) => row.title),
      [report.title],
    );
    assert.ok(scan.sealManifestDigest);
    const warnings = scan.warnings.filter((text: string) =>
      text.includes("incomplete worker result"),
    );
    assert.equal(warnings.length, 1, JSON.stringify(scan.warnings));
    assert.ok(
      warnings[0].includes("truncated/output/result.json"),
      warnings[0],
    );
  },
);

test("interrupted worker writes can end inside any JSON token or UTF-8 character", async () => {
  const { truncatedWorkerResult } = await importSource(
    "src/workbench/worker-checkpoint.ts",
  );
  const bytes = Buffer.from(
    String.raw`{"name":"é🌐\u00a0","data":[true,false,null,-1.2e-5]}`,
  );
  for (let i = 0; i < bytes.length; i++)
    assert.ok(truncatedWorkerResult(bytes.subarray(0, i)), "cut at byte " + i);
  assert.equal(truncatedWorkerResult(bytes), false);
});

const truncated = Buffer.from('{"label":"é').subarray(0, -1);
function workerResult(scanId: string, label: string, complete: boolean) {
  return JSON.stringify({
    scanId,
    complete,
    findings: [finding(label, "fixture.py")],
    reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
  });
}

for (const status of ["canceled", "succeeded"] as const)
  test(
    `a truncated archive cannot hide the live result of a retry (${status})`,
    linux,
    async (t) => {
      const run = await createDeepScan(t);
      const { db, scanId, scanDir } = run;
      const worker = await createWorkerFixture(run, "retry", "discovery");
      insertRetainedWorker(db, { ...worker, attempt: 2 }, status);
      const scan = completionScan(db, scanId);
      const binding = stoppedBinding(scan, "interrupted");
      const warnings: string[] = [];
      const capture = () => captureWorkers(db, scan, binding);
      const recover = () =>
        captureSavedResults(
          scanDir,
          scanId,
          binding,
          savedWorkers(db, scanId),
          warnings,
          { scanMode: "deep" },
        );
      const archive = "artifacts/deep_discovery/retry/attempts/attempt-01";
      await mkdir(join(scanDir, archive), { recursive: true });
      const old = join(scanDir, archive, "result.json");
      const live = workerResult(scanId, "saved", status === "succeeded");
      await writeFile(old, truncated);
      await writeFile(worker.resultPath, live);
      const selection = capture();
      const recovered = await recover();
      assertRetained(selection.documents, ["saved"]);
      assertRetained(recovered.documents, ["saved"]);
      const warning = `Skipped incomplete worker result at ${archive}/result.json.`;
      assert.ok(selection.warnings.includes(warning));
      assert.ok(warnings.includes(warning));
      // Once selected, an archived result cannot be discarded as a torn write.
      await writeFile(old, live);
      await assert.rejects(selection.publishCheckpoint(), /changed/);
      const saved = await recover();
      await writeFile(old, '{"scanId":');
      await assert.rejects(saved.publishCheckpoint(), /changed/);
      await writeFile(old, "{broken");
      assert.throws(capture);
      await assert.rejects(recover);
    },
  );

test(
  "only an unfinished live result can be absent from a stopped selection",
  linux,
  async (t) => {
    const run = await createDeepScan(t);
    const { db, scanId, scanDir } = run;
    const first = await createWorkerFixture(run, "first", "discovery");
    const second = await createWorkerFixture(run, "second", "discovery");
    insertRetainedWorker(db, first, "succeeded");
    insertRetainedWorker(db, second, "running");
    const scan = completionScan(db, scanId);
    const binding = stoppedBinding(scan, "failed");
    const capture = () => captureWorkers(db, scan, binding);
    const bytes = workerResult(scanId, "first", true);
    await writeFile(first.resultPath, bytes);
    await writeFile(second.resultPath, truncated);
    const selection = capture();
    assertRetained(selection.documents, ["first"]);
    assert.match(selection.warnings.join("\n"), /incomplete worker result/);
    const recover = () =>
      captureSavedResults(
        scanDir,
        scanId,
        binding,
        savedWorkers(db, scanId),
        [],
        { scanMode: "deep" },
      );
    const recovered = await recover();
    assertRetained(recovered.documents, ["first"]);
    await writeFile(second.resultPath, bytes);
    await assert.rejects(selection.publishCheckpoint(), /changed/);
    await assert.rejects(recovered.publishCheckpoint(), /changed/);
    for (const invalid of [
      "{broken",
      "\u00a0",
      Buffer.from([0x7b, 0xc3]),
      Buffer.from([0x7b, 0xff, 0x7d]),
    ]) {
      await writeFile(second.resultPath, invalid);
      assert.throws(capture);
      await assert.rejects(recover);
    }
    // A usable checkpoint should not silence a warning about a torn result.
    await writeWorkerCheckpoint(second.artifactDir, bytes);
    await writeFile(second.resultPath, '{"scanId":"');
    assert.match(capture().warnings.join("\n"), /incomplete worker result/);
    await unlink(second.resultPath);
    await writeFile(first.resultPath, '{"scanId":"');
    assert.throws(capture, SyntaxError);
    await assert.rejects(recover, SyntaxError);
  },
);

test("pending reviews reserve declared IDs and link the first surface", async () => {
  const { reviewRows } = await importSource(
    "src/workbench/worker-retention.ts",
  );
  const surfaces = [{ id: "w/api-2" }];
  const deferred: { id: string; surfaceIds: string[] }[] = [];
  const review = {
    surfaces: ["api", "api", "api-3", "api"].map((id) => ({ id })),
    deferred: [{ id: "api", reason: "pending", surfaceIds: ["api", "api-3"] }],
  };
  assert.equal(
    reviewRows(
      { workerId: "w", attempt: 1, accepted: false, review, findings: [] },
      { surfaces, deferred },
    ),
    true,
  );
  assert.deepEqual(
    surfaces.map(({ id }) => id),
    ["w/api-2", "w/api", "w/api-4", "w/api-3", "w/api-5"],
  );
  assert.equal(deferred[0].id, "w/api");
  assert.deepEqual(deferred[0].surfaceIds, ["w/api", "w/api-3"]);
});

test("accepted worker surfaces reserve IDs between unfinished reviews", async () => {
  const { projectWorkers } = await importSource(
    "src/workbench/worker-retention.ts",
  );
  const worker = (workerId: string, id: string, accepted = false) => ({
    workerId,
    attempt: 1,
    accepted,
    findings: [],
    review: {
      surfaces: [reviewSurface(id, "API", "needs_follow_up")],
      deferred: [{ id: "task", reason: "Review caller", surfaceIds: [id] }],
    },
  });
  const surfaces: { id: string }[] = [];
  const deferred: { surfaceIds: string[] }[] = [];
  const scan = {
    mode: "deep",
    scope: ".",
    recipe_json: JSON.stringify({ mock: true }),
  };
  const workers = [
    worker("w/pending", "api"),
    worker("w/next", "app", true),
    worker("w", "next-attempt-1-surface-1"),
  ];
  assert.equal(
    projectWorkers(
      scan,
      [{}, { findings: [] }, { surfaces, deferred }],
      workers,
      [],
    ),
    true,
  );
  assert.deepEqual(
    surfaces.map(({ id }) => id),
    [
      "w/pending/api",
      "w/next-attempt-1-surface-1",
      "w/next-attempt-1-surface-1-2",
    ],
  );
  assert.deepEqual(
    deferred.map((task) => task.surfaceIds),
    surfaces.map(({ id }) => [id]),
  );
});
