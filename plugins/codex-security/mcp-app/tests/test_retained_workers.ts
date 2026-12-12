import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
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
import { fileURLToPath } from "node:url";

import { bundledMcpUrl, importSource } from "./import-module.ts";
import {
  createWorkbenchFixture,
  createWorkerFixture,
  pluginRoot,
  writePrivateFile,
} from "./workbench-command-fixture.ts";
import { finding } from "./scan-draft-fixture.ts";
import { assertRetained } from "./retention-reference.ts";

for (const withParent of [true, false])
  test(
    `stopping independent workers preserves ownership ${withParent ? "with" : "without"} an incomplete parent`,
    { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
    async (t) => {
      const { state, command, request, openDatabase } =
        await createWorkbenchFixture(t);
      const { deepScan } = await command("begin-deep-scan", request);
      const { scanId, scanDir } = deepScan;
      const db = openDatabase();
      const invoke = (name: string, fields: Record<string, string> = {}) =>
        JSON.parse(
          execFileSync(
            process.execPath,
            [fileURLToPath(bundledMcpUrl("helpers")), name],
            {
              encoding: "utf8",
              stdio: "pipe",
              env: { ...process.env, CODEX_HOME: join(state, "../codex-home") },
              input: JSON.stringify({
                stateDirectory: state,
                payload: { scanId, ...fields },
              }),
            },
          ),
        );
      let extra = "";
      for (const label of withParent
        ? ["finished", "pending"]
        : ["pending", "finished"]) {
        const worker = await createWorkerFixture(deepScan, label, "discovery");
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
          await writeFile(
            join(worker.artifactDir, "checkpoint-head.json"),
            JSON.stringify({ checkpoint }),
          );
          extra = join(
            worker.artifactDir,
            "checkpoints",
            "0".repeat(64) + ".json",
          );
        }
        db.prepare(
          `INSERT INTO deep_scan_workers(id,scan_id,kind,status,prompt_path,artifact_dir,result_manifest_path,attempt,created_at,updated_at)
        VALUES(?,?,'discovery',?,?,?,?,1,?,?)`,
        ).run(
          worker.id,
          scanId,
          succeeded ? "succeeded" : "running",
          worker.promptPath,
          worker.artifactDir,
          succeeded ? worker.resultPath : null,
          new Date().toISOString(),
          new Date().toISOString(),
        );
      }
      const { captureWorkers } = await importSource(
        "src/workbench/retained-workers.ts",
      );
      const { workbenchCompletionBinding, completionScan } = await importSource(
        "src/workbench/completion-binding.ts",
      );
      const scan = completionScan(db, scanId);
      const binding = {
        ...workbenchCompletionBinding(
          scan,
          new Date().toISOString(),
          undefined,
          pluginRoot,
        ),
        status: "failed",
      };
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
        await writeFile(
          join(scanDir, "scan-manifest.json"),
          JSON.stringify(manifest),
        );
        await writeFile(
          join(scanDir, "findings.json"),
          JSON.stringify({ findings: [finding("parent", "fixture.py")] }),
        );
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
      const late = await createWorkerFixture(deepScan, "late", "discovery");
      await writeFile(
        late.resultPath,
        JSON.stringify({
          scanId,
          findings: [finding("late", "fixture.py")],
          reviewState: { surfaces: [], deferred: [] },
        }),
      );
      db.prepare(
        `INSERT INTO deep_scan_workers(id,scan_id,kind,status,prompt_path,artifact_dir,attempt,created_at,updated_at)
       VALUES(?,?,'discovery','canceled',?,?,1,?,?)`,
      ).run(
        late.id,
        scanId,
        late.promptPath,
        late.artifactDir,
        new Date().toISOString(),
        new Date().toISOString(),
      );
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
    const { command, request } = await createWorkbenchFixture(t);
    const { deepScan } = await command("begin-deep-scan", request);
    const { scanId } = deepScan;
    const { id, artifactDir, promptPath } = await createWorkerFixture(
      deepScan,
      "partial",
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
      const checkpoint = hash("sha256", bytes) + ".json";
      await writePrivateFile(
        join(artifactDir, "checkpoints", checkpoint),
        bytes,
      );
      await writePrivateFile(head, JSON.stringify({ checkpoint }));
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
