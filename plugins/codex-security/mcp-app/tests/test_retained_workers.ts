import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import { mkdir, writeFile, readFile, unlink } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { bundledMcpUrl, importSource } from "./import-module.ts";
import {
  createWorkbenchFixture,
  createWorkerFixture,
  pluginRoot,
} from "./workbench-command-fixture.ts";
import { finding } from "./scan-draft-fixture.ts";
import { fixturePython } from "./support/python.ts";

// Compare unsealed evidence before the finalizer compresses coverage to
// counts. Run Python against a copy so it cannot establish the native heads.
const reference = `
import json, sys, tempfile, shutil
from pathlib import Path
from workbench.retained_coverage import merge_saved_results
info=json.load(sys.stdin)
with tempfile.TemporaryDirectory() as temp:
    root=Path(temp)/"scan"
    shutil.copytree(info["scanDir"],root)
    for worker in info["workers"]:
        for field in ("artifact_dir","prompt_path","result_manifest_path"):
            if worker[field]:
                worker[field]=str(root / Path(worker[field]).relative_to(info["scanDir"]))
    warnings=[]
    docs=merge_saved_results(root,info["scanId"],info["binding"],info["workers"],warnings,stopped=True,reason="stop",scan_mode="deep",project_worker_coverage=True)
    assert not warnings,warnings
    assert docs[2]["deferred"].pop()["id"]=="scan-stopped"
    print(json.dumps(docs))
`;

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
      const workers = db
        .prepare(
          "SELECT * FROM deep_scan_workers WHERE scan_id=? ORDER BY created_at,id",
        )
        .all(scanId);
      const expected = JSON.parse(
        execFileSync(fixturePython, ["-B", "-c", reference], {
          cwd: join(pluginRoot, "scripts"),
          encoding: "utf8",
          input: JSON.stringify({ scanDir, scanId, binding, workers }),
        }),
      );
      assert.deepEqual(plan.documents, expected);
      await writeFile(extra, "{}");
      await assert.rejects(plan.publishCheckpoint(), /changed/);
      const args = {
        message: "interrupted",
        ...(scan.handoff_claim_token
          ? { claimToken: scan.handoff_claim_token }
          : {}),
      };
      assert.deepEqual(invoke("fail-scan", args), {
        requiresPython: true,
      });
      assert.equal(completionScan(db, scanId).status, "running");
      await unlink(extra);
      const stop = invoke("fail-scan", args);
      assert.equal(stop.scan?.progress.status, "failed");
      assert.equal(stop.scan.findings.length, withParent ? 3 : 2);
      assert.equal(stop.scan.resultsRecoveryNeeded, false);
      const sealed = await readFile(join(scanDir, "scan-manifest.json"));
      assert.deepEqual(stop, await command("recover-scan-results", { scanId }));
      assert.deepEqual(stop, invoke("recover-scan-results"));
      await writeFile(extra, "{}");
      assert.deepEqual(invoke("recover-scan-results"), {
        requiresPython: true,
      });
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
