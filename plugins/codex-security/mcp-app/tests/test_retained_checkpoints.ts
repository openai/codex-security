import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { readdir, readFile, unlink, writeFile, utimes } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { bundledMcpUrl, importSource } from "./import-module.ts";
import { reference } from "./retention-reference.ts";
import { finding, apiSurface } from "./scan-draft-fixture.ts";
import { fixturePython } from "./support/python.ts";
import {
  createWorkbenchFixture,
  createWorkerFixture,
  writePrivateFile,
  pluginRoot,
} from "./workbench-command-fixture.ts";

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
    function compare() {
      const workers = db
        .prepare(
          "SELECT * FROM deep_scan_workers WHERE scan_id=? ORDER BY created_at,id",
        )
        .all(scanId);
      const expected = JSON.parse(
        execFileSync(fixturePython, ["-B", "-c", reference], {
          cwd: join(pluginRoot, "scripts"),
          encoding: "utf8",
          input: JSON.stringify({
            scanDir,
            scanId,
            binding,
            workers,
            modelSource: true,
          }),
        }),
      );
      const plan = captureWorkers(db, scan, binding);
      assert.ok(plan);
      assert.deepEqual(plan.documents, expected.documents);
      assert.equal(plan.modelSource, expected.source[0]);
      return plan;
    }
    await write(context, { ...base, complete: false });
    await writePrivateFile(join(worker.artifactDir, shared), "Private shadow");
    compare();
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
    compare();
    await writeFile(worker.resultPath, complete);
    const plan = compare();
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
