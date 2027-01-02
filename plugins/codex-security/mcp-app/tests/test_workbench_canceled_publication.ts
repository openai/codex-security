import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { bundledMcpDefine, importSource } from "./import-module.ts";
import { finding } from "./scan-draft-fixture.ts";
import {
  createWorkbenchFixture,
  createWorkerFixture,
  writePrivateFile,
} from "./workbench-command-fixture.ts";

test(
  "canceling before the first worker checkpoint freezes an empty selection",
  { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
  async (t) => {
    const { command, request, state, openDatabase } =
      await createWorkbenchFixture(t);
    const { deepScan } = await command("begin-deep-scan", request);
    const { scanId } = deepScan;
    const owner = { scanId, threadId: request.threadId };
    const {
      deepScan: { coordinatorGeneration },
    } = await command("claim-deep-scan-coordinator", owner);
    const worker = await createWorkerFixture(deepScan, "late", "discovery");
    await command("upsert-deep-scan-worker", {
      scanId,
      coordinatorGeneration,
      workerId: worker.id,
      artifactDir: worker.artifactDir,
      promptPath: worker.promptPath,
      kind: worker.kind,
      status: "running",
    });

    const options = { define: bundledMcpDefine("helpers") };
    const { stopScan } = await importSource(
      "src/workbench/scan-completion.ts",
      options,
    );
    const { recoverResults } = await importSource(
      "src/workbench/scan-recovery.ts",
      options,
    );
    const db = openDatabase();
    const { results } = await stopScan(db, state, "cancel-scan", owner);
    assert.equal(results.findings.length, 0);
    const bytes = JSON.stringify({
      scanId,
      complete: false,
      findings: [finding("late", "fixture.py")],
      reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
    });
    const checkpoint = hash("sha256", bytes) + ".json";
    await writePrivateFile(
      join(worker.artifactDir, "checkpoints", checkpoint),
      bytes,
    );
    await writePrivateFile(
      join(worker.artifactDir, "checkpoint-head.json"),
      JSON.stringify({ checkpoint }),
    );
    await assert.rejects(
      recoverResults(db, state, "preserve-scan-results", {
        ...owner,
        coordinatorGeneration,
      }),
      /could not be published or verified/,
    );
    const { scan } = await command("get-scan", { scanId });
    assert.equal(scan.findings.length, 0);
    assert.equal(scan.sealManifestDigest, null);
  },
);
