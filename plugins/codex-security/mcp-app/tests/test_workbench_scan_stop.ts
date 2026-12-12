import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  existsSync,
  writeFileSync,
  unlinkSync,
  mkdirSync,
  readFileSync,
} from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { bundledMcpUrl, importSource } from "./import-module.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";

const helper = fileURLToPath(bundledMcpUrl("helpers"));
test(
  "failure between import draft writes records the expected warning without publishing",
  { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
  async (t) => {
    const { stopScan } = await importSource("src/workbench/scan-stop.ts");
    const {
      command,
      openDatabase,
      scanRoot,
      state,
      targetPath: repository,
    } = await createWorkbenchFixture(t);
    const message = "interrupted import";
    async function draft(name: string) {
      const scanDir = join(scanRoot, name);
      mkdirSync(scanDir, { recursive: true, mode: 0o700 });
      const { scanId } = await command(
        "register-cli-scan",
        { repository, scanDir, registrationJsonStdin: true },
        JSON.stringify({
          recipe: {
            repository,
            mode: "standard",
            target: { kind: "repository", paths: [] },
            config: {},
            import: { format: "json" },
          },
        }),
      );
      const path = join(scanDir, "scan-manifest.json");
      const manifest = JSON.stringify({
        scan: {
          target: { kind: "directory_snapshot" },
          reviewState: { surfaces: [], deferred: [], explicitExclusions: [] },
        },
      });
      writeFileSync(path, manifest);
      return { scanId, scanDir, path, manifest };
    }
    const { scanId, scanDir, path, manifest } = await draft("native");
    const reference = await draft("cli");
    const expected = await command("fail-scan", {
      scanId: reference.scanId,
      message,
    });
    const db = openDatabase();
    const fail = () => stopScan(db, state, "fail-scan", { scanId, message });
    for (const defect of ["checkpoint", "artifacts", "digest"]) {
      const damaged = await draft(defect);
      if (defect === "checkpoint")
        writeFileSync(join(damaged.scanDir, "checkpoint-head.json"), "{}");
      if (defect === "artifacts")
        writeFileSync(
          damaged.path,
          JSON.stringify({ scan: { artifacts: [{}] } }),
        );
      if (defect === "digest")
        db.prepare(
          "UPDATE scans SET seal_manifest_digest='pinned' WHERE id=?",
        ).run(damaged.scanId);
      const before = readFileSync(damaged.path);
      const stopped = await stopScan(db, state, "fail-scan", {
        scanId: damaged.scanId,
        message,
      });
      assert.equal(stopped.scan.progress.status, "failed");
      assert.ok(stopped.scan.warnings.length);
      assert.deepEqual(readFileSync(damaged.path), before);
    }
    await assert.rejects(
      stopScan(db, state, "fail-scan", {
        scanId,
        message,
        claimToken: randomUUID(),
      }),
      /another continuation/,
    );
    assert.equal(
      db.prepare("SELECT status FROM scans WHERE id=?").get(scanId)!.status,
      "running",
    );
    const result = await fail();
    assert.deepEqual(result.scan.warnings, expected.scan.warnings);
    assert.equal(result.scan.resultsRecoveryNeeded, false);
    assert.deepEqual(result, await command("get-scan", { scanId }));
    assert.equal(readFileSync(path, "utf8"), manifest);
    assert.equal(existsSync(join(scanDir, "findings.json")), false);
    assert.deepEqual(await fail(), result);
  },
);

test(
  "stopping scans checks ownership and keeps the first outcome even with malformed evidence",
  { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
  async (t) => {
    const { command, request, openDatabase, state } =
      await createWorkbenchFixture(t);
    const { deepScan } = await command("begin-deep-scan", request);
    const scanId = deepScan.scanId;
    const db = openDatabase();
    const invoke = (name: string, fields: Record<string, string>) =>
      JSON.parse(
        execFileSync(process.execPath, [helper, name], {
          encoding: "utf8",
          stdio: "pipe",
          env: { ...process.env, CODEX_HOME: join(state, "../codex-home") },
          input: JSON.stringify({
            stateDirectory: state,
            payload: { scanId, ...fields },
          }),
        }),
      );
    const stateOfScan = () =>
      db.prepare("SELECT * FROM scans WHERE id=?").get(scanId);
    const claimToken = randomUUID();
    db.prepare(
      "UPDATE scans SET handoff_claim_token=?, continuation_thread_id='owner' WHERE id=?",
    ).run(claimToken, scanId);
    const before = stateOfScan();
    assert.throws(
      () => invoke("cancel-scan", { threadId: "other" }),
      /owning Codex thread/,
    );
    assert.throws(
      () => invoke("fail-scan", { message: "no claim" }),
      /another continuation/,
    );
    assert.throws(
      () =>
        invoke("fail-scan", {
          claimToken,
          message: "bad receipt",
          costJson: "{}",
        }),
      /must include a model/,
    );
    const path = join(deepScan.scanDir, "checkpoint-head.json");
    writeFileSync(path, "{}");
    assert.deepEqual(stateOfScan(), before);
    const result = invoke("cancel-scan", { threadId: "owner" });
    assert.ok(result.results.warnings.length);
    unlinkSync(path);
    assert.equal(result.canceledScanId, scanId);
    assert.ok(result.results.canceledAt);
    assert.equal(
      db
        .prepare("SELECT status FROM deep_scan_runs WHERE scan_id=?")
        .get(scanId)?.status,
      "canceled",
    );
    assert.deepEqual(
      result,
      await command("cancel-scan", { scanId, threadId: "owner" }),
    );
    assert.deepEqual(
      invoke("fail-scan", { claimToken, message: "late failure" }),
      await command("get-scan", { scanId }),
    );
  },
);

test("canceling during parent publication cancels a succeeded coordinator without erasing its manifest", async (t) => {
  const { request, command, openDatabase } = await createWorkbenchFixture(t);
  const {
    deepScan: { scanId, scanDir },
  } = await command("begin-deep-scan", request);
  const db = openDatabase();
  const manifest = join(scanDir, "coordinator-manifest.json");
  writeFileSync(manifest, "{}\n");
  db.prepare(
    "UPDATE deep_scan_runs SET status='succeeded',phase='terminal',terminal_reason='saturated',completed_at=updated_at,manifest_path=? WHERE scan_id=?",
  ).run(manifest, scanId);
  const fields = { scanId, threadId: request.threadId };
  await command("cancel-scan", fields);
  const { deepScan } = await command("get-deep-scan", fields);
  assert.equal(deepScan.status, "canceled");
  assert.equal(deepScan.cancelRequested, true);
  assert.equal(deepScan.manifestPath, manifest);
});
