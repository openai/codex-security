import assert from "node:assert/strict";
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
import { importSource } from "./import-module.ts";
import { scanCommand } from "./support/commands.ts";
import {
  createWorkbenchFixture,
  createDeepScan,
} from "./workbench-command-fixture.ts";

test(
  "failure between import draft writes records the expected warning without publishing",
  { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
  async (t) => {
    const { stopScan } = await importSource("src/workbench/scan-completion.ts");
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
    const { scanId, scanDir, path, manifest } = await draft("interrupted");
    const db = openDatabase();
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
    const result = await command("fail-scan", { scanId, message });
    assert.equal(result.scan.progress.status, "failed");
    assert.equal(result.scan.warnings.length, 1);
    assert.match(
      result.scan.warnings[0],
      /Saved parent findings: expected a file inside the scan directory/,
    );
    assert.equal(result.scan.resultsRecoveryNeeded, false);
    assert.deepEqual(result, await command("get-scan", { scanId }));
    assert.equal(readFileSync(path, "utf8"), manifest);
    assert.equal(existsSync(join(scanDir, "findings.json")), false);
    assert.deepEqual(
      await stopScan(db, state, "fail-scan", { scanId, message }),
      result,
    );
  },
);

test(
  "stopping scans checks ownership and keeps the first outcome even with malformed evidence",
  { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
  async (t) => {
    const { scanId, scanDir, command, state, db } = await createDeepScan(t);
    const invoke = scanCommand(state, scanId);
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
    const path = join(scanDir, "checkpoint-head.json");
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
    const late = invoke("fail-scan", { claimToken, message: "late failure" });
    assert.equal(late.scan.progress.status, "canceled");
    assert.equal(late.scan.canceledAt, result.results.canceledAt);
    assert.deepEqual(late, await command("get-scan", { scanId }));
  },
);

test("canceling during parent publication cancels a succeeded coordinator without erasing its manifest", async (t) => {
  const { request, command, db, scanId, scanDir } = await createDeepScan(t);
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

for (const stop of ["cancel-scan", "fail-scan"]) {
  test(`${stop} keeps the first direct phase separate from the review checkpoint`, async (t) => {
    const { registerStandard, command, openDatabase } =
      await createWorkbenchFixture(t);
    const { scanId } = await registerStandard("stopped");
    const db = openDatabase();
    db.prepare(
      "UPDATE scan_progress SET review_items_completed=1,review_items_total=3 WHERE scan_id=?",
    ).run(scanId);
    const options =
      stop === "fail-scan" ? { scanId, message: "interrupted" } : { scanId };
    const observedAt = "2026-01-02T12:01:00.000Z";
    const observation = {
      observedPhase: "validation",
      phaseObservedAt: observedAt,
    };
    const detail = async () => (await command("get-scan", { scanId })).scan;
    const before = await detail();
    // The coordinator can stop a scan between the last poll and SDK cleanup.
    await command("update-progress", {
      scanId,
      observedPhase: "discovery",
      phaseObservedAt: "2026-01-02T12:00:00.000Z",
    });
    await command(stop, options);
    const stopped = await detail();
    assert.equal(stopped.progress.lastObservedPhase.phase, "discovery");
    await command(stop, { ...options, ...observation });
    await command(stop, {
      ...options,
      ...observation,
      observedPhase: "reporting",
    });
    const after = await detail();
    assert.deepEqual(after.lifecycle, stopped.lifecycle);
    assert.deepEqual(after.progress.coverage, before.progress.coverage);
    assert.equal(after.progress.phase, before.progress.phase);
    assert.equal(after.progress.updatedAt, stopped.progress.updatedAt);
    const compact = await command("get-scan", { scanId, progressOnly: true });
    const list = await command("list-scans", { scanId });
    for (const { progress } of [after, compact.scan, list.scans[0]]) {
      assert.deepEqual(progress.lastObservedPhase, {
        phase: "validation",
        observedAt,
      });
      assert.equal(progress.coverage.closedRows, 1);
      assert.equal(progress.coverage.worklistRows, 3);
    }
  });
}

test("a late cancellation can fill in the phase only for the owner and preserves failure", async (t) => {
  const { registerStandard, command } = await createWorkbenchFixture(t);
  const { scanId } = await registerStandard("coordinator-first");
  const detail = async () => (await command("get-scan", { scanId })).scan;
  await command("fail-scan", { scanId, message: "coordinator stopped" });
  const failed = await detail();
  const observation = {
    scanId,
    observedPhase: "discovery",
    phaseObservedAt: "2026-01-02T12:01:00.000Z",
  };
  await assert.rejects(
    command("cancel-scan", { ...observation, threadId: "other" }),
    /owning Codex thread/,
  );
  assert.deepEqual(await detail(), failed);
  await assert.rejects(
    command("cancel-scan", observation),
    /Only a running scan can be canceled/,
  );
  assert.deepEqual(await detail(), {
    ...failed,
    progress: {
      ...failed.progress,
      lastObservedPhase: {
        phase: observation.observedPhase,
        observedAt: observation.phaseObservedAt,
      },
    },
  });
});
