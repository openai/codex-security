import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import type { WorkbenchFields } from "../src/workbench-arguments.ts";
import { pipedWorkbench as native } from "./support/commands.ts";
import {
  createWorkbenchFixture,
  createDeepScan,
} from "./workbench-command-fixture.ts";
import {
  applyMigrations,
  migrationsThrough,
} from "./workbench-database-fixture.ts";

test("Standard model progress enforces ownership and monotonic counters", async (t) => {
  const { state, request, command, openDatabase } =
    await createWorkbenchFixture(t);
  const {
    scan: { scanId },
  } = await command("start-headless-standard-scan", request);
  const db = openDatabase();
  const claimId = randomUUID();
  const token = "recovery_" + claimId;
  db.prepare(
    `UPDATE scans SET phase='preflight', handoff_status='delivered', handoff_claim_token=NULL,
    continuation_thread_id='owner', user_context=?, completion_warnings_json='["warning"]' WHERE id=?`,
  ).run("keep\0this", scanId);
  const copy = join(state, "node");
  const path = join(copy, "workbench.sqlite3");
  await mkdir(copy);
  db.prepare("VACUUM INTO ?").run(path);
  const change = (sql: string, ...values: string[]) => {
    const connection = new DatabaseSync(path);
    try {
      connection.prepare(sql).run(...values);
    } finally {
      connection.close();
    }
  };
  const fields = { scanId, modelUpdate: true, modelThreadId: "owner" };
  const read = () => native(copy, "get-scan-progress", { scanId });
  const compare = async (args: WorkbenchFields) => {
    const next = { ...fields, ...args };
    const result = native(copy, "update-progress", next);
    assert.deepEqual(read(), { scan: { progress: result.scan.progress } });
    const expected = await command("update-progress", next);
    result.scan.progress.updatedAt = expected.scan.progress.updatedAt;
    assert.deepEqual(result, expected);
    return result.scan.progress;
  };
  const reject = async (args: WorkbenchFields, error: RegExp) => {
    const before = read();
    const next = { ...fields, ...args };
    assert.throws(() => native(copy, "update-progress", next), error);
    await assert.rejects(command("update-progress", next), error);
    assert.deepEqual(read(), before);
  };
  await reject(
    { modelThreadId: "intruder" },
    /requires its owning Codex thread/,
  );
  const checks = await compare({
    phaseItemsTotal: 6,
    phaseItemsCompleted: 2,
    phaseProgressUnit: "checks",
  });
  assert.deepEqual(checks.preflightProgress, { completed: 2, total: 6 });
  const observed = await compare({
    phase: "discovery",
    reviewItemsTotal: 3,
    reviewItemsCompleted: 1,
    reportableFindingsCount: 7,
    model: " model ",
    reasoningEffort: "provider-defined",
  });
  assert.deepEqual(observed.phaseProgress, {
    completed: 0,
    total: 0,
    unit: null,
  });
  await reject({ reviewItemsCompleted: 0 }, /cannot decrease/);
  await reject({ phaseItemsTotal: 1 }, /requires a progress unit/);
  await reject({ phase: "threat_model" }, /cannot move to an earlier phase/);
  const claim = "UPDATE scans SET handoff_claim_token=? WHERE id=?";
  db.prepare(claim).run(token, scanId);
  change(claim, token, scanId);
  await reject({}, /owned by another continuation/);
  await reject(
    { scanId: scanId.slice(0, 8), claimToken: token },
    /scan-id must be a UUID/,
  );
  await compare({
    scanId: scanId.replaceAll("-", ""),
    claimToken: "recovery_" + claimId.replaceAll("-", ""),
    phase: "discovery",
  });
  await compare({
    scanId: "{" + scanId.toUpperCase() + "}",
    claimToken: "recovery_{" + claimId.toUpperCase() + "}",
    phase: "discovery",
  });
  const validated = await compare({
    scanId: "urn:uuid:" + scanId,
    phase: "validation",
    claimToken: "recovery_urn:uuid:" + claimId,
  });
  assert.equal(validated.candidates.reportable, 0);
  assert.deepEqual(validated.preflightProgress, checks.preflightProgress);
  // Failure in the second write must roll back the first.
  change(
    "CREATE TRIGGER reject_progress BEFORE UPDATE ON scan_progress BEGIN SELECT RAISE(ABORT, 'busy fixture'); END",
  );
  const before = read();
  assert.throws(
    () =>
      native(copy, "update-progress", {
        ...fields,
        phase: "reporting",
        claimToken: token,
      }),
    /busy fixture/,
  );
  assert.deepEqual(read(), before);
});

test("progress-only never returns scan context when combined with other get-scan options", async (t) => {
  const { state, request, command, openDatabase } =
    await createWorkbenchFixture(t);
  const {
    scan: { scanId },
  } = await command("start-headless-standard-scan", request);
  const token = randomUUID();
  openDatabase()
    .prepare(
      `UPDATE scans SET handoff_status='delivered', handoff_claim_token=?,
      continuation_thread_id='owner', user_context='private context' WHERE id=?`,
    )
    .run(token, scanId);
  const other = { modelThreadId: "other", contextClaimToken: randomUUID() };
  await assert.rejects(
    command("get-scan", { scanId, ...other }),
    /owned by another continuation/,
  );
  const expected = native(state, "get-scan-progress", { scanId });
  assert.deepEqual(Object.keys(expected), ["scan"]);
  assert.deepEqual(Object.keys(expected.scan), ["progress"]);
  for (const options of [
    { includeCoverageDetails: true },
    { modelThreadId: "owner", contextClaimToken: token },
    other,
    {
      ...other,
      checkTarget: true,
      requestId: randomUUID(),
      actionToken: randomUUID(),
    },
  ]) {
    assert.deepEqual(
      await command("get-scan", { scanId, progressOnly: true, ...options }),
      expected,
    );
  }
  await assert.rejects(
    command("get-scan", {
      scanId,
      progressOnly: true,
      occurrenceId: randomUUID(),
    }),
    /not allowed with argument/,
  );
});

test("read-only progress polls tolerate missing file receipts and phase history", async (t) => {
  const { state, registerStandard, openDatabase } =
    await createWorkbenchFixture(t);
  const { scanId } = await registerStandard("legacy");
  const read = () => native(state, "get-scan-progress", { scanId });
  const before = read();
  const db = openDatabase();
  db.prepare(
    "INSERT INTO standard_reviewed_files(scan_id, relative_path, content_sha256, closed_at) VALUES(?,?,?,?)",
  ).run(scanId, "file.ts", "a".repeat(64), before.scan.progress.updatedAt);
  const withReceipt = read();
  assert.equal(withReceipt.scan.progress.coverage.filesReviewed, 1);
  db.exec(
    "ALTER TABLE scan_progress DROP COLUMN last_observed_phase_json; DELETE FROM schema_migrations WHERE version = 93",
  );
  assert.deepEqual(read(), withReceipt);
  db.exec(
    "DROP TABLE standard_reviewed_files; DELETE FROM schema_migrations WHERE version = 78",
  );
  assert.deepEqual(read(), before);
  assert.equal(
    db
      .prepare("SELECT 1 FROM schema_migrations WHERE version IN (78, 93)")
      .get(),
    undefined,
  );
});

test("a delayed progress report cannot replace a resumed scan's observation", async (t) => {
  const { command, registerStandard, openDatabase } =
    await createWorkbenchFixture(t);
  const { scanId } = await registerStandard("resumed");
  openDatabase()
    .prepare("UPDATE scans SET continuation_thread_id='owner' WHERE id=?")
    .run(scanId);
  const observe = (phase: string, expectedVersion?: number) =>
    command("update-progress", {
      scanId,
      expectedVersion,
      observedPhase: phase,
      phaseObservedAt: "2026-01-02T12:00:00.000Z",
    });
  await observe("discovery");
  const resumed = await command("get-cli-scan-resume", { scanId });
  const saved = await observe("validation", resumed.phaseVersion);
  // A helper from the original process finishes after the resumed SDK saved.
  const stale = await observe("discovery", resumed.phaseVersion);
  assert.deepEqual(stale, { retry: true, phaseVersion: saved.phaseVersion });
  const { scan } = await command("get-scan", { scanId });
  assert.deepEqual(scan.progress.lastObservedPhase, {
    phase: "validation",
    observedAt: "2026-01-02T12:00:00.000Z",
  });
});

test("a running scan saves its latest reported phase until it completes", async (t) => {
  const { command, registerDraft, openDatabase } =
    await createWorkbenchFixture(t);
  const observation = (phase: string, minute: number) => ({
    phase,
    observedAt: `2026-01-02T12:0${minute}:00.000Z`,
  });
  const fields = ({ phase, observedAt }: ReturnType<typeof observation>) => ({
    observedPhase: phase,
    phaseObservedAt: observedAt,
  });
  for (const outcome of ["complete", "failed"]) {
    const { scanId } = await registerDraft(outcome);
    const read = async () => {
      const result = await command("get-scan", { scanId, progressOnly: true });
      const { lastObservedPhase, ...checkpoint } = result.scan.progress;
      return { lastObservedPhase, checkpoint };
    };
    let expectedVersion: number | undefined;
    const report = (value: ReturnType<typeof observation>) =>
      command("update-progress", { scanId, expectedVersion, ...fields(value) });
    const { checkpoint } = await read();
    assert.equal(checkpoint.status, "running");
    // The clock can move back between two reports.
    const discovery = observation("discovery", 2);
    const validation = observation("validation", 1);
    for (const lastObservedPhase of [discovery, validation]) {
      const result = await report(lastObservedPhase);
      assert.equal(result.retry, false);
      expectedVersion = result.phaseVersion;
      assert.deepEqual(await read(), { lastObservedPhase, checkpoint });
    }

    const db = openDatabase();
    db.exec("BEGIN IMMEDIATE");
    try {
      assert.deepEqual(await report(discovery), { retry: true });
    } finally {
      db.exec("ROLLBACK");
    }

    const last = observation("attack_path", 3);
    if (outcome === "complete") await command("complete-scan", { scanId });
    else
      await command("fail-scan", {
        scanId,
        message: "interrupted",
        ...fields(last),
      });
    // A report can arrive after another process ended the scan.
    await report(observation("reporting", 4));
    const ended = await read();
    assert.equal(ended.checkpoint.status, outcome);
    assert.deepEqual(
      ended.lastObservedPhase,
      outcome === "complete" ? undefined : last,
    );
  }
});

test("progress-only upgrades a legacy progress record without loading the workspace", async (t) => {
  const { state, command, openDatabase, targetPath, scanRoot } =
    await createWorkbenchFixture(t);
  await mkdir(state);
  const db = openDatabase();
  applyMigrations(db, migrationsThrough(1));
  const scanId = randomUUID();
  const time = "2025-01-01T00:00:00Z";
  db.prepare(
    "INSERT INTO workspaces (id, created_at, updated_at) VALUES ('workspace', ?, ?)",
  ).run(time, time);
  db.prepare(
    `INSERT INTO scans (id, workspace_id, target_path, target_revision, scope,
      mode, scan_dir, status, phase, started_at, created_at, updated_at)
      VALUES (?, 'workspace', ?, 'revision', '.', 'standard', ?, 'running', 'discovery', ?, ?, ?)`,
  ).run(scanId, targetPath, scanRoot, time, time, time);
  db.prepare(
    "INSERT INTO scan_progress (scan_id, updated_at, reportable_findings_count) VALUES (?, ?, 3)",
  ).run(scanId, time);
  const result = await command("get-scan", {
    scanId: scanId.slice(0, 8),
    progressOnly: true,
    includeCoverageDetails: true,
  });
  assert.equal(result.scan.progress.candidates.reportable, 3);
  assert.deepEqual(result, native(state, "get-scan-progress", { scanId }));
});

test("Deep model preflight observes committed progress without a writer lock", async (t) => {
  const { scanId, command, state, db } = await createDeepScan(t);
  const read = () => native(state, "get-scan-progress", { scanId });
  const committed = read();
  db.exec("BEGIN IMMEDIATE");
  try {
    db.prepare("UPDATE scans SET phase='validation' WHERE id=?").run(scanId);
    assert.deepEqual(read(), committed);
    assert.deepEqual(
      native(state, "update-progress", {
        scanId,
        modelUpdate: true,
        phase: "validation",
      }).scan.progress,
      committed.scan.progress,
    );
  } finally {
    db.exec("ROLLBACK");
  }
  for (const phase of ["discovering", "reducing"]) {
    if (phase === "reducing")
      db.prepare(
        "UPDATE deep_scan_runs SET phase='reducing' WHERE scan_id=?",
      ).run(scanId);
    const before = read();
    assert.deepEqual(
      before,
      await command("get-scan", { scanId, progressOnly: true }),
    );
    assert.equal(
      before.scan.progress.independentReviews.consolidating,
      phase === "reducing",
    );
    assert.deepEqual(
      native(state, "update-progress", {
        scanId,
        phase: "validation",
        modelUpdate: true,
      }),
      await command("update-progress", {
        scanId,
        phase: "validation",
        modelUpdate: true,
      }),
    );
    assert.deepEqual(read(), before);
  }
});

test("Deep coordinator updates fence stale writers and reset counters only between passes", async (t) => {
  const { state, request, command } = await createWorkbenchFixture(t);
  const {
    deepScan: { scanId },
  } = await command("begin-deep-scan", request);
  const {
    deepScan: { coordinatorGeneration },
  } = await command("claim-deep-scan-coordinator", {
    scanId,
    threadId: "owner",
  });
  const fields = { scanId, coordinatorGeneration, phase: "discovery" };
  assert.equal(
    native(state, "update-progress", fields).scan.progress.phase,
    "discovery",
  );
  const update = (values: WorkbenchFields) =>
    native(state, "update-progress", { ...fields, ackOnly: true, ...values });
  const reject = async (values: WorkbenchFields, error: RegExp) => {
    const before = native(state, "get-scan-progress", { scanId });
    assert.throws(() => update(values), error);
    await assert.rejects(
      command("update-progress", { ...fields, ...values }),
      error,
    );
    assert.deepEqual(native(state, "get-scan-progress", { scanId }), before);
  };
  await reject({ coordinatorGeneration: 1 }, /newer generation/);
  await reject({ deepReviewPass: 1 }, /start with zero/);
  update({ deepReviewPass: 1, reviewItemsTotal: 4, reviewItemsCompleted: 0 });
  update({ reviewItemsCompleted: 3 });
  await reject(
    { reviewItemsTotal: 2, reviewItemsCompleted: 0 },
    /cannot decrease/,
  );
  await reject(
    { coordinatorGeneration: undefined, modelUpdate: true },
    /current coordinator lease/,
  );
  const args = {
    deepReviewPass: 2,
    reviewItemsTotal: 1,
    reviewItemsCompleted: 0,
    modelUpdate: true,
  };
  const result = update(args);
  const expected = await command("update-progress", { ...fields, ...args });
  result.scan.progress.updatedAt = expected.scan.progress.updatedAt;
  assert.deepEqual(result, expected);
  await reject({ deepReviewPass: 1 }, /earlier review pass/);
});

test(
  "SDK inventory refresh keeps the previous count on invalid receipts or writer contention",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { state, request, command, openDatabase } =
      await createWorkbenchFixture(t);
    const {
      scan: { scanId, scanDir },
    } = await command("start-headless-standard-scan", request);
    const db = openDatabase();
    db.exec(
      `UPDATE scans SET recipe_json='{"target":{"kind":"paths"}}',handoff_claim_token=NULL`,
    );
    const receipt = join(scanDir, "scoped-source-input.receipt.json");
    const args = { scanId, refreshScopeFileCount: true };
    const refresh = () => native(state, "update-progress", args);
    const report = JSON.stringify({
      scanId,
      repository: request.targetPath,
      count: 2,
    });
    await writeFile(receipt, report);
    db.exec("BEGIN IMMEDIATE");
    try {
      assert.deepEqual(refresh(), { scopeFileCount: null, retry: true });
    } finally {
      db.exec("ROLLBACK");
    }
    assert.deepEqual(refresh(), { scopeFileCount: 2 });
    assert.deepEqual(refresh(), await command("update-progress", args));
    await writeFile(receipt, report.replace('"count":2', '"count":3.0'));
    assert.deepEqual(refresh(), { scopeFileCount: null });
    assert.equal(
      db.prepare("SELECT scope_file_count FROM scan_progress").get()!
        .scope_file_count,
      2,
    );
  },
);

test("full progress updates retain preflight issues and reset reportable counts at validation", async (t) => {
  const { command, request, openDatabase } = await createWorkbenchFixture(t);
  const {
    scan: { scanId },
  } = await command("start-headless-standard-scan", request);
  const issues = [
    {
      capability: "delegated_workers",
      reason: "Unavailable",
      severity: "warn",
      status: "fail",
    },
  ];
  const db = openDatabase();
  db.exec(
    "UPDATE scans SET phase='preflight',handoff_status='delivered',handoff_claim_token=NULL,continuation_thread_id='owner'",
  );
  db.prepare(
    "UPDATE scan_progress SET preflight_issues_json=? WHERE scan_id=?",
  ).run(JSON.stringify(issues), scanId);
  async function advance(fields: WorkbenchFields) {
    const { scan } = await command("update-progress", { scanId, ...fields });
    return scan.progress;
  }
  assert.deepEqual(
    (await advance({ phase: "threat_model" })).preflightIssues,
    issues,
  );
  const discovery = await advance({
    phase: "discovery",
    reportableFindingsCount: 8,
    phaseItemsTotal: 6,
    phaseItemsCompleted: 2,
    phaseProgressUnit: "review_receipts",
  });
  assert.deepEqual(discovery.candidates, { reportable: 8 });
  assert.deepEqual(discovery.phaseProgress, {
    completed: 2,
    total: 6,
    unit: "review_receipts",
  });
  await assert.rejects(
    advance({ phaseItemsCompleted: 1 }),
    /Completed phase items cannot decrease/,
  );
  const validation = await advance({ phase: "validation" });
  assert.deepEqual(validation.candidates, { reportable: 0 });
  assert.deepEqual(validation.phaseProgress, {
    completed: 0,
    total: 0,
    unit: null,
  });
  const after = await advance({
    phaseItemsTotal: 3,
    phaseItemsCompleted: 1,
    phaseProgressUnit: "candidate_findings",
  });
  assert.deepEqual(after.phaseProgress, {
    completed: 1,
    total: 3,
    unit: "candidate_findings",
  });
  assert.deepEqual(after.preflightIssues, issues);
});
