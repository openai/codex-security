import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test, type TestContext } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { importPluginSource, importSource } from "./import-module.ts";
import { pipedWorkbench } from "./support/commands.ts";
import {
  createWorkbenchFixture,
  createDeepScan,
} from "./workbench-command-fixture.ts";

test(
  "handoff leases, thread ownership and investigation policy match the CLI",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { scanId, scanDir, command, state, db } = await createDeepScan(t);
    const claimToken = randomUUID(),
      replacement = "recovery_" + randomUUID();
    const native = (name: string, fields: Record<string, unknown> = {}) =>
      pipedWorkbench(
        state,
        name,
        { scanId, ...fields },
        {
          ...process.env,
          CODEX_SECURITY_SCAN_DIR: scanDir,
          CODEX_SECURITY_SCAN_ID: scanId,
        },
      );
    db.prepare(
      `UPDATE scans SET mode='standard',phase='preflight',handoff_status='pending',handoff_claim_token=NULL,continuation_thread_id=NULL,deep_scan_owner_thread_id=NULL WHERE id=?`,
    ).run(scanId);
    const claim = native("claim-handoff-delivery", { claimToken });
    assert.equal(claim.results.handoffClaimToken, claimToken);
    assert.deepEqual(
      claim,
      await command("claim-handoff-delivery", { scanId, claimToken }),
    );
    assert.throws(
      () => native("get-scan", { contextClaimToken: claimToken }),
      /not been delivered/,
    );
    const threadId = "continuation";
    native("attach-scan-continuation-thread", { claimToken, threadId });
    assert.throws(
      () =>
        native("attach-scan-continuation-thread", {
          claimToken,
          threadId: "owner",
        }),
      /another continuation/,
    );
    assert.throws(
      () => native("mark-handoff-delivered", { claimToken, threadId: "other" }),
      /owning Codex thread/,
    );
    const takeover = () =>
      native("claim-handoff-delivery", {
        claimToken: replacement,
        takeOverStale: true,
      }).results;
    assert.equal(takeover().handoffClaimToken, claimToken);
    db.prepare(
      "UPDATE scans SET handoff_claimed_at='2000-01-01T00:00:00Z' WHERE id=?",
    ).run(scanId);
    assert.equal(takeover().continuationThreadId, null);
    assert.equal(
      native("release-handoff-delivery", { claimToken }).results
        .handoffClaimToken,
      replacement,
    );
    assert.equal(
      native("release-handoff-delivery", { claimToken: replacement }).results
        .handoffClaimToken,
      null,
    );
    await command("claim-handoff-delivery", { scanId, claimToken });
    native("attach-scan-continuation-thread", { claimToken, threadId });
    const args = { claimToken, threadId, returnContext: true };
    const { beganStandardReview, ...delivered } = native(
      "mark-handoff-delivered",
      args,
    );
    assert.equal(beganStandardReview, true);
    assert.deepEqual(
      delivered,
      await command("mark-handoff-delivered", { scanId, ...args }),
    );
    const context = { modelThreadId: threadId, contextClaimToken: "" };
    assert.throws(
      () => native("get-scan", { ...context, modelThreadId: "other" }),
      /another continuation/,
    );
    const update = {
      threadId,
      claimToken,
      userContext: " --note\0λ ",
      maxTimeMinutes: 5,
    };
    const changed = native("update-scan-context", update);
    assert.equal(changed.scan.userContext, "--note\0λ");
    assert.match(changed.investigationPolicy, /allows 5 minutes/);
    assert.deepEqual(
      changed,
      await command("get-scan", { scanId, ...context }),
    );
    assert.deepEqual(native("get-scan", context), changed);
    assert.equal(
      native("update-scan-context", { ...update, maxTimeMinutes: 10 })
        .investigationPolicy,
      changed.investigationPolicy,
    );
    db.prepare("UPDATE workspaces SET thread_id=NULL WHERE id=?").run(claim.id);
    db.prepare(
      `UPDATE scans SET continuation_thread_id=NULL,handoff_claim_token=NULL,
      recipe_json=json_object('_codexSecurityHostedScanId',id,'target',json_object('kind','paths','paths',json_array('fixture.py'))) WHERE id=?`,
    ).run(scanId);
    assert.throws(
      () => native("get-scan", { modelThreadId: threadId }),
      /awaiting its owning/,
    );
    assert.equal(
      native("prepare-scan-draft", { modelThreadId: threadId }).scan
        .continuationThreadId,
      threadId,
    );
    assert.throws(
      () => native("prepare-scan-draft", { modelThreadId: "other" }),
      /requires its owning/,
    );
  },
);

async function pendingLaunch(t: TestContext, mode: "deep" | "standard") {
  const fixture = await createWorkbenchFixture(t);
  const { command, targetPath, scanRoot } = fixture;
  const workspaceId = randomUUID();
  const setup = { workspaceId, targetPath, mode, scope: "." };
  await command("create-workspace", { ...setup, threadId: "owner" });
  await command("save-workspace", setup);
  const {
    results: { scanId },
  } = await command("start-scan", { workspaceId, scanRoot });
  return { ...fixture, scanId };
}

test("racing claims begin one Standard review and preserve submillisecond allowances", async (t) => {
  const { command, scanId } = await pendingLaunch(t, "standard");
  const claim = (claimToken: string) =>
    command("claim-handoff-delivery", { scanId, claimToken });
  const tokens = [randomUUID(), randomUUID()];
  const [a, b] = await Promise.all(tokens.map(claim));
  const claimToken = a.results.handoffClaimToken;
  assert.equal(b.results.handoffClaimToken, claimToken);
  assert.ok(tokens.includes(claimToken));
  const other = tokens.find((t) => t !== claimToken)!;
  await assert.rejects(
    command("mark-handoff-delivered", { scanId, claimToken: other }),
    /delivery could not be recorded/,
  );
  const owner = { scanId, claimToken, threadId: "owner" };
  await assert.rejects(
    command("mark-handoff-delivered", {
      ...owner,
      returnContext: true,
      occurrenceId: randomUUID(),
    }),
    /finding was not found/,
  );
  const delivered = await command("get-scan", { scanId });
  assert.equal(delivered.scan.handoffStatus, "delivered");
  assert.equal(delivered.scan.progress.phase, "preflight");
  const deliver = () =>
    command("mark-handoff-delivered", { ...owner, returnContext: true });
  const pair = await Promise.all([deliver(), deliver()]);
  assert.equal(pair.filter((r) => r.beganStandardReview).length, 1);
  for (const response of pair)
    assert.equal(response.scan.progress.phase, "threat_model");
  const { investigationPolicy } = await command("update-scan-context", {
    ...owner,
    maxTimeMinutes: 1e-6,
  });
  assert.match(investigationPolicy, /allows 0\.000001 minutes/);
  assert.match(investigationPolicy, /by \S+\.\d{3}060Z/);
});

for (const mode of ["deep", "standard"] as const) {
  test(
    mode +
      " handoff gives only the attached continuation control of context and cancellation",
    async (t) => {
      const { command, scanId } = await pendingLaunch(t, mode);
      const claim = { scanId, claimToken: randomUUID() };
      await command("claim-handoff-delivery", claim);
      const owner = { ...claim, threadId: "continuation" };
      await command("attach-scan-continuation-thread", owner);
      const update = { ...owner, userContext: "Prioritize password reset." };
      const saved = await command("update-scan-context", update);
      assert.equal(saved.scan.userContext, update.userContext);
      assert.equal(saved.workspace.userContext, update.userContext);
      await assert.rejects(
        command("update-scan-context", { ...update, threadId: "owner" }),
        /current Codex thread/,
      );
      await assert.rejects(
        command("update-scan-context", { ...update, claimToken: randomUUID() }),
        /owned by another continuation/,
      );
      const canceled = await command("cancel-scan", {
        scanId,
        threadId: owner.threadId,
      });
      assert.equal(canceled.results.progress.status, "canceled");
    },
  );
}

test("a replacement continuation alone can begin Deep orchestration", async (t) => {
  const { command, scanId } = await pendingLaunch(t, "deep");
  const previous = { scanId, claimToken: randomUUID() };
  await command("claim-handoff-delivery", previous);
  await command("attach-scan-continuation-thread", {
    ...previous,
    threadId: "first",
  });
  await command("release-handoff-delivery", previous);
  const replacement = { scanId, claimToken: randomUUID() };
  await command("claim-handoff-delivery", replacement);
  await assert.rejects(
    command("begin-deep-scan", { ...previous, threadId: "first" }),
    /owning Codex thread/,
  );
  await assert.rejects(
    command("begin-deep-scan", { ...previous, threadId: "owner" }),
    /owned by another continuation/,
  );
  const successor = { ...replacement, threadId: "second" };
  await command("attach-scan-continuation-thread", successor);
  const delivery = await command("mark-handoff-delivered", successor);
  assert.deepEqual(delivery.results.progress.phaseProgress, {
    completed: 0,
    total: 0,
    unit: null,
  });
  await assert.rejects(
    command("mark-handoff-delivered", previous),
    /another continuation/,
  );
  assert.equal(
    (await command("begin-deep-scan", successor)).startDisposition,
    "created",
  );
});

test("concurrent target requests reuse the same launch and preserve its original configuration", async (t) => {
  const { command, request, writeConfig, openDatabase } =
    await createWorkbenchFixture(t);
  await writeConfig("[deep_scan]\nsubagents = -1\n");
  const begin = () => command("begin-deep-scan", request);
  await assert.rejects(begin(), /subagents must be a non-negative integer/);
  const db = openDatabase();
  assert.equal(db.prepare("SELECT 1 FROM scans").get(), undefined);
  await writeConfig("[deep_scan]\nworkers = 7\nmax_time_hours = 2.5\n");
  const pair = await Promise.all([begin(), begin()]);
  assert.deepEqual(pair.map((r) => r.startDisposition).sort(), [
    "created",
    "joined",
  ]);
  assert.equal(pair[0].deepScan.scanId, pair[1].deepScan.scanId);
  await writeConfig("[deep_scan]\nworkers = -1\n");
  const joined = await begin();
  assert.equal(joined.deepScan.config.workers, 7);
  assert.equal(joined.deepScan.config.maxTimeHours, 2.5);
  db.exec("UPDATE scans SET updated_at='invalid'");
  const pending = await command("begin-deep-scan", {
    ...request,
    threadId: "other",
  });
  assert.equal(pending.confirmationRequired, true);
});

test("an identical launch committed during admission is joined without a confirmation prompt", async (t) => {
  const { state, request } = await createWorkbenchFixture(t);
  const { deepScanCommand } = await importPluginSource(
    "src/workbench/deep-state.ts",
  );
  const launch = { ...request, workflowVersion: "deep-scan-mcp/v1" };
  const { prepare } = DatabaseSync.prototype;
  let winner: string | undefined;
  t.mock.method(
    DatabaseSync.prototype,
    "prepare",
    function (this: DatabaseSync, sql: string) {
      if (
        !winner &&
        sql.includes("FROM scans WHERE mode='deep' AND status='running'")
      ) {
        winner = pipedWorkbench(state, "begin-deep-scan", launch).deepScan
          .scanId;
      }
      return prepare.call(this, sql);
    },
  );
  const result = await deepScanCommand("begin-deep-scan", state, launch);
  assert.ok(winner);
  assert.equal(result.startDisposition, "joined");
  assert.equal(result.deepScan.scanId, winner);
});

test("fractional investigation time survives the second boundary until expiry", async () => {
  const { scanTimeBudget } = await importSource("src/scan-time-budget.ts");
  const { timestamp } = await importSource("src/workbench/usage-values.ts");
  const { startedAt, deadlineAt } = scanTimeBudget(
    0.000021,
    Date.UTC(2026, 0, 1, 0, 0, 0, 999),
  );
  assert.equal(timestamp(deadlineAt) - timestamp(startedAt), 1260n);
  assert.equal(
    timestamp(deadlineAt) - timestamp("2026-01-01T00:00:01.000259Z"),
    1n,
  );
  assert.equal(timestamp(deadlineAt), timestamp("2026-01-01T00:00:01.000260Z"));
});
