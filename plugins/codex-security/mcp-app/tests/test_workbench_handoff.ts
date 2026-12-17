import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { bundledMcpUrl, importSource } from "./import-module.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";

const helper = fileURLToPath(bundledMcpUrl("helpers"));

test(
  "handoff leases, thread ownership and investigation policy survive mixed runtimes",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { command, request, state, openDatabase } =
      await createWorkbenchFixture(t);
    const {
      deepScan: { scanId, scanDir },
    } = await command("begin-deep-scan", request);
    const db = openDatabase();
    const claimToken = randomUUID(),
      replacement = "recovery_" + randomUUID();
    const native = (name: string, fields: Record<string, unknown> = {}) =>
      JSON.parse(
        execFileSync(process.execPath, [helper, name], {
          encoding: "utf8",
          stdio: "pipe",
          input: JSON.stringify({
            stateDirectory: state,
            payload: { scanId, ...fields },
          }),
          env: {
            ...process.env,
            CODEX_SECURITY_SCAN_DIR: scanDir,
            CODEX_SECURITY_SCAN_ID: scanId,
          },
        }),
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
