import assert from "node:assert/strict";
import { hash, randomUUID } from "node:crypto";
import { join } from "node:path";
import { test } from "node:test";
import { importSource, bundledMcpDefine } from "./import-module.ts";
import { pipedWorkbench } from "./support/commands.ts";
import { writePrivateFile } from "./workbench-command-fixture.ts";
import { createRemediationHistory } from "./workbench-repository-fixture.ts";

const { findingAction } = await importSource(
  "src/workbench/finding-actions.ts",
  { define: bundledMcpDefine("helpers") },
);

test("finding actions reject payloads for other commands before opening the database", async () => {
  const request = {
    occurrenceId: "finding",
    requestId: randomUUID(),
    actionToken: randomUUID(),
  };
  const update = { ...request, expectedVersion: 1, state: "failed" };
  const mismatches = {
    "set-finding-triage": request,
    "request-finding-remediation": update,
    "request-finding-remediation-action": update,
    "claim-finding-remediation-resend": update,
    "mark-finding-remediation-delivered": update,
    "release-finding-remediation-claim": update,
    "cancel-finding-remediation-request": update,
    "set-finding-remediation": {
      ...request,
      expectedVersion: 1,
      action: "apply",
    },
  };
  for (const [command, payload] of Object.entries(mismatches))
    await assert.rejects(
      findingAction("", command, payload),
      { name: "ZodError" },
      command,
    );
});

test(
  "finding decisions and remediation claims survive retries and reject stale owners",
  { skip: process.platform !== "linux" },
  async (t) => {
    const occurrenceId = "finding";
    const {
      cliDb: db,
      state,
      command,
      inProcess,
      scanId,
      scanDir,
    } = await createRemediationHistory(t, occurrenceId, { summary: "cause" });
    // Each action crosses the packaged CLI once. Repeated calls use the same parser in process.
    function act(
      name: string,
      fields: Record<string, string | number>,
      error?: RegExp,
    ) {
      const result = inProcess(name, { occurrenceId, ...fields });
      return error ? assert.rejects(result, error) : result;
    }
    const decisions = db.prepare("SELECT count(*) n FROM finding_decisions");
    const attempts = db.prepare(
      "SELECT count(*) n FROM finding_remediation_attempts",
    );
    const triage = "set-finding-triage";
    const generate = "request-finding-remediation";
    const cancel = "cancel-finding-remediation-request";
    const claim = "claim-finding-remediation-resend";
    const deliver = "mark-finding-remediation-delivered";
    const action = "request-finding-remediation-action";
    const closed = {
      status: "closed",
      closeReason: "false_positive",
      note: "  reviewed  ",
    };
    const request = {
      occurrenceId,
      requestId: randomUUID(),
      actionToken: randomUUID(),
    };
    db.exec("UPDATE scans SET status='running'");
    await act(generate, request, /successfully completed scans/);
    assert.equal(attempts.get()!.n, 0);
    db.exec("UPDATE scans SET status='complete'");
    const retry = { ...request, actionToken: randomUUID() };

    const grant = { scanId, ...request };
    function assigned(fields: Record<string, string> = grant) {
      return pipedWorkbench(state, "get-scan", fields);
    }
    const remediationTests = Array.from(
      { length: 24 },
      (_, i) => "Criterion " + i + ": " + "x".repeat(800),
    );
    db.prepare("UPDATE finding_occurrences SET details_json=?").run(
      JSON.stringify({ remediationTests }),
    );

    const fixed = {
      ...closed,
      closeReason: "already_fixed",
      fixedRevision: "a".repeat(64),
    };
    await act(
      triage,
      { ...closed, fixedRevision: fixed.fixedRevision },
      /already_fixed/,
    );
    await act(triage, { ...fixed, note: " " }, /how the fix was verified/);
    await act(
      triage,
      { ...fixed, fixedRevision: "abcd" },
      /full Git commit ID/,
    );
    for (const fixedRevision of [fixed.fixedRevision, "b".repeat(40)]) {
      const { scan } = await act(triage, { ...fixed, fixedRevision });
      assert.equal(scan.findings[0].triage.fixedRevision, fixedRevision);
      assert.equal(scan.findings[0].triage.note, "reviewed");
      const saved = db
        .prepare(
          "SELECT fixed_revision, note FROM finding_triage WHERE occurrence_id=?",
        )
        .get(occurrenceId)!;
      assert.equal(saved.fixed_revision, fixedRevision);
      assert.equal(saved.note, "reviewed");
    }
    await act(triage, { ...closed, note: " " }, /Explain why/);
    await command(triage, { occurrenceId, ...closed });
    await act(triage, closed);
    assert.equal(decisions.get()!.n, 3);
    await act(generate, request, /Reopen this finding/);
    db.exec("UPDATE scans SET status='failed'");
    await act(triage, { status: "open" });
    await act(generate, request, /successfully completed scans/);
    assert.equal(attempts.get()!.n, 0);
    db.exec("UPDATE scans SET status='complete'");
    await command(generate, request);
    await act(cancel, retry, /different action token/);
    await command(cancel, request);
    await act(cancel, request);
    assert.equal(attempts.get()!.n, 0);
    await act(generate, request);
    await act(generate, request);
    assert.equal(attempts.get()!.n, 1);
    const context = assigned();
    assert.deepEqual(context, await command("get-scan", grant));
    assert.equal(context.workspace, undefined);
    assert.deepEqual(
      context.scan.findings[0].remediationTests,
      remediationTests,
    );
    assert.throws(
      () => assigned({ ...grant, actionToken: retry.actionToken }),
      /no longer owned/,
    );
    assert.throws(
      () => assigned({ ...grant, scanId: randomUUID() }),
      /no longer owned/,
    );
    assert.throws(
      () => assigned({ scanId, occurrenceId, requestId: request.requestId }),
      /no longer owned/,
    );
    await act(triage, closed, /pending remediation operation/);
    await act(claim, retry, /owned by another panel/);
    await act(deliver, retry, /no longer owned/);
    await command(deliver, request);
    await act(claim, retry, /execution lease/);
    await command("release-finding-remediation-claim", request);
    assert.equal((await command(claim, retry)).actionToken, retry.actionToken);
    assert.throws(() => assigned(), /no longer owned/);
    await assert.rejects(command(cancel, request), /different action token/);

    const patch =
      "diff --git a/fixture.py b/fixture.py\n--- a/fixture.py\n+++ b/fixture.py\n@@ -1 +1 @@\n-old\n+new\n";
    const patchPath = join(scanDir, "fix.patch");
    await writePrivateFile(patchPath, patch);
    db.prepare(
      `
      UPDATE finding_remediation_attempts SET state='generated',pending_action=NULL,
        pending_action_claim_token=NULL,pending_action_claimed_at=NULL,patch_path='fix.patch',
        patch_digest=?, version=2
    `,
    ).run("sha256:" + hash("sha256", patch));
    const replacement = {
      requestId: randomUUID(),
      actionToken: randomUUID(),
    };
    await act(generate, replacement);
    await act(cancel, replacement);
    const apply = { ...request, action: "apply", expectedVersion: 4 };
    await act(action, { ...apply, expectedVersion: 2 }, /request changed/);
    await writePrivateFile(patchPath, "tampered");
    await act(action, apply, /Patch digest/);
    await writePrivateFile(patchPath, patch);
    await command(action, apply);
    await act(action, apply);
    await act(cancel, request);

    db.exec(
      "UPDATE finding_remediation_attempts SET state='applied',applied_content_digest=base_content_digest",
    );
    await act(action, {
      ...request,
      action: "verify",
      expectedVersion: 6,
    });
    db.exec("UPDATE finding_remediation_attempts SET state='verifying'");
    const canceled = await act(cancel, request);
    assert.equal(canceled.scan.findings[0].remediationState.state, "applied");
    db.exec(
      "UPDATE finding_remediation_attempts SET state='verified', applied_content_digest='stale'",
    );
    await act(
      triage,
      { status: "closed", closeReason: "already_fixed" },
      /contents changed/,
    );

    db.exec(`UPDATE finding_remediation_attempts
      SET state='failed',pending_action='apply',pending_action_claim_token='expired',
          pending_action_claimed_at='2000-01-01T02:30:00+02:30'`);
    await act(triage, closed);
    await act(triage, { status: "open" });
    await act(claim, retry);
    await act(cancel, retry);

    // Missing optional details must not hide an indexed finding.
    db.exec("UPDATE finding_occurrences SET details_json='{}'");
    await act(triage, closed);
    await act(triage, { status: "open" });
    // A failure after the decision insert must roll back both writes.
    db.exec(
      "CREATE TRIGGER abort_triage AFTER UPDATE ON finding_triage BEGIN SELECT RAISE(ABORT,'triage unavailable'); END",
    );
    const before = decisions.get();
    await act(triage, closed, /triage unavailable/);
    assert.deepEqual(decisions.get(), before);
    assert.equal(
      db.prepare("SELECT status FROM finding_triage").get()!.status,
      "open",
    );
  },
);
