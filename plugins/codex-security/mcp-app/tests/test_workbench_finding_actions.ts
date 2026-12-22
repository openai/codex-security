import assert from "node:assert/strict";
import { hash, randomUUID } from "node:crypto";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { stringifyJson } from "../src/helpers/json.ts";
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
  "finding decisions and remediation ownership agree between the CLI and direct writes",
  { skip: process.platform !== "linux" },
  async (t) => {
    const occurrenceId = "finding";
    const { cliDb, state, command, scanId, scanDir } =
      await createRemediationHistory(t, occurrenceId, { summary: "cause" });
    const path = join(state, "other.sqlite3");
    cliDb.prepare("VACUUM INTO ?").run(path);
    const native = new DatabaseSync(path);
    const both = [cliDb, native];
    type Fields = Record<string, string | number>;
    function withoutClock(value: unknown) {
      return JSON.parse(stringifyJson(value), (key, v) =>
        v && ["updatedAt", "actionClaimedAt", "actionDeliveredAt"].includes(key)
          ? "timestamp"
          : v,
      );
    }
    async function compare(name: string, fields: Fields, error?: RegExp) {
      const args = { occurrenceId, ...fields };
      const result = findingAction(path, name, args);
      if (error) {
        await assert.rejects(result, error);
        await assert.rejects(command(name, args), error);
      } else {
        const actual = await result;
        assert.deepEqual(
          withoutClock(actual),
          withoutClock(await command(name, args)),
          name,
        );
      }
      for (const sql of [
        "SELECT status,close_reason,note,fixed_revision FROM finding_decisions ORDER BY rowid",
        "SELECT request_id,state,version,base_revision,base_content_digest,pending_action,pending_action_claim_token FROM finding_remediation_attempts ORDER BY rowid",
      ])
        assert.deepEqual(
          native.prepare(sql).all(),
          cliDb.prepare(sql).all(),
          name,
        );
    }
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
    const request = { requestId: randomUUID(), actionToken: randomUUID() };
    const setStatus = native.prepare("UPDATE scans SET status=? WHERE id=?");
    for (const status of ["running", "failed"]) {
      setStatus.run(status, scanId);
      await assert.rejects(
        findingAction(path, generate, { occurrenceId, ...request }),
        /successfully completed scans/,
      );
      assert.equal(
        native.prepare("SELECT 1 FROM finding_remediation_attempts").get(),
        undefined,
      );
    }
    setStatus.run("complete", scanId);
    const retry = { ...request, actionToken: randomUUID() };

    // Read the same assigned request from the original database using the
    // bundled helper. A worker must see only its assignment and all criteria.
    const grant = { scanId, occurrenceId, ...request };
    function assigned(fields: Record<string, string> = grant) {
      return pipedWorkbench(state, "get-scan", fields);
    }
    const remediationTests = Array.from(
      { length: 24 },
      (_, i) => "Criterion " + i + ": " + "x".repeat(800),
    );
    for (const db of both)
      db.prepare("UPDATE finding_occurrences SET details_json=?").run(
        JSON.stringify({ remediationTests }),
      );

    try {
      const fixed = {
        ...closed,
        closeReason: "already_fixed",
        fixedRevision: "a".repeat(64),
      };
      await compare(
        triage,
        { ...closed, fixedRevision: fixed.fixedRevision },
        /already_fixed/,
      );
      await compare(
        triage,
        { ...fixed, note: " " },
        /how the fix was verified/,
      );
      await compare(
        triage,
        { ...fixed, fixedRevision: "abcd" },
        /full Git commit ID/,
      );
      await compare(triage, fixed);
      await compare(triage, { ...fixed, fixedRevision: "b".repeat(40) });
      await compare(triage, { ...closed, note: " " }, /Explain why/);
      await compare(triage, closed);
      await compare(triage, closed);
      await compare(generate, request, /Reopen this finding/);
      for (const db of both) db.exec("UPDATE scans SET status='failed'");
      await compare(triage, { status: "open" });
      await compare(generate, request, /successfully completed scans/);
      assert.equal(
        native.prepare("SELECT 1 FROM finding_remediation_attempts").get(),
        undefined,
      );
      for (const db of both) db.exec("UPDATE scans SET status='complete'");
      await compare(generate, request);
      await compare(cancel, retry, /different action token/);
      await compare(cancel, request);
      await compare(cancel, request);
      for (const db of both)
        assert.equal(
          db
            .prepare("SELECT count(*) n FROM finding_remediation_attempts")
            .get()!.n,
          0,
        );
      await compare(generate, request);
      await compare(generate, request);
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
      await compare(triage, closed, /pending remediation operation/);
      await compare(claim, retry, /owned by another panel/);
      await compare(deliver, retry, /no longer owned/);
      await compare(deliver, request);
      await compare(claim, retry, /execution lease/);
      await compare("release-finding-remediation-claim", request);
      await compare(claim, retry);
      assert.throws(() => assigned(), /no longer owned/);
      await compare(cancel, request, /different action token/);

      const patch =
        "diff --git a/fixture.py b/fixture.py\n--- a/fixture.py\n+++ b/fixture.py\n@@ -1 +1 @@\n-old\n+new\n";
      const patchPath = join(scanDir, "fix.patch");
      await writePrivateFile(patchPath, patch);
      for (const db of both)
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
      await compare(generate, replacement);
      await compare(cancel, replacement);
      const apply = { ...request, action: "apply", expectedVersion: 4 };
      await compare(
        action,
        { ...apply, expectedVersion: 2 },
        /request changed/,
      );
      await writePrivateFile(patchPath, "tampered");
      await compare(action, apply, /Patch digest/);
      await writePrivateFile(patchPath, patch);
      await compare(action, apply);
      await compare(action, apply);
      await compare(cancel, request);

      for (const db of both)
        db.exec(
          "UPDATE finding_remediation_attempts SET state='applied',applied_content_digest=base_content_digest",
        );
      await compare(action, {
        ...request,
        action: "verify",
        expectedVersion: 6,
      });
      for (const db of both)
        db.exec("UPDATE finding_remediation_attempts SET state='verifying'");
      await compare(cancel, request);
      for (const db of both)
        db.exec(
          "UPDATE finding_remediation_attempts SET state='verified', applied_content_digest='stale'",
        );
      await compare(
        triage,
        { status: "closed", closeReason: "already_fixed" },
        /contents changed/,
      );

      for (const db of both)
        db.exec(`UPDATE finding_remediation_attempts
      SET state='failed',pending_action='apply',pending_action_claim_token='expired',
          pending_action_claimed_at='2000-01-01T02:30:00+02:30'`);
      await compare(triage, closed);
      await compare(triage, { status: "open" });
      await compare(claim, retry);
      await compare(cancel, retry);

      // Missing optional details must not hide an indexed finding.
      for (const db of both)
        db.exec("UPDATE finding_occurrences SET details_json='{}'");
      await compare(triage, closed);
      await compare(triage, { status: "open" });
      // A failure after the decision insert must roll back both writes.
      native.exec(
        "CREATE TRIGGER abort_triage AFTER UPDATE ON finding_triage BEGIN SELECT RAISE(ABORT,'triage unavailable'); END",
      );
      const decisions = native.prepare(
        "SELECT COUNT(*) AS n FROM finding_decisions",
      );
      const before = decisions.get();
      await assert.rejects(
        findingAction(path, triage, { occurrenceId, ...closed }),
        /triage unavailable/,
      );
      assert.deepEqual(decisions.get(), before);
      assert.equal(
        native.prepare("SELECT status FROM finding_triage").get()!.status,
        "open",
      );
    } finally {
      native.close();
    }
  },
);
