import assert from "node:assert/strict";
import { hash, randomUUID } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { pipedWorkbench } from "./support/commands.ts";
import { createRemediationHistory } from "./workbench-repository-fixture.ts";

type Fields = Record<string, string | number | boolean>;

test(
  "worker updates verify ownership, sealed patch bytes and the exact Git edit",
  { skip: process.platform !== "linux" },
  async (t) => {
    const {
      cliDb,
      targetPath,
      command,
      state,
      scanId: id,
      scanDir: dir,
      baseRevision,
    } = await createRemediationHistory(t, "test", "cause");
    const grant = {
      occurrenceId: "test",
      requestId: randomUUID(),
      actionToken: randomUUID(),
    };
    await command("request-finding-remediation", grant);
    const manifest = join(dir, "scan-manifest.json");
    const sealed = JSON.stringify({ scan: { id } });
    writeFileSync(manifest, sealed);
    const seal = "sha256:" + hash("sha256", sealed);
    cliDb
      .prepare("UPDATE scans SET seal_manifest_digest=? WHERE id=?")
      .run(seal, id);
    const update = "set-finding-remediation";
    const action = "request-finding-remediation-action";
    const patch = Buffer.from(
      "diff --git a/fixture.py b/fixture.py\n--- a/fixture.py\n+++ b/fixture.py\n@@ -1 +1 @@\n-console.log('fixture');\n+console.log('fixed');\n",
    );
    const generate = {
      ...grant,
      expectedVersion: 1,
      state: "generated",
      assignedFinding: true,
      patchStdin: true,
    };
    function run(name: string, fields: Fields, bytes?: Buffer) {
      const payload = bytes
        ? { ...fields, patchBase64: bytes.toString("base64") }
        : fields;
      // This fixture exercises ordinary Git text edits. Host-wide LFS
      // or conversion filters require the conservative replay path.
      return pipedWorkbench(state, name, payload, {
        ...process.env,
        GIT_CONFIG_GLOBAL: "/dev/null",
        GIT_CONFIG_NOSYSTEM: "1",
      });
    }
    const attempt = cliDb.prepare(
      `SELECT state, version, patch_path, summary, verification_summary,
              pending_action, pending_action_claim_token
       FROM finding_remediation_attempts WHERE occurrence_id=? AND request_id=?`,
    );
    const stored = () => attempt.get(grant.occurrenceId, grant.requestId)!;
    assert.throws(
      () => run(update, { ...generate, actionToken: randomUUID() }, patch),
      /different action token/,
    );
    const incomplete = Buffer.concat([
      patch,
      Buffer.from("diff --git a/b b/b\n"),
    ]);
    assert.throws(
      () => run(update, generate, incomplete),
      /omits file content|Could not parse/,
    );
    const outside = join(state, "outside");
    mkdirSync(outside);
    const alias = join(dir, "artifacts/remediation");
    mkdirSync(dirname(alias), { recursive: true });
    symlinkSync(outside, alias);
    assert.throws(() => run(update, generate, patch), /Could not save/);
    assert.deepEqual(readdirSync(outside), []);
    unlinkSync(alias);
    writeFileSync(manifest, sealed + " ");
    assert.throws(() => run(update, generate, patch), /manifest changed/);
    writeFileSync(manifest, sealed);
    cliDb.exec("UPDATE scans SET seal_manifest_digest=NULL");
    assert.throws(() => run(update, generate, patch), /Could not save/);
    cliDb.prepare("UPDATE scans SET seal_manifest_digest=?").run(seal);
    assert.equal(stored().version, 1);
    assert.equal(existsSync(alias), false);

    const relative = join(
      "artifacts/remediation",
      grant.occurrenceId,
      grant.requestId,
      grant.actionToken + ".patch",
    );
    const patchPath = join(dir, relative);
    // Invalidate the seal after recording the attempt but before publishing.
    const requested = stored();
    cliDb.exec(`CREATE TRIGGER invalidate_seal AFTER UPDATE ON finding_remediation_attempts
      BEGIN UPDATE scans SET seal_manifest_digest=NULL; END`);
    assert.throws(() => run(update, generate, patch), /manifest changed/);
    cliDb.exec("DROP TRIGGER invalidate_seal");
    assert.deepEqual(stored(), requested);
    if (existsSync(dirname(patchPath)))
      assert.deepEqual(readdirSync(dirname(patchPath)), []);

    const generated = run(update, generate, patch).scan.findings[0]
      .remediationState;
    assert.equal(generated.patchDigest, "sha256:" + hash("sha256", patch));
    assert.equal(generated.patchPath, relative);
    assert.deepEqual(readFileSync(patchPath), patch);
    assert.equal(statSync(patchPath).mode & 0o777, 0o600);
    run(action, { ...grant, action: "apply", expectedVersion: 2 });
    const apply = {
      ...grant,
      assignedFinding: true,
      state: "applied",
      expectedVersion: 3,
      baseRevision,
    };
    assert.throws(() => run(update, apply), /checkout is unchanged/);
    const file = join(targetPath, "fixture.py");
    writeFileSync(file, "console.log('different');\n");
    assert.throws(() => run(update, apply), /does not contain the reviewed/);
    writeFileSync(file, "console.log('fixed');\n");
    writeFileSync(join(targetPath, "extra"), "untracked");
    assert.throws(
      () => run(update, apply),
      /changes outside the reviewed patch/,
    );
    unlinkSync(join(targetPath, "extra"));
    writeFileSync(patchPath, "tampered");
    assert.throws(() => run(update, apply), /Patch digest/);
    writeFileSync(patchPath, patch);
    assert.equal(stored().version, 3);
    run(update, apply);
    run(action, { ...grant, action: "verify", expectedVersion: 4 });
    run(update, {
      ...apply,
      state: "verifying",
      expectedVersion: 5,
    });
    assert.throws(
      () => run(update, { ...apply, state: "verified", expectedVersion: 6 }),
      /verification summary/,
    );
    assert.equal(stored().version, 6);
    const failed = await command(update, {
      ...apply,
      state: "failed",
      summary: "Failure",
      expectedVersion: 6,
    });
    assert.equal(failed.scan.findings[0].remediationState.summary, "Failure");
    assert.equal(stored().summary, "Failure");
    run("claim-finding-remediation-resend", grant);
    const verified = run(update, {
      ...apply,
      state: "verified",
      verificationSummary: "Checked",
      expectedVersion: 7,
    });
    const result = verified.scan.findings[0].remediationState;
    assert.equal(result.state, "verified");
    assert.equal(result.version, 8);
    assert.deepEqual(
      { ...stored() },
      {
        state: "verified",
        version: 8,
        patch_path: relative,
        summary: null,
        verification_summary: "Checked",
        pending_action: null,
        pending_action_claim_token: null,
      },
    );
    assert.equal(result.verificationSummary, "Checked");
    assert.equal(result.summary, null);
    assert.equal(result.pendingAction, null);
  },
);

test(
  "verification and closure require the reviewed file even when the patch ignores it",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { cliDb, targetPath, command, scanId, scanDir, baseRevision } =
      await createRemediationHistory(t, "test", "cause");
    const grant = {
      occurrenceId: "test",
      requestId: randomUUID(),
      actionToken: randomUUID(),
    };
    await command("request-finding-remediation", grant);
    const manifest = JSON.stringify({ scan: { id: scanId } });
    writeFileSync(join(scanDir, "scan-manifest.json"), manifest);
    cliDb
      .prepare("UPDATE scans SET seal_manifest_digest=? WHERE id=?")
      .run("sha256:" + hash("sha256", manifest), scanId);
    const update = "set-finding-remediation";
    const action = "request-finding-remediation-action";
    const assigned = { ...grant, assignedFinding: true };
    await command(
      update,
      {
        ...assigned,
        state: "generated",
        expectedVersion: 1,
        patchStdin: true,
      },
      "--- /dev/null\n+++ b/.gitignore\n@@ -0,0 +1 @@\n+*.conf\n" +
        "--- /dev/null\n+++ b/local.conf\n@@ -0,0 +1 @@\n+requireAuth = true\n",
    );
    await command(action, { ...grant, action: "apply", expectedVersion: 2 });
    const file = join(targetPath, "local.conf");
    const fixed = "requireAuth = true\n";
    writeFileSync(join(targetPath, ".gitignore"), "*.conf\n");
    writeFileSync(file, fixed);
    const applied = { ...assigned, baseRevision };
    await command(update, { ...applied, state: "applied", expectedVersion: 3 });
    const verify = { ...grant, action: "verify", expectedVersion: 4 };
    writeFileSync(file, "requireAuth = false\n");
    await assert.rejects(command(action, verify), /contents changed/);
    writeFileSync(file, fixed);
    // An unrelated ignored file is outside the reviewed patch.
    writeFileSync(join(targetPath, "other.conf"), "unrelated");
    await command(action, verify);
    await command(update, {
      ...applied,
      state: "verifying",
      expectedVersion: 5,
    });
    const finish = {
      ...applied,
      state: "verified",
      verificationSummary: "Checked",
      expectedVersion: 6,
    };
    unlinkSync(file);
    await assert.rejects(command(update, finish), /contents changed/);
    writeFileSync(file, fixed);
    await command(update, finish);
    unlinkSync(file);
    await assert.rejects(
      command("set-finding-triage", {
        occurrenceId: "test",
        status: "closed",
        closeReason: "already_fixed",
      }),
      /contents changed/,
    );
  },
);
