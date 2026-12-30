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
import { DatabaseSync } from "node:sqlite";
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
    const copy = join(state, "other");
    mkdirSync(copy);
    const path = join(copy, "workbench.sqlite3");
    cliDb.prepare("VACUUM INTO ?").run(path);
    const native = new DatabaseSync(path);
    try {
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
      const patchPath = join(
        dir,
        "artifacts/remediation/test",
        grant.requestId,
        grant.actionToken + ".patch",
      );
      function run(name: string, fields: Fields, bytes?: Buffer) {
        const payload = bytes
          ? { ...fields, patchBase64: bytes.toString("base64") }
          : fields;
        // This fixture exercises ordinary Git text edits. Host-wide LFS
        // or conversion filters require the conservative replay path.
        return pipedWorkbench(copy, name, payload, {
          ...process.env,
          GIT_CONFIG_GLOBAL: "/dev/null",
          GIT_CONFIG_NOSYSTEM: "1",
        });
      }
      function withoutClock(value: unknown) {
        return JSON.stringify(value, (key, v) =>
          v && ["updatedAt", "actionClaimedAt"].includes(key) ? "clock" : v,
        );
      }
      function attempt(db: DatabaseSync) {
        const query = `
          SELECT state, version, patch_digest, applied_content_digest,
                 pending_action_claim_token, summary
          FROM finding_remediation_attempts`;
        return db.prepare(query).get()!;
      }
      async function compare(name: string, fields: Fields, bytes?: Buffer) {
        const result = run(name, fields, bytes);
        const expected = await command(name, fields, bytes);
        assert.deepEqual(
          JSON.parse(withoutClock(result)),
          JSON.parse(withoutClock(expected)),
        );
        assert.deepEqual(attempt(native), attempt(cliDb));
      }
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
      native.exec("UPDATE scans SET seal_manifest_digest=NULL");
      assert.throws(() => run(update, generate, patch), /Could not save/);
      native.prepare("UPDATE scans SET seal_manifest_digest=?").run(seal);
      assert.equal(attempt(native).version, 1);
      assert.equal(existsSync(patchPath), false);

      const extra = join(targetPath, "extra");
      writeFileSync(extra, "untracked");
      assert.throws(() => run(update, generate, patch), /contents changed/);
      unlinkSync(extra);
      await compare(update, generate, patch);
      assert.deepEqual(readFileSync(patchPath), patch);
      assert.equal(statSync(patchPath).mode & 0o777, 0o600);
      const requestApply = { ...grant, action: "apply", expectedVersion: 2 };
      writeFileSync(extra, "untracked");
      assert.throws(() => run(action, requestApply), /contents changed/);
      unlinkSync(extra);
      await compare(action, requestApply);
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
      writeFileSync(extra, "untracked");
      assert.throws(
        () => run(update, apply),
        /changes outside the reviewed patch/,
      );
      unlinkSync(extra);
      writeFileSync(patchPath, "tampered");
      assert.throws(() => run(update, apply), /Patch digest/);
      writeFileSync(patchPath, patch);
      assert.equal(attempt(native).version, 3);
      await compare(update, apply);
      await compare(action, { ...grant, action: "verify", expectedVersion: 4 });
      await compare(update, {
        ...apply,
        state: "verifying",
        expectedVersion: 5,
      });
      assert.throws(
        () => run(update, { ...apply, state: "verified", expectedVersion: 6 }),
        /verification summary/,
      );
      await compare(update, {
        ...apply,
        state: "failed",
        summary: "Failure",
        expectedVersion: 6,
      });
      await compare("claim-finding-remediation-resend", grant);
      await compare(update, {
        ...apply,
        state: "verified",
        verificationSummary: "Checked",
        expectedVersion: 7,
      });
      assert.equal(attempt(native).summary, null);
    } finally {
      native.close();
    }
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
