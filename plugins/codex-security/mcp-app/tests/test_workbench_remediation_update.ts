import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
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
import { test, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { bundledMcpUrl } from "./import-module.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const helper = fileURLToPath(bundledMcpUrl("helpers"));
type Fields = Record<string, string | number | boolean>;

async function setup(t: TestContext) {
  const { start, targetPath, command, state, openDatabase } =
    await createRepositoryHistory(t);
  const time = "2026-01-01T00:00:00Z";
  const id = await start(targetPath, time);
  const cliDb = openDatabase();
  cliDb
    .prepare(
      `INSERT INTO findings(id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
    VALUES ('test','key','rule','anchor',?,?)`,
    )
    .run(time, time);
  cliDb
    .prepare(
      `INSERT INTO finding_occurrences
      (id,finding_id,scan_id,title,summary,severity,confidence,remediation,details_json,created_at)
      VALUES ('test','test',?,'title','summary','high','high','fix','{"rootCause":"cause"}',?)`,
    )
    .run(id, time);
  const scan = cliDb
    .prepare("SELECT scan_dir,target_revision FROM scans WHERE id=?")
    .get(id)!;
  const dir = String(scan.scan_dir),
    baseRevision = String(scan.target_revision);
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
  return {
    targetPath,
    command,
    state,
    cliDb,
    dir,
    baseRevision,
    grant,
    manifest,
    sealed,
    seal,
  };
}

test(
  "worker updates verify ownership, sealed patch bytes and the exact Git edit",
  { skip: process.platform !== "linux" },
  async (t) => {
    const {
      targetPath,
      command,
      state,
      cliDb,
      dir,
      baseRevision,
      grant,
      manifest,
      sealed,
      seal,
    } = await setup(t);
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
        return JSON.parse(
          execFileSync(process.execPath, [helper, name], {
            // This fixture exercises ordinary Git text edits. Host-wide LFS
            // or conversion filters require the conservative replay path.
            env: {
              ...process.env,
              GIT_CONFIG_GLOBAL: "/dev/null",
              GIT_CONFIG_NOSYSTEM: "1",
            },
            input: JSON.stringify({ stateDirectory: copy, payload }),
            encoding: "utf8",
            stdio: "pipe",
          }),
        );
      }
      function withoutClock(value: unknown) {
        return JSON.stringify(value, (key, v) =>
          v && ["updatedAt", "actionClaimedAt"].includes(key) ? "clock" : v,
        );
      }
      async function compare(name: string, fields: Fields, bytes?: Buffer) {
        const result = run(name, fields, bytes);
        const expected = await command(name, fields, bytes);
        assert.deepEqual(
          JSON.parse(withoutClock(result)),
          JSON.parse(withoutClock(expected)),
        );
        for (const column of [
          "state",
          "version",
          "patch_digest",
          "applied_content_digest",
          "pending_action_claim_token",
        ]) {
          const query = `SELECT ${column} FROM finding_remediation_attempts`;
          assert.deepEqual(
            native.prepare(query).get(),
            cliDb.prepare(query).get(),
          );
        }
      }
      function version() {
        return native
          .prepare("SELECT version FROM finding_remediation_attempts")
          .get()!.version;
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
      assert.equal(version(), 1);
      assert.equal(existsSync(patchPath), false);

      await compare(update, generate, patch);
      assert.deepEqual(readFileSync(patchPath), patch);
      assert.equal(statSync(patchPath).mode & 0o777, 0o600);
      await compare(action, { ...grant, action: "apply", expectedVersion: 2 });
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
      assert.equal(version(), 3);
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
      assert.equal(
        native
          .prepare("SELECT summary FROM finding_remediation_attempts")
          .get()!.summary,
        null,
      );
    } finally {
      native.close();
    }
  },
);

test(
  "verification and closure require the reviewed file even when the patch ignores it",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { targetPath, command, baseRevision, grant } = await setup(t);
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
