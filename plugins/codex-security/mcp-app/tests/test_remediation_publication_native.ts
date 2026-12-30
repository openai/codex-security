import assert from "node:assert/strict";
import { hash, randomUUID } from "node:crypto";
import fs, {
  chmod,
  mkdir,
  readFile,
  readdir,
  rename,
  stat,
  writeFile,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import { test, type TestContext } from "node:test";
import {
  bundledMcpDefine,
  importSource,
  syncBuiltinMocks,
} from "./import-module.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";
import { readJson, writeJson } from "./support/json.ts";
import { installedPlugin } from "./support/commands.ts";

const options = { define: bundledMcpDefine("helpers") };
const { prepareReviewedPatch } = await importSource(
  "src/workbench/save-reviewed-patch.ts",
  options,
);
const { findingAction } = await importSource(
  "src/workbench/finding-actions.ts",
  options,
);
const patch = Buffer.from(
  "--- a/fixture.py\n+++ b/fixture.py\n@@ -1 +1 @@\n-console.log('fixture');\n+console.log('fixed');\n",
);

async function fixture(t: TestContext) {
  const workbench = await createWorkbenchFixture(t);
  const { state, command, request, openDatabase } = workbench;
  const {
    scan: { scanId, scanDir, contract },
  } = await command("start-prompt-only-scan", { ...request, mode: "standard" });
  const {
    findings: [template],
  } = await readJson(installedPlugin, "examples/completed-scan/findings.json");
  await writeJson(join(scanDir, "scan-manifest.json"), {
    scan: {
      target: { kind: contract.target.allowedKinds[0] },
      mode: "repository",
      scope: { includePaths: ["."], excludePaths: [] },
      reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
    },
  });
  await writeJson(join(scanDir, "findings.json"), { findings: [template] });
  const {
    scan: {
      findings: [{ occurrenceId }],
    },
  } = await command("complete-scan", { scanId });
  const db = openDatabase(),
    database = join(state, "workbench.sqlite3");
  const grant = {
    occurrenceId,
    requestId: randomUUID(),
    actionToken: randomUUID(),
  };
  const act = async (name: string, fields = {}) => {
    const context = await findingAction(database, name, {
      ...grant,
      ...fields,
    });
    return context.scan.findings[0].remediationState;
  };
  return { ...workbench, scanId, scanDir, db, grant, act };
}

test("legacy seals are verified before publication and competing writers never overwrite each other", async (t) => {
  const { db, scanId, scanDir } = await fixture(t);
  db.exec("UPDATE scans SET seal_manifest_digest=NULL");
  const prepare = (path: string) =>
    prepareReviewedPatch(db, scanId, path, patch, false);
  const manifest = join(scanDir, "scan-manifest.json");
  const stale = "artifacts/remediation/replaced.patch";
  const staged = await prepare(stale);
  try {
    // A read and a write transaction can proceed while the patch is staged.
    db.exec("BEGIN IMMEDIATE; ROLLBACK");
    await rename(manifest, manifest + ".old");
    await writeFile(manifest, await readFile(manifest + ".old"));
    await assert.rejects(staged.publish(), /manifest changed/);
  } finally {
    staged.close();
  }
  await assert.rejects(stat(join(scanDir, stale)), { code: "ENOENT" });
  assert.deepEqual(await readdir(dirname(join(scanDir, stale))), []);
  for (const matching of [true, false]) {
    const path = "artifacts/remediation/winner-" + matching + ".patch";
    const prepared = await prepare(path);
    const winner = matching ? patch : Buffer.from("another writer");
    try {
      await writeFile(join(scanDir, path), winner, { mode: 0o600 });
      if (matching) await prepared.publish();
      else await assert.rejects(prepared.publish(), /Patch digest/);
    } finally {
      prepared.close();
    }
    assert.deepEqual(await readFile(join(scanDir, path)), winner);
  }
  const moved = "artifacts/remediation/request/renamed.patch";
  const saved = await prepare(moved);
  const parent = dirname(join(scanDir, moved));
  const [temp] = await readdir(parent);
  try {
    await rename(parent, parent + ".moved");
    await mkdir(parent);
    await writeFile(join(parent, temp!), "replacement");
    await assert.rejects(saved.publish(), /directory changed/);
  } finally {
    saved.close();
  }
  assert.equal(await readFile(join(parent, temp!), "utf8"), "replacement");
  if (process.platform === "linux")
    assert.deepEqual(await readdir(parent + ".moved"), []);
  await assert.rejects(stat(join(scanDir, moved)), { code: "ENOENT" });
});

test("failed remediation retries preserve ownership when a saved patch is missing before replay", (t) =>
  retryApply(t, "saved"));
test("failed remediation retries verify the existing edit when an inline patch moves during replay", (t) =>
  retryApply(t, "inline"));

async function retryApply(t: TestContext, source: "saved" | "inline") {
  const { act, grant, targetPath, scanDir, command, scanId } = await fixture(t);
  const request = "request-finding-remediation";
  const cancel = "cancel-finding-remediation-request";
  const retry = "claim-finding-remediation-resend";
  const action = "request-finding-remediation-action";
  const update = (state: string, expectedVersion: number, fields = {}) =>
    act("set-finding-remediation", { state, expectedVersion, ...fields });
  const start = await act(request);
  assert.equal(start.state, "requested");
  const failed = await update("failed", 1, { summary: "Try again" });
  assert.equal(failed.pendingAction, "generate");
  assert.equal(failed.actionClaimToken, null);
  const replacement = { requestId: randomUUID(), actionToken: randomUUID() };
  await act(request, replacement);
  await assert.rejects(act(retry), /Only the latest/);
  assert.deepEqual(await act(cancel, replacement), failed);
  grant.actionToken = randomUUID();
  await act(retry);
  await act("mark-finding-remediation-delivered");
  const canceled = await act(cancel);
  assert.equal(canceled.state, "failed");
  assert.equal(canceled.actionDeliveredAt, null);
  assert.deepEqual(await act(cancel), canceled);
  grant.actionToken = randomUUID();
  await act(retry);
  if (source === "saved") await writeFile(join(scanDir, "saved.diff"), patch);
  const generated = await update(
    "generated",
    2,
    source === "saved"
      ? {
          patchPath: "./saved.diff",
          patchDigest: "sha256:" + hash("sha256", patch),
        }
      : { patchStdin: true, patchBase64: patch.toString("base64") },
  );
  const saved = join(scanDir, generated.patchPath);
  assert.deepEqual(await readFile(saved), patch);
  assert.equal(generated.patch, patch.toString());
  assert.equal(generated.summary, null);
  const appliedAction = await act(action, {
    action: "apply",
    expectedVersion: 3,
  });
  const file = join(targetPath, "fixture.py");
  await writeFile(file, "console.log('fixed');\n");
  const movePatch = () => rename(saved, saved + ".moved");
  if (source === "saved") await movePatch();
  else {
    // The checkout copy starts after reading the patch, before recording Apply.
    const mkdtemp = fs.mkdtemp;
    let moved = false;
    t.mock.method(
      fs,
      "mkdtemp",
      async (...args: Parameters<typeof mkdtemp>) => {
        if (!moved && String(args[0]).endsWith("codex-security-remediation-")) {
          await movePatch();
          moved = true;
        }
        return mkdtemp(...args);
      },
    );
    syncBuiltinMocks(t);
  }
  const error: unknown = await update("applied", appliedAction.version, {
    baseRevision: "unversioned",
    patchPath: generated.patchPath,
    assignedFinding: source === "inline",
  }).catch((cause) => cause);
  assert.ok(error instanceof Error);
  assert.match(error.message, /Apply was not recorded.*Do not reapply/s);
  if (source === "saved")
    assert.match(error.message, /patch file was not found/);
  const { scan } = await command("get-scan", { scanId });
  const pending = scan.findings[0].remediationState;
  assert.equal(pending.state, "generated");
  assert.equal(pending.version, appliedAction.version);
  assert.equal(pending.pendingAction, "apply");
  const applyFailed = await update("failed", appliedAction.version, {
    assignedFinding: true,
    patchPath: generated.patchPath,
    summary: error.message,
  });
  assert.equal(applyFailed.state, "failed");
  assert.equal(applyFailed.pendingAction, "apply");
  assert.equal(applyFailed.patchDigest, generated.patchDigest);
  assert.equal(applyFailed.patch, null);
  assert.equal(await readFile(file, "utf8"), "console.log('fixed');\n");
  grant.actionToken = randomUUID();
  assert.equal((await act(retry)).summary, error.message);
  await writeFile(saved, "changed patch");
  await assert.rejects(
    update("applied", applyFailed.version, { baseRevision: "unversioned" }),
    /Patch digest.*Do not reapply/s,
  );
  await rename(saved + ".moved", saved);
  if (process.platform !== "win32") {
    await chmod(file, 0o640);
    await assert.rejects(
      update("applied", applyFailed.version, { baseRevision: "unversioned" }),
      /outside the reviewed patch/,
    );
    await chmod(file, 0o600);
  }
  const applied = await update("applied", applyFailed.version, {
    baseRevision: "unversioned",
  });
  assert.equal(applied.state, "applied");
  assert.equal(applied.summary, null);
  assert.equal(await readFile(file, "utf8"), "console.log('fixed');\n");
  const verify = await act(action, {
    action: "verify",
    expectedVersion: applied.version,
  });
  const verifying = await update("verifying", verify.version, {
    baseRevision: "unversioned",
  });
  const verifyFailed = await update("failed", verifying.version, {
    summary: "Permission required",
  });
  assert.equal(verifyFailed.pendingAction, "verify");
  grant.actionToken = randomUUID();
  await act(retry);
  const approved = await update("verified", verifyFailed.version, {
    baseRevision: "unversioned",
    verificationSummary: "Checked",
  });
  assert.equal(approved.state, "verified");
  assert.equal(approved.pendingAction, null);
  await assert.rejects(
    update("failed", verifyFailed.version),
    /request changed/,
  );
}
