import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, readFile, writeFile, unlink } from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { bundledMcpUrl, importSource } from "./import-module.ts";
import { pluginRoot } from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const linux = {
  skip: process.platform !== "linux" || !existsSync("/usr/bin/flock"),
};
async function setup(t: TestContext, diff?: "working_tree" | "refs") {
  const {
    targetPath: repository,
    state,
    scanRoot,
    command,
    runWorkbench,
    openDatabase,
    git,
  } = await createRepositoryHistory(t);
  if (diff) await writeFile(join(repository, "fixture.py"), "updated");
  if (diff === "refs")
    git(
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.invalid",
      "commit",
      "--no-gpg-sign",
      "-qam",
      "update",
    );
  const scanDir = join(scanRoot, diff ?? "standard");
  await mkdir(scanDir, { recursive: true, mode: 0o700 });
  const { scanId, contract } = await command(
    "register-cli-scan",
    { repository, scanDir, registrationJsonStdin: true },
    JSON.stringify({
      recipe: {
        repository,
        config: {},
        mode: "standard",
        target: diff
          ? {
              kind: diff,
              paths: [],
              base: diff === "refs" ? "HEAD~1" : "HEAD",
              head: "HEAD",
            }
          : { kind: "paths", paths: ["fixture.py"] },
      },
      surface: "sdk",
    }),
  );
  const db = openDatabase();
  const { findings } = JSON.parse(
    await readFile(
      join(pluginRoot, "examples/completed-scan/findings.json"),
      "utf8",
    ),
  );
  findings[0].locations[0].path = "fixture.py";
  await writeFile(join(scanDir, "findings.json"), JSON.stringify({ findings }));
  const manifest = join(scanDir, "scan-manifest.json");
  await writeFile(
    manifest,
    JSON.stringify({
      scan: {
        target: { kind: contract.target.allowedKinds[0] },
        scope: {
          includePaths: diff ? ["."] : ["fixture.py"],
          excludePaths: [],
        },
        mode: diff === "refs" ? "branch_diff" : (diff ?? "scoped_path"),
        reviewState: { surfaces: [], deferred: [] },
      },
    }),
  );
  const invoke = (name: string, fields: Record<string, string> = {}) =>
    JSON.parse(
      execFileSync(
        process.execPath,
        [fileURLToPath(bundledMcpUrl("helpers")), name],
        {
          encoding: "utf8",
          stdio: "pipe",
          env: { ...process.env, CODEX_HOME: join(state, "../codex-home") },
          input: JSON.stringify({
            stateDirectory: state,
            payload: { scanId, ...fields },
          }),
        },
      ),
    );
  return {
    db,
    scanDir,
    manifest,
    scanId,
    invoke,
    command,
    contract,
    repository,
    runWorkbench,
  };
}

for (const kind of ["working_tree", "refs"] as const)
  test(
    `stopped ${kind} diffs retain the registered path inventory`,
    linux,
    async (t) => {
      const { scanId, scanDir, manifest, db, repository, invoke, command } =
        await setup(t, kind);
      const { source_scopes_json: scopes } = db
        .prepare("SELECT source_scopes_json FROM scans WHERE id=?")
        .get(scanId)!;
      assert.deepEqual(JSON.parse(String(scopes)).diffPaths, ["fixture.py"]);
      db.prepare("UPDATE scans SET source_scopes_json='{}' WHERE id=?").run(
        scanId,
      );
      assert.deepEqual(invoke("fail-scan", { message: "stopped" }), {
        requiresPython: true,
      });
      assert.equal(
        db.prepare("SELECT status FROM scans WHERE id=?").get(scanId)?.status,
        "running",
      );
      db.prepare("UPDATE scans SET source_scopes_json=? WHERE id=?").run(
        scopes,
        scanId,
      );
      await writeFile(join(repository, "new.py"), "late change");
      const path = join(scanDir, "findings.json"),
        original = await readFile(path, "utf8");
      await writeFile(path, original.replaceAll("fixture.py", "new.py"));
      assert.deepEqual(invoke("fail-scan", { message: "stopped" }), {
        requiresPython: true,
      });
      await writeFile(path, original);
      const result = invoke("fail-scan", { message: "stopped" });
      assert.equal(result.scan?.findings.length, 1);
      const body = JSON.parse(await readFile(manifest, "utf8")).scan;
      assert.equal(body.target.kind, "git_diff");
      assert.ok(body.target.snapshotDigest);
      assert.deepEqual(
        result,
        await command("recover-scan-results", { scanId }),
      );
      assert.deepEqual(result, invoke("recover-scan-results"));
    },
  );

test(
  "stopping a typed draft preserves its accepted checkpoint head",
  linux,
  async (t) => {
    const {
      scanDir,
      manifest,
      scanId,
      invoke,
      command,
      contract,
      repository,
      runWorkbench,
    } = await setup(t);
    await unlink(manifest);
    await unlink(join(scanDir, "findings.json"));
    const { finding } = await import("./scan-draft-fixture.ts");
    const { recordCodexSecurityScanDraftViaWorkbench } = await importSource(
      "src/artifact-scan-draft.ts",
    );
    await recordCodexSecurityScanDraftViaWorkbench(
      {
        root: scanDir,
        repoRoot: repository,
        scanId,
        layout: "scan",
        mode: "standard",
        scope: "fixture.py",
        status: "running",
        targetContract: contract,
        pluginRoot,
      },
      {
        scanId,
        complete: false,
        findings: [finding("typed", "fixture.py")],
        reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
      },
      runWorkbench,
    );
    const head = join(scanDir, "checkpoint-head.json");
    const original = await readFile(head);
    const result = invoke("fail-scan", { message: "interrupted" });
    assert.ok(result.scan?.sealManifestDigest);
    assert.equal(result.scan.findings.length, 1);
    assert.deepEqual(await readFile(head), original);
    assert.deepEqual(result, await command("recover-scan-results", { scanId }));
    assert.deepEqual(result, invoke("recover-scan-results"));
  },
);

test(
  "a stopped parent is sealed once and the Python reader verifies its evidence",
  linux,
  async (t) => {
    const { scanId, scanDir, manifest, invoke, command } = await setup(t);
    const result = invoke("fail-scan", { message: "interrupted" });
    assert.ok(
      result.scan?.sealManifestDigest,
      JSON.stringify(result.scan?.warnings ?? result),
    );
    assert.equal(result.scan.progress.status, "failed");
    assert.equal(result.scan.findings.length, 1);
    assert.equal(result.scan.resultsRecoveryNeeded, false);
    assert.deepEqual(result, await command("recover-scan-results", { scanId }));
    assert.deepEqual(result, invoke("recover-scan-results"));
    assert.throws(
      () => invoke("preserve-scan-results", { threadId: "other" }),
      /owning Codex thread/,
    );
    const sealed = await readFile(manifest);
    const { preservedSources } = JSON.parse(sealed.toString()).scan;
    await writeFile(join(scanDir, Object.keys(preservedSources)[0]!), "{}");
    assert.deepEqual(invoke("recover-scan-results"), { requiresPython: true });
    assert.deepEqual(await readFile(manifest), sealed);
  },
);

test(
  "refreshing a Python publication preserves triage and refuses recovery after cancellation",
  linux,
  async (t) => {
    const { db, scanId, invoke, command } = await setup(t);
    const result = await command("cancel-scan", { scanId });
    assert.ok(result.results.sealManifestDigest);
    const id = db
      .prepare("SELECT id FROM finding_occurrences WHERE scan_id=?")
      .get(scanId)!.id;
    db.prepare(
      "INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at) VALUES (?,'closed','false_positive','reviewed',?)",
    ).run(id, result.results.canceledAt);
    db.prepare("UPDATE scans SET completion_warnings_json=? WHERE id=?").run(
      JSON.stringify([
        "Saved scan evidence remains on disk; result publication needs follow-up: interrupted",
      ]),
      scanId,
    );
    assert.throws(
      () => invoke("recover-scan-results"),
      /Canceled scans cannot recover/,
    );
    const refreshed = invoke("preserve-scan-results");
    assert.deepEqual(refreshed.scan.warnings, []);
    assert.equal(
      db
        .prepare("SELECT note FROM finding_triage WHERE occurrence_id=?")
        .get(id)?.note,
      "reviewed",
    );
    assert.deepEqual(
      refreshed,
      await command("preserve-scan-results", { scanId }),
    );
  },
);

test(
  "an indexing error restores outputs while leaving a recoverable parent snapshot",
  linux,
  async (t) => {
    const { db, scanId, scanDir, manifest, invoke, command } = await setup(t);
    const original = await readFile(manifest);
    db.exec(
      "CREATE TRIGGER block_publication BEFORE INSERT ON scan_artifacts BEGIN SELECT RAISE(ABORT,'fixture'); END",
    );
    const result = invoke("fail-scan", { message: "stopped" });
    assert.equal(result.scan.progress.status, "failed");
    assert.equal(result.scan.sealManifestDigest, null);
    assert.equal(result.scan.resultsRecoveryNeeded, true);
    assert.deepEqual(await readFile(manifest), original);
    db.exec("DROP TRIGGER block_publication");
    await writeFile(join(scanDir, "findings.json"), '{"findings":[]}');
    const retry = invoke("recover-scan-results");
    assert.ok(retry.scan?.sealManifestDigest);
    assert.equal(retry.scan.findings.length, 1);
    assert.equal(retry.scan.resultsRecoveryNeeded, false);
    assert.deepEqual(retry, await command("preserve-scan-results", { scanId }));
  },
);
