import assert from "node:assert/strict";
import { hash, randomUUID } from "node:crypto";
import {
  mkdir,
  readFile,
  readdir,
  stat,
  unlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import {
  pluginRoot,
  createWorkbenchFixture,
} from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";
const { completionCommand } = (await importSource(
  "src/workbench/scan-completion.ts",
)) as typeof import("../src/workbench/scan-completion");
const linux = { skip: process.platform !== "linux" };

for (const reportable of [0, 1]) {
  const name = `scoped completion indexes all findings once and reports ${reportable}`;
  test(name, linux, async (t) => {
    const {
      targetPath: repository,
      state,
      scanRoot,
      command,
      openDatabase,
    } = await createRepositoryHistory(t);
    const scanDir = join(scanRoot, "standard");
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    const { scanId, contract } = await command(
      "register-cli-scan",
      { repository, scanDir, registrationJsonStdin: true },
      JSON.stringify({
        recipe: {
          repository,
          config: {},
          mode: "standard",
          target: { kind: "paths", paths: ["fixture.py"] },
        },
        surface: "sdk",
      }),
    );
    const db = openDatabase();
    const native = async (
      command: "complete-scan" | "prepare-scan-completion",
      extra = {},
    ) =>
      completionCommand(db, state, command, { scanId, ...extra }, pluginRoot);
    const { findings } = JSON.parse(
      await readFile(
        join(pluginRoot, "examples/completed-scan/findings.json"),
        "utf8",
      ),
    );
    findings[0].locations[0].path = "fixture.py";
    const info = structuredClone(findings[0]);
    info.identity.anchor = "informational";
    info.severity.level = "informational";
    findings.splice(reportable, 1, info);
    const manifest = join(scanDir, "scan-manifest.json");
    await writeFile(
      join(scanDir, "findings.json"),
      JSON.stringify({ findings }),
    );
    await writeFile(
      manifest,
      JSON.stringify({
        scan: {
          target: { kind: contract.target.allowedKinds[0] },
          scope: { includePaths: ["fixture.py"], excludePaths: [] },
          mode: "scoped_path",
          reviewState: { surfaces: [], deferred: [] },
        },
      }),
    );
    await writeFile(
      join(scanDir, "scoped-source-input.receipt.json"),
      JSON.stringify({ scanId, repository, count: 3 }),
    );
    await assert.rejects(
      native("complete-scan", { claimToken: randomUUID() }),
      /another continuation/,
    );
    assert.ok(!(await readdir(scanDir)).includes("checkpoints"));
    const scopes = db
      .prepare("SELECT source_scopes_json FROM scans WHERE id=?")
      .get(scanId)!.source_scopes_json;
    const setScopes = db.prepare(
      "UPDATE scans SET source_scopes_json=? WHERE id=?",
    );
    setScopes.run(null, scanId);
    const draft = await readFile(manifest);
    assert.deepEqual(await native("complete-scan"), { requiresPython: true });
    assert.deepEqual(await readFile(manifest), draft);
    assert.ok(!(await readdir(scanDir)).includes("checkpoints"));
    assert.equal(
      db.prepare("SELECT status FROM scans WHERE id=?").get(scanId)!.status,
      "running",
    );
    setScopes.run(scopes, scanId);
    // A recurrence can require legacy timestamp parsing even when the
    // running scan has no indexed occurrences of its own yet.
    const { deriveFindingIdentity } = await importSource(
      "src/contract-values.ts",
    );
    const previous = deriveFindingIdentity(
      "previous",
      contract.target.targetId,
      findings[0].ruleId,
      findings[0].identity,
    );
    db.exec(`INSERT INTO workspaces(id,created_at,updated_at) VALUES ('history','then','then');
      INSERT INTO scans (id,workspace_id,target_path,target_revision,scope,mode,scan_dir,status,phase,started_at,created_at,updated_at)
        VALUES ('previous','history','/saved','r','.','standard','previous','complete','reporting','2026-01-01T00:00:00+0000','then','then');`);
    db.prepare(
      `INSERT INTO findings(id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
      VALUES(?,?,?,?,'then','then')`,
    ).run(
      previous.findingId,
      previous.fingerprints.primary,
      findings[0].ruleId,
      findings[0].identity.anchor,
    );
    db.prepare(
      `INSERT INTO finding_occurrences(id,finding_id,scan_id,title,summary,severity,confidence,remediation,created_at)
      VALUES(?,?,'previous','title','summary','high','high','fix','then')`,
    ).run(previous.occurrenceId, previous.findingId);
    assert.deepEqual(await native("complete-scan"), { requiresPython: true });
    assert.deepEqual(await readFile(manifest), draft);
    assert.ok(!(await readdir(scanDir)).includes("checkpoints"));
    assert.equal(
      db.prepare("SELECT status FROM scans WHERE id=?").get(scanId)!.status,
      "running",
    );
    db.exec(
      "DELETE FROM finding_occurrences WHERE scan_id='previous'; DELETE FROM scans WHERE id='previous'; DELETE FROM workspaces WHERE id='history'",
    );
    db.prepare("DELETE FROM findings WHERE id=?").run(previous.findingId);
    await writeFile(join(repository, "fixture.py"), "print('changed')");
    const prepared = await native("prepare-scan-completion");
    assert.ok("scan" in prepared);
    assert.equal(prepared.scan.progress.status, "running");
    assert.match(
      prepared.targetWarnings.join(" "),
      /Working-tree contents changed/,
    );
    const sealed = await readFile(manifest);
    const report = join(scanDir, "report.md");
    await unlink(report);
    await writeFile(manifest, sealed.toString().trimEnd());
    await assert.rejects(native("complete-scan"), /canonical manifest/);
    await assert.rejects(stat(report), { code: "ENOENT" });
    await writeFile(manifest, sealed);
    const { preservedSources } = JSON.parse(sealed.toString()).scan;
    assert.equal(Object.keys(preservedSources).length, 3);
    for (const [name, digest] of Object.entries(preservedSources))
      assert.equal(hash("sha256", await readFile(join(scanDir, name))), digest);
    const completed = await native("complete-scan", {
      threadId: "owner",
      turnId: "last-turn",
    });
    assert.ok("scan" in completed);
    assert.equal(completed.scan.progress.status, "complete");
    assert.equal(completed.scan.findings.length, 1 + reportable);
    assert.partialDeepStrictEqual(completed.scan.progress, {
      candidates: { reportable },
    });
    const report = await readFile(join(scanDir, "report.md"), "utf8");
    assert.ok(report.includes(`| Reportable findings | ${reportable} |`));
    assert.equal(
      db
        .prepare("SELECT completed_scope_file_count FROM scans WHERE id=?")
        .get(scanId)?.completed_scope_file_count,
      3,
    );
    assert.deepEqual(await native("complete-scan"), completed);
    assert.deepEqual(completed, await command("complete-scan", { scanId }));
    // Legacy prices have no timestamp even when their token reading is newer.
    const cost = {
      inputTokens: 8,
      outputTokens: 2,
      cachedInputTokens: 0,
      cacheWriteInputTokens: 0,
    };
    const price = (estimatedUsd: number, observedAt: string) =>
      JSON.stringify({
        cost: { ...cost, estimatedUsd, model: "fixture" },
        usage: {
          ...cost,
          source: "codex_runtime",
          coverage: "complete",
          observedAt,
          totalTokens: 10,
          reasoningOutputTokens: 0,
          threadCount: 1,
        },
      });
    const stored = price(2, "2026-01-02T00:00:00Z");
    const costJson = price(1, "2026-01-01T00:00:00Z");
    const reset = () =>
      db.prepare("UPDATE scans SET cost_json=? WHERE id=?").run(stored, scanId);
    reset();
    const reference = await command("complete-scan", { scanId, costJson });
    reset();
    const repriced = await native("complete-scan", { costJson });
    assert.equal(reference.scan.cost.estimatedUsd, 1);
    assert.deepEqual(repriced, reference);
    await writeFile(manifest, Buffer.concat([sealed, Buffer.from(" ")]));
    await assert.rejects(native("complete-scan"), /changed after completion/);
  });
}

test(
  "budget exhaustion binds terminal discovery and refuses out-of-scope ledger locations",
  linux,
  async (t) => {
    const {
      targetPath: repository,
      state,
      request,
      command,
      openDatabase,
    } = await createWorkbenchFixture(t);
    const {
      deepScan: { scanId, scanDir },
    } = await command("begin-deep-scan", request);
    const db = openDatabase();
    db.prepare("UPDATE scans SET recipe_json=? WHERE id=?").run(
      JSON.stringify({
        repository,
        target: { kind: "repository", paths: [] },
        mode: "deep",
        maxCostUsd: 1,
      }),
      scanId,
    );
    const discovery = join(scanDir, "artifacts", "02_discovery");
    db.prepare(
      "UPDATE deep_scan_runs SET status='succeeded', terminal_reason='saturated',manifest_path=? WHERE scan_id=?",
    ).run(join(discovery, "discovery.json"), scanId);
    await mkdir(discovery, { recursive: true });
    await writeFile(join(discovery, "in_scope_files.txt"), "./fixture.py\n");
    const ledger = join(discovery, "candidate_ledger.jsonl");
    const record = (path: string) =>
      JSON.stringify({
        candidate_id: "test",
        locations: [{ path }],
        summary: "Missing validation",
        evidence: "A statement.",
      });
    const costJson = JSON.stringify({
      model: "test",
      inputTokens: 1,
      cacheWriteInputTokens: 0,
      cachedInputTokens: 0,
      outputTokens: 1,
      estimatedUsd: 2,
    });
    const native = async () =>
      completionCommand(
        db,
        state,
        "complete-budget-exhausted-scan",
        { scanId, costJson },
        pluginRoot,
      );
    await writeFile(ledger, record("other.py"));
    await assert.rejects(native(), /in-scope inventory/);
    assert.ok(!(await readdir(scanDir)).includes("scan-manifest.json"));
    await writeFile(ledger, record("fixture.py"));
    const completed = await native();
    assert.ok("scan" in completed);
    assert.equal(completed.scan.progress.status, "complete");
    const row = db
      .prepare("SELECT finalized_review_json FROM scans WHERE id=?")
      .get(scanId)!;
    assert.equal(
      JSON.parse(String(row.finalized_review_json)).deferred[0].candidateId,
      "test",
    );
    assert.deepEqual(completed, await command("complete-scan", { scanId }));
  },
);

test(
  "first accepted typed draft retains its head and source observation times",
  linux,
  async (t) => {
    const {
      targetPath: repository,
      state,
      scanRoot,
      command,
      openDatabase,
      runWorkbench,
    } = await createWorkbenchFixture(t);
    const { finding } = await import("./scan-draft-fixture.ts");
    const { recordCodexSecurityScanDraftViaWorkbench } = await importSource(
      "src/artifact-scan-draft.ts",
    );
    const scanDir = join(scanRoot, "typed");
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    const { scanId, contract } = await command(
      "register-cli-scan",
      { repository, scanDir, registrationJsonStdin: true },
      JSON.stringify({
        recipe: {
          repository,
          config: {},
          mode: "standard",
          target: { kind: "repository", paths: [] },
        },
        surface: "sdk",
      }),
    );
    await recordCodexSecurityScanDraftViaWorkbench(
      {
        root: scanDir,
        repoRoot: repository,
        scanId,
        layout: "scan",
        mode: "standard",
        scope: ".",
        status: "running",
        targetRevision: "unversioned",
        targetContract: contract,
        pluginRoot,
      },
      {
        scanId,
        complete: true,
        findings: [finding("typed", "fixture.py")],
        reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
      },
      runWorkbench,
    );
    const db = openDatabase();
    const files = await readdir(join(scanDir, "checkpoints"));
    const head = await readFile(join(scanDir, "checkpoint-head.json"));
    const extra = join(scanDir, "checkpoints", "0".repeat(64) + ".json");
    await writeFile(extra, "{}");
    const complete = async () =>
      completionCommand(db, state, "complete-scan", { scanId }, pluginRoot);
    assert.deepEqual(await complete(), { requiresPython: true });
    assert.ok(!(await readdir(scanDir)).includes("checkpoint-heads"));
    await unlink(extra);
    const denied = process.getuid?.() !== 0;
    if (denied)
      await writeFile(join(repository, "unreadable.txt"), "changed", {
        mode: 0,
      });
    const completed = await complete();
    assert.ok("scan" in completed);
    if (denied)
      assert.deepEqual(completed.targetWarnings, [
        "Could not verify the scan target after scanning: Could not read local file: unreadable.txt; results were saved for the original revision or snapshot.",
      ]);
    assert.deepEqual(
      await readFile(join(scanDir, "checkpoint-head.json")),
      head,
    );
    const { scan } = JSON.parse(
      await readFile(join(scanDir, "scan-manifest.json"), "utf8"),
    );
    const [name] = await readdir(join(scanDir, "source-order"));
    const { parentContext, sources } = JSON.parse(
      await readFile(join(scanDir, "source-order", name), "utf8"),
    );
    assert.equal(scan.preservedCheckpointHeads["."], parentContext.head);
    const reference = JSON.parse(
      await readFile(join(scanDir, parentContext.head), "utf8"),
    );
    assert.equal(reference.checkpoint, JSON.parse(head.toString()).checkpoint);
    for (const file of files) {
      const path = "checkpoints/" + file;
      assert.equal(
        sources[path].observedAtNs,
        String((await stat(join(scanDir, path), { bigint: true })).mtimeNs),
      );
      assert.equal(scan.preservedSources[path], sources[path].digest);
    }
    assert.deepEqual(completed, await command("complete-scan", { scanId }));
  },
);
