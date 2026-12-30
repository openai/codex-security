import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { test } from "node:test";
import { parseJson } from "../src/helpers/json.ts";
import { importPluginSource } from "./import-module.ts";
import { bundledWorkbench, pipedWorkbench } from "./support/commands.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";

test("scan and finding lookups leave empty history uninitialized", async (t) => {
  const { state } = await createWorkbenchFixture(t);
  for (const action of ["get-scan", "list-findings"]) {
    const read = (scanId: string) => pipedWorkbench(state, action, { scanId });
    assert.throws(() => read("deadbeef"), /scan not found/);
    assert.throws(() => read("short"), /at least eight characters/);
    assert.equal(existsSync(state), false);
  }
  assert.throws(
    () => pipedWorkbench(state, "list-findings", { scanId: "short", limit: 0 }),
    /Invalid finding page filters or pagination/,
  );
  assert.equal(existsSync(state), false);
});

test("recipe, resume, comparison and import lookups leave empty history uninitialized", async (t) => {
  const { dispatchWorkbench } = await importPluginSource(
    "src/workbench/commands.ts",
  );
  const { command, state, targetPath } = await createWorkbenchFixture(t);
  const repository = targetPath;
  const read = (name: string, payload: object = { repository }) =>
    dispatchWorkbench(name, state, payload);
  const pairs = (afterScanId?: string) =>
    read("list-unmatched-scan-pairs", { repository, afterScanId });
  const compare = (beforeScanId: string) =>
    read("compare-scans", { beforeScanId, afterScanId: "feedbeef" });
  const empty = async () => {
    for (const name of ["get-scan-recipe", "get-cli-scan-resume"]) {
      const lookup = (scanId: string) => read(name, { scanId });
      await assert.rejects(lookup("deadbeef"), /scan not found/);
      await assert.rejects(lookup("short"), /at least eight characters/);
    }
    assert.deepEqual(await read("read-external-findings"), { findings: [] });
    assert.deepEqual(await read("list-external-imports"), { imports: [] });
    assert.deepEqual(await read("list-external-finding-publications"), {
      publications: [],
    });
    await assert.rejects(
      read("read-external-findings", { repository, importId: "missing" }),
      /Import does not exist/,
    );
    await assert.rejects(compare("deadbeef"), /scan not found/);
    await assert.rejects(compare("short"), /at least eight characters/);
    await assert.rejects(pairs("deadbeef"), /not a completed scan/);
    return pairs();
  };
  const fresh = await empty();
  assert.equal(fresh.scanCount, 0);
  assert.equal(existsSync(state), false);
  await command("database-info", {});
  assert.deepEqual(await empty(), fresh);
});

test(
  "scan context preserves running inputs and limits the workspace finding page",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { command, openDatabase, request, state, runWorkbench } =
      await createWorkbenchFixture(t);
    const { deepScan } = await command("begin-deep-scan", request);
    const id: string = deepScan.scanId;
    const { deepScan: other } = await command("begin-deep-scan", {
      ...request,
      threadId: "other",
      confirmedConcurrentScanId: id,
    });
    const scanId = id.slice(0, 12).toUpperCase();
    const db = openDatabase();

    db.prepare(
      `UPDATE scans SET investigation_policy='policy', user_context=?,
      cost_json='{"usage":{"tokens":9007199254740993}}', continuation_thread_id='continuation' WHERE id=?`,
    ).run("Before\0After", id);
    const running = parseJson(
      bundledWorkbench(state, "get-scan", { scanId }),
    ) as {
      investigationPolicy: string;
      scan: {
        userContext: string;
        continuationThreadId: string;
        usage: { tokens: bigint };
      };
    };
    assert.equal(running.investigationPolicy, "policy");
    assert.equal(running.scan.userContext, "Before\0After");
    assert.equal(running.scan.continuationThreadId, "continuation");
    assert.equal(running.scan.usage.tokens, 9007199254740993n);
    const text = await runWorkbench(
      ["get-scan", "--scan-id", scanId],
      undefined,
      "text",
    );
    assert.deepEqual(parseJson(text), running);

    const recipe = {
      target: { kind: "paths", paths: ["fixture.py"] },
      excludePaths: ["out"],
      scopeFilePaths: ["fixture.py"],
      _codexSecurityFileScopes: ["private"],
      _codexSecurityHostedScanId: "private",
    };
    db.prepare(
      `UPDATE scans SET status='complete', recipe_json=?, completed_scope_file_count=3
      WHERE id=?`,
    ).run(JSON.stringify(recipe), id);
    db.prepare(
      "UPDATE scan_progress SET scope_file_count=4 WHERE scan_id=?",
    ).run(id);
    const time = "2099-01-01T00:00:00Z";
    const insert = db.prepare(`
      INSERT INTO findings (id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
      VALUES (?,?,'rule','anchor',?,?)
    `);
    const occurrence = db.prepare(`
      INSERT INTO finding_occurrences
      (id,finding_id,scan_id,title,summary,severity,confidence,remediation,details_json,created_at)
      VALUES (?,?,?,'title','summary','medium','high','fix','{"rootCause":{"summary":"why"}}',?)
    `);
    for (let i = 0; i <= 20; i++) {
      const name = String(i).padStart(2, "0");
      insert.run(name, name, time, time);
      occurrence.run(name, name, id, time);
    }
    db.exec(`INSERT INTO finding_triage (occurrence_id,status,close_reason,note,updated_at)
      VALUES ('20','closed','false_positive','reviewed','2099-01-01T00:00:00.000000001Z')`);
    const { finding } = await command("get-finding", { occurrenceId: "20" });
    assert.equal(finding.occurrenceId, "20");
    assert.equal(finding.scanId, id);
    assert.equal(finding.triage.note, "reviewed");
    assert.equal(finding.rootCause.summary, "why");
    await assert.rejects(
      () => command("get-finding", { occurrenceId: "missing" }),
      /occurrence not found/,
    );
    // The requested extra finding and the coverage estimate belong only to
    // the top-level result. The workspace still shows a truncated first page.
    const page = await command("get-scan", {
      scanId,
      occurrenceId: " 20 ",
      includeCoverageDetails: true,
    });
    assert.equal(page.investigationPolicy, undefined);
    assert.deepEqual(page.recipe, {
      target: recipe.target,
      excludePaths: recipe.excludePaths,
      scopeFilePaths: recipe.scopeFilePaths,
    });
    assert.equal(page.scan.sourceFileCountEstimated, true);
    assert.equal(page.scan.findingsTruncated, false);
    assert.deepEqual(
      page.scan.findings.map(
        (row: { occurrenceId: string }) => row.occurrenceId,
      ),
      Array.from({ length: 21 }, (_, i) => String(i).padStart(2, "0")),
    );
    const { results } = page.workspace;
    assert.equal(results.sourceFileCountEstimated, undefined);
    assert.equal(results.findingsTruncated, true);
    assert.deepEqual(results.findings, page.scan.findings.slice(0, 20));
    db.prepare(
      "UPDATE scans SET updated_at='2000-01-01T00:00:00Z' WHERE id=?",
    ).run(other.scanId);
    // The coordinator still has a recent update even though its parent is idle.
    const { otherRunningDeepScans, scan } = await command("get-scan", {
      scanId,
    });
    assert.equal(scan.findingsTruncated, true);
    assert.deepEqual(scan.findings, results.findings);
    assert.deepEqual(
      otherRunningDeepScans.map((s: { scanId: string }) => s.scanId),
      [other.scanId],
    );
    db.prepare("UPDATE scans SET status='failed' WHERE id=?").run(other.scanId);
    db.exec("UPDATE finding_occurrences SET details_json='{}' WHERE id='20'");
    // Equal-length timestamps can sort backwards as text across historical formats.
    db.exec(`INSERT INTO finding_triage (occurrence_id,status,updated_at)
      VALUES ('00','open','20990101T000000.123Z'),('01','open','2099-12-01T00:00:00Z')`);
    const legacy = parseJson(
      bundledWorkbench(state, "get-scan", { scanId, occurrenceId: "20" }),
    ) as {
      scan: {
        findings: { occurrenceId: string; title: string }[];
        updatedAt: string;
      };
    };
    assert.equal(legacy.scan.updatedAt, "2099-12-01T00:00:00Z");
    assert.equal(
      legacy.scan.findings.find((row) => row.occurrenceId === "20")?.title,
      "title",
    );

    // Node 22 truncates plain SQLite TEXT at NUL. Never attach an occurrence
    // from a different scan whose stored ID starts with the requested UUID.
    const foreignId = id + "\0other";
    db.prepare(
      `INSERT INTO scans (id,workspace_id,target_id,target_path,
      target_revision,scope,mode,scan_dir,status,phase,started_at,created_at,updated_at)
      SELECT ?,workspace_id,target_id,target_path,target_revision,scope,mode,
        scan_dir || '-other',status,phase,started_at,created_at,updated_at
      FROM scans WHERE id=?`,
    ).run(foreignId, id);
    occurrence.run("foreign", "20", foreignId, time);
    assert.throws(
      () =>
        bundledWorkbench(
          state,
          "get-scan",
          { scanId: id, occurrenceId: "foreign" },
          { stdio: "pipe" },
        ),
      /does not belong/,
    );
  },
);
