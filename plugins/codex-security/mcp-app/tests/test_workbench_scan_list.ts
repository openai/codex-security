import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join, sep } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { fixturePython } from "./support/python.ts";
import { bundledMcpUrl, importSource } from "./import-module.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";

const helper = fileURLToPath(bundledMcpUrl("helpers"));
type Filters = Record<string, string | number>;

test("Node and Python list the same unscoped scan history and pages", async (t) => {
  const { command, state, openDatabase, scanRoot, targetPath } =
    await createWorkbenchFixture(t);
  function list(payload: Filters) {
    return JSON.parse(
      execFileSync(process.execPath, [helper, "list-scans"], {
        input: JSON.stringify({ stateDirectory: state, payload }),
        encoding: "utf8",
      }),
    );
  }
  async function compare(filters: Filters, ids: string[]) {
    const result = list(filters);
    assert.deepEqual(
      result,
      await command("list-scans", filters),
      JSON.stringify(filters),
    );
    assert.deepEqual(
      result.scans.map((row: { scanId: string }) => row.scanId),
      ids,
    );
  }

  await compare({ limit: 2, offset: 1 }, []);
  assert.equal(existsSync(state), false);
  await command("database-info", {});
  const db = openDatabase();
  const root = join(scanRoot, "λ🐛");
  const earlier = "2025-12-31T23:00:00.1234567891Z";
  const later = "2026-01-01T00:00:00.1234567892+01:00";
  db.exec(
    "INSERT INTO workspaces (id,created_at,updated_at) VALUES ('w','then','then')",
  );
  db.prepare(
    `INSERT INTO security_targets (id,current_path,display_name,created_at,updated_at)
    VALUES ('target',?,'fixture','then','then')`,
  ).run(targetPath);
  const add =
    db.prepare(`INSERT INTO scans (id,workspace_id,target_id,target_path,
    target_revision,scope,mode,scan_dir,status,phase,started_at,created_at,updated_at)
    SELECT ?, 'w', id, current_path, 'rev', '.', 'standard', ?, ?, 'reporting', ?, ?, ?
    FROM security_targets WHERE id='target'`);
  add.run("active", root, "running", earlier, earlier, earlier);
  add.run("done", join(root, "child"), "complete", later, later, later);
  add.run("stopped", root + "-other", "failed", earlier, earlier, earlier);
  db.exec(`INSERT INTO scan_progress (scan_id,updated_at) SELECT id,updated_at FROM scans;
    INSERT INTO findings (id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
      VALUES ('f','fingerprint','rule','anchor','then','then');
    INSERT INTO finding_occurrences (id,finding_id,scan_id,title,summary,severity,confidence,remediation,created_at)
      VALUES ('occurrence','f','done','title','summary','high','high','fix','then');
    UPDATE scans SET canceled_at=started_at, cost_json='{"usd":2}' WHERE id='stopped';
    UPDATE scans SET mode='deep', name='test' || char(0) || 'scan',
      completed_at='2026-01-02T00:00:00Z', completion_warnings_json='["partial"]',
      recipe_json='{"_codexSecurityHostedScanId":"private"}',
      cost_json='{"cost":{"usd":1},"usage":{"totalTokens":3},"costObservedAt":"private"}'
      WHERE id='done';
    UPDATE scan_progress SET updated_at='2026-01-02T00:00:00Z',
      reportable_findings_count=1, review_items_total=7, review_items_completed=6
      WHERE scan_id='done'`);

  await compare({}, ["active", "done", "stopped"]);
  // Activity, then start time, must beat the ID tie-breaker before pagination.
  const dates = db.prepare(
    "UPDATE scans SET updated_at=?, started_at=? WHERE id='stopped'",
  );
  dates.run("2026-01-02T00:00:00.000001Z", earlier);
  await compare({ offset: 1, limit: 1 }, ["stopped"]);
  dates.run("2026-01-02T00:00:00Z", "2025-12-31T23:00:00.1234567893Z");
  await compare({ offset: 1, limit: 1 }, ["stopped"]);
  dates.run(earlier, earlier);
  await compare({ sort: "started_desc", limit: 2 }, ["done", "active"]);
  await compare({ sort: "started_asc", offset: 1 }, ["stopped", "done"]);
  await compare({ status: "failed" }, []);
  await compare({ status: "canceled" }, ["stopped"]);
  await compare({ scanId: "DONE", targetId: "target", mode: "deep" }, ["done"]);
  if (process.platform === "win32") {
    assert.deepEqual(list({ scanRoot: root }), { requiresPython: true });
  } else {
    await compare({ scanRoot: root }, ["active", "done"]);
  }

  db.prepare(
    "INSERT INTO workspaces (id,target_path,created_at,updated_at) VALUES ('other',?,'then','then')",
  ).run(join(targetPath, "unscanned"));
  db.exec("UPDATE scans SET target_id=NULL WHERE id='done'");
  assert.deepEqual(list({ targetId: "target" }), { requiresPython: true });
  await command("database-info", {});
  await compare({ targetId: "target", status: "complete" }, ["done"]);

  // Folder ties use newest start first in both directions, regardless of parent path.
  const folder = db.prepare("UPDATE scans SET target_path=? WHERE id=?");
  folder.run(join(targetPath, "a", "Straße"), "active");
  folder.run(join(targetPath, "b", "STRASSE"), "done");
  folder.run(join(targetPath, "z", "zzz") + sep, "stopped");
  db.exec(`UPDATE scans SET name=name || '%' WHERE id='done';
    UPDATE scans SET scope='ΟΣ' WHERE id='active';
    UPDATE scans SET target_summary='ος' WHERE id='stopped'`);
  await compare({ sort: "name_asc" }, ["stopped", "done", "active"]);
  await compare({ sort: "name_desc" }, ["done", "active", "stopped"]);
  await compare({ query: "strasse", sort: "name_desc", offset: 1, limit: 1 }, [
    "active",
  ]);
  await compare({ query: "\u0085%\u3000" }, ["done"]); // Literal % after the NUL.
  await compare({ query: "οσ" }, ["active", "stopped"]);
  await compare({ query: "STANDARD" }, ["active", "stopped"]);
  assert.deepEqual(list({ query: "\u1c89" }), { requiresPython: true });
  folder.run(join(targetPath, "\u1c89"), "stopped");
  assert.deepEqual(list({ sort: "name_desc", limit: 1 }), {
    requiresPython: true,
  });
  assert.deepEqual(list({ query: "unmatched" }), { requiresPython: true });

  db.exec(
    "UPDATE scans SET started_at='2026-01-01T00:00:00+01:00:00.500000' WHERE id='done'",
  );
  assert.deepEqual(list({ sort: "started_desc", limit: 1 }), {
    requiresPython: true,
  });
  db.exec("UPDATE scans SET updated_at=started_at WHERE id='done'");
  assert.deepEqual(list({ scanId: "done" }), { requiresPython: true });
});

test("native search folding agrees with Python's Unicode table", async () => {
  const { caseFold } = (await importSource(
    "src/workbench/scan-text.ts",
  )) as typeof import("../src/workbench/scan-text.ts");
  const mappings = JSON.parse(
    execFileSync(
      fixturePython,
      [
        "-I",
        "-c",
        "import json; print(json.dumps({ord(c): c.casefold() for c in map(chr, range(0x110000)) if c != c.casefold()}))",
      ],
      { encoding: "utf8" },
    ),
  );
  for (let point = 0; point <= 0x10ffff; point++) {
    const value = String.fromCodePoint(point);
    const folded = caseFold(value);
    if (folded !== undefined && folded !== (mappings[point] ?? value))
      assert.fail(`Case folding differs at U+${point.toString(16)}`);
  }
});
