import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { join, sep } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";

test("unscoped history filters and orders scans before pagination", async (t) => {
  const {
    command,
    state,
    openDatabase,
    scanRoot,
    targetPath,
    compareScanList: compare,
  } = await createWorkbenchFixture(t);
  assert.deepEqual(
    (await command("list-scans", { limit: 2, offset: 1 })).scans,
    [],
  );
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
    UPDATE scans SET canceled_at=started_at, cost_json='{"usd":2}' WHERE id='stopped';
    UPDATE scans SET mode='deep', name='test' || char(0) || 'scan',
      completed_at='2026-01-02T00:00:00Z', completion_warnings_json='["partial"]',
      recipe_json='{"_codexSecurityHostedScanId":"invisible-test-metadata"}',
      cost_json='{"cost":{"usd":1},"usage":{"totalTokens":3},"costObservedAt":"invisible-test-metadata"}'
      WHERE id='done';
    UPDATE scan_progress SET updated_at='2026-01-02T00:00:00Z' WHERE scan_id='done'`);

  const [, done, stopped] = await compare({}, ["active", "done", "stopped"]);
  assert.deepEqual(done.warnings, ["partial"]);
  assert.deepEqual(done.cost, { usd: 1 });
  assert.deepEqual(stopped.cost, { usd: 2 });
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
  await compare({ targetId: "target", mode: "deep" }, ["done"]);
  await compare({ scanRoot: root }, ["active", "done"]);

  db.prepare(
    "INSERT INTO workspaces (id,target_path,created_at,updated_at) VALUES ('other',?,'then','then')",
  ).run(join(targetPath, "unscanned"));
  const detach = db.prepare("UPDATE scans SET target_id=NULL WHERE id='done'");
  detach.run();
  await compare({ targetId: "target" }, ["active", "done", "stopped"]);
  detach.run();
  await compare({ targetId: "unrelated" }, []);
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
  const { scans } = await command("list-scans", { query: "\u0085%\u3000" });
  assert.deepEqual(
    scans.map((row: { name: string }) => row.name),
    ["test\0scan%"],
  );
  assert.ok(!JSON.stringify(scans).includes("invisible-test-metadata"));
  await compare({ query: "οσ" }, ["active", "stopped"]);
  await compare({ query: "STANDARD" }, ["active", "stopped"]);
  await compare({ query: "\u1c89" }, []);
  folder.run(join(targetPath, "\u1c89"), "stopped");
  await compare({ query: "\u1c89" }, ["stopped"]);
  await compare({ sort: "name_desc", limit: 1 }, ["stopped"]);
  folder.run(join(targetPath, "レポート".normalize("NFD")), "stopped");
  await compare({ query: "レポート" }, ["stopped"]);

  db.exec(
    "UPDATE scans SET started_at='2026-01-01T00:00:00+01:00:00.500000' WHERE id='done'",
  );
  // Fractional offset seconds put "done" before both other starts, even
  // though its local clock reads midnight.
  await compare({ sort: "started_desc", limit: 1 }, ["active"]);
  db.exec("UPDATE scans SET updated_at=started_at WHERE id='done'");
  await compare({ scanId: "DONE" }, ["done"]);

  // Progress can be newer even when both instants round to the same millisecond.
  db.prepare("UPDATE scans SET started_at=?, updated_at=?").run(
    earlier,
    earlier,
  );
  db.prepare(
    "UPDATE scan_progress SET updated_at=CASE WHEN scan_id='stopped' THEN ? ELSE ? END",
  ).run(later, earlier);
  await compare({ limit: 2 }, ["active", "stopped"]);
});

test("search folds Unicode without locale or context dependent casing", async () => {
  const { caseFold } = (await importSource(
    "src/workbench/scan-text.ts",
  )) as typeof import("../src/workbench/scan-text.ts");
  assert.equal(caseFold("Straße ẞ ﬂ"), "strasse ss fl");
  assert.equal(caseFold("ΟΣ ος οσ"), "οσ οσ οσ");
  assert.equal(caseFold("I İ ı"), "i i\u0307 ı");
  assert.equal(caseFold("Ꭰ ꭰ"), "Ꭰ Ꭰ");
});
