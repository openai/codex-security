import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { fixturePython } from "./support/python.ts";

const allowance = "retain native investigation time allowances";
const previewTime = "2026-01-01T12:34:56.123456Z";
const originalTime = "2025-12-01T00:00:00Z";
const seed = `
  ALTER TABLE scans ADD COLUMN investigation_policy TEXT;
  INSERT INTO workspaces (id, created_at, updated_at)
    VALUES ('workspace', '${previewTime}', '${previewTime}');
  INSERT INTO scans (id, workspace_id, target_path, target_revision, scope, mode, scan_dir,
                     status, phase, started_at, created_at, updated_at, investigation_policy)
    VALUES ('legacy-scan', 'workspace', '/legacy/target', 'revision', '.', 'standard', '/legacy/scan',
            'running', 'discovery', '${previewTime}', '${previewTime}', '${previewTime}', 'saved policy');
`;
const snapshot = `
  SELECT scans.id, investigation_policy AS policy,
         usage.name AS usage, usage.applied_at AS usageTime,
         allowance.name AS allowance, allowance.applied_at AS allowanceTime,
         (SELECT count(worker_usage_gap) FROM deep_scan_runs) AS gaps
  FROM scans
  JOIN schema_migrations usage ON usage.version = 63
  JOIN schema_migrations allowance ON allowance.version = 81
`;

const upgrade = `
import json, sqlite3, sys
from contextlib import closing
sys.path.insert(0, sys.argv[1])
import workbench_db as workbench

before, seed, query = json.load(sys.stdin)
history = tuple(m for m in workbench.MIGRATIONS if m[0] < before)
with closing(sqlite3.connect(":memory:")) as db:
    db.row_factory = sqlite3.Row
    workbench.apply_schema_migrations(db, history, lambda: "${originalTime}", workbench.backfill_security_targets)
    db.executescript(seed)
    snapshots = []
    for _ in range(2):
        workbench.apply_migrations(db)
        snapshots.append([dict(row) for row in db.execute(query)])
    print(json.dumps(snapshots))
`;
const scripts = fileURLToPath(new URL("../../scripts", import.meta.url));
const args = ["-I", "-B", "-c", upgrade, scripts];

for (const slot of [63, 64, 67, 73, null]) {
  // In the last layout a released reader replaced receipt 63 but kept the policy column.
  const layout = slot === null ? "replaced receipt" : `preview ${slot}`;
  test(`two workbench upgrades retain the allowance policy and repair receipts (${layout})`, () => {
    const receipt =
      slot === null
        ? ""
        : `INSERT INTO schema_migrations VALUES (${slot}, '${allowance}', '${previewTime}');`;
    const input = JSON.stringify([slot ?? 64, seed + receipt, snapshot]);
    const output = execFileSync(fixturePython, args, {
      input,
      encoding: "utf8",
    });
    const [first, repeated] = JSON.parse(output);
    assert.equal(first.length, 1);
    const row = first[0];
    assert.equal(row.id, "legacy-scan");
    assert.equal(row.policy, "saved policy");
    assert.equal(row.gaps, 0);
    assert.equal(row.usage, "retain unverified Deep Scan worker attempts");
    assert.ok(Number.isFinite(Date.parse(row.usageTime)));
    if (slot !== 63) assert.equal(row.usageTime, originalTime);
    assert.equal(row.allowance, allowance);
    assert.ok(Number.isFinite(Date.parse(row.allowanceTime)));
    if (slot !== null) assert.equal(row.allowanceTime, previewTime);
    assert.deepEqual(repeated, first);
  });
}
