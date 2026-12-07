import assert from "node:assert/strict";
import { test } from "node:test";
import {
  historicalTime,
  pythonUpgradeSnapshots,
} from "./support/python-upgrade-snapshots.ts";

const allowance = "retain native investigation time allowances";
const previewTime = "2026-01-01T12:34:56.123456Z";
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

for (const slot of [63, 64, 67, 73, null]) {
  // In the last layout a released reader replaced receipt 63 but kept the policy column.
  const layout = slot === null ? "replaced receipt" : `preview ${slot}`;
  test(`two workbench upgrades retain the allowance policy and repair receipts (${layout})`, () => {
    const receipt =
      slot === null
        ? ""
        : `INSERT INTO schema_migrations VALUES (${slot}, '${allowance}', '${previewTime}');`;
    const through = (slot ?? 64) - 1;
    const [first, repeated] = pythonUpgradeSnapshots(
      [[through, seed + receipt]],
      snapshot,
      2,
    );
    assert.equal(first.length, 1);
    const row = first[0];
    assert.equal(row.id, "legacy-scan");
    assert.equal(row.policy, "saved policy");
    assert.equal(row.gaps, 0);
    assert.equal(row.usage, "retain unverified Deep Scan worker attempts");
    assert.ok(Number.isFinite(Date.parse(String(row.usageTime))));
    if (slot !== 63) assert.equal(row.usageTime, historicalTime);
    assert.equal(row.allowance, allowance);
    assert.ok(Number.isFinite(Date.parse(String(row.allowanceTime))));
    if (slot !== null) assert.equal(row.allowanceTime, previewTime);
    assert.deepEqual(repeated, first);
  });
}
