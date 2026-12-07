import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { test } from "node:test";

const allowance = "retain native investigation time allowances";
const previewTime = "2026-01-01T12:34:56.123456Z";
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
import sys
sys.path[:] = [sys.argv[1]] + [path for path in sys.path if path]
import json
import test_workbench_setup_and_migrations as fixture

slot, allowance, timestamp, query = json.load(sys.stdin.buffer)
with fixture.historical_database(slot or 64) as db:
    prior = db.execute("SELECT applied_at FROM schema_migrations WHERE version = 63").fetchone()
    db.execute("ALTER TABLE scans ADD COLUMN investigation_policy TEXT")
    if slot is not None:
        fixture.record_migration(db, slot, allowance, timestamp)
    fixture.insert_historical_row(db, "workspaces", timestamp, id="legacy-workspace")
    fixture.insert_legacy_scan(db, timestamp, investigation_policy="saved policy")
    snapshots = []
    for _ in range(2):
        fixture.apply_migrations(db)
        snapshots.append([dict(row) for row in db.execute(query)])
    result = [prior[0] if prior else None, *snapshots]
    sys.stdout.buffer.write(json.dumps(result).encode())
`;
const python = process.env.PYTHON || "python";
const args = ["-B", "-X", "utf8", "-c", upgrade, import.meta.dirname];

for (const slot of [63, 64, 67, 73, null]) {
  // In the last layout a released reader replaced receipt 63 but kept the policy column.
  const layout = slot === null ? "replaced receipt" : `preview ${slot}`;
  test(`two workbench upgrades retain the allowance policy and repair receipts (${layout})`, () => {
    const input = JSON.stringify([slot, allowance, previewTime, snapshot]);
    const output = execFileSync(python, args, { input, encoding: "utf8" });
    const [priorTime, first, repeated] = JSON.parse(output);
    assert.equal(first.length, 1);
    const row = first[0];
    assert.equal(row.id, "legacy-scan");
    assert.equal(row.policy, "saved policy");
    assert.equal(row.gaps, 0);
    assert.equal(row.usage, "retain unverified Deep Scan worker attempts");
    assert.ok(Number.isFinite(Date.parse(row.usageTime)));
    if (slot !== 63) assert.equal(row.usageTime, priorTime);
    assert.equal(row.allowance, allowance);
    assert.ok(Number.isFinite(Date.parse(row.allowanceTime)));
    if (slot !== null) assert.equal(row.allowanceTime, previewTime);
    assert.deepEqual(repeated, first);
  });
}
