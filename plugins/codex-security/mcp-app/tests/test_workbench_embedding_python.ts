import { DatabaseSync } from "node:sqlite";
import assert from "node:assert/strict";
import { test } from "node:test";
import { historicalTime, pythonUpgrade } from "./support/python-upgrade.ts";
import { applyMigrations, migrations } from "../src/workbench/migrations.ts";

const legacy = `
  INSERT INTO findings (id, fingerprint, rule_id, identity_anchor, created_at, updated_at)
  VALUES ('service', 'service', 'rule', 'anchor', '${historicalTime}', '${historicalTime}'),
         ('local', 'local', 'rule', 'anchor', '${historicalTime}', '${historicalTime}');
  INSERT INTO finding_embeddings VALUES ('service', 'synthetic', '[1, 0]');
`;
const cached =
  "INSERT INTO finding_embeddings VALUES ('local', 'synthetic', '[0, 1]', 'cached-input')";
const seeds = [
  [43, legacy],
  [44, cached],
] as const;

// Node 22.13 truncates TEXT at embedded NULs, so check those inside SQLite.
const fields = `finding_id, model, vector_json, cache_key,
  instr(finding_id || model || vector_json || coalesce(cache_key, ''), char(0)) AS nul`;
const query = `SELECT 'local' AS cache, ${fields} FROM local_finding_embeddings
  UNION ALL SELECT 'service', ${fields} FROM finding_embeddings ORDER BY cache`;
const expected = [
  ["local", "local", "synthetic", "[0, 1]", "cached-input", 0],
  ["service", "service", "synthetic", "[1, 0]", null, 0],
];

test("Node migrations separate cached local vectors from legacy service vectors", (t) => {
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  for (const [version, seed] of seeds) {
    const selected = migrations.filter((item) => item.version <= version);
    applyMigrations(db, selected);
    db.exec(seed);
  }
  for (let pass = 0; pass < 2; pass++) {
    applyMigrations(db);
    assert.deepEqual(db.prepare(query).all().map(Object.values), expected);
  }
});

test("Python migrations separate cached local vectors from legacy service vectors", () => {
  assert.deepEqual(pythonUpgrade(seeds, query).map(Object.values), expected);
});
