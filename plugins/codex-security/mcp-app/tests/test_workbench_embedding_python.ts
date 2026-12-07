import { DatabaseSync } from "node:sqlite";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { fixturePython } from "./support/python.ts";
import { applyMigrations, migrations } from "../src/workbench/migrations.ts";

const timestamp = "2026-01-01T00:00:00Z";
const legacy = `
  INSERT INTO findings (id, fingerprint, rule_id, identity_anchor, created_at, updated_at)
  VALUES ('service', 'service', 'rule', 'anchor', '${timestamp}', '${timestamp}'),
         ('local', 'local', 'rule', 'anchor', '${timestamp}', '${timestamp}');
  INSERT INTO finding_embeddings VALUES ('service', 'synthetic', '[1, 0]');
`;
const cached =
  "INSERT INTO finding_embeddings VALUES ('local', 'synthetic', '[0, 1]', 'cached-input')";
const seeds = [
  [43, legacy],
  [44, cached],
] as const;

const fields = "finding_id, model, vector_json, cache_key";
const query = `SELECT json_group_array(json_array(cache, ${fields})) AS vectors FROM (
  SELECT 'local' AS cache, ${fields} FROM local_finding_embeddings
  UNION ALL SELECT 'service', ${fields} FROM finding_embeddings ORDER BY cache
)`;
const expected = [
  ["local", "local", "synthetic", "[0, 1]", "cached-input"],
  ["service", "service", "synthetic", "[1, 0]", null],
];

test("Node migrations separate cached local vectors from legacy service vectors", (t) => {
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  for (const [version, seed] of seeds) {
    applyMigrations(
      db,
      migrations.filter((m) => m.version <= version),
    );
    db.exec(seed);
  }
  applyMigrations(db);
  const vectors = db.prepare(query).get()!.vectors;
  assert.deepEqual(JSON.parse(String(vectors)), expected);
});

test("Python migrations separate cached local vectors from legacy service vectors", () => {
  const script = `
import json, sqlite3, sys
from contextlib import closing
sys.path.insert(0, sys.argv[1])
import workbench_db as db

with closing(sqlite3.connect(":memory:")) as connection:
    connection.row_factory = sqlite3.Row
    for through, seed in json.load(sys.stdin):
        selected = tuple(m for m in db.MIGRATIONS if m[0] <= through)
        db.apply_schema_migrations(connection, selected, lambda: "${timestamp}", db.backfill_security_targets)
        connection.executescript(seed)
    db.apply_migrations(connection)
    print(connection.execute(sys.argv[2]).fetchone()[0])
`;
  const scripts = fileURLToPath(new URL("../../scripts", import.meta.url));
  const args = ["-I", "-B", "-c", script, scripts, query];
  const input = JSON.stringify(seeds);
  const rows = execFileSync(fixturePython, args, { input, encoding: "utf8" });
  assert.deepEqual(JSON.parse(rows), expected);
});
