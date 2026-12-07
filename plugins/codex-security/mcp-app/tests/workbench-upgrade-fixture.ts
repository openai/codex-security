import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { fixturePython } from "./support/python.ts";

type Upgrade = {
  seeds: [through: number, sql: string][];
  checks: [sql: string, expected: (string | null)[]][];
};
const timestamp = "2026-01-01T00:00:00Z";

export function pythonMigrations(
  paths: string[],
  upgrade: Upgrade = { seeds: [], checks: [] },
) {
  const script = `
import json, sqlite3, sys
from contextlib import closing

sys.path.insert(0, sys.argv[1])
import workbench_db as db

upgrade = json.loads(sys.argv[2])
for path in sys.argv[3:]:
    with closing(sqlite3.connect(path)) as database, database:
        database.row_factory = sqlite3.Row
        database.execute("PRAGMA foreign_keys = ON")
        for through, seed in upgrade["seeds"]:
            selected = tuple(m for m in db.MIGRATIONS if m[0] <= through)
            db.apply_schema_migrations(database, selected, lambda: "${timestamp}", db.backfill_security_targets)
            database.executescript(seed)
        db.apply_migrations(database)
        for sql, expected in upgrade["checks"]:
            rows = [list(row) for row in database.execute(sql, expected)]
            if rows != [[*expected, 1]]:
                raise AssertionError((sql, expected, rows))
`;
  const scripts = fileURLToPath(new URL("../../scripts", import.meta.url));
  const args = [scripts, JSON.stringify(upgrade), ...paths];
  execFileSync(fixturePython, ["-I", "-B", "-c", script, ...args]);
}

const legacyRows = `
  INSERT INTO findings (id, fingerprint, rule_id, identity_anchor, created_at, updated_at)
  VALUES ('service', 'service', 'rule', 'anchor', '${timestamp}', '${timestamp}'),
         ('local', 'local', 'rule', 'anchor', '${timestamp}', '${timestamp}');
  INSERT INTO finding_embeddings VALUES ('service', 'synthetic', '[1, 0]');
`;
const localRow =
  "INSERT INTO finding_embeddings VALUES ('local', 'synthetic', '[0, 1]', 'cached-input')";

function selectEmbedding(table: string) {
  // Compare in SQLite too because Node 22.13 truncates TEXT at embedded NULs.
  const columns = "finding_id, model, vector_json, cache_key";
  return `SELECT ${columns}, (${columns}) IS (?, ?, ?, ?) AS matches FROM ${table}`;
}

export const embeddingUpgrade: Upgrade = {
  seeds: [
    [43, legacyRows],
    [44, localRow],
  ],
  checks: [
    [
      selectEmbedding("finding_embeddings"),
      ["service", "synthetic", "[1, 0]", null],
    ],
    [
      selectEmbedding("local_finding_embeddings"),
      ["local", "synthetic", "[0, 1]", "cached-input"],
    ],
  ],
};
