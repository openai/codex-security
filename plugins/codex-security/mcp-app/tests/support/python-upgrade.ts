import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { fixturePython } from "./python.ts";

export const historicalTime = "2026-01-01T00:00:00.654321Z";
const scripts = resolve(import.meta.dirname, "../../../scripts");
const program = `
import json, sqlite3, sys
from contextlib import closing
sys.path.insert(0, sys.argv[1])
import workbench_db as workbench

seeds, query = json.load(sys.stdin)
with closing(sqlite3.connect(":memory:")) as db:
    db.row_factory = sqlite3.Row
    for through, sql in seeds:
        history = tuple(m for m in workbench.MIGRATIONS if m[0] <= through)
        workbench.apply_schema_migrations(db, history, lambda: "${historicalTime}", workbench.backfill_security_targets)
        db.executescript(sql)
    def upgrade():
        workbench.apply_migrations(db)
        return [dict(row) for row in db.execute(query)]
    print(json.dumps([upgrade(), upgrade()]))
`;

type Seed = readonly [through: number, sql: string];
type Row = Record<string, string | number | null>;

export function pythonUpgrade(seeds: readonly Seed[], query: string): Row[] {
  const args = ["-I", "-B", "-X", "utf8", "-c", program, scripts];
  const input = JSON.stringify([seeds, query]);
  const output = execFileSync(fixturePython, args, { input });
  const [rows, repeated] = JSON.parse(output.toString());
  assert.deepEqual(repeated, rows);
  return rows;
}
