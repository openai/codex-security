import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { fixturePython } from "./python.ts";

export const historicalTime = "2026-01-01T00:00:00Z";
const scripts = fileURLToPath(new URL("../../../scripts", import.meta.url));
const program = `
import json, sqlite3, sys
from contextlib import closing
sys.path.insert(0, sys.argv[1])
import workbench_db as workbench

seeds, query, passes = json.load(sys.stdin)
with closing(sqlite3.connect(":memory:")) as db:
    db.row_factory = sqlite3.Row
    for through, sql in seeds:
        history = tuple(m for m in workbench.MIGRATIONS if m[0] <= through)
        workbench.apply_schema_migrations(db, history, lambda: "${historicalTime}", workbench.backfill_security_targets)
        db.executescript(sql)
    snapshots = []
    for _ in range(passes):
        workbench.apply_migrations(db)
        snapshots.append([dict(row) for row in db.execute(query)])
    print(json.dumps(snapshots))
`;

export function pythonUpgradeSnapshots(
  seeds: readonly (readonly [through: number, sql: string])[],
  query: string,
  passes: number,
): Record<string, string | number | null>[][] {
  const args = ["-I", "-B", "-X", "utf8", "-c", program, scripts];
  const input = JSON.stringify([seeds, query, passes]);
  return JSON.parse(
    execFileSync(fixturePython, args, { input, encoding: "utf8" }),
  );
}
