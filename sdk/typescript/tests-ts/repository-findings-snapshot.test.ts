import { Database } from "bun:sqlite";
import { expect, test } from "bun:test";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { listRepositoryFindings } from "../src/api.js";
import { useTestPython } from "./support/python.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { seedAliasFindings } from "./support/workbench-command.js";

const python = useTestPython();

test("a severity edit between workbench calls cannot displace a finding from the SDK result", async () => {
  await using dir = await scopedTemporaryDirectory("history-pages-");
  const repository = join(dir.path, "repository");
  const other = join(dir.path, "other");
  const state = join(dir.path, "state");
  await mkdir(repository);
  await mkdir(other);
  const read = seedAliasFindings(python()!, state, repository, other);
  using db = new Database(join(state, "workbench.sqlite3"));
  const ids = Array.from({ length: 40 }, (_, i) => `row-${100 + i}`);
  db.transaction(() => {
    for (const id of ids) {
      db.run(
        `INSERT INTO findings (id, fingerprint, rule_id, identity_anchor, created_at, updated_at)
        SELECT ?, ?, rule_id, ?, created_at, updated_at FROM findings WHERE id = 'canonical'`,
        [id, id, id],
      );
      db.run(
        `INSERT INTO finding_occurrences (id, finding_id, scan_id, title, summary, severity, confidence, remediation, details_json, created_at)
        SELECT ?, ?, scan_id, title, summary, severity, confidence, remediation, details_json, created_at
        FROM finding_occurrences WHERE id = 'canonical'`,
        [id, id],
      );
    }
  })();
  const target = { repository };
  const changed = ids.pop()!;
  const result = await listRepositoryFindings(async (...args) => {
    const response = await read(...args);
    // Move the last finding ahead of the first page after the first read.
    db.run(
      "UPDATE finding_occurrences SET severity = 'critical' WHERE id = ?",
      [changed],
    );
    return response;
  }, target);
  expect(result?.map((row) => row["findingId"])).toEqual([
    "canonical",
    ...ids,
    changed,
  ]);
  const refreshed = await listRepositoryFindings(read, target);
  expect(refreshed?.map((row) => row["findingId"])).toEqual([
    changed,
    "canonical",
    ...ids,
  ]);
});
