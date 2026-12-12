import assert from "node:assert/strict";
import { join } from "node:path";
import { after, test } from "node:test";
import { importSource } from "./import-module.ts";
import { runWorkbenchPython } from "./support/python-migrations.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import { open } from "./workbench-database-fixture.ts";

const { findingRelations } = (await importSource(
  "src/workbench/finding-relations.ts",
)) as typeof import("../src/workbench/finding-relations.ts");
const temporary = createTemporaryDirectories(true);
after(() => temporary.cleanup());

test("paged relations follow recurring identities and confirmed links in both directions", async (t) => {
  const path = join(await temporary.create("relations-"), "workbench.sqlite3");
  const db = open(t, path);
  const times = {
    a: "2026-01-01T00:00:00.1234567892Z",
    b: "2026-01-01T01:00:00.1234567891+01:00",
    c: "2026-01-03T00:00:00Z",
    d: "2026-01-02T00:00:00Z",
  };
  db.exec(
    "INSERT INTO workspaces (id,created_at,updated_at) VALUES ('w','then','then')",
  );
  for (const [scan, time] of Object.entries(times)) {
    db.prepare(
      `INSERT INTO scans (id,workspace_id,target_path,target_revision,scope,mode,scan_dir,status,phase,
      started_at,created_at,updated_at) VALUES (?,'w','/synthetic','r','.','deep',?,'complete','reporting',?,?,?)`,
    ).run(scan, scan, time, time, time);
  }
  db.exec(`INSERT INTO findings (id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
      SELECT value,value,'r','anchor','then','then' FROM json_each('["a","b","c","x"]');
    INSERT INTO finding_occurrences (id,finding_id,scan_id,title,summary,severity,confidence,remediation,created_at)
      SELECT id,CASE WHEN id='d' THEN 'a' ELSE id END,id,id || char(0) || 'title','summary','high','high','fix','then' FROM scans;
    INSERT INTO finding_occurrences (id,finding_id,scan_id,title,summary,severity,confidence,remediation,created_at)
      VALUES ('x','x','c','separate','summary','high','high','fix','then');
    INSERT INTO scan_comparisons VALUES ('a','b','{}','then','then'),('b','c','{}','then','then');
    INSERT INTO scan_comparison_matches VALUES ('a','b','a','b','direct'),('b','c','b','c','bridge')`);
  db.prepare(
    "INSERT INTO scan_comparisons VALUES ('d','c',?,'then','then')",
  ).run(
    JSON.stringify({
      related: [
        {
          beforeOccurrenceId: "d",
          afterOccurrenceId: "c",
          reason: "already linked",
        },
        {
          beforeOccurrenceId: "a",
          afterOccurrenceId: "x",
          reason: "wrong owner",
        },
        {
          beforeOccurrenceId: "d",
          afterOccurrenceId: "x",
          reason: "different\0control",
        },
      ],
    }),
  );

  function compare() {
    const results = Object.entries(times).map(([scan, started]) => {
      const ids = scan === "c" ? ["c", "x"] : [scan];
      const page = findingRelations(db, scan, started, ids);
      assert.ok(page);
      return [scan, started, Object.fromEntries(page)];
    });
    runWorkbenchPython(
      `
import json, sqlite3, sys
from workbench_scan_history import finding_relations, finding_matches
with sqlite3.connect(sys.argv[1]) as db:
    db.row_factory = sqlite3.Row
    for scan, started, page in json.load(sys.stdin):
        related = finding_relations(db, scan, page)
        for id, actual in page.items():
            matches, since, scans = finding_matches(db, id, scan, started)
            expected = {"matches": matches, "knownSince": since, "knownScanIds": scans} if matches else {}
            if id in related:
                expected["related"] = related[id]
            assert actual == expected, (id, actual, expected)
`,
      [path],
      JSON.stringify(results),
    );
  }
  compare();
  db.exec("DELETE FROM scan_comparison_matches WHERE before_scan_id='b'");
  compare();

  db.exec(
    "INSERT INTO scan_comparison_matches VALUES ('d','c','a','x','wrong owner')",
  );
  assert.equal(findingRelations(db, "d", times.d, ["d"]), undefined);
  db.exec("DELETE FROM scan_comparison_matches WHERE before_scan_id='d'");

  db.exec("UPDATE scans SET started_at='20260101T000000Z' WHERE id='b'");
  assert.equal(
    findingRelations(db, "d", times.d, { proposed: "a" }),
    undefined,
  );
  assert.ok(
    findingRelations(db, "d", times.d, {
      proposed: "x",
      fresh: "never-indexed",
    }),
  );
  assert.equal(findingRelations(db, "a", times.a, ["a"]), undefined);
  assert.ok(findingRelations(db, "c", times.c, ["x"]));
  assert.equal(findingRelations(db, "c", times.c, ["a"]), undefined);
  assert.deepEqual(findingRelations(db, "c", times.c, []), new Map());
});
