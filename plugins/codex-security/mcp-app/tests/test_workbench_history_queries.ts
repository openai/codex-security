import assert from "node:assert/strict";
import { mkdirSync, statSync } from "node:fs";
import { rm } from "node:fs/promises";
import { basename, join, resolve, win32 } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { historicalTime } from "../src/workbench/completion-time.ts";
import { scanStartKey } from "../src/workbench/scan-summary.ts";
import { pipedWorkbench } from "./support/commands.ts";
import { replaceEnvironment } from "./support/environment.ts";
import { importSource } from "./import-module.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import { open, openRaw } from "./workbench-database-fixture.ts";

const { listRepositories, listGlobalFindings, listRepositoryFindings } =
  await importSource("src/workbench/finding-index.ts");
const { listScans } = await importSource("src/workbench/scan-list.ts");
const { scanFeedback, reviewedFeedback } = await importSource(
  "src/workbench/scan-feedback.ts",
);
const comparison = await importSource("src/workbench/comparison-history.ts");
const now = "2026-01-01T00:00:00Z";
const ids = [
  "a0000000-0000-4000-8000-00000000abca",
  "a0000000-0000-4000-8000-00000000abcb",
  "a0000000-0000-4000-8000-00000000abcc",
];

function saveComparison(db: DatabaseSync, before: string, after: string) {
  db.prepare("INSERT INTO scan_comparisons VALUES (?,?,'{}',?,?)").run(
    before,
    after,
    now,
    now,
  );
  const insert = db.prepare(
    "INSERT INTO scan_comparison_matches VALUES (?,?,?,?,'verified')",
  );
  return (from: string, to: string) => insert.run(before, after, from, to);
}

function match(db: DatabaseSync, before: number, after: number, scans = ids) {
  const link = saveComparison(db, scans[before], scans[after]);
  link("occurrence-" + before, "occurrence-" + after);
}

async function history(t: TestContext, shared: boolean | "all" = false) {
  const root = await temporaryDirectory("history-queries-", true);
  const path = join(root, "workbench.sqlite3");
  const db = open(t, path);
  // The SQLite handle must close before Windows can remove the directory.
  t.after(() => rm(root, { recursive: true, force: true }));
  const targets = ["needle-first", "needle-early", "unrelated"].map((name) =>
    join(root, name),
  );
  function target(id: string, path: string) {
    mkdirSync(path, { recursive: true });
    db.prepare(
      "INSERT INTO security_targets(id,current_path,display_name,created_at,updated_at) VALUES(?,?,?,?,?)",
    ).run(id, path, basename(path), now, now);
  }
  function occurrence(scan: string, id: string, finding = id, level = "high") {
    db.prepare(
      "INSERT OR IGNORE INTO findings(id,fingerprint,rule_id,identity_anchor,created_at,updated_at) VALUES(?,?,'rule',?,?,?)",
    ).run(finding, finding, finding, now, now);
    db.prepare(
      `INSERT INTO finding_occurrences(id,finding_id,scan_id,title,summary,severity,confidence,remediation,created_at)
      VALUES(?,?,?,'title','summary',?,'high','fix',?)`,
    ).run(id, finding, scan, level, now);
    db.prepare(
      "INSERT INTO finding_locations(occurrence_id,relative_path,start_line,end_line,sort_order) VALUES(?,'src/handler.ts',2,4,0)",
    ).run(id);
  }
  targets.forEach((folder, index) => target("target" + index, folder));
  for (const [i, id] of ids.entries()) {
    const owner = shared === "all" || (shared && i === 1) ? 0 : i;
    const path = targets[owner],
      targetId = "target" + owner;
    const { dev, ino } = statSync(path, { bigint: true });
    db.prepare(
      "INSERT INTO workspaces(id,target_id,created_at,updated_at) VALUES(?,?,?,?)",
    ).run(id, targetId, now, now);
    db.prepare(
      `INSERT INTO scans(id,workspace_id,target_id,target_path,target_device,target_inode,target_revision,scope,
      mode,scan_dir,status,phase,started_at,completed_at,created_at,updated_at)
      VALUES(?,?,?,?,?,?,'unversioned','.','standard',?,'complete','reporting',?,?,?,?)`,
    ).run(id, id, targetId, path, dev, ino, join(path, id), now, now, now, now);
    occurrence(id, "occurrence-" + i, "finding-" + i);
    db.prepare("INSERT INTO scan_progress(scan_id,updated_at) VALUES(?,?)").run(
      id,
      now,
    );
  }
  const scans = (filters: object = {}) => listScans(path, filters);
  const repositories = (filters: object = {}) =>
    listRepositories(path, filters);
  const findings = (filters: object = {}) => listGlobalFindings(path, filters);
  return {
    root,
    path,
    targets,
    db,
    target,
    occurrence,
    scans,
    repositories,
    findings,
  };
}

test("Windows scan root matches the directory and descendants across case and separator changes", async (t) => {
  const { root, db, path } = await history(t);
  const { listScans } = await importSource("src/workbench/scan-list.ts", {
    define: { "process.platform": '"win32"' },
  });
  if (process.platform !== "win32") t.mock.method(win32, "resolve", resolve);
  const scanRoot = join(root, "Scan Results");
  mkdirSync(scanRoot);
  const update = db.prepare("UPDATE scans SET scan_dir=? WHERE id=?");
  update.run(scanRoot + "/first", ids[0]);
  update.run(scanRoot + " Other", ids[1]);
  update.run(scanRoot, ids[2]);
  const page = await listScans(path, {
    scanRoot: join(root, "SCAN RESULTS"),
    limit: 2,
  });
  assert.equal(page.total, 2);
  assert.deepEqual(
    page.scans.map((row: { scanId: string }) => row.scanId),
    [ids[0], ids[2]],
  );
});

test("bulk reads reject ambiguous scope and unsupported filters", async (t) => {
  const { path, targets } = await history(t);
  const targetId = "target0";
  assert.equal(
    (await listRepositoryFindings(path, { targetId })).findings.length,
    1,
  );
  for (const request of [
    {},
    { targetId, repository: targets[1] },
    { targetId, query: "unrelated" },
  ])
    await assert.rejects(
      listRepositoryFindings(path, request),
      /one repository or target ID/,
    );
});

test("repository search finds secondary locations and displays the preferred path", async (t) => {
  const { db, findings, targets } = await history(t);
  db.exec(`INSERT INTO finding_locations (occurrence_id,relative_path,start_line,end_line,role,sort_order)
    VALUES ('occurrence-0','src/root.ts',2,3,'root_control',1),
           ('occurrence-0','src/Straße.ts',3,4,NULL,2)`);
  const query = " STRASSE.TS ";
  const page = await findings({ query, repository: targets[0] });
  assert.equal(page.findings.length, 1);
  assert.equal(page.findings[0].occurrenceId, "occurrence-0");
  assert.equal(page.findings[0].locationPath, "src/root.ts");
  assert.deepEqual(
    (await findings({ query, repository: targets[1] })).findings,
    [],
  );
});

test("repository search ignores checkout-only matches before pagination", async (t) => {
  const { db, findings, targets } = await history(t, true);
  db.exec(
    "UPDATE finding_occurrences SET title='Needle' WHERE id='occurrence-1'",
  );
  const repository = targets[0];
  const page = await findings({ repository, query: "needle", limit: 1 });
  assert.equal(page.findings[0]?.occurrenceId, "occurrence-1");
  assert.equal(page.nextOffset, null);
});

test("scan, repository and finding search, status and target filters precede pagination", async (t) => {
  const { scans, findings, repositories, db } = await history(t);
  db.exec(
    "UPDATE finding_occurrences SET severity='critical',created_at='2025-01-01T00:00:00Z' WHERE id='occurrence-2'",
  );
  for (const [query, key, status] of [
    [scans, "scans", "complete"],
    [repositories, "repositories", "scanned"],
    [findings, "findings", "open"],
  ] as const) {
    const filters = { query: "NeEdLe", status, limit: 1 };
    const first = await query(filters),
      second = await query({ ...filters, offset: 1 });
    assert.equal(first.nextOffset, 1, key);
    assert.equal(second.nextOffset, null);
    assert.deepEqual([first[key][0].targetId, second[key][0].targetId].sort(), [
      "target0",
      "target1",
    ]);
    const targeted = await query({
      ...filters,
      targetId: "target0",
      limit: 50,
    });
    assert.equal(targeted.limit, key === "findings" ? 20 : 50);
    assert.equal(targeted[key].length, 1);
    assert.equal(targeted[key][0].targetId, "target0");
    if (key !== "findings") {
      const all = await query();
      assert.deepEqual(Object.keys(all), [key]);
      assert.equal(all[key].length, 3);
      const sorted = await query({ sort: "name_desc", limit: 2 });
      assert.equal(sorted.nextOffset, 2);
      assert.equal(sorted.total, 3);
      assert.deepEqual(
        sorted[key].map((row: { targetId: string }) => row.targetId),
        ["target2", "target0"],
      );
    }
  }
  assert.deepEqual((await findings({ severity: "low" })).findings, []);
  assert.deepEqual(
    (await findings()).findings.map((row: { scanId: string }) => row.scanId),
    [ids[2], ids[0], ids[1]],
  );
  assert.equal(
    (await repositories({ status: "open_findings" })).repositories.length,
    3,
  );
  assert.deepEqual(
    (await repositories({ status: "not_scanned" })).repositories,
    [],
  );
});

test("scan identifiers allow case folding, but prefixes only match text queries", async (t) => {
  const { scans } = await history(t);
  assert.equal(
    (await scans({ scanId: ids[0].toUpperCase() })).scans[0].scanId,
    ids[0],
  );
  assert.equal(
    (await scans({ scanId: ids[0].slice(0, 8), limit: 1 })).total,
    0,
  );
  assert.equal(
    (await scans({ scanId: ids[0], targetId: "target1", limit: 1 })).total,
    0,
  );
  for (const query of [ids[2], ids[2].slice(-8)]) {
    const result = await scans({ query, limit: 1 });
    assert.equal(result.total, 1);
    assert.equal(result.scans[0].scanId, ids[2]);
  }
});

test("scan history exposes recipe availability without private context or full finding data", async (t) => {
  const { db, scans, repositories } = await history(t);
  db.prepare(
    "UPDATE scans SET recipe_json='{}',user_context='private context' WHERE id=?",
  ).run(ids[1]);
  for (const rows of [
    (await scans()).scans,
    (await repositories()).repositories.map(
      (row: { latestScan: unknown }) => row.latestScan,
    ),
  ]) {
    assert.equal(rows.length, 3);
    for (const row of rows) {
      assert.equal(row.findingCount, 1n);
      assert.equal(row.recipeAvailable, row.scanId === ids[1]);
      for (const key of ["artifacts", "findings", "userContext", "recipe"])
        assert.ok(!(key in row));
    }
  }
});

test("repository summaries preserve scan text and validate hidden scans", async (t) => {
  const { db, scans, repositories } = await history(t, true);
  db.prepare("UPDATE scans SET name=?, target_summary=? WHERE id=?").run(
    "\ufeffRésumé\0続き",
    "first\nsecond",
    ids[1],
  );
  db.prepare(
    "INSERT INTO standard_reviewed_files(scan_id, relative_path, content_sha256, closed_at) VALUES(?,?,?,?)",
  ).run(ids[1], "src/handler.ts", "a".repeat(64), now);
  const phase = { phase: "validation", observedAt: now };
  db.prepare(
    "UPDATE scan_progress SET last_observed_phase_json=? WHERE scan_id=?",
  ).run(JSON.stringify(phase), ids[1]);
  const { latestScan } = (await repositories({ targetId: "target0" }))
    .repositories[0];
  assert.equal(latestScan.name, "\ufeffRésumé\0続き");
  assert.equal(latestScan.progress.coverage.filesReviewed, 1n);
  assert.deepEqual(latestScan.progress.lastObservedPhase, phase);
  assert.deepEqual(latestScan, (await scans({ scanId: ids[1] })).scans[0]);

  db.prepare("UPDATE scans SET name=CAST(x'ff' AS TEXT) WHERE id=?").run(
    ids[0],
  );
  await assert.rejects(repositories({ targetId: "target2" }), /encoded data/);
});

test("repository counts resolve unbound scans only with a unique generation", async (t) => {
  const { db, targets, repositories } = await history(t, "all");
  await rm(targets[0], { recursive: true });
  db.exec("UPDATE finding_occurrences SET finding_id='finding-0'");
  const bind = db.prepare(
    "UPDATE scans SET repository_generation=? WHERE id=?",
  );
  bind.run("first", ids[0]);
  const count = async () =>
    (await repositories({ targetId: "target0" })).repositories[0]
      .openFindingsCount;
  assert.equal(await count(), 1);
  bind.run("second", ids[1]);
  assert.equal(await count(), 3);
  db.exec(
    "UPDATE finding_occurrences SET created_at='invalid' WHERE id='occurrence-2'",
  );
  await assert.rejects(count(), /Could not order saved finding decisions/);
});

test("only scans with progress count, with duplicate names detected even on an unscanned page", async (t) => {
  const { db, target, root, scans, repositories } = await history(t, true);
  target("unscanned", join(root, "other", "needle-first"));
  const selected = async () =>
    (await repositories({ targetId: "target0", sort: "name_asc" }))
      .repositories[0];
  assert.equal((await selected()).scanCount, 2);
  assert.equal((await selected()).duplicateName, true);
  db.prepare("DELETE FROM scan_progress WHERE scan_id=?").run(ids[1]);
  assert.equal((await selected()).scanCount, 1);
  assert.equal((await selected()).latestScan.scanId, ids[0]);
  db.prepare("DELETE FROM scan_progress WHERE scan_id=?").run(ids[0]);
  assert.equal((await scans()).scans.length, 1);
  const row = await selected();
  assert.equal(row.scanCount, 0);
  assert.equal(row.openFindingsCount, 0);
  assert.equal(row.latestScan, null);
  const unscanned = await repositories({
    query: "needle",
    status: "not_scanned",
    limit: 1,
    offset: 1,
  });
  assert.equal(unscanned.total, 3);
  assert.equal(unscanned.nextOffset, 2);
});

test("latest completion wins over start time and later activity until an active scan starts", async (t) => {
  const { db, targets, repositories, scans } = await history(t, true);
  const started = "2026-01-02T00:00:00.000000002Z";
  db.prepare("UPDATE scans SET started_at=?,completed_at=? WHERE id=?").run(
    started,
    started,
    ids[0],
  );
  db.prepare(
    "UPDATE scans SET updated_at='2030-01-01T03:00:00Z' WHERE id=?",
  ).run(ids[0]);
  const page = await scans({
    repository: targets[0],
    status: "complete",
    limit: 2,
  });
  assert.deepEqual(
    page.scans.map((row: { scanId: string }) => row.scanId),
    [ids[1], ids[0]],
  );
  const latest = async () =>
    (await repositories({ sort: "updated_desc", status: "scanned", limit: 1 }))
      .repositories[0].latestScan.scanId;
  assert.equal(await latest(), ids[1]);
  db.prepare(
    "UPDATE scans SET status='running',completed_at=NULL,completion_sequence=NULL WHERE id=?",
  ).run(ids[0]);
  assert.equal(await latest(), ids[0]);
  db.prepare(
    "UPDATE scans SET status='running',completed_at=NULL,completion_sequence=NULL,started_at='2026-01-02T00:00:00.000000001Z' WHERE id=?",
  ).run(ids[1]);
  assert.equal(await latest(), ids[0]);
});

test("latest confirmation follows verified matches and recurring finding IDs", async (t) => {
  const { db, findings, occurrence } = await history(t, true);
  match(db, 0, 1);
  occurrence(ids[0], "earlier", "recurring");
  occurrence(ids[1], "recent", "recurring");
  db.prepare(
    "UPDATE finding_occurrences SET created_at='2026-08-01T00:30:00Z' WHERE scan_id=?",
  ).run(ids[0]);
  for (const confirmed of [true, false]) {
    if (!confirmed)
      db.exec(
        "DELETE FROM scan_comparison_matches; DELETE FROM finding_occurrences WHERE id IN ('recent','occurrence-1')",
      );
    const rows = (await findings({ targetId: "target0" })).findings;
    assert.deepEqual(
      rows.map((r: { occurrenceId: string }) => r.occurrenceId).sort(),
      ["earlier", "occurrence-0"],
    );
    for (const row of rows) {
      assert.equal(row.scanId, ids[0]);
      assert.deepEqual(
        row.knownScanIds,
        confirmed ? ids.slice(0, 2) : [ids[0]],
      );
      assert.equal(row.confirmedInLatestScan, confirmed);
    }
  }
});

for (const swapped of [false, true, "same line"])
  test(
    "a reused lead ID keeps the other caller open " +
      (swapped === "same line"
        ? "when callers exchange lines"
        : swapped
          ? "when reviewers swap sites"
          : "when a sibling drops out"),
    async (t) => {
      const { db, findings, repositories, occurrence, path } = await history(
        t,
        "all",
      );
      db.exec(`DELETE FROM finding_occurrences;
        UPDATE scans SET recipe_json='{"leadSources":["dependencies"]}'`);
      occurrence(ids[0], "avatars", "shared");
      occurrence(ids[0], "old", "shared-2");
      occurrence(ids[1], "new", "shared");
      db.prepare("INSERT INTO scan_comparisons VALUES (?,?,'{}',?,?)").run(
        ids[0],
        ids[1],
        now,
        now,
      );
      const link = db.prepare(
        "INSERT INTO scan_comparison_matches VALUES (?,?,?,?,'verified')",
      );
      link.run(ids[0], ids[1], "old", "new");
      if (swapped) {
        occurrence(ids[1], "returned", "site-avatar");
        link.run(ids[0], ids[1], "avatars", "returned");
      }
      db.exec(`UPDATE finding_locations SET relative_path='avatars.ts'
          WHERE occurrence_id IN ('avatars','returned');
        UPDATE finding_occurrences SET details_json='{"provenance":{"lead":{"ruleId":"TEST"}}}'
          WHERE id IN ('old','returned');
        UPDATE finding_occurrences SET created_at='2026-02-01T00:00:00Z'
          WHERE id IN ('new','returned');
        INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at)
          VALUES('avatars','closed','false_positive','Public images','2026-01-01T00:00:00Z')`);
      if (swapped === "same line")
        db.exec(`UPDATE finding_locations SET relative_path='src/handler.ts',
          start_line=CASE WHEN occurrence_id IN ('old','returned') THEN 3 ELSE 2 END`);
      const { comparisonResult } = await importSource(
        "src/workbench/comparison-result.ts",
      );
      const result = comparisonResult(
        db,
        comparison.selectedScan(db, ids[0]),
        comparison.selectedScan(db, ids[1]),
        comparison.occurrences(db, ids[0]),
        comparison.occurrences(db, ids[1]),
        undefined,
        { includePaths: ["."], excludePaths: [], patterns: [] },
      );
      assert.equal(result.summary.persisting, swapped ? 2 : 1);
      assert.equal(result.summary.not_observed, swapped ? 0 : 1);
      const { findingRelations } = await importSource(
        "src/workbench/finding-relations.ts",
      );
      const links = findingRelations(db, ids[1], now, ["new"])!.get("new");
      assert.deepEqual(
        links.matches.map(
          (link: { occurrenceId: string }) => link.occurrenceId,
        ),
        ["old"],
      );
      const open = await findings({ status: "open" });
      assert.equal(open.findings.length, 1);
      assert.equal(open.findings[0].occurrenceId, "new");
      const closed = await findings({ status: "closed" });
      assert.equal(closed.findings.length, 1);
      assert.equal(
        closed.findings[0].occurrenceId,
        swapped ? "returned" : "avatars",
      );
      const [repository] = (await repositories({ targetId: "target0" }))
        .repositories;
      assert.equal(repository.openFindingsCount, 1);
      assert.equal(
        (await scanFeedback(path, ids[1])).falsePositives[0].reason,
        "Public images",
      );
      // The later caller reused this ID but did not supersede that decision.
      const feedback = (await scanFeedback(path, ids[2])).falsePositives;
      assert.equal(feedback.length, 1);
      assert.equal(feedback[0].reason, "Public images");
      db.exec(`INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at)
        VALUES('new','closed','false_positive','Separate decision','2026-03-01T00:00:00Z')`);
      assert.deepEqual(
        (await scanFeedback(path, ids[2])).falsePositives.map(
          (row: { reason: string }) => row.reason,
        ),
        ["Separate decision", "Public images"],
      );
    },
  );

test("a standard dismissal follows a moved line in a scan with leads", async (t) => {
  const { db, findings } = await history(t, true);
  db.exec(`UPDATE scans SET recipe_json='{"leadSources":["dependencies"]}';
    UPDATE finding_occurrences SET finding_id='finding-0' WHERE id='occurrence-1';
    UPDATE finding_locations SET start_line=3 WHERE occurrence_id='occurrence-1';
    INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at)
      VALUES('occurrence-0','closed','false_positive','Reviewed','2026-01-01T00:00:00Z')`);
  const page = await findings({ targetId: "target0" });
  assert.equal(page.findings.length, 1);
  assert.equal(page.findings[0].status, "closed");
  assert.deepEqual(page.findings[0].knownScanIds, ids.slice(0, 2));
});

test("a comparison cannot link occurrences owned by different scans", async (t) => {
  const { db, findings } = await history(t, "all");
  const link = saveComparison(db, ids[0], ids[1]);
  link("occurrence-0", "occurrence-2");
  link("occurrence-2", "occurrence-1");
  assert.equal((await findings()).findings.length, 3);
  for (const occurrence of ["occurrence-0", "occurrence-1", "occurrence-2"])
    assert.deepEqual(
      comparison.confirmedOccurrences(db, [occurrence]).groups(),
      [],
    );
});

test("equivalent and subsecond instants order global pages without rewriting timestamps", async (t) => {
  const { db, findings } = await history(t);
  for (const [times, order] of [
    [
      [
        "2026-10-08T03:00:00+02:00",
        "2026-10-08T01:00:00.123Z",
        "2026-10-08T01:00:00.234567Z",
      ],
      [2, 1, 0],
    ],
    [
      [
        "2026-10-08T01:00:00.000Z",
        "2026-10-08T01:00:00Z",
        "2026-10-08t03:00:00.000000+02:00",
      ],
      [0, 1, 2],
    ],
  ] as const) {
    times.forEach((time, i) =>
      db
        .prepare("UPDATE finding_occurrences SET created_at=? WHERE id=?")
        .run(time, "occurrence-" + i),
    );
    for (const [offset, index] of order.entries()) {
      const page = await findings({ limit: 1, offset });
      assert.equal(page.nextOffset, offset < 2 ? offset + 1 : null);
      assert.equal(page.findings[0].occurrenceId, "occurrence-" + index);
      assert.equal(page.findings[0].createdAt, times[index]);
    }
  }
});

test("rediscovery after a reviewed fix reopens only the selected target and retains original timestamp spelling", async (t) => {
  const { db, findings, repositories } = await history(t, true);
  db.exec(`UPDATE finding_occurrences SET finding_id='finding-0';
  INSERT INTO finding_triage(occurrence_id,status,close_reason,updated_at) VALUES
    ('occurrence-0','closed','false_positive','2026-10-08T01:00:01Z'),
    ('occurrence-1','closed','already_fixed','2026-10-08T01:00:01.000001Z')`);
  const fixed = "2026-10-08T01:00:01.000001Z";
  const oneNsLater = "2026-10-07T23:00:01.000001001-02:00";
  // Keep scan starts distinct from the later discoveries. Scan order also differs by 1 ns.
  const start = db.prepare("UPDATE scans SET started_at=? WHERE id=?");
  start.run("2026-10-08T00:00:00.000000001Z", ids[1]);
  start.run("2026-10-07T22:00:00.000000002-02:00", ids[0]);
  db.prepare(
    "UPDATE finding_occurrences SET created_at=? WHERE id='occurrence-1'",
  ).run("2026-10-08T01:00:01.000000999Z");
  for (const [time, status, updated] of [
    ["2026-10-08T03:00:00+02:00", "closed", fixed],
    [oneNsLater, "open", oneNsLater],
    [
      "2026-10-08T03:00:01.000001+02:00",
      "closed",
      "2026-10-08T03:00:01.000001+02:00",
    ],
  ]) {
    db.prepare(
      "UPDATE finding_occurrences SET created_at=? WHERE id='occurrence-0'",
    ).run(time);
    db.prepare("UPDATE scans SET updated_at=? WHERE id=?").run(time, ids[0]);
    const result = await findings({ targetId: "target0" });
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].status, status);
    assert.equal(result.findings[0].updatedAt, updated);
    if (status === "open") {
      assert.equal(result.findings[0].occurrenceId, "occurrence-0");
      assert.deepEqual(result.findings[0].knownScanIds, [ids[1], ids[0]]);
    }
    assert.equal(
      (await repositories({ targetId: "target0" })).repositories[0]
        .openFindingsCount,
      Number(status === "open"),
    );
    assert.equal(
      (await findings({ targetId: "target2" })).findings[0].status,
      "open",
    );
  }
});

test("absolute home-relative repository paths resolve through missing components, while relative paths stay unavailable", async (t) => {
  const { root, db, repositories } = await history(t);
  t.after(replaceEnvironment({ HOME: root }));
  for (const [id, path, available] of [
    ["home", "~/missing/../needle-first", true],
    ["relative", ".", false],
  ] as const) {
    db.prepare(
      "INSERT INTO security_targets(id,current_path,display_name,created_at,updated_at) VALUES(?,?,?,?,?)",
    ).run(id, path, id, now, now);
    const result = await repositories({ targetId: id, status: "not_scanned" });
    assert.equal(result.repositories[0].checkoutAvailable, available);
  }
});

test("history orders UTC, compact offsets and fractional seconds without floating point loss", () => {
  for (const time of [
    "2026-07-01T00:00:00Z",
    "2026-07-01T00:00:00z",
    "2026-07-01t00:00:00z",
    "2026-07-01T00:00:00+00:00",
    "2026-06-30T19:00:00-05:00",
    "20260701T010000+0100",
  ])
    assert.deepEqual(historicalTime(time), {
      second: 1782864000,
      fraction: "",
    });
  let previous = "";
  for (const [local, utc] of [
    ["20260101T010000+010000.5", "2025-12-31T23:59:59.500Z"],
    ["20260701T010000.1234567+010000.1234568", "2026-06-30T23:59:59.9999999Z"],
    ["20260701T010000.123456700+0100", "2026-07-01T00:00:00.1234567Z"],
    ["20260701T000000.9999999-000000.0000002", "2026-07-01T00:00:01.0000001Z"],
  ]) {
    const key = scanStartKey(local);
    assert.ok(key && key > previous);
    assert.equal(key, scanStartKey(utc));
    previous = key;
  }
  for (const digits of ["", "123456", "000000000", "0".repeat(4999)]) {
    const earlier = "1970-01-01T00:00:00." + digits + "1z";
    const later = "1970-01-01T01:00:00." + digits + "2+01:00";
    assert.deepEqual(historicalTime(earlier), {
      second: 0,
      fraction: digits + "1",
    });
    const first = scanStartKey(earlier);
    const second = scanStartKey(later);
    assert.ok(first && second && first < second);
  }
  for (const time of [
    undefined,
    null,
    "invalid",
    "2026-07-01T00:00:00",
    "2026-07-01.1+00:00",
    "2026-0701T10:00:00Z",
    "1970-01-01T00:00:00.1Z\n",
    "1970-01-01T00:00:00.1234567+00:00\n",
    "1970-01-01T00:00:00.١23456Z",
  ])
    assert.equal(historicalTime(time), null, String(time));
});

test("a legacy comparison cannot bridge two generations of the same target", async (t) => {
  const { db, findings } = await history(t, "all");
  for (const [i, generation] of [
    [0, "old"],
    [2, "current"],
  ] as const) {
    db.prepare("UPDATE scans SET repository_generation=? WHERE id=?").run(
      generation,
      ids[i],
    );
    match(db, i, 1);
  }
  db.prepare(
    "INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at) VALUES('occurrence-0','closed','false_positive','Reviewed',?)",
  ).run(now);
  const page = await findings();
  assert.deepEqual(
    page.findings.map((row: { findingId: string; status: string }) => [
      row.findingId,
      row.status,
    ]),
    [
      ["finding-1", "open"],
      ["finding-2", "open"],
      ["finding-0", "closed"],
    ],
  );
});

for (const reverse of [false, true])
  test(
    "a saved link cannot bridge replaced generations via a shared target " +
      (reverse ? "(current first)" : "(legacy first)"),
    async (t) => {
      const { db, findings, occurrence } = await history(t);
      const replaced = "00000000-0000-4000-8000-999999999999";
      db.prepare(
        `INSERT INTO scans(id,workspace_id,target_id,target_path,target_device,target_inode,target_revision,scope,mode,scan_dir,status,phase,started_at,completed_at,created_at,updated_at,repository_generation)
    SELECT ?,workspace_id,target_id,target_path,target_device,target_inode,target_revision,scope,mode,scan_dir||'-old',status,phase,started_at,completed_at,created_at,updated_at,'replaced'
    FROM scans WHERE id=?`,
      ).run(replaced, ids[0]);
      db.prepare("UPDATE scans SET target_id='target0' WHERE id=?").run(ids[2]);
      db.prepare(
        "UPDATE scans SET repository_generation='linked' WHERE id IN (?,?)",
      ).run(ids[1], ids[2]);
      occurrence(replaced, "occurrence-3", "finding-2");
      occurrence(ids[0], "unmatched", "finding-2");
      const all = [...ids, replaced];
      for (const [a, b] of [reverse ? [2, 0] : [0, 2], [0, 3], [2, 1]]) {
        match(db, a, b, all);
      }
      for (const index of [0, 3])
        db.prepare(
          "INSERT INTO finding_triage (occurrence_id,status,close_reason,note,updated_at) VALUES (?,'closed','false_positive','Reviewed',?)",
        ).run("occurrence-" + index, now);
      for (const target of ["target1", "target0"]) {
        db.prepare("UPDATE scans SET target_id=? WHERE id=?").run(
          target,
          ids[1],
        );
        const page = await findings();
        const summaries = Object.fromEntries(
          page.findings.map(
            (row: {
              occurrenceId: string;
              knownScanIds: string[];
              status: string;
            }) => [row.occurrenceId, [row.knownScanIds, row.status]],
          ),
        );
        assert.deepEqual(summaries, {
          "occurrence-0": [[ids[0]], "closed"],
          "occurrence-2": [ids.slice(1), "open"],
          "occurrence-3": [[replaced], "closed"],
          unmatched: [[ids[0]], "open"],
        });
      }
    },
  );

test("only an explained dismissal newer than rediscovery survives until reopening", async (t) => {
  const { db, path, occurrence } = await history(t, "all");
  db.prepare(
    "UPDATE scans SET completed_at='2026-01-01t10:00:00z' WHERE id=?",
  ).run(ids[0]);
  db.prepare(
    "UPDATE scans SET completed_at='2026-01-01t06:00:00-05:00' WHERE id=?",
  ).run(ids[1]);
  db.exec(
    "INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at) VALUES('occurrence-0','closed','false_positive','Prior decision','2026-01-01t10:30:00z')",
  );
  const read = async () => (await scanFeedback(path, ids[2])).falsePositives;
  assert.equal((await read())[0].reason, "Prior decision");
  db.exec("UPDATE finding_triage SET note='  '");
  assert.deepEqual(await read(), []);
  db.exec("UPDATE finding_triage SET note='Prior decision'");
  occurrence(ids[1], "later", "finding-0");
  assert.deepEqual(await read(), []);
  db.exec("UPDATE finding_triage SET updated_at='2026-01-01T11:00:00Z'");
  assert.deepEqual(await read(), []);
  db.exec("UPDATE finding_triage SET updated_at='2026-01-01T11:00:00.0001Z'");
  assert.equal((await read())[0].sourceScanId, ids[0]);
  // Another group keeps feedback active after the current occurrence reopens.
  db.exec(
    "INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at) VALUES ('occurrence-2','closed','false_positive','Current only','2026-01-01T11:00:01Z')",
  );
  occurrence(ids[2], "current", "finding-0");
  db.exec(
    "INSERT INTO finding_triage(occurrence_id,status,updated_at) VALUES('current','open','2026-01-01T13:00:01+02:00')",
  );
  assert.deepEqual(await read(), []);
});

test("same-target feedback retains the omitted issue with or without a recorded generation", async (t) => {
  const { db, occurrence } = await history(t, "all");
  db.exec("UPDATE scans SET repository_generation='current'");
  occurrence(ids[0], "omitted");
  occurrence(ids[1], "rediscovered", "finding-0");
  db.exec(
    "INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at) SELECT id,'closed','false_positive','Checked guard','2026-01-01T03:00:00Z' FROM finding_occurrences WHERE id IN ('omitted','occurrence-0')",
  );
  db.prepare(
    "UPDATE scans SET completed_at='2026-01-02T00:00:00Z' WHERE id=?",
  ).run(ids[1]);
  for (const generation of ["current", null]) {
    db.prepare("UPDATE scans SET repository_generation=? WHERE id=?").run(
      generation,
      ids[0],
    );
    const result = reviewedFeedback(db, "current", ids[2], "target0");
    assert.equal(result.falsePositives.length, 1);
    assert.equal(result.falsePositives[0].findingId, "omitted");
    assert.equal(result.falsePositives[0].sourceScanId, ids[0]);
  }
});

test("a linked same-target legacy finding stays unconfirmed when absent from the latest generation", async (t) => {
  const { db, findings } = await history(t, "all");
  db.prepare(
    "UPDATE scans SET repository_generation='current' WHERE id<>?",
  ).run(ids[0]);
  db.prepare("DELETE FROM finding_occurrences WHERE scan_id=?").run(ids[2]);
  match(db, 0, 1);
  for (const id of ids.slice(0, 2)) {
    db.prepare(
      "UPDATE finding_occurrences SET created_at=CASE WHEN scan_id=? THEN '2026-01-04T00:00:00Z' ELSE '2026-01-01T00:00:00Z' END",
    ).run(id);
    const result = await findings();
    assert.equal(result.findings.length, 1);
    const row = result.findings[0];
    assert.equal(row.scanId, id);
    assert.deepEqual(row.knownScanIds, ids.slice(0, 2));
    assert.equal(row.confirmedInLatestScan, false);
  }
});

test("comparison groups retain uncertainty, coverage, and triage as confirmed links change", async (t) => {
  const { db, occurrence } = await history(t, "all");
  const { comparisonResult } = await importSource(
    "src/workbench/comparison-result.ts",
  );
  db.exec("DELETE FROM finding_occurrences");
  const [before, after, third] = ids;
  occurrence(before, "a1", "a1", "low");
  occurrence(before, "a2", "a2", "critical");
  occurrence(after, "b1", "finding-b1", "low");
  occurrence(after, "b2", "finding-b2", "high");
  occurrence(after, "b3", "finding-b3", "medium");
  occurrence(third, "c1");
  occurrence(third, "c2");
  db.exec(
    "UPDATE finding_locations SET relative_path='src/excluded.ts' WHERE occurrence_id='a1'",
  );
  const linkBefore = saveComparison(db, before, third);
  const linkAfter = saveComparison(db, after, third);
  linkBefore("a1", "c1");
  linkBefore("a2", "c1");
  linkAfter("b1", "c2");
  linkAfter("b2", "c2");
  linkAfter("b3", "c2");
  const cached = {
    matches: [],
    uncertain: [
      {
        beforeOccurrenceId: "a1",
        afterOccurrenceId: "b1",
        reason: "Uncertain.",
      },
    ],
    related: [
      {
        beforeOccurrenceId: "a2",
        afterOccurrenceId: "b2",
        reason: "Separate.",
      },
    ],
  };
  const scope = {
    includePaths: ["src"],
    excludePaths: ["src/excluded.ts"],
    patterns: [] as string[],
  };
  const compare = () =>
    comparisonResult(
      db,
      comparison.selectedScan(db, before),
      comparison.selectedScan(db, after),
      comparison.occurrences(db, before),
      comparison.occurrences(db, after),
      cached,
      scope,
    );
  const initial = compare();
  assert.equal(initial.summary.unknown, 2);
  assert.deepEqual(
    initial.findings.map((f: { findingId: string; reason: string }) => [
      f.findingId,
      f.reason,
    ]),
    [
      ["a2", "Uncertain."],
      ["finding-b2", "Uncertain."],
    ],
  );
  cached.uncertain = [];
  assert.equal(compare().summary.unknown, 1);
  scope.excludePaths = ["src/exclude[d].ts"];
  assert.equal(compare().summary.not_observed, 1);
  scope.patterns = scope.excludePaths;
  scope.excludePaths = [];
  assert.equal(compare().summary.unknown, 1);
  scope.patterns = [];
  db.prepare(
    `INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at)
     VALUES('a1','closed','already_fixed',NULL,?),
           ('b2','closed','false_positive','Input is validated before use.',?)`,
  ).run(now, now);
  const unlinked = compare();
  assert.equal(unlinked.summary.new, 1);
  assert.equal(unlinked.summary.not_observed, 1);
  linkAfter("b1", "c1");
  const linked = compare();
  // b1 and b3 reopen the group. Its most severe current finding, b2, stays closed.
  const [row] = linked.findings;
  assert.equal(linked.summary.reopened, 1);
  assert.equal(row.status, "reopened");
  assert.equal(row.findingId, "finding-b2");
  assert.equal(row.severity, "high");
  assert.deepEqual(row.triage, {
    status: "closed",
    closeReason: "false_positive",
  });
  assert.deepEqual(row.beforeOccurrenceIds, ["a1", "a2"]);
  assert.deepEqual(row.afterOccurrenceIds, ["b1", "b2", "b3"]);
  assert.equal(linked.related, undefined);
  db.exec(
    "DELETE FROM scan_comparison_matches WHERE before_occurrence_id='b1' AND after_occurrence_id='c1'",
  );
  assert.deepEqual(compare(), unlinked);
});

test("matching plans retain unavailable links without loading future or cached evidence", async (t) => {
  const { db, targets } = await history(t, "all");
  const { matchingInputs, matchingPlan } = await importSource(
    "src/workbench/comparison-plan.ts",
  );
  const target = targets[0];
  const setStart = db.prepare("UPDATE scans SET started_at=? WHERE id=?");
  setStart.run("2026-01-01T00:00:00.000000001Z", ids[0]);
  setStart.run("2026-01-01T00:00:00.000000002Z", ids[1]);
  // Truncating this legacy start to microseconds would load its links first.
  setStart.run("20260101T010000.000000003+0100", ids[2]);
  const selected = comparison
    .scans(db, "1 ORDER BY id", [])
    .sort(comparison.scanOrder);
  const plan = (available: string[], afterScanId?: string, force = false) =>
    matchingPlan(
      db,
      { repository: target, afterScanId, force },
      target,
      selected,
      new Set(available),
    );
  db.exec('UPDATE finding_occurrences SET details_json=\'{"ruleId":"rule"}\'');
  db.exec(`UPDATE scans SET recipe_json='{"leadSources":["dependencies"]}';
    UPDATE finding_occurrences SET details_json='{"provenance":{"lead":{"ruleId":"TEST"}}}'
      WHERE id='occurrence-1'`);
  match(db, 0, 2);
  match(db, 1, 2);
  assert.equal(
    matchingInputs(
      db,
      comparison.selectedScan(db, ids[0]),
      comparison.selectedScan(db, ids[1]),
      [],
      [],
    ).knownFindingGroups,
    undefined,
  );
  const all = plan(ids);
  assert.equal(all.skippedPairs, 2);
  assert.equal(all.batches.length, 1);
  assert.equal(all.batches[0].afterScanId, ids[1]);
  assert.equal(all.batches[0].knownFindingGroups, undefined);
  db.prepare("DELETE FROM scan_comparisons WHERE before_scan_id=?").run(ids[0]);
  const focused = plan([ids[0], ids[2]], ids[2]);
  assert.equal(focused.unavailableScans, 1);
  assert.deepEqual(focused.batches[0].knownLeadIds, ["finding-1"]);
  assert.deepEqual(focused.batches[0].knownFindingGroups, [
    ["finding-1", "finding-2"],
  ]);
  assert.equal(
    plan(ids, ids[2], true).batches[0].knownFindingGroups,
    undefined,
  );
  db.exec(
    "UPDATE finding_occurrences SET details_json='{}' WHERE id='occurrence-1'",
  );
  assert.equal(plan(ids, ids[2]).requiresDetails, undefined);
  assert.deepEqual([...plan(ids, ids[2], true).requiresDetails], [ids[1]]);
});

test("opening history repairs indexes for both target ownership keys", async (t) => {
  const { db, repositories, path } = await history(t);
  db.exec("DROP INDEX scans_by_target_path");
  await repositories();
  const plan = openRaw(t, path)
    .prepare(
      "EXPLAIN QUERY PLAN SELECT target_device,target_inode,started_at,created_at FROM scans WHERE target_id=? OR target_path=?",
    )
    .all("target", "path")
    .map((row) => row.detail)
    .join(" ");
  for (const key of ["target_id", "target_path"])
    assert.ok(plan.includes(key + "=?"), plan);
});

test("scan activity ignores invalid dates and preserves fractional seconds before pagination", async (t) => {
  const { scans, db } = await history(t);
  db.exec(`UPDATE scans SET updated_at='2026-02-29T00:00:00.123456Z';
    UPDATE scan_progress SET updated_at='2026-02-28T23:59:59.123Z'`);
  const newest = "2026-02-28T23:59:59.1230000001Z";
  db.prepare("UPDATE scan_progress SET updated_at=? WHERE scan_id=?").run(
    newest,
    ids[2],
  );
  const [scan] = (await scans({ limit: 1 })).scans;
  assert.equal(scan.scanId, ids[2]);
  assert.equal(scan.updatedAt, newest);
});

test("retrying an old verified fix cannot close a rediscovered finding", async (t) => {
  const { root, db, findings } = await history(t, true);
  const proof = { fixedRevision: "a".repeat(40), note: "Reviewed" };
  function close(fields: object) {
    return pipedWorkbench(root, "set-finding-triage", {
      occurrenceId: "occurrence-0",
      status: "closed",
      closeReason: "already_fixed",
      ...fields,
    }).scan.findings[0].triage;
  }
  const reviewed = close(proof);
  db.prepare(
    "UPDATE finding_occurrences SET finding_id='finding-0',created_at=? WHERE id='occurrence-1'",
  ).run(new Date(Date.parse(reviewed.updatedAt) + 1).toISOString());
  const stored = db.prepare(
    "SELECT fixed_revision AS fixedRevision,note,updated_at AS updatedAt FROM finding_triage WHERE occurrence_id='occurrence-0'",
  );
  // Older callers retry without the revision or note.
  for (const fields of [{}, proof]) {
    const retry = close(fields);
    const page = await findings({ targetId: "target0", status: "open" });
    assert.equal(page.findings[0]?.occurrenceId, "occurrence-1");
    assert.deepEqual(retry, reviewed);
    assert.deepEqual(
      { ...stored.get() },
      { ...proof, updatedAt: reviewed.updatedAt },
    );
  }
});

test("verified coverage is intersected with the exact frozen selection", async (t) => {
  const { db } = await history(t, true);
  const { comparisonResult } = await importSource(
    "src/workbench/comparison-result.ts",
  );
  const [before, after] = ids;
  db.exec("DELETE FROM finding_occurrences WHERE id='occurrence-1'");
  const compare = (mode: string, inventory: object, recipe?: object) => {
    db.prepare(
      "UPDATE scans SET mode=?,source_scopes_json=?,recipe_json=? WHERE id=?",
    ).run(
      mode,
      JSON.stringify(inventory),
      recipe ? JSON.stringify(recipe) : null,
      after,
    );
    return comparisonResult(
      db,
      comparison.selectedScan(db, before),
      comparison.selectedScan(db, after),
      comparison.occurrences(db, before),
      comparison.occurrences(db, after),
      undefined,
      { includePaths: ["."], excludePaths: [], patterns: [] },
    ).findings[0].status;
  };
  assert.equal(compare("diff", {}), "not_observed");
  assert.equal(
    compare("diff", { diffPaths: ["src/handler.ts"] }),
    "not_observed",
  );
  for (const diffPaths of [
    null,
    [],
    ["tests/test.ts"],
    ["src"],
    ["src/handler.ts", 1],
  ])
    assert.equal(compare("diff", { diffPaths }), "unknown");

  // Legacy path scans can carry only the registration scope.
  db.prepare("UPDATE scans SET scope='tests' WHERE id=?").run(after);
  assert.equal(compare("standard", {}), "unknown");
  db.prepare("UPDATE scans SET scope='src' WHERE id=?").run(after);
  assert.equal(compare("standard", {}), "not_observed");
  db.prepare("UPDATE scans SET scope='.' WHERE id=?").run(after);

  const target = { kind: "paths", paths: ["src"] };
  const excludePaths = ["src/handler.ts"];
  assert.equal(compare("standard", {}, { target, excludePaths }), "unknown");
  assert.equal(
    compare("diff", { diffPaths: ["src/handler.ts"] }, { excludePaths }),
    "unknown",
  );
  assert.equal(
    compare("standard", {}, { target, excludePaths: ["src/elsewhere.ts"] }),
    "not_observed",
  );
  assert.equal(compare("standard", {}, { target }), "not_observed");
  assert.equal(
    compare("standard", {}, { target, scopeFilePaths: [] }),
    "not_observed",
  );
  assert.equal(
    compare("standard", {}, { target, scopeFilePaths: ["./src"] }),
    "unknown",
  );
  db.prepare(
    "INSERT INTO finding_triage (occurrence_id,status,close_reason,updated_at) VALUES ('occurrence-0','closed','already_fixed',?)",
  ).run(now);
  assert.equal(compare("diff", { diffPaths: ["tests/test.ts"] }), "unknown");
  assert.equal(
    compare("diff", { diffPaths: ["src/handler.ts"] }),
    "not_observed",
  );
});

test("lead identity follows indirect matches before inferring caller links", async (t) => {
  const { db, occurrence } = await history(t, "all");
  occurrence(ids[0], "lead", "original");
  occurrence(ids[1], "alias", "second");
  occurrence(ids[2], "caller", "shared");
  occurrence(ids[0], "other", "shared");
  db.exec(
    "UPDATE finding_locations SET relative_path='other.ts' WHERE occurrence_id='other'",
  );
  const { occurrenceAliases } = await importSource(
    "src/workbench/finding-groups.ts",
  );
  const entries = new Map([
    ["lead", { id: "lead", scanId: ids[0], finding: "original", lead: 1 }],
    ["alias", { id: "alias", scanId: ids[1], finding: "second", lead: 0 }],
    ["caller", { id: "caller", scanId: ids[2], finding: "shared", lead: 0 }],
    ["other", { id: "other", scanId: ids[0], finding: "shared", lead: 0 }],
  ]);
  const aliases = occurrenceAliases(db, entries, [
    ["alias", "caller"],
    ["lead", "alias"],
  ]);
  assert.equal(aliases.root("caller"), aliases.root("lead"));
  assert.notEqual(aliases.root("caller"), aliases.root("other"));

  // A common library can be primary. Read even a legacy 64-bit secondary line.
  db.exec(`UPDATE finding_locations SET relative_path='src/handler.ts' WHERE occurrence_id='other';
    INSERT INTO finding_locations(occurrence_id,relative_path,start_line,end_line,sort_order)
      VALUES('other','other.ts',9007199254740993,9007199254740993,1)`);
  entries.get("alias")!.lead = 1;
  db.exec("UPDATE finding_locations SET role='root_control'");
  const direct = occurrenceAliases(db, entries, [["alias", "caller"]]);
  assert.notEqual(direct.root("caller"), direct.root("other"));

  db.exec("UPDATE finding_locations SET role='sink' WHERE sort_order=1");
  const same = occurrenceAliases(db, entries, [["alias", "caller"]]);
  assert.equal(same.root("caller"), same.root("other"));
});

test("an unreviewed lead sibling cannot inherit a different caller's dismissal", async (t) => {
  const { deriveFindingIdentity } = await importSource(
    "src/contract-values.ts",
  );
  const { db, occurrence, findings } = await history(t, "all");
  const ruleId = "rule";
  const identity = { anchor: "image decoder" };
  const shared = deriveFindingIdentity(
    ids[0],
    "target0",
    ruleId,
    identity,
  ).findingId;
  db.exec(`DELETE FROM finding_occurrences;
    UPDATE scans SET recipe_json='{"leadSources":["dependencies"]}'`);
  occurrence(ids[0], "avatars", shared);
  occurrence(ids[0], "lead", "receipts");
  occurrence(ids[1], "next", shared);
  db.prepare("UPDATE findings SET identity_anchor=? WHERE id IN (?,?)").run(
    identity.anchor,
    shared,
    "receipts",
  );
  db.exec(`UPDATE finding_locations SET relative_path='avatars.ts' WHERE occurrence_id='avatars';
    INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at)
      VALUES('avatars','closed','false_positive','Public images','2026-01-01T00:00:00Z')`);
  db.prepare(
    "UPDATE finding_occurrences SET details_json=? WHERE id='lead'",
  ).run(
    JSON.stringify({
      ruleId,
      provenance: { lead: { ruleId }, preservedIdentity: identity },
    }),
  );
  const page = await findings({ status: "open" });
  assert.ok(
    page.findings.some(
      (row: { occurrenceId: string }) => row.occurrenceId === "next",
    ),
  );
  const { findingRelations } = await importSource(
    "src/workbench/finding-relations.ts",
  );
  const preview = findingRelations(db, ids[1], now, ["next"])!.get("next");
  assert.equal(preview.matches, undefined);

  // Later Standard scans may omit the corroborating lead entirely.
  db.prepare("UPDATE scans SET recipe_json='{}' WHERE id != ?").run(ids[0]);
  occurrence(ids[2], "return", shared);
  db.exec(
    `UPDATE finding_locations SET relative_path='avatars.ts' WHERE occurrence_id='return'`,
  );
  const aliases = comparison.confirmedOccurrences(db, ["next", "return"]);
  assert.notEqual(aliases.root("next"), aliases.root("return"));
  const { matchingInputs } = await importSource(
    "src/workbench/comparison-plan.ts",
  );
  const pair = matchingInputs(
    db,
    comparison.selectedScan(db, ids[1]),
    comparison.selectedScan(db, ids[2]),
    [],
    [],
  );
  assert.deepEqual(pair.knownLeadIds, [shared]);

  // Force ignores saved matches, even when the earlier lead is offline.
  // Its caller evidence should still constrain the remaining Standard pair.
  const { matchingPlan } = await importSource(
    "src/workbench/comparison-plan.ts",
  );
  const scans = comparison.scans(db, "1 ORDER BY id", []);
  db.exec(
    `UPDATE finding_occurrences SET details_json='{"ruleId":"rule"}' WHERE id IN ('next','return')`,
  );
  const forced = matchingPlan(
    db,
    { force: true },
    scans[2].path,
    scans,
    new Set(ids.slice(1)),
  );
  assert.deepEqual(forced.batches[0].knownLeadIds, [shared]);

  // A corroborating review is stored on the Standard finding itself.
  db.exec(`DELETE FROM finding_occurrences WHERE id='lead';
    UPDATE finding_occurrences
      SET details_json='{"provenance":{"corroboratingLeads":[{"ruleId":"rule"}]}}'
      WHERE id='avatars'`);
  assert.deepEqual(
    matchingInputs(db, scans[1], scans[2], [], []).knownLeadIds,
    [shared],
  );
  assert.ok(
    (await findings({ status: "open" })).findings.some(
      (row: { occurrenceId: string }) => row.occurrenceId === "next",
    ),
  );
});
