import assert from "node:assert/strict";
import { hash } from "node:crypto";
import {
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  statSync,
} from "node:fs";
import { rm } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import type { HistoryAccess } from "../src/workbench/saved-history.ts";
import { importSource } from "./import-module.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import { applyMigrations } from "./workbench-database-fixture.ts";

const a = "a0000000-0000-4000-8000-000000000001";
const b = "b0000000-0000-4000-8000-000000000002";
const now = "2026-01-01T00:00:00Z";
const later = "2026-01-02T00:00:00Z";

async function fixture(t: TestContext) {
  const profile = await temporaryDirectory("history profile ", true);
  const dir = join(profile, "state", "plugins", "codex-security");
  mkdirSync(dir, { recursive: true });
  const path = join(dir, "workbench.sqlite3");
  const db = new DatabaseSync(path);
  t.after(async () => {
    if (db.isOpen) db.close();
    await rm(profile, { recursive: true, force: true });
  });
  applyMigrations(db);
  const { readSavedHistory } = await importSource(
    "src/workbench/saved-history.ts",
    {
      define: {
        "process.env.CODEX_HOME": JSON.stringify(profile),
        "process.env.CODEX_SECURITY_STATE_DIR": "undefined",
      },
    },
  );
  const approved = join(profile, "approved checkout");
  function scan(id: string, folder: string, stamp: string, target = id) {
    if (id === target) {
      mkdirSync(folder);
      db.prepare(
        "INSERT INTO security_targets(id,current_path,display_name,created_at,updated_at) VALUES(?,?,?,?,?)",
      ).run(id, folder, basename(folder), stamp, stamp);
      db.prepare(
        "INSERT INTO workspaces(id,target_id,created_at,updated_at) VALUES(?,?,?,?)",
      ).run(id, id, stamp, stamp);
    }
    const { dev, ino } = statSync(folder, { bigint: true });
    db.prepare(
      `INSERT INTO scans(id,workspace_id,target_id,target_path,target_device,target_inode,
      target_revision,repository_generation,scope,mode,scan_dir,status,phase,started_at,completed_at,created_at,updated_at)
      VALUES(?,?,?,?,?,?,'unversioned','linked','.','standard',?,'complete','reporting',?,?,?,?)`,
    ).run(
      id,
      target,
      target,
      folder,
      dev,
      ino,
      join(profile, "absent", id),
      stamp,
      stamp,
      stamp,
      stamp,
    );
    db.prepare("INSERT INTO scan_progress(scan_id,updated_at) VALUES(?,?)").run(
      id,
      stamp,
    );
  }
  function finding(scanId: string, id: string, stamp: string) {
    db.prepare(
      "INSERT INTO findings(id,fingerprint,rule_id,identity_anchor,created_at,updated_at) VALUES(?,?,'rule',?,?,?)",
    ).run(id, id, id, stamp, stamp);
    db.prepare(
      `INSERT INTO finding_occurrences(id,finding_id,scan_id,title,summary,severity,confidence,remediation,created_at)
      VALUES(?,?,?,?,'summary','high','high','fix',?)`,
    ).run(id, id, scanId, id, stamp);
    db.prepare(
      "INSERT INTO finding_locations(occurrence_id,relative_path,start_line,end_line,sort_order) VALUES(?,'src/example.ts',2,4,0)",
    ).run(id);
  }
  const access: HistoryAccess = {
    profile,
    revision: "first",
    expiresAt: Date.now() + 60_000,
    authorize: (s) =>
      s.workspaceId === a &&
      s.targetId === a &&
      s.scanId === a &&
      s.targetPath === approved
        ? { generation: "linked" }
        : undefined,
  };
  scan(a, approved, now);
  finding(a, "one", now);
  finding(a, "two", now);
  const read = (
    input: object,
    policy: () => HistoryAccess | undefined = () => access,
  ) => readSavedHistory(policy, input);
  return { read, profile, access, db, scan, finding, approved, path };
}

test("excluded linked scans cannot change history, even with a match, a decision or no findings", async (t) => {
  const { db, read, profile, access, scan, finding } = await fixture(t);
  const page = () => ({
    repositories: read({ view: "repositories" }),
    scans: read({ view: "scans" }),
    first: read({ view: "findings", limit: 1 }),
    next: read({ view: "findings", limit: 1, offset: 1 }),
    closed: read({ view: "findings", status: "closed" }),
    occurrences: read({ view: "occurrences", scanId: a, limit: 1 }),
  });
  const only = page();
  assert.equal(only.repositories[0].openFindingsCount, 2);
  assert.equal(only.first.total, 2);
  assert.equal(only.first.nextOffset, 1);
  assert.equal(only.next.nextOffset, null);
  assert.equal(only.first.findings[0].confirmedInLatestScan, true);
  assert.deepEqual(only.first.findings[0].knownScanIds, [a]);
  assert.equal(only.occurrences.total, 2);
  assert(!JSON.stringify(only).includes(profile));
  scan(b, join(profile, "excluded checkout"), later);
  assert.deepEqual(page(), only);
  const both = () => ({
    ...access,
    revision: "both",
    authorize: () => ({ generation: "linked" }),
  });
  assert.equal(
    read({ view: "findings" }, both).findings[0].confirmedInLatestScan,
    false,
  );
  assert.equal(read({ view: "scans" }, both)[0].findingCount, 0);
  const scoped = { view: "repositories", repositoryId: hash("sha256", a) };
  assert.deepEqual(read(scoped, both), only.repositories);
  assert.throws(() => read({ ...scoped, repositoryId: hash("sha256", b) }));
  finding(b, "other", later);
  db.prepare("INSERT INTO scan_comparisons VALUES (?,?,'{}',?,?)").run(
    a,
    b,
    later,
    later,
  );
  db.prepare(
    "INSERT INTO scan_comparison_matches VALUES (?,?,'one','other','verified')",
  ).run(a, b);
  db.prepare(
    "INSERT INTO finding_triage(occurrence_id,status,close_reason,updated_at) VALUES('other','closed','false_positive',?)",
  ).run(later);
  const matched = read({ view: "findings", status: "closed" }, both)
    .findings[0];
  assert.deepEqual(matched.knownScanIds, [a, b]);
  assert.equal(matched.scanId, b);
  assert.deepEqual(page(), only);
  db.prepare("UPDATE scans SET started_at=?,completed_at=? WHERE id=?").run(
    "2025-01-01T00:00:00Z",
    now,
    b,
  );
  db.prepare(
    "UPDATE finding_occurrences SET created_at=? WHERE id='other'",
  ).run("2025-01-01T00:00:00Z");
  assert.deepEqual(page(), only);
  assert.throws(() => read({ view: "occurrences", scanId: b }));
  assert.throws(() => read({ view: "report", handle: matched.reportHandle }));
  assert.throws(() =>
    read({ view: "findings", repositoryId: hash("sha256", b) }),
  );
});

test("repository activity follows the latest approved completion across overlapping scans", async (t) => {
  const { db, read, access, scan, approved } = await fixture(t);
  scan(b, approved, later, a);
  const finished = "2026-01-03T00:00:00Z";
  db.prepare(
    "UPDATE scans SET completed_at=?,updated_at=?,completion_sequence=3 WHERE id=?",
  ).run(finished, finished, a);
  access.authorize = () => ({ generation: "linked" });
  const latest = () => read({ view: "repositories" })[0].latestScan.updatedAt;
  assert.equal(read({ view: "scans" })[0].scanId, b);
  assert.equal(
    read({ view: "findings" }).findings[0].confirmedInLatestScan,
    true,
  );
  assert.equal(latest(), finished);
  const activity = "2026-01-04T00:00:00Z";
  db.prepare("UPDATE scan_progress SET updated_at=? WHERE scan_id=?").run(
    activity,
    a,
  );
  assert.equal(latest(), activity);
  db.prepare(
    "UPDATE scans SET status='failed',completed_at=NULL,completion_sequence=NULL WHERE id=?",
  ).run(b);
  assert.equal(latest(), later);
});

test("saved reads require current consent and do not migrate or open scan artifacts", async (t) => {
  const { read, access, approved, path, db } = await fixture(t);
  const before = readFileSync(path);
  const query = { view: "findings" };
  const first = read(query).findings[0];
  const report = { view: "report", handle: first.reportHandle };
  assert.equal(read(report).locations[0].path, "src/example.ts");
  assert.equal(
    read({
      view: "occurrences",
      scanId: a,
      occurrenceHash: hash("sha256", first.occurrenceId),
    }).findings[0].reportHandle,
    first.reportHandle,
  );
  assert.deepEqual(readFileSync(path), before);
  assert.equal(db.prepare("PRAGMA journal_mode").get()!.journal_mode, "delete");
  for (const decision of [
    undefined,
    { ...access, profile: "another" },
    { ...access, expiresAt: 0 },
  ])
    assert.throws(() => read(query, () => decision));
  for (const extra of [
    { repository: approved },
    { targetId: a },
    { sql: "select 1" },
    { profile: access.profile },
  ])
    assert.throws(() => read({ ...query, ...extra }));
  const denied = () => ({ ...access, authorize: () => undefined });
  assert.equal(read(query, denied).total, 0);
  assert.throws(() => read(report, denied));
  assert.throws(() => read(report, () => ({ ...access, revision: "changed" })));
  let checks = 0;
  assert.throws(() => read(report, () => (++checks === 1 ? access : denied())));
  assert.equal(checks, 2);
  const mutable = { ...access };
  let count = 0;
  assert.throws(() =>
    read(report, () => {
      if (count++) mutable.revision = "changed";
      return mutable;
    }),
  );
  renameSync(approved, approved + "-old");
  mkdirSync(approved);
  assert.throws(() => read(report));
  assert.equal(read(query).total, 0);
});

test("a checkout replaced in the same directory loses access to its old reports", async (t) => {
  const { read, db, access } = await fixture(t);
  const query = { view: "findings" };
  const { reportHandle } = read(query).findings[0];
  const current = access.authorize;
  access.authorize = () => ({ generation: "replacement" });
  assert.equal(read(query).total, 0);
  assert.throws(
    () => read({ view: "report", handle: reportHandle }),
    /unavailable/,
  );
  access.authorize = current;
  db.exec(
    "UPDATE scans SET repository_generation=NULL, target_revision='unversioned'",
  );
  assert.equal(read(query).total, 0);
  access.authorize = () => ({ generation: null });
  assert.equal(read(query).total, 2);
});

test("a decision expiring during the last permission check withholds the page", async (t) => {
  const { read, access } = await fixture(t);
  let clock = access.expiresAt - 1;
  t.mock.method(Date, "now", () => clock);
  let calls = 0;
  access.authorize = () => {
    if (++calls === 2) clock = access.expiresAt;
    return { generation: "linked" };
  };
  assert.throws(() => read({ view: "findings" }), /unavailable/);
  assert.equal(calls, 2);
});

test("closed WAL journals stay closed and live or changing journals fail closed", async (t) => {
  const { db, path, read, access } = await fixture(t);
  const query = { view: "findings" };
  let checks = 0;
  assert.throws(() =>
    read(query, () => {
      if (checks++) db.exec("UPDATE finding_occurrences SET title='changed'");
      return access;
    }),
  );
  assert.equal(checks, 2);
  db.exec(
    "PRAGMA journal_mode=WAL; UPDATE finding_occurrences SET title='updated'",
  );
  assert.throws(() => read(query));
  db.close();
  const before = readFileSync(path);
  assert.equal(read(query).total, 2);
  assert.deepEqual(readdirSync(dirname(path)), [basename(path)]);
  assert.deepEqual(readFileSync(path), before);
});

test("saved locations must be scan-relative on every platform", async (t) => {
  const { db, read } = await fixture(t);
  const first = read({ view: "findings" }).findings[0];
  for (const path of [
    "/outside",
    "../outside",
    "C:/outside",
    "C:\\outside",
    "\\\\server\\file",
  ]) {
    db.prepare("UPDATE finding_locations SET relative_path=?").run(path);
    assert.throws(() => read({ view: "report", handle: first.reportHandle }));
    assert.throws(() => read({ view: "occurrences", scanId: a }));
    assert.throws(() => read({ view: "findings" }));
  }
});
