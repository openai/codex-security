import assert from "node:assert/strict";
import { cp, readFile, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { importSource, bundledMcpDefine } from "./import-module.ts";
import { readJson } from "./support/json.ts";
import { testDirectories } from "./support/temporary-directories.ts";
import {
  migrationsThrough,
  open,
  openRaw,
} from "./workbench-database-fixture.ts";

const { findingIssues } = await importSource(
  "src/workbench/finding-issues.ts",
  { define: bundledMcpDefine("helpers") },
);
const tracker = { type: "linear", teamId: "équipe-example" };
const jira = { type: "jira", cloudId: "site", projectId: "10001" };

async function fixture(t: TestContext) {
  const dirs = testDirectories(t);
  const root = await dirs.create("issues-");
  const path = join(root, "workbench.sqlite3");
  const scanDirectory = join(root, "scan");
  await cp(
    join(import.meta.dirname, "../../examples/completed-scan"),
    scanDirectory,
    { recursive: true },
  );
  const {
    scan: { id: scanId },
  } = await readJson(scanDirectory, "scan-manifest.json");
  const {
    findings: [{ findingId, occurrenceId }],
  } = await readJson(scanDirectory, "findings.json");
  const receipt = {
    findingId,
    occurrenceId,
    operation: "create",
    issueIdentifier: "SEC-101",
  };
  const call = (action: string, options = {}) =>
    findingIssues(path, {
      action,
      scanDirectory,
      destination: tracker,
      ...options,
    });
  return { path, call, receipt, scanDirectory, scanId };
}

for (const projectId of [null, "team-project"]) {
  test(
    "Linear receipts survive a read-only inspection and a subsequent schema upgrade with project " +
      projectId,
    async (t) => {
      const { call, path, scanId, receipt } = await fixture(t);
      const destination = { ...tracker, ...(projectId ? { projectId } : {}) };
      const db = open(t, path, migrationsThrough(47));
      // Legacy Linear state predates enforcement of scan history references.
      db.exec("PRAGMA foreign_keys=OFF");
      const url = "https://example.invalid/SEC-101";
      db.prepare(
        "INSERT INTO finding_publications (scan_id,finding_id,occurrence_id,destination_type,team_id,project_id,external_id,external_url,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
      ).run(
        scanId,
        receipt.findingId,
        receipt.occurrenceId,
        tracker.type,
        tracker.teamId,
        projectId,
        receipt.issueIdentifier,
        url,
        "then",
      );
      db.exec("PRAGMA foreign_keys=ON");
      const before = await readFile(path);
      const inspected = await call("inspect", { destination });
      assert.equal(inspected.storeExists, true);
      assert.deepEqual(inspected.receipts, [{ ...receipt, scanId, url }]);
      assert.deepEqual(await readFile(path), before);
      assert.deepEqual((await call("prepare", { destination })).receipts, []);
      assert.deepEqual(await call("inspect", { destination }), inspected);
      assert.equal(
        db.prepare("SELECT destination_key FROM finding_issue_receipts").get()!
          .destination_key,
        JSON.stringify(["linear", tracker.teamId, projectId]),
      );
    },
  );
}

test("GitHub receipts match host, owner and repository across case changes", async (t) => {
  const { call, path, receipt, scanId } = await fixture(t);
  const destination = {
    type: "github-issue",
    hostname: "GitHub.Example",
    repository: "Team/Project",
  };
  const saved = {
    ...receipt,
    url: "https://GitHub.Example/Team/Project/issues/7",
  };
  const result = await call("record", { destination, receipts: [saved] });
  assert.deepEqual(result.destination, destination);
  const db = openRaw(t, path);
  assert.equal(
    db.prepare("SELECT destination_key FROM finding_issue_receipts").get()!
      .destination_key,
    '["github-issue","github.example","team/project"]',
  );
  const inspect = async (fields = {}) =>
    (await call("inspect", { destination: { ...destination, ...fields } }))
      .receipts;
  assert.deepEqual(
    await inspect({ hostname: "github.example", repository: "team/PROJECT" }),
    [{ ...saved, scanId }],
  );
  assert.deepEqual(await inspect({ hostname: "other.example" }), []);
  assert.deepEqual(await inspect({ repository: "other/project" }), []);
  assert.deepEqual(await inspect({ repository: "team/other" }), []);
  assert.deepEqual(await inspect({ type: "github-advisory" }), []);
  // Unicode lowercasing also maps the Kelvin sign to ASCII k.
  await call("record", {
    destination: { ...destination, repository: "Team/Kit" },
    receipts: [receipt],
  });
  assert.deepEqual(await inspect({ repository: "team/kit" }), []);
});

test("mixed-case GitHub receipts survive retries and enforce ownership across legacy collisions", async (t) => {
  const { call, path, receipt, scanId } = await fixture(t);
  const destination = {
    type: "github-advisory",
    hostname: "github.com",
    repository: "team/PROJECT",
  };
  const record = (fields = {}) =>
    call("record", { destination, receipts: [{ ...receipt, ...fields }] });
  await record();
  const db = openRaw(t, path);
  db.exec(`UPDATE finding_issue_receipts
    SET destination_key='["github-advisory","GitHub.com","Team/Project"]'`);
  const inspect = async () => (await call("inspect", { destination })).receipts;
  assert.deepEqual(await inspect(), [{ ...receipt, scanId }]);
  const readback = { status: "verified" };
  await record({ readback });
  assert.deepEqual(await inspect(), [{ ...receipt, scanId, readback }]);

  // Older writers could save the same receipt under both spellings.
  await record({ operation: "reuse" });
  db.exec(`UPDATE finding_issue_receipts SET operation='create',
    destination_key='["github-advisory","github.com","team/PROJECT"]'
    WHERE operation='reuse'`);
  const failed = { status: "failed" };
  await record({ readback: failed });
  assert.deepEqual(await inspect(), [
    { ...receipt, scanId, readback },
    { ...receipt, scanId, readback: failed },
  ]);

  db.exec(`UPDATE finding_issue_receipts SET finding_id='another',
    operation='reuse' WHERE id=1`);
  await assert.rejects(record(), /already associated with another finding/);
});

test("invalid issue associations and unverified artifacts never create tracking state", async (t) => {
  const { call, path, receipt, scanDirectory } = await fixture(t);
  assert.equal((await call("inspect")).storeExists, false);
  for (const [options, fields, error] of [
    [{ action: {} }, {}, /require inspect, prepare, or record action/],
    [
      { destination: { type: ["linear"] } },
      {},
      /Unsupported finding issue destination/,
    ],
    [
      { destination: { ...tracker, extra: true } },
      {},
      /exact provider destination fields/,
    ],
    [{ expectedScanId: "other" }, {}, /selected scan identifier/],
    [
      { findingIds: ["other"] },
      {},
      /finding IDs must belong to the sealed scan/,
    ],
    [{}, { occurrenceId: "other" }, /receipt does not belong/],
    [{}, { operation: ["create"] }, /requires create, update, or reuse/],
    [{}, { readback: { status: {} } }, /requires verified or failed status/],
    [{}, { url: " " }, /nonempty string/],
    [{ requireHistory: true }, {}, /database does not exist/],
  ] as const)
    await assert.rejects(
      call("record", { receipts: [{ ...receipt, ...fields }], ...options }),
      error,
    );
  await writeFile(join(scanDirectory, "findings.json"), "{}");
  await assert.rejects(
    call("record", { receipts: [receipt] }),
    /source validation failed/,
  );
  await assert.rejects(stat(path), { code: "ENOENT" });
});

test("confirmed issues retain their URL and destination ownership across handoff retries", async (t) => {
  const { call, path, receipt, scanId } = await fixture(t);
  const record = async (fields = {}) =>
    (await call("record", { receipts: [{ ...receipt, ...fields }] }))
      .receipts[0];
  const handoff = { handoffOnly: true };
  const url = "https://example.invalid/SEC-101";
  assert.deepEqual(await record(handoff), { ...receipt, scanId, ...handoff });
  await record({ url, readback: { status: "verified" } });
  const readback = { status: "failed", error: "truncated diagnostic \ud83d" };
  const confirmed = { ...receipt, scanId, url, readback };
  assert.deepEqual(
    await record({ url: url + "-changed", readback }),
    confirmed,
  );
  assert.deepEqual(await record(handoff), confirmed);
  const update = await record({ operation: "update" });
  const reuse = await record({ operation: "reuse" });
  assert.deepEqual((await call("inspect")).receipts, [
    confirmed,
    update,
    reuse,
  ]);
  for (const destination of [
    { ...tracker, projectId: "another" },
    jira,
    { ...tracker, teamId: "another" },
    { ...tracker, teamId: "équipe-EXAMPLE" },
  ]) {
    assert.deepEqual((await call("inspect", { destination })).receipts, []);
  }
  const db = openRaw(t, path);
  assert.equal(db.prepare("SELECT count(*) n FROM scans").get()!.n, 0);
  // Seed a conflict on the second receipt to verify transaction rollback.
  db.prepare(
    "UPDATE finding_issue_receipts SET finding_id='another' WHERE operation='update'",
  ).run();
  await assert.rejects(
    call("record", {
      receipts: [{ ...receipt, issueIdentifier: "SEC-102" }, receipt],
    }),
    /already associated with another finding/,
  );
  assert.equal(
    db
      .prepare(
        "SELECT count(*) n FROM finding_issue_receipts WHERE external_id='SEC-102'",
      )
      .get()!.n,
    0,
  );
  assert.equal(
    (await call("record", { destination: jira, receipts: [receipt] }))
      .receipts[0].issueIdentifier,
    receipt.issueIdentifier,
  );
  assert.deepEqual(
    (await call("inspect", { destination: { ...jira, cloudId: "SITE" } }))
      .receipts,
    [],
  );
});
