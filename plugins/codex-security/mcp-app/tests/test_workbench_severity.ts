import assert from "node:assert/strict";
import { readFile, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { after, test } from "node:test";
import { importSource } from "./import-module.ts";
import { migrationsThrough, open } from "./workbench-database-fixture.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import type * as Severity from "../src/workbench/severity.ts";

const { assessments, severityCheckpoint, readSeverityClassification } =
  (await importSource("src/workbench/severity.ts")) as typeof Severity;
const temporary = createTemporaryDirectories(true);
after(() => temporary.cleanup());

function save(
  findingId: string,
  scanId = "scan",
): Extract<Severity.SeverityCheckpoint, { action: "save" }> {
  return {
    action: "save",
    scanId,
    finding: {
      findingId,
      fingerprints: { primary: `fingerprint-${findingId}` },
      ruleId: "synthetic-rule",
      identity: { anchor: "synthetic-anchor" },
      evidence: { count: 18446744073709551617n },
    },
    assessment: {
      classificationRuns: null,
      findingId,
      occurrenceId: `occurrence-${findingId}`,
      inputSha256: "evidence-digest",
      rubricSha256: null,
      knowledgeBaseSha256: null,
      assessedAt: "unused",
      source: "existing-severity",
      decision: "assessed",
      level: "high",
      rubricLabel: null,
      rationale: "Complete\0diagnostic λ",
      confidence: null,
      reviewTrigger: null,
    },
  };
}

function begin(
  scanId: string,
  findingIds: string[],
): Extract<Severity.SeverityCheckpoint, { action: "begin" }> {
  return {
    action: "begin",
    scanId,
    findingIds,
    assessedAt: "started",
    rubricSha256: null,
    knowledgeBaseSha256: null,
  };
}

test("severity checkpoints retain external findings and each scan's cached assessments", (t) => {
  const database = open(t);
  const payload = save("finding\0suffix", "scan-a");
  payload.assessment.classificationRuns = 10;
  for (const field of [
    "occurrenceId",
    "inputSha256",
    "rubricSha256",
    "knowledgeBaseSha256",
    "rubricLabel",
    "reviewTrigger",
  ] as const)
    payload.assessment[field] = `${field}\0suffix λ`;
  assert.deepEqual(
    severityCheckpoint(
      database,
      begin("scan-a", [payload.finding.findingId]),
      "started",
    ),
    { assessments: [] },
  );
  severityCheckpoint(database, payload, "first\0timestamp");
  const details = database
    .prepare("SELECT details_json FROM findings WHERE id = ?")
    .get(payload.finding.findingId)!.details_json;
  assert.match(String(details), /18446744073709551617/);
  const first = { ...payload.assessment, assessedAt: "first\0timestamp" };
  assert.deepEqual(
    severityCheckpoint(
      database,
      begin("scan-b", [payload.finding.findingId]),
      "started",
    ),
    { assessments: [first] },
  );
  payload.scanId = "scan-b";
  payload.finding.identity.anchor = "must-not-replace-existing-finding";
  payload.assessment.level = "low";
  severityCheckpoint(database, payload, "second");
  assert.deepEqual(
    severityCheckpoint(
      database,
      begin("scan-a", [payload.finding.findingId]),
      "restarted",
    ),
    { assessments: [first] },
  );
  assert.deepEqual(assessments(database, [payload.finding.findingId]), [
    { ...payload.assessment, assessedAt: "second" },
  ]);
  assert.equal(
    database
      .prepare("SELECT details_json FROM findings WHERE id = ?")
      .get(payload.finding.findingId)!.details_json,
    details,
  );
  severityCheckpoint(database, save("unselected", "scan-a"), "other");
  const later = save("later", "scan-a");
  severityCheckpoint(database, later, "later");
  const ids = [later.finding.findingId, payload.finding.findingId];
  assert.deepEqual(assessments(database, ids, "scan-a"), [
    { ...later.assessment, assessedAt: "later" },
    first,
  ]);
  assert.deepEqual(assessments(database, ids, "scan-b"), [
    { ...payload.assessment, assessedAt: "second" },
  ]);
});

test("malformed checkpoints cannot overwrite or invalidate another finding", (t) => {
  const database = open(t);
  const settings = {
    ...begin("scan", ["saved", "new"]),
    classificationRuns: 3,
  };
  severityCheckpoint(database, settings, "started");
  const first = save("saved");
  first.assessment.classificationRuns = 3;
  delete first.assessment.assessedAt;
  severityCheckpoint(database, first, "first");
  const before = assessments(database, ["saved"]);
  for (const id of ["saved", "missing"]) {
    const mixed = save("new");
    mixed.assessment.classificationRuns = 3;
    mixed.assessment.findingId = id;
    assert.throws(
      () => severityCheckpoint(database, mixed, "second"),
      /IDs must match/,
    );
  }
  assert.throws(
    () =>
      severityCheckpoint(
        database,
        { ...settings, reprocess: "false" },
        "retry",
      ),
    /Invalid severity checkpoint/,
  );
  assert.equal(
    database.prepare("SELECT 1 FROM findings WHERE id = 'new'").get(),
    undefined,
  );
  assert.deepEqual(assessments(database, ["saved"]), before);
  assert.deepEqual(assessments(database, ["saved"], "scan"), before);
});

test("failed assessment writes roll back external finding insertion and preserve the cache", (t) => {
  const database = open(t);
  severityCheckpoint(database, begin("scan", ["saved", "new"]), "started");
  severityCheckpoint(database, save("saved"), "first");
  const invalid = save("new");
  invalid.assessment.level = null;
  assert.throws(
    () => severityCheckpoint(database, invalid, "second"),
    /CHECK constraint/,
  );
  assert.equal(
    database.prepare("SELECT 1 FROM findings WHERE id = 'new'").get(),
    undefined,
  );
  assert.equal(assessments(database, ["saved"])[0].assessedAt, "first");
  invalid.finding.findingId = "saved\ud800";
  assert.throws(
    () => severityCheckpoint(database, invalid, "third"),
    /valid Unicode/,
  );
  assert.equal(
    database.prepare("SELECT COUNT(*) AS count FROM findings").get()!.count,
    1,
  );
});

test("old database reads use legacy assessments without migrating or changing the file", async (t) => {
  const directory = await temporary.create("severity-legacy-");
  const path = join(directory, "workbench.sqlite3");
  const database = open(t, path, migrationsThrough(42));
  database.exec(`INSERT INTO scan_severity_classifications (scan_id, finding_ids_json, assessed_at)
    VALUES ('scan', '["finding"]', 'started');
    INSERT INTO findings (id, fingerprint, rule_id, identity_anchor, created_at, updated_at)
    VALUES ('finding', 'fingerprint', 'rule', 'anchor', 'created', 'updated');
    INSERT INTO finding_severity_assessments
      (finding_id, occurrence_id, input_sha256, assessed_at, source, decision, level, rationale)
    VALUES ('finding', 'occurrence', 'digest', 'assessed', 'existing-severity', 'assessed', 'high', 'Saved');`);
  database
    .prepare(
      "UPDATE scan_severity_classifications SET assessed_at = ?, rubric_sha256 = ?, knowledge_base_sha256 = ? WHERE scan_id = 'scan'",
    )
    .run("started\0suffix", "rubric\0suffix", "knowledge\0suffix");
  const before = await readFile(path);
  const metadata = await stat(path);
  const schema = database
    .prepare("SELECT name, sql FROM sqlite_master ORDER BY name")
    .all();
  const result = readSeverityClassification(path, "scan") as {
    assessments: { findingId: string }[];
    assessedAt: string;
    rubricSha256: string;
    knowledgeBaseSha256: string;
  };
  assert.equal(result.assessedAt, "started\0suffix");
  assert.equal(result.rubricSha256, "rubric\0suffix");
  assert.equal(result.knowledgeBaseSha256, "knowledge\0suffix");
  assert.deepEqual(
    result.assessments.map((row) => row.findingId),
    ["finding"],
  );
  assert.deepEqual(readSeverityClassification(path, "missing"), {});
  assert.deepEqual(await readFile(path), before);
  assert.equal((await stat(path)).mode, metadata.mode);
  assert.deepEqual(
    database.prepare("SELECT name, sql FROM sqlite_master ORDER BY name").all(),
    schema,
  );
  database.exec("DROP TABLE scan_severity_classifications");
  assert.deepEqual(readSeverityClassification(path, "scan"), {});
  const missing = join(directory, "missing.sqlite3");
  assert.throws(() => readSeverityClassification(missing, "scan"));
  await assert.rejects(stat(missing), { code: "ENOENT" });
});

test("a late severity vote cannot replace a newer classification with different settings", (t) => {
  const database = open(t);
  const start = begin("scan", ["finding"]);
  const earlier = save("finding");
  earlier.assessment.classificationRuns = 1;
  severityCheckpoint(database, { ...start, classificationRuns: 1 }, "first");

  const current = save("finding");
  current.assessment.classificationRuns = 3;
  current.assessment.level = "critical";
  const settings = { ...start, classificationRuns: 3 };
  severityCheckpoint(database, settings, "second");
  severityCheckpoint(database, current, "completed");

  assert.throws(
    () => severityCheckpoint(database, earlier, "late"),
    /Severity classification settings changed/,
  );
  for (const field of ["rubricSha256", "knowledgeBaseSha256"] as const) {
    const stale = save("finding");
    stale.assessment.classificationRuns = 3;
    stale.assessment[field] = "different";
    assert.throws(
      () => severityCheckpoint(database, stale, "late"),
      /Severity classification settings changed/,
    );
  }
  const expected = [{ ...current.assessment, assessedAt: "completed" }];
  assert.deepEqual(assessments(database, ["finding"]), expected);
  assert.deepEqual(severityCheckpoint(database, settings, "resume"), {
    assessments: expected,
  });
});

test("a superseded review cannot publish its cached export", async (t) => {
  const directory = await temporary.create("severity-export-");
  const path = join(directory, "workbench.sqlite3");
  const database = open(t, path);
  const pending = () =>
    (
      readSeverityClassification(path, "scan") as {
        rubric: { pending?: boolean };
      }
    ).rubric.pending;
  const output = join(directory, "severity-classification.json");
  const start = begin("scan", []);
  for (const reviewId of ["first", "second"]) {
    severityCheckpoint(
      database,
      { ...start, rubric: { sha256: null, reviewId } },
      "started",
    );
  }
  const finish = (reviewId: string) =>
    severityCheckpoint(
      database,
      {
        action: "finish",
        scanId: "scan",
        reviewId,
        temporary: join(directory, reviewId),
      },
      "completed",
    );
  await writeFile(join(directory, "first"), "earlier");
  await writeFile(join(directory, "second"), "current");
  assert.throws(() => finish("first"), /superseded/);
  assert.equal(pending(), true);
  finish("second");
  assert.ok(!pending());
  assert.throws(() => finish("first"), /superseded/);
  assert.equal(await readFile(output, "utf8"), "current");
});
