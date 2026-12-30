import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { migrationsThrough } from "./workbench-database-fixture.ts";
import { importSource } from "./import-module.ts";
import { testDirectories } from "./support/temporary-directories.ts";
import type * as External from "../src/workbench/external-findings.ts";
import type * as Publications from "../src/workbench/external-finding-publications.ts";
import type * as Migrations from "../src/workbench/migrations.ts";

const {
  externalVersions,
  storeCheckedExternalFindings,
  storeExternalFindings,
  listExternalFindings,
  listExternalImports,
} = (await importSource(
  "src/workbench/external-findings.ts",
)) as typeof External;
const { applyMigrations } = (await importSource(
  "src/workbench/migrations.ts",
)) as typeof Migrations;
const { recordExternalFindingPublications, listExternalFindingPublications } =
  (await importSource(
    "src/workbench/external-finding-publications.ts",
  )) as typeof Publications;
const temporary = testDirectories(test);
const repository = join(process.cwd(), "synthetic-repository");
const created = "2026-01-01T00:00:00.123456Z";
const updated = "2026-01-02T00:00:00.789012Z";

function open(t: TestContext) {
  const database = new DatabaseSync(":memory:");
  t.after(() => database.close());
  applyMigrations(database);
  return database;
}

function batch(): External.ExternalFindingsImport {
  return {
    repository,
    provider: "synthetic-scanner",
    sourceKey: "project-one",
    findings: [
      {
        source_finding_id: "finding-one",
        evidence: {
          title: "Dependency finding",
          source_data: {
            retained: { fields: [null, "value"] },
            title: "Provider title",
          },
          commit_sha: "a".repeat(40),
        },
      },
      { source_finding_id: "finding-two", evidence: {} },
    ],
  };
}

test("storing an empty selection validates its envelope without opening a write transaction", async (t) => {
  const path = join(
    await temporary.create("external-empty-"),
    "workbench.sqlite3",
  );
  const writer = new DatabaseSync(path);
  t.after(() => writer.close());
  applyMigrations(writer);
  const database = new DatabaseSync(path);
  t.after(() => database.close());
  database.exec("PRAGMA busy_timeout = 0");
  writer.exec("BEGIN IMMEDIATE");

  const empty = { ...batch(), findings: [] };
  assert.deepEqual(storeExternalFindings(database, empty, updated), {
    findings: [],
    counts: { created: 0, updated: 0, unchanged: 0 },
  });
  assert.throws(
    () =>
      storeExternalFindings(
        database,
        { ...empty, repository: "relative" },
        updated,
      ),
    /absolute local path/u,
  );
  assert.throws(
    () => storeExternalFindings(database, empty, "\ud800"),
    /valid Unicode/u,
  );
  assert.throws(
    () => storeExternalFindings(database, batch(), updated),
    /database is locked/u,
  );
});

test("external imports preserve incomplete evidence without creating assessed findings or scans", (t) => {
  const database = open(t);
  const input = batch();
  const result = storeExternalFindings(database, input, created);
  assert.deepEqual(result.counts, { created: 2, updated: 0, unchanged: 0 });
  for (const [index, finding] of result.findings.entries()) {
    const identity = [
      repository,
      input.provider,
      input.sourceKey,
      input.findings[index].source_finding_id,
    ];
    assert.deepEqual(finding, {
      id: `ext_${hash("sha256", JSON.stringify(identity))}`,
      repository,
      provider: input.provider,
      sourceKey: input.sourceKey,
      sourceFindingId: input.findings[index].source_finding_id,
      evidence: input.findings[index].evidence,
      assessment: { state: "not_assessed" },
      version: 1,
      createdAt: created,
      updatedAt: created,
    });
  }
  for (const table of ["scans", "findings", "finding_occurrences"])
    assert.equal(
      database.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get()!.count,
      0,
    );
});

test("Tenzai key lookup stays within a source and rejects ambiguous stored UUIDs", (t) => {
  const database = open(t);
  const uuid = "a0000000-0000-4000-8000-000000000002";
  const input = {
    ...batch(),
    provider: "tenzai",
    findings: [{ source_finding_id: uuid, evidence: {} }],
  };
  const variants = [
    ...input.findings,
    { source_finding_id: uuid.toUpperCase(), evidence: {} },
  ];
  // Recreate two historical keys written before UUID normalization.
  const legacy = { ...input, provider: "legacy", findings: variants };
  assert.equal(
    storeExternalFindings(database, legacy, created).counts.created,
    2,
  );
  database.exec("UPDATE external_source_reports SET provider = 'tenzai'");
  const other = { ...input, sourceKey: "other" };
  assert.equal(
    storeExternalFindings(database, other, created).counts.created,
    1,
  );
  assert.throws(
    () => storeExternalFindings(database, input, updated),
    /Multiple stored Tenzai/,
  );
  assert.throws(
    () =>
      storeExternalFindings(
        database,
        { ...other, findings: variants },
        updated,
      ),
    /duplicate source_finding_id/,
  );
  assert.equal(listExternalImports(database, { repository }).imports.length, 2);
});

test("mixed imports retain unchanged evidence bytes, update once and replay in caller order", (t) => {
  const database = open(t);
  const input = batch();
  const [same, changed] = input.findings;
  changed.evidence = { sequence: 9007199254740992n };
  const [a, b] = storeExternalFindings(database, input, created).findings;
  const added = { source_finding_id: "third", evidence: {} };
  const reordered = {
    ...same,
    evidence: Object.fromEntries(Object.entries(same.evidence).reverse()),
  };
  const replacement = { ...changed, evidence: { sequence: 9007199254740993n } };
  const mixed = { ...input, findings: [replacement, reordered, added] };
  const bytes = () =>
    database
      .prepare("SELECT evidence_json FROM external_source_reports WHERE id=?")
      .get(a.id)!.evidence_json;
  const original = bytes();
  const result = storeExternalFindings(database, mixed, updated);
  assert.deepEqual(result.counts, { created: 1, updated: 1, unchanged: 1 });
  const [revised, retained, third] = result.findings;
  assert.deepEqual(revised, {
    ...b,
    updatedAt: updated,
    version: 2,
    evidence: replacement.evidence,
  });
  assert.notEqual(revised.evidence, replacement.evidence);
  assert.deepEqual(retained, a);
  assert.deepEqual(Object.keys(retained.evidence), Object.keys(a.evidence));
  assert.equal(bytes(), original);
  assert.equal(third.sourceFindingId, "third");
  assert.equal(third.createdAt, updated);
  const replay = storeExternalFindings(database, mixed, created);
  assert.notEqual(replay.importId, result.importId);
  assert.deepEqual(replay.counts, { created: 0, updated: 0, unchanged: 3 });
  assert.deepEqual(replay.findings, result.findings);
  assert.deepEqual(
    listExternalFindings(database, { repository, importId: replay.importId })
      .findings,
    result.findings,
  );
});

test("stored selections retain run context, isolate repositories and reject stale evidence or provenance", (t) => {
  const database = open(t);
  const input = batch();
  input.provenance = {
    sourceRepositories: [{ url: "https://example.com/team/repo" }],
  };
  input.read = 3;
  input.excluded = [
    { position: 3, source_finding_id: null, reason: "missing ID" },
  ];
  input.report = { run: "scanner/run/1" };
  const first = storeExternalFindings(database, input, created);
  const expected = first.findings.map((f) => ({
    ...f,
    provenance: input.provenance,
  }));
  const select = (
    choice: Omit<External.ExternalFindingSelection, "repository">,
    checkout = repository,
  ) => listExternalFindings(database, { repository: checkout, ...choice });
  const asImport = { importId: first.importId };
  const refs = first.findings
    .toReversed()
    .map(({ id, version }) => ({ id, version }));
  const asVersions = { findings: refs };
  assert.deepEqual(select(asImport), {
    read: 3,
    excluded: input.excluded,
    report: input.report,
    findings: expected,
  });
  assert.deepEqual(select(asVersions).findings, expected.toReversed());
  assert.throws(() => select({ findings: [refs[0], refs[0]] }), /once/u);
  const foreign = join(repository, "other");
  assert.throws(() => select(asImport, foreign), /selected repository/u);
  assert.throws(() => select(asVersions, foreign), /missing/u);
  assert.deepEqual(
    listExternalImports(database, { repository: foreign }).imports,
    [],
  );
  const latest = storeExternalFindings(
    database,
    { ...input, provenance: undefined },
    updated,
  );
  assert.equal(latest.counts.updated, 2);
  assert.throws(() => select(asImport), /has changed/u);
  assert.throws(() => select(asVersions), /has changed/u);
  assert.deepEqual(
    listExternalImports(database, { repository }).imports.map((row) => ({
      ...row,
    })),
    [latest, first].map((x) => ({
      importId: x.importId,
      createdAt: x.findings[0].updatedAt,
      provider: input.provider,
      sourceKey: input.sourceKey,
      count: 2,
    })),
  );
});

test("repository, provider and source namespaces keep distinct finding identities", (t) => {
  const database = open(t);
  const input = batch();
  input.findings = input.findings.slice(0, 1);
  const inputs = [
    input,
    { ...input, repository: join(repository, "another") },
    { ...input, provider: "another-scanner" },
    { ...input, sourceKey: "project-two" },
  ];
  const stored = inputs.map(
    (item) => storeExternalFindings(database, item, created).findings[0],
  );
  assert.equal(new Set(stored.map(({ id }) => id)).size, 4);
  assert.equal(
    listExternalFindings(database, { repository }).findings.length,
    3,
  );
  assert.deepEqual(
    listExternalFindings(database, { repository, id: stored[0].id }).findings,
    [stored[0]],
  );
  assert.deepEqual(
    listExternalFindings(database, { repository, id: stored[1].id }).findings,
    [],
  );
});

test("reordering a scope's repository bindings keeps the same revision", (t) => {
  const database = open(t);
  const input = batch();
  const refs = [
    { url: "https://example.com/A" },
    { url: "https://example.com/B" },
  ];
  const mappings: [string, string][] = [
    ["arn:A", refs[0].url],
    ["arn:B", refs[1].url],
  ];
  input.provenance = {
    sourceRepositories: refs,
    inspectorProjectMap: mappings,
  };
  storeExternalFindings(database, input, created);
  input.provenance = {
    sourceRepositories: refs.toReversed(),
    inspectorProjectMap: mappings.toReversed(),
  };
  assert.deepEqual(storeExternalFindings(database, input, updated).counts, {
    created: 0,
    updated: 0,
    unchanged: 2,
  });
});

test("invalid batches and failed writes preserve all previously stored evidence", (t) => {
  const database = open(t);
  const input = batch();
  storeExternalFindings(database, input, created);
  const before = listExternalFindings(database, { repository });
  const beforeImports = listExternalImports(database, { repository });
  const duplicate = {
    ...input,
    findings: [
      input.findings[0],
      { ...input.findings[0], evidence: { changed: true } },
    ],
  };
  assert.throws(
    () => storeExternalFindings(database, duplicate, updated),
    /duplicate source_finding_id/u,
  );
  assert.deepEqual(listExternalFindings(database, { repository }), before);
  database.exec(`CREATE TRIGGER fail_external_update AFTER UPDATE ON external_source_reports
    WHEN OLD.source_finding_id = 'finding-two'
    BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END;`);
  const source_finding_id = "finding-two";
  assert.throws(
    () =>
      storeExternalFindings(
        database,
        {
          ...input,
          findings: [
            { ...input.findings[0], evidence: { changed: true } },
            { source_finding_id: "inserted-before-failure", evidence: {} },
            { source_finding_id, evidence: { changed: true } },
          ],
        },
        updated,
      ),
    /synthetic write failure/u,
  );
  assert.deepEqual(listExternalFindings(database, { repository }), before);
  assert.deepEqual(
    listExternalImports(database, { repository }),
    beforeImports,
  );
});

test("receipt links retain the actually published revision and replay idempotently", (t) => {
  const database = open(t);
  const imported = storeExternalFindings(database, batch(), created);
  const { id, version } = imported.findings[0];
  const destination = {
    cloudApiUrl: "https://service.example",
    accountId: "account",
    destinationId: "repo-id",
  };
  const receipt: Publications.ExternalPublicationLinks["entries"][number] = {
    id,
    version,
    receiptId: "receipt-1",
    outcome: "created",
    cloudFindingId: "remote-id",
  };
  const record = (
    ...entries: Publications.ExternalPublicationLinks["entries"]
  ) =>
    recordExternalFindingPublications(
      database,
      { repository, ...destination, entries },
      updated,
    ).recorded;
  const read = (checkout = repository) =>
    listExternalFindingPublications(database, { repository: checkout })
      .publications;

  const replacement = batch();
  replacement.findings[0].evidence = { title: "New revision while uploading" };
  storeExternalFindings(database, replacement, updated);
  assert.throws(
    () => record(receipt, { ...receipt, version: 99 }),
    /No finding/u,
  );
  assert.deepEqual(read(), []);
  assert.equal(record(receipt), 1);
  assert.equal(record(receipt), 0);
  assert.deepEqual(read(), [
    { ...receipt, ...destination, createdAt: updated },
  ]);
  assert.deepEqual(read(join(repository, "other")), []);
});

test("external evidence survives an upgrade from the preceding schema and a fresh connection", async () => {
  const directory = await temporary.create("external-migration-");
  const path = join(directory, "workbench.sqlite3");
  const legacy = new DatabaseSync(path);
  try {
    applyMigrations(legacy, migrationsThrough(52));
  } finally {
    legacy.close();
  }
  const database = new DatabaseSync(path);
  try {
    applyMigrations(database);
    storeExternalFindings(database, batch(), created);
  } finally {
    database.close();
  }
  const reader = new DatabaseSync(path, { readOnly: true });
  let evidence;
  try {
    evidence = reader
      .prepare(
        "SELECT source_finding_id,evidence_json FROM external_source_reports ORDER BY source_finding_id",
      )
      .all()
      .map((row) => [
        row.source_finding_id,
        JSON.parse(String(row.evidence_json)),
      ]);
  } finally {
    reader.close();
  }
  assert.deepEqual(
    evidence,
    batch().findings.map(({ source_finding_id, evidence }) => [
      source_finding_id,
      evidence,
    ]),
  );
});

test("version snapshots do not migrate old evidence and survive the write-side upgrade", async () => {
  const directory = await temporary.create("external-preview-");
  const path = join(directory, "workbench.sqlite3");
  const input = batch();
  const src = input.findings.map((f) => f.source_finding_id);
  const id =
    "ext_" +
    hash(
      "sha256",
      JSON.stringify([repository, input.provider, input.sourceKey, src[0]]),
    );
  const query = () =>
    externalVersions(path, { ...input, sourceIds: src }).versions;
  const db = new DatabaseSync(path);
  try {
    applyMigrations(db, migrationsThrough(52));
    assert.deepEqual(
      query().map((v) => v.expected),
      [null, null],
    );
    applyMigrations(db, migrationsThrough(53));
    db.prepare(
      "INSERT INTO external_source_reports VALUES (?,?,?,?,?,?,?,?,?)",
    ).run(
      id,
      repository,
      input.provider,
      input.sourceKey,
      src[0]!,
      '{"title":"old"}',
      17,
      created,
      created,
    );
    const versions = query();
    assert.equal(versions[0]!.expected!.version, 17);
    assert.equal(versions[1]!.expected, null);
    assert.equal(
      db
        .prepare(
          "SELECT 1 FROM sqlite_schema WHERE name='external_finding_imports'",
        )
        .get(),
      undefined,
    );
    applyMigrations(db);
    assert.deepEqual(query(), versions);
    const result = storeCheckedExternalFindings(
      db,
      { ...input, versions },
      updated,
    );
    assert.deepEqual(
      result.findings.map((row) => row.version),
      [18, 1],
    );
    const legacy = batch();
    legacy.findings[0]!.evidence = { title: "Held without a version check" };
    assert.throws(
      () => storeExternalFindings(db, legacy, updated),
      /Update Codex Security and review/u,
    );
    assert.equal(listExternalImports(db, { repository }).imports.length, 1);
    assert.deepEqual(
      listExternalFindings(db, { repository, importId: result.importId })
        .findings,
      result.findings,
    );
  } finally {
    db.close();
  }
});

test("adopted sources reject direct evidence writes across upgrades", async (t) => {
  const path = join(
    await temporary.create("external-guard-"),
    "workbench.sqlite3",
  );
  const db = new DatabaseSync(path);
  t.after(() => db.close());
  applyMigrations(db, migrationsThrough(98));
  const input = batch();
  const { provider, sourceKey } = input;
  const sourceIds = input.findings.map((f) => f.source_finding_id);
  const first = sourceIds[0]!;
  const id =
    "ext_" +
    hash("sha256", JSON.stringify([repository, provider, sourceKey, first]));

  // Before import history existed, writers inserted or updated evidence directly.
  const insert = db.prepare(
    `INSERT INTO external_source_reports
      (id, repository, provider, source_key, source_finding_id, evidence_json, version, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, '{}', 1, ?, ?)`,
  );
  const update = db.prepare(
    `UPDATE external_source_reports SET evidence_json='{"title":"stale"}',
      version=version+1, updated_at=? WHERE id=?`,
  );
  const add = (id: string, key: string, finding = first) =>
    insert.run(id, repository, provider, key, finding, created, created);
  add(id, sourceKey);
  db.prepare(
    `INSERT INTO external_finding_imports
      (id,repository,created_at,provider,source_key,selection_json,checked_writer)
      VALUES ('reviewed',?,?,?,?,'{"read":1,"excluded":[]}',1)`,
  ).run(repository, created, provider, sourceKey);
  db.prepare(
    "INSERT INTO external_finding_import_members VALUES ('reviewed',0,?,1)",
  ).run(id);
  const { versions } = externalVersions(path, { ...input, sourceIds });
  applyMigrations(db);

  const denied = /Update Codex Security and review/u;
  assert.throws(() => update.run(updated, id), denied);
  assert.throws(() => add("new", sourceKey, "new"), denied);
  assert.equal(
    listExternalFindings(db, { repository, importId: "reviewed" }).findings[0]!
      .version,
    1,
  );

  const save = () =>
    storeCheckedExternalFindings(db, { ...input, versions }, updated);
  const saved = save();
  assert.deepEqual(saved.counts, { created: 1, updated: 1, unchanged: 0 });
  assert.equal(save().counts.unchanged, 2);
  assert.throws(() => update.run(updated, id), denied);
  assert.throws(
    () =>
      db
        .prepare(
          "UPDATE external_source_reports SET checked_import_id='reviewed' WHERE id=?",
        )
        .run(id),
    denied,
  );
  assert.deepEqual(
    listExternalFindings(db, { repository, importId: saved.importId }).findings,
    saved.findings,
  );
  add("other", "other");
  assert.equal(update.run(updated, "other").changes, 1);
});
