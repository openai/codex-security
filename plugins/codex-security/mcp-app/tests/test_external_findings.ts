import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { constants, DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { migrationsThrough } from "./workbench-database-fixture.ts";
import { importSource } from "./import-module.ts";
import { testDirectories } from "./support/temporary-directories.ts";
import type * as Checkout from "../src/workbench/external-checkout.ts";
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
const repository = await temporary.create("external-repository-");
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

test("rejecting checkout confirmation rolls back updates, new rows and import membership", (t) => {
  const db = open(t);
  const input = batch();
  const first = storeExternalFindings(db, input, created);
  const previous = listExternalImports(db, { repository });
  const members = () =>
    db
      .prepare(
        "SELECT * FROM external_finding_import_members ORDER BY import_id, position",
      )
      .all();
  const before = members();
  input.findings[0].evidence = { title: "Updated finding" };
  input.findings.push({ source_finding_id: "third", evidence: {} });

  assert.throws(
    () =>
      storeExternalFindings(db, input, updated, () => {
        // The host decides after the entire batch is staged, while rollback is possible.
        assert.equal(db.isTransaction, true);
        assert.equal(listExternalImports(db, { repository }).imports.length, 2);
        assert.equal(members().length, 5);
        assert.equal(
          listExternalFindings(db, { repository }).findings.length,
          3,
        );
        throw new Error("Checkout changed");
      }),
    /Checkout changed/u,
  );
  assert.equal(db.isTransaction, false);
  assert.deepEqual(listExternalImports(db, { repository }), previous);
  assert.deepEqual(members(), before);
  assert.deepEqual(
    listExternalFindings(db, { repository, importId: first.importId }).findings,
    first.findings,
  );
  assert.equal(listExternalFindings(db, { repository }).findings.length, 2);
  assert.deepEqual(storeExternalFindings(db, input, updated).counts, {
    created: 1,
    updated: 1,
    unchanged: 1,
  });
});

async function checkoutPair(part: string, sameOrigin: boolean) {
  const root = await temporary.create("external-checkout-");
  const repository = join(root, "a");
  const other = join(root, "b");
  for (const directory of [repository, other]) {
    const host = directory === repository || sameOrigin ? "a" : "b";
    mkdirSync(join(directory, ".git"), { recursive: true });
    writeFileSync(
      join(directory, ".git", "config"),
      `[remote "origin"]\nurl = https://${host}.example.test/team/project\n`,
    );
  }
  function swap() {
    const saved = join(root, "saved");
    renameSync(join(repository, part), saved);
    renameSync(join(other, part), join(repository, part));
    renameSync(saved, join(other, part));
  }
  return { repository, swap };
}

function swapAtCommit(
  t: TestContext,
  db: DatabaseSync,
  when: "before" | "after",
  swap: () => void,
) {
  const exec = db.exec.bind(db);
  const hook = t.mock.method(db, "exec", (sql: string) => {
    if (sql !== "COMMIT") return exec(sql);
    hook.mock.restore();
    if (when === "before") swap();
    exec(sql);
    if (when === "after") swap();
  });
}

const authorizers =
  typeof DatabaseSync.prototype.setAuthorizer === "function"
    ? [true, false]
    : [false];
for (const canReject of authorizers) {
  for (const part of [".", ".git/config"]) {
    const target = part === "." ? "the checkout" : part;
    test(`replacing ${target} before COMMIT cannot redirect an import ${canReject ? "with" : "without"} SQLite authorization`, async (t) => {
      const db = open(t);
      if (!canReject)
        Object.defineProperty(db, "setAuthorizer", { value: undefined });
      const { repository, swap } = await checkoutPair(part, false);
      const input = { ...batch(), repository };
      swapAtCommit(t, db, "before", swap);
      const save = () => storeExternalFindings(db, input, created, () => {});
      if (canReject) assert.throws(save, /checkout changed/iu);
      else save();
      assert.equal(db.isTransaction, false);
      assert.deepEqual(listExternalFindings(db, { repository }).findings, []);
      assert.deepEqual(listExternalImports(db, { repository }).imports, []);
      swap();
      assert.equal(
        listExternalImports(db, { repository }).imports.length,
        canReject ? 0 : 1,
      );
      const retry = save();
      assert.equal(
        canReject ? retry.counts.created : retry.counts.unchanged,
        2,
      );
    });
  }
}

test(
  "a swap after SQLite authorizes COMMIT leaves the committed batch with the original checkout",
  {
    skip: typeof DatabaseSync.prototype.setAuthorizer !== "function",
  },
  async (t) => {
    const db = open(t);
    const { repository, swap } = await checkoutPair(".", false);
    const install = db.setAuthorizer.bind(db);
    let swapped = false;
    t.mock.method(
      db,
      "setAuthorizer",
      (check: Parameters<typeof install>[0]) => {
        if (!check) return install(null);
        install((...args) => {
          const decision = check(...args);
          if (
            args[0] === constants.SQLITE_TRANSACTION &&
            args[1] === "COMMIT" &&
            decision === constants.SQLITE_OK
          ) {
            // Force the last possible swap before SQLite receives the approval.
            swap();
            swapped = true;
          }
          return decision;
        });
      },
    );
    const stored = storeExternalFindings(
      db,
      { ...batch(), repository },
      created,
    );
    assert.equal(swapped, true);
    assert.equal(db.isTransaction, false);
    assert.deepEqual(listExternalFindings(db, { repository }).findings, []);
    assert.deepEqual(listExternalImports(db, { repository }).imports, []);
    swap();
    assert.deepEqual(
      listExternalFindings(db, { repository, importId: stored.importId })
        .findings,
      stored.findings,
    );
  },
);

for (const part of [".", ".git"]) {
  const target = part === "." ? "the checkout" : part;
  test(`replacing ${target} with the same origin after COMMIT keeps evidence and receipts with the original checkout`, async (t) => {
    const db = open(t);
    const { repository, swap } = await checkoutPair(part, true);
    const input = { ...batch(), repository };
    const first = storeExternalFindings(db, input, created);
    const { id, version } = first.findings[0];
    const record = (receiptId: string) =>
      recordExternalFindingPublications(
        db,
        {
          repository,
          cloudApiUrl: "https://service.example",
          accountId: "account",
          destinationId: "project",
          entries: [{ id, version, receiptId, outcome: "created" }],
        },
        created,
      ).recorded;
    assert.equal(record("original"), 1);
    const receipts = listExternalFindingPublications(db, { repository });

    swapAtCommit(t, db, "after", swap);
    const { importId } = storeExternalFindings(db, input, updated, () => {});
    for (const selection of [{ repository }, { repository, id }]) {
      assert.deepEqual(listExternalFindings(db, selection).findings, []);
      assert.deepEqual(
        listExternalFindingPublications(db, selection).publications,
        [],
      );
    }
    assert.deepEqual(listExternalImports(db, { repository }).imports, []);
    for (const pin of [{ importId }, { findings: [{ id, version }] }]) {
      const select = (ifCurrent = false) =>
        listExternalFindings(db, { repository, ...pin, ifCurrent });
      assert.throws(() => select(), /selected repository|missing/iu);
      assert.deepEqual(select(true).findings, []);
    }
    assert.throws(() => record("replacement"), /No finding/u);

    const other = { ...batch(), repository };
    other.findings[0].evidence = { title: "Replacement evidence" };
    const saved = storeExternalFindings(db, other, updated);
    assert.equal(saved.counts.created, 2);
    assert.notEqual(saved.findings[0].id, id);
    swap();
    assert.deepEqual(
      listExternalFindings(db, { repository, importId }).findings,
      first.findings,
    );
    assert.deepEqual(
      listExternalFindingPublications(db, { repository }),
      receipts,
    );
    assert.equal(storeExternalFindings(db, input, updated).counts.unchanged, 2);
  });
}

test("restoring a gitfile restores its history without sharing it with a different pointer", async (t) => {
  const db = open(t);
  const repository = await temporary.create("external-gitfile-");
  const marker = join(repository, ".git");
  const saved = join(repository, "saved");
  const original = "gitdir: ../worktrees/original\n";
  writeFileSync(marker, original);
  const input = { ...batch(), repository };
  storeExternalFindings(db, input, created);
  const read = () => listExternalFindings(db, { repository }).findings;
  const history = read();
  assert.equal(history.length, 2);

  renameSync(marker, saved);
  renameSync(saved, marker);
  assert.deepEqual(read(), history);
  writeFileSync(marker, "gitdir: ../worktrees/other\n");
  assert.deepEqual(read(), []);
  writeFileSync(marker, original);
  assert.deepEqual(read(), history);
  assert.equal(storeExternalFindings(db, input, updated).counts.unchanged, 2);
});

test("offline history cannot authorize a pinned selection or receipt write during a checkout swap", async (t) => {
  const db = open(t);
  const { repository } = await checkoutPair(".", true);
  const { importId, findings } = storeExternalFindings(
    db,
    { ...batch(), repository },
    created,
  );
  const { id, version } = findings[0];
  const moved = repository + "-parked";
  renameSync(repository, moved);
  assert.deepEqual(listExternalFindings(db, { repository, id }).findings, [
    findings[0],
  ]);
  for (const pin of [{ importId }, { findings: [{ id, version }] }]) {
    const select = (ifCurrent = false) =>
      listExternalFindings(db, { repository, ...pin, ifCurrent });
    assert.throws(() => select(), /selected repository|missing/iu);
    assert.deepEqual(select(true).findings, []);
  }
  assert.throws(
    () =>
      recordExternalFindingPublications(
        db,
        {
          repository,
          cloudApiUrl: "https://service.example",
          accountId: "account",
          destinationId: "project",
          entries: [{ id, version, receiptId: "other", outcome: "created" }],
        },
        updated,
      ),
    /No finding/iu,
  );
  renameSync(moved, repository);
  assert.deepEqual(
    listExternalFindings(db, { repository, importId }).findings,
    findings,
  );
  assert.deepEqual(
    listExternalFindingPublications(db, { repository }).publications,
    [],
  );
});

for (const adopted of [false, true]) {
  test(`a replacement cannot read or claim ${adopted ? "previously adopted" : "unbound"} path-only history`, async (t) => {
    const { repository, swap } = await checkoutPair(".", true);
    const db = new DatabaseSync(":memory:");
    t.after(() => db.close());
    applyMigrations(db, migrationsThrough(95));
    const input = { ...batch(), repository };
    const ids = input.findings.map(
      ({ source_finding_id, evidence }, position) => {
        const identity = [
          repository,
          input.provider,
          input.sourceKey,
          source_finding_id,
        ];
        const id = `ext_${hash("sha256", JSON.stringify(identity))}`;
        db.prepare(
          "INSERT INTO external_source_reports VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)",
        ).run(id, ...identity, JSON.stringify(evidence), created, created);
        return { id, version: 1, position };
      },
    );
    const importId = "legacy-import";
    db.prepare(
      "INSERT INTO external_finding_imports VALUES (?, ?, ?, ?, ?, NULL, ?)",
    ).run(
      importId,
      repository,
      created,
      input.provider,
      input.sourceKey,
      '{"read":2,"excluded":[]}',
    );
    for (const entry of ids)
      db.prepare(
        "INSERT INTO external_finding_import_members VALUES (?, ?, ?, ?)",
      ).run(importId, entry.position, entry.id, entry.version);
    const { id, version } = ids[0];
    db.prepare(
      "INSERT INTO external_finding_publications VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)",
    ).run(
      id,
      version,
      "https://service.example",
      "account",
      "project",
      "legacy-receipt",
      "created",
      created,
    );
    // Compare all the data stored at version 95, even if later migrations
    // add columns for reviewed imports.
    const originalRows = () => [
      db
        .prepare(
          `SELECT id, repository, provider, source_key, source_finding_id,
             evidence_json, version, created_at, updated_at
           FROM external_source_reports WHERE repository = ? ORDER BY id`,
        )
        .all(repository),
      db
        .prepare(
          `SELECT id, repository, created_at, provider, source_key,
             provenance_json, selection_json
           FROM external_finding_imports WHERE repository = ?`,
        )
        .all(repository),
      db
        .prepare(
          "SELECT * FROM external_finding_import_members WHERE import_id = ?",
        )
        .all(importId),
      db
        .prepare(
          "SELECT * FROM external_finding_publications WHERE finding_id = ?",
        )
        .all(id),
    ];
    const before = originalRows();
    swap();
    applyMigrations(db);
    if (adopted) {
      // A preview client could associate a path with whoever imported first.
      const other = open(t);
      storeExternalFindings(other, input, updated);
      const key = other
        .prepare("SELECT identity FROM external_finding_checkouts")
        .get()!;
      db.prepare(
        "INSERT INTO external_finding_checkouts(path, identity, repository) VALUES (?, ?, ?)",
      ).run(repository, String(key.identity), repository);
    }
    const read = () => listExternalFindings(db, { repository }).findings;
    function inaccessible() {
      assert.deepEqual(
        listExternalFindings(db, { repository, id }).findings,
        [],
      );
      assert.deepEqual(
        listExternalFindingPublications(db, { repository }).publications,
        [],
      );
      assert.deepEqual(
        listExternalFindingPublications(db, { repository, id }).publications,
        [],
      );
      for (const selection of [{ importId }, { findings: ids }]) {
        const select = (ifCurrent = false) =>
          listExternalFindings(db, { repository, ...selection, ifCurrent });
        assert.throws(() => select(), /selected repository|missing/iu);
        assert.deepEqual(select(true).findings, []);
      }
      assert.throws(
        () =>
          recordExternalFindingPublications(
            db,
            {
              repository,
              cloudApiUrl: "https://service.example",
              accountId: "account",
              destinationId: "project",
              entries: [
                { id, version, receiptId: "other", outcome: "created" },
              ],
            },
            updated,
          ),
        /No finding/iu,
      );
      assert.deepEqual(originalRows(), before);
    }
    assert.deepEqual(read(), []);
    assert.deepEqual(listExternalImports(db, { repository }).imports, []);
    inaccessible();
    const moved = repository + "-parked";
    renameSync(repository, moved);
    assert.deepEqual(read(), []);
    assert.deepEqual(listExternalImports(db, { repository }).imports, []);
    inaccessible();
    assert.throws(
      () => storeExternalFindings(db, input, updated),
      /checkout/iu,
    );
    renameSync(moved, repository);

    const fresh = { ...input, sourceKey: "different" };
    assert.equal(storeExternalFindings(db, fresh, updated).counts.created, 2);
    assert.equal(read().length, 2);
    assert.equal(listExternalImports(db, { repository }).imports.length, 1);
    inaccessible();
    const save = () => storeExternalFindings(db, input, updated, () => {});
    const replacement = save();
    assert.equal(replacement.counts.created, 2);
    assert.notEqual(replacement.findings[0].id, id);
    assert.equal(save().counts.unchanged, 2);
    inaccessible();
    swap();
    assert.deepEqual(read(), []);
    inaccessible();
    const original = save();
    assert.equal(original.counts.created, 2);
    assert.notEqual(original.findings[0].id, id);
    assert.notEqual(original.findings[0].id, replacement.findings[0].id);
    inaccessible();
  });
}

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
  mkdirSync(join(repository, "another"));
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

test("external imports preserve unassessed and incomplete evidence even after failed writes", (t) => {
  const database = open(t);
  const input = batch();
  const { provider, sourceKey } = input;
  const result = storeExternalFindings(database, input, created);
  assert.deepEqual(result.counts, { created: 2, updated: 0, unchanged: 0 });
  const scope = database
    .prepare("SELECT repository FROM external_finding_checkouts WHERE path = ?")
    .get(repository)!;
  assert.match(String(scope.repository), /^checkout:[a-f0-9]{64}$/u);
  const expected = input.findings.map(
    ({ source_finding_id: sourceFindingId, evidence }) => {
      const identity = [scope.repository, provider, sourceKey, sourceFindingId];
      return {
        id: `ext_${hash("sha256", JSON.stringify(identity))}`,
        repository,
        provider,
        sourceKey,
        sourceFindingId,
        evidence,
        assessment: { state: "not_assessed" },
        version: 1,
        createdAt: created,
        updatedAt: created,
      };
    },
  );
  assert.deepEqual(result.findings, expected);
  for (const table of ["scans", "findings", "finding_occurrences"])
    assert.equal(
      database.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get()!.count,
      0,
    );
  const before = listExternalFindings(database, { repository });
  assert.deepEqual(new Set(before.findings), new Set(expected));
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

test("version snapshots do not adopt path-only evidence on upgrade", async () => {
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
    assert.equal(versions[0]!.expected, null);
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
      [1, 1],
    );
    assert.notEqual(result.findings[0]!.id, id);
    assert.equal(
      db
        .prepare("SELECT version FROM external_source_reports WHERE id=?")
        .get(id)!.version,
      17,
    );
    assert.equal(query()[0]!.expected!.id, result.findings[0]!.id);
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

test("checked imports reject checkout swaps during confirmation and stale versions after replacement", async (t) => {
  const directory = await temporary.create("external-checked-");
  const path = join(directory, "workbench.sqlite3");
  const repository = join(directory, "selected");
  const original = join(directory, "original");
  mkdirSync(repository);
  const db = new DatabaseSync(path);
  t.after(() => db.close());
  applyMigrations(db);
  const input = { ...batch(), repository };
  const sourceIds = input.findings.map((f) => f.source_finding_id);
  const preview = () =>
    externalVersions(path, { ...input, sourceIds }).versions;
  const empty = preview();
  const first = storeCheckedExternalFindings(
    db,
    { ...input, versions: empty },
    created,
  );
  const versions = preview();
  assert.equal(versions[0]!.expected!.id, first.findings[0]!.id);
  input.findings[0]!.evidence = { title: "Updated evidence" };
  assert.throws(
    () =>
      storeCheckedExternalFindings(db, { ...input, versions }, updated, () => {
        renameSync(repository, original);
        mkdirSync(repository);
      }),
    /checkout changed/u,
  );
  assert.deepEqual(preview(), empty);
  assert.throws(
    () => storeCheckedExternalFindings(db, { ...input, versions }, updated),
    /changed since preview/u,
  );
  assert.deepEqual(listExternalImports(db, { repository }).imports, []);
  const replacement = storeCheckedExternalFindings(
    db,
    { ...input, versions: preview() },
    updated,
  );
  assert.notEqual(replacement.findings[0]!.id, first.findings[0]!.id);
  renameSync(repository, join(directory, "replacement"));
  renameSync(original, repository);
  assert.deepEqual(preview(), versions);
  assert.equal(listExternalImports(db, { repository }).imports.length, 1);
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
  const { importTransaction } = (await importSource(
    "src/workbench/external-checkout.ts",
  )) as typeof Checkout;
  const scope = importTransaction(db, repository, (key) => key);
  const first = sourceIds[0]!;
  const id =
    "ext_" +
    hash("sha256", JSON.stringify([scope, provider, sourceKey, first]));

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
    insert.run(id, scope, provider, key, finding, created, created);
  add(id, sourceKey);
  db.prepare(
    `INSERT INTO external_finding_imports
      (id,repository,created_at,provider,source_key,selection_json,checked_writer)
      VALUES ('reviewed',?,?,?,?,'{"read":1,"excluded":[]}',1)`,
  ).run(scope, created, provider, sourceKey);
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
