import { Database } from "bun:sqlite";
import { DatabaseSync } from "node:sqlite";
import { createLegacyWorkbench } from "./support/workbench-fixtures.js";
import { dirname, join } from "node:path";
import { afterEach, expect, mock, spyOn, test } from "bun:test";
import type { Finding } from "../src/models.js";
import { z } from "zod";
import * as runtime from "../src/runtime.js";
import { wireJson } from "../src/record.js";
import { LocalDeduplication } from "../src/deduplication/local.js";
import { SqliteFindingsStore } from "../src/server/sqlite-store.js";
import type { EmbeddedFinding } from "../src/server/storage.js";
import { legacyFindings } from "./plugin-root.js";

import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } =
  createApiTestFixtures("findings-store-");
const example = (await legacyFindings()).findings[0]!;
const page = { limit: 50, offset: 0 };
const all = { allRepositories: true } as const;
function databaseFile(env: NodeJS.ProcessEnv) {
  return join(env["CODEX_SECURITY_STATE_DIR"]!, "workbench.sqlite3");
}
function finding(index = 1): Finding {
  return {
    ...structuredClone(example),
    findingId: `csf_${index.toString(16).padStart(24, "0")}`,
    occurrenceId: `occ_${index.toString(16).padStart(24, "0")}`,
    fingerprints: {
      algorithm: "codex-security/v1",
      primary: `codex-security/v1:sha256:${index.toString(16).padStart(64, "0")}`,
    },
    title: `Synthetic finding ${index}`,
    extensions: { evidence: { text: "complete evidence ✓", values: [1, 2] } },
  };
}

function embedded(
  index: number,
  vector = [1, 0],
  model = "synthetic",
): EmbeddedFinding {
  return { finding: finding(index), embedding: { model, vector } };
}

afterEach(cleanup);

async function fixture() {
  const directory = await temporaryDirectory();
  const environment = {
    ...process.env,
    CODEX_SECURITY_STATE_DIR: join(directory, "state with spaces"),
  };
  return { environment, store: new SqliteFindingsStore(environment) };
}

test("command replies must match the request and contain complete findings", async () => {
  const { store } = await fixture();
  const id = finding().findingId;
  using reply = spyOn(runtime, "runWorkbench");
  const invalid = /Invalid findings database reply/;
  reply.mockResolvedValueOnce({});
  await expect(store.initialize()).rejects.toThrow(invalid);
  reply.mockResolvedValueOnce({ findingIds: ["wrong"] });
  await expect(store.insert([embedded(1)])).rejects.toThrow(invalid);
  reply.mockResolvedValueOnce({ groups: [{ groupId: "group" }] });
  await expect(store.storeDedupeGroups([[id]])).rejects.toThrow(invalid);
  reply.mockResolvedValueOnce({
    groups: [{ groupId: "group", findingIds: ["wrong"], createdAt: "now" }],
  });
  await expect(store.listDedupeGroups(id)).rejects.toThrow(invalid);
  const row = { ...page, total: 1, nextOffset: null };
  const other = z.json().parse(finding(2));
  reply.mockResolvedValueOnce({ ...row, findings: [{ findingId: id }] });
  await expect(store.list(page)).rejects.toThrow(invalid);
  reply.mockResolvedValueOnce({ ...row, findings: [other], nextOffset: 0 });
  await expect(store.list(page)).rejects.toThrow(invalid);
  reply.mockResolvedValueOnce({ finding: other, potentialDuplicates: [] });
  await expect(store.findPotentialDuplicates(id, all)).rejects.toThrow(
    /different finding/,
  );
});

test("SQLite validates replies against the dispatched IDs and pagination", async () => {
  const { store } = await fixture();
  const entry = embedded(1);
  const id = entry.finding.findingId;
  const submitted = [entry];
  const inserted = store.insert(submitted);
  entry.finding.findingId = "different";
  submitted.length = 0;
  expect(await inserted).toEqual([id]);

  const request = { ...page };
  const listed = store.list(request);
  request.offset++;
  request.limit--;
  expect(await listed).toMatchObject({
    ...page,
    findings: [{ findingId: id }],
  });
});

function group(groupId: string, ...findingIds: string[]) {
  return { groupId, findingIds, createdAt: "now" };
}

test.each([
  { name: "missing", groups: [] },
  { name: "unrelated", groups: [group("1", "c", "d")] },
  { name: "repeated member", groups: [group("1", "a", "b", "a")] },
  { name: "extra", groups: [group("1", "a", "b"), group("2", "c", "d")] },
])("rejects $name dedupe group acknowledgments", async ({ groups }) => {
  const { store } = await fixture();
  using reply = spyOn(runtime, "runWorkbench");
  reply.mockResolvedValueOnce({ groups: [...groups] });
  await expect(store.storeDedupeGroups([["a", "b"]])).rejects.toThrow(
    /Invalid findings database reply/,
  );
});

test("dedupe group acknowledgments preserve group boundaries and the submitted members", async () => {
  const { store } = await fixture();
  using reply = spyOn(runtime, "runWorkbench");
  const first = group("1", "a", "b");
  const second = group("2", "c", "d");
  const requested = [
    ["b", "a", "a"],
    ["c", "d"],
    ["a", "b"],
  ];
  reply.mockResolvedValueOnce({ groups: [second, first] });
  const pending = store.storeDedupeGroups(requested);
  requested[0]!.push("changed");
  expect(await pending).toEqual([second, first]);
  for (const groups of [
    [first, first],
    [group("1", "a", "c"), group("2", "b", "d")],
  ]) {
    reply.mockResolvedValueOnce({ groups });
    await expect(
      store.storeDedupeGroups([
        ["a", "b"],
        ["c", "d"],
      ]),
    ).rejects.toThrow(/Invalid findings database reply/);
  }
});

test("direct local dedupe group acknowledgments reject different members", async () => {
  const { environment } = await fixture();
  const local = new LocalDeduplication(
    { ...environment, OPENAI_API_KEY: "synthetic-key" },
    all,
    process.cwd(),
    undefined,
    async () => ({ groups: [group("1", "c", "d")] }),
  );
  await expect(local.storeDedupeGroups([["a", "b"]])).rejects.toThrow(
    /invalid.*group/i,
  );
});

async function seedLegacyFinding(
  environment: NodeJS.ProcessEnv,
  finding: Finding,
) {
  const path = databaseFile(environment);
  await createLegacyWorkbench(dirname(path), 32);
  using db = new DatabaseSync(path);
  const time = "2026-01-01T00:00:00Z";
  db.prepare(
    "INSERT INTO workspaces (id, created_at, updated_at) VALUES ('workspace', ?, ?)",
  ).run(time, time);
  db.prepare(
    "INSERT INTO security_targets (id, current_path, display_name, created_at, updated_at) VALUES ('repository-history', '/synthetic/repository', 'Synthetic repository', ?, ?)",
  ).run(time, time);
  db.prepare(
    "INSERT INTO scans (id, workspace_id, target_id, target_path, target_revision, scope, mode, scan_dir, status, phase, started_at, created_at, updated_at) VALUES ('scan', 'workspace', 'repository-history', '/synthetic/repository', 'revision', '.', 'standard', '/synthetic/output', 'complete', 'reporting', ?, ?, ?)",
  ).run(time, time, time);
  db.prepare(
    "INSERT INTO findings (id, fingerprint, rule_id, identity_anchor, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
  ).run(
    finding.findingId,
    finding.fingerprints.primary,
    finding.ruleId,
    finding.identity.anchor,
    time,
    time,
  );
  db.prepare(
    "INSERT INTO finding_occurrences (id, finding_id, scan_id, title, summary, severity, confidence, remediation, details_json, created_at) VALUES (?, ?, 'scan', ?, ?, ?, ?, ?, ?, ?)",
  ).run(
    finding.occurrenceId,
    finding.findingId,
    finding.title,
    finding.summary,
    finding.severity.level,
    finding.confidence.level,
    finding.remediation,
    JSON.stringify(finding),
    time,
  );
  const module =
    "../../../plugins/codex-security/mcp-app/src/workbench/findings.ts";
  const { indexFindings } = await import(module);
  return (next: Finding) => {
    using current = new DatabaseSync(path);
    indexFindings(
      current,
      "scan",
      { findings: [next] },
      "2026-01-02T00:00:00Z",
    );
  };
}

test("concurrent initialization failures are retryable, and a command failure keeps the resolved database", async () => {
  const { store, environment } = await fixture();
  const state = environment.CODEX_SECURITY_STATE_DIR;
  const invalid = state + "\ninvalid";
  environment.CODEX_SECURITY_STATE_DIR = invalid;
  const failures = await Promise.allSettled([
    store.initialize(),
    store.list(page),
  ]);
  for (const failure of failures) {
    expect(failure.status).toBe("rejected");
    if (failure.status === "rejected")
      expect(failure.reason.message).toContain("control or line-separator");
  }
  await expect(store.initialize()).rejects.toThrow("control or line-separator");
  environment.CODEX_SECURITY_STATE_DIR = state;
  await store.insert([embedded(1)]);
  environment.CODEX_SECURITY_STATE_DIR = invalid;
  await expect(
    store.storeDedupeGroups([[finding(1).findingId, finding(2).findingId]]),
  ).rejects.toMatchObject({ code: "finding_conflict" });
  expect((await store.list(page)).findings).toEqual([finding(1)]);
});

test("persisted groups are idempotent and a conflicting batch leaves both pages intact", async () => {
  const { store, environment } = await fixture();
  const entries = [embedded(1), embedded(2), embedded(3)];
  expect(await store.insert(entries.slice(0, 2), "repository-a")).toEqual(
    entries.slice(0, 2).map(({ finding }) => finding.findingId),
  );
  await store.insert([entries[0]!], "repository-b");
  await store.insert([entries[2]!]);
  const ids = entries.map(({ finding }) => finding.findingId);
  const pairs = [ids.slice(0, 2), ids.slice(1)];
  const groups = await store.storeDedupeGroups(pairs);
  expect(groups.map((group) => group.findingIds)).toEqual(pairs);
  expect(await store.storeDedupeGroups([ids.slice(0, 2).reverse()])).toEqual([
    groups[0]!,
  ]);
  await expect(
    store.storeDedupeGroups([[ids[0]!, finding(4).findingId]]),
  ).rejects.toMatchObject({ code: "finding_conflict" });
  const conflict = embedded(1);
  conflict.finding.fingerprints.primary = finding(4).fingerprints.primary;
  await expect(
    store.insert([embedded(4), conflict], "repository-a"),
  ).rejects.toMatchObject({ code: "finding_conflict" });
  const reopened = new SqliteFindingsStore(environment);
  expect(await reopened.list({ limit: 2, offset: 0 })).toEqual({
    findings: entries.slice(0, 2).map((e) => e.finding),
    limit: 2,
    offset: 0,
    total: 3,
    nextOffset: 2,
  });
  expect((await reopened.list({ limit: 2, offset: 2 })).findings).toEqual([
    entries[2]!.finding,
  ]);
  expect(await reopened.listDedupeGroups(ids[0]!)).toEqual([groups[0]!]);
  const persisted = await reopened.listDedupeGroups(ids[1]!);
  expect(persisted).toHaveLength(2);
  expect(persisted).toEqual(expect.arrayContaining(groups));
  using db = new Database(databaseFile(environment));
  expect(db.query("SELECT id FROM scans").all()).toEqual([]);
  expect(
    db
      .query(
        "SELECT repository_id FROM finding_repositories WHERE finding_id=? ORDER BY repository_id",
      )
      .all(ids[0]!),
  ).toEqual([
    { repository_id: "repository-a" },
    { repository_id: "repository-b" },
  ]);
});

test("SQLite filters repository and embedding compatibility before exact cosine ranking", async () => {
  const { store, environment } = await fixture();
  await store.initialize();
  const anchor = embedded(1, [7, 0]);
  const boundary = embedded(2, [0.55, Math.sqrt(1 - 0.55 ** 2)]);
  const below = embedded(3, [0.54, Math.sqrt(1 - 0.54 ** 2)]);
  const otherModel = embedded(4, [1, 0], "other-model");
  const otherDimensions = embedded(5, [1, 0, 0]);
  const foreign = embedded(6);
  await store.insert(
    [anchor, below, otherModel, otherDimensions, boundary],
    "repository-a",
  );
  await store.insert([foreign], "repository-b");
  const id = anchor.finding.findingId;
  expect(await store.findPotentialDuplicates(id, all)).toEqual({
    finding: anchor.finding,
    potentialDuplicates: [foreign.finding, boundary.finding],
  });
  await expect(
    store.findPotentialDuplicates(id, { repositoryId: "repository-b" }),
  ).rejects.toMatchObject({ code: "finding_not_indexed" });
  using db = new Database(databaseFile(environment));
  db.prepare(
    "UPDATE finding_embeddings SET vector_json='[0,0]' WHERE finding_id=?",
  ).run(foreign.finding.findingId);
  expect(
    (await store.findPotentialDuplicates(id, { repositoryId: "repository-a" }))
      .potentialDuplicates,
  ).toEqual([boundary.finding]);
  await expect(store.findPotentialDuplicates(id, all)).rejects.toMatchObject({
    code: "embedding_failed",
  });
});

test("top 50 ties are stable across shared repository memberships", async () => {
  const { store } = await fixture();
  const entries = Array.from({ length: 52 }, (_, i) => embedded(i + 1));
  await store.insert(entries, "repository-a");
  await store.insert([entries[1]!], "repository-b");
  const result = await store.findPotentialDuplicates(
    entries[0]!.finding.findingId,
    all,
  );
  expect(result.potentialDuplicates).toEqual(
    entries.slice(1, 51).map((e) => e.finding),
  );
});

test("migrates existing complete scan findings and invalidates stale embeddings on CLI updates", async () => {
  const { store, environment } = await fixture();
  const original = finding();
  const indexFinding = await seedLegacyFinding(environment, original);
  await store.initialize();
  expect((await store.list({ limit: 50, offset: 0 })).findings).toEqual([
    original,
  ]);
  // macOS SQLite needs a writable handle to open the migrated WAL database.
  using db = new Database(databaseFile(environment));
  const repositories = db.query(
    "SELECT repository_id, finding_id FROM finding_repositories ORDER BY finding_id",
  );
  expect(repositories.values()).toEqual([
    ["repository-history", original.findingId],
  ]);
  await store.insert([
    { finding: original, embedding: { model: "synthetic", vector: [1, 0] } },
  ]);

  const embeddings = db.query("SELECT finding_id FROM finding_embeddings");
  indexFinding(original);
  expect(embeddings.values()).toEqual([[original.findingId]]);
  const changed = { ...original, summary: "A newer scan updated this finding" };
  indexFinding(changed);
  expect(embeddings.values()).toEqual([]);
  await expect(
    store.findPotentialDuplicates(original.findingId, {
      allRepositories: true,
    }),
  ).rejects.toMatchObject({ code: "finding_not_indexed" });
  expect((await store.list({ limit: 50, offset: 0 })).findings).toEqual([
    changed,
  ]);
  indexFinding(finding(2));
  expect(repositories.values()).toEqual([
    ["repository-history", original.findingId],
    ["repository-history", finding(2).findingId],
  ]);
});

const nonfinite = new TypeError(
  "Stored finding JSON cannot contain non-finite numbers.",
);
test("nonfinite or lossy numbers invalidate the entire batch before storage", async () => {
  const { store, environment } = await fixture();
  const original = embedded(1);
  await store.insert([original], "repository-a");
  const nested = (value: unknown) => {
    const entry = embedded(3);
    entry.finding.extensions = { readings: [{ value }] };
    return entry;
  };
  for (const invalid of [
    embedded(3, [1, NaN]),
    nested(-Infinity),
    nested(new Number(Infinity)),
    nested(wireJson.rawJSON("1e400")),
  ]) {
    await expect(
      store.insert([embedded(2), invalid], "repository-a"),
    ).rejects.toThrow(nonfinite);
  }
  await expect(
    store.insert([embedded(2), nested(wireJson.rawJSON("1.0000000000000001"))]),
  ).rejects.toThrow(/loses precision/);
  const reopened = new SqliteFindingsStore(environment);
  expect((await reopened.list(page)).findings).toEqual([original.finding]);
  using db = new Database(databaseFile(environment));
  for (const table of ["finding_embeddings", "finding_repositories"])
    expect(db.query(`SELECT finding_id FROM ${table}`).all()).toEqual([
      { finding_id: original.finding.findingId },
    ]);
});

test("serializes getters and toJSON once and preserves their emitted values in SQLite", async () => {
  const { store, environment } = await fixture();
  const entry = embedded(1);
  const events: string[] = [];
  const id = entry.finding.findingId;
  const readId = mock(() => id);
  Object.defineProperty(entry.finding, "findingId", { get: readId });
  const convertedNumber = new Number(Infinity);
  convertedNumber.valueOf = () => {
    events.push("number valueOf");
    return 4;
  };
  entry.finding.extensions = {
    get converted() {
      events.push("getter");
      return {
        ignored: Infinity,
        toJSON() {
          events.push("toJSON");
          return {
            get measurement() {
              events.push("output getter");
              return 7;
            },
            finite: [Number.MAX_VALUE, Number.MIN_VALUE, -0, 1e20],
            boxed: [new Number(3), convertedNumber],
            omitted: undefined,
            array: [undefined, null, true, false, "Infinity"],
          };
        },
      };
    },
    omitted: {
      ignored: NaN,
      toJSON() {
        events.push("omitted toJSON");
        return undefined;
      },
    },
  };
  const expected = {
    ...finding(1),
    extensions: {
      converted: {
        measurement: 7,
        finite: [Number.MAX_VALUE, Number.MIN_VALUE, 0, 1e20],
        boxed: [3, 4],
        array: [null, null, true, false, "Infinity"],
      },
    },
  };
  expect(await store.insert([entry], "repository-a")).toEqual([id]);
  expect(readId).toHaveBeenCalledTimes(1);
  expect(events).toEqual([
    "getter",
    "toJSON",
    "output getter",
    "number valueOf",
    "omitted toJSON",
  ]);
  const reopened = new SqliteFindingsStore(environment);
  expect((await reopened.list(page)).findings).toEqual([expected]);
});

test("JSON serialization stops at the first invalid value or hook failure", async () => {
  const { store } = await fixture();
  const entry = embedded(1);
  const failure = new Error("Synthetic JSON hook failure");
  const fail = mock(() => {
    throw failure;
  });
  const invalid = mock(() => Infinity);
  entry.finding.extensions = {
    first: { toJSON: invalid },
    get later() {
      return fail();
    },
  };
  await expect(store.insert([entry])).rejects.toThrow(nonfinite);
  expect(fail).not.toHaveBeenCalled();
  entry.finding.extensions = {
    get first() {
      return fail();
    },
    later: { toJSON: invalid },
  };
  await expect(store.insert([entry])).rejects.toBe(failure);
  expect(fail).toHaveBeenCalledTimes(1);
  expect(invalid).toHaveBeenCalledTimes(1);
});
